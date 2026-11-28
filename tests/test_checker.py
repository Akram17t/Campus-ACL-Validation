# Uji deteksi konflik, shadowing, dan redundansi pada kebijakan yang sudah tervalidasi.

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from src.checker import check_policy, expand_matches, main
from src.compiler import load_inputs


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "topology/vlans.yaml"
SERVICES = {
    "https": [{"protocol": "tcp", "destination_port": 443}],
    "web": [{"protocol": "tcp", "destination_port": 443}],
    "dns": [{"protocol": "udp", "destination_port": 53}, {"protocol": "tcp", "destination_port": 53}],
    "dns-udp": [{"protocol": "udp", "destination_port": 53}],
    "dns-tcp": [{"protocol": "tcp", "destination_port": 53}],
    "mqtt": [{"protocol": "tcp", "destination_port": 1883}],
}


def rule(rule_id, source, destination, service, action="allow"):
    return {"id": rule_id, "source_vlan": source, "destination_vlan": destination, "service": service, "action": action}


class CheckerTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def check(self, *rules):
        path = self.directory / "policy.yaml"
        data = {"schema_version": 1, "default_action": "deny", "services": SERVICES, "rules": list(rules)}
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        policy, _ = load_inputs(path, INVENTORY)
        return check_policy(policy)

    def kinds(self, report):
        return [(finding["kind"], finding["rule_id"], finding["earlier_rule_ids"]) for finding in report["findings"]]

    def test_example_policy_passes_without_findings(self):
        policy, _ = load_inputs(ROOT / "policies/campus.yaml", INVENTORY)
        self.assertEqual(check_policy(policy), {"schema_version": 1, "status": "pass", "findings": []})

    def test_empty_rules_pass(self):
        self.assertEqual(self.check()["findings"], [])

    def test_expansion_keeps_rule_order_and_service_terms(self):
        policy, _ = load_inputs(ROOT / "policies/campus.yaml", INVENTORY)
        matches = expand_matches(policy)
        self.assertEqual(
            [(m["rule_id"], m["position"], m["protocol"], m["destination_port"]) for m in matches],
            [("staff-https", 1, "tcp", 443), ("guest-dns", 2, "udp", 53), ("guest-dns", 2, "tcp", 53), ("iot-mqtt", 3, "tcp", 1883)],
        )

    def test_non_overlapping_rules_have_no_findings(self):
        report = self.check(
            rule("a", 10, 40, "https"),
            rule("b", 20, 40, "https", "deny"),
            rule("c", 10, 30, "https", "deny"),
            rule("d", 40, 10, "https", "deny"),
            rule("e", 10, 40, "dns-udp", "deny"),
            rule("f", 10, 40, "mqtt", "deny"),
        )
        self.assertEqual(report, {"schema_version": 1, "status": "pass", "findings": []})

    def test_same_match_with_opposite_action_is_conflict_and_shadowing(self):
        report = self.check(rule("guest-dns-block", 20, 40, "dns", "deny"), rule("guest-dns", 20, 40, "dns"))
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(self.kinds(report), [
            ("conflict", "guest-dns", ["guest-dns-block"]),
            ("shadowing", "guest-dns", ["guest-dns-block"]),
        ])
        conflict = report["findings"][0]
        self.assertEqual(conflict["severity"], "error")
        self.assertEqual(report["findings"][1]["severity"], "warning")
        self.assertEqual(conflict["match_example"], {"source_vlan": 20, "destination_vlan": 40, "protocol": "udp", "destination_port": 53})
        self.assertIn("guest-dns-block", conflict["message"])

    def test_partial_overlap_is_conflict_but_not_shadowing(self):
        report = self.check(rule("block-tcp", 20, 40, "dns-tcp", "deny"), rule("guest-dns", 20, 40, "dns"))
        self.assertEqual(self.kinds(report), [("conflict", "guest-dns", ["block-tcp"])])
        self.assertEqual(report["findings"][0]["match_example"]["protocol"], "tcp")

    def test_broader_later_rule_conflicts_without_shadowing(self):
        report = self.check(rule("udp-only", 20, 40, "dns-udp"), rule("dns-block", 20, 40, "dns", "deny"))
        self.assertEqual(self.kinds(report), [("conflict", "dns-block", ["udp-only"])])

    def test_identical_duplicate_is_redundant_and_passes(self):
        report = self.check(rule("first", 10, 40, "https"), rule("second", 10, 40, "https"))
        self.assertEqual(report["status"], "pass")
        self.assertEqual(self.kinds(report), [("shadowing", "second", ["first"]), ("redundancy", "second", ["first"])])

    def test_different_service_names_with_same_term_are_compared(self):
        report = self.check(rule("https", 10, 40, "https"), rule("web", 10, 40, "web", "deny"))
        self.assertEqual(self.kinds(report), [("conflict", "web", ["https"]), ("shadowing", "web", ["https"])])

    def test_multi_protocol_rule_shadowed_by_union_of_earlier_rules(self):
        report = self.check(rule("udp", 20, 40, "dns-udp"), rule("tcp", 20, 40, "dns-tcp"), rule("dns", 20, 40, "dns"))
        self.assertEqual(self.kinds(report), [("shadowing", "dns", ["udp", "tcp"]), ("redundancy", "dns", ["udp", "tcp"])])

    def test_union_with_mixed_actions_is_shadowing_without_redundancy(self):
        report = self.check(rule("udp", 20, 40, "dns-udp"), rule("tcp", 20, 40, "dns-tcp", "deny"), rule("dns", 20, 40, "dns"))
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(self.kinds(report), [("conflict", "dns", ["tcp"]), ("shadowing", "dns", ["udp", "tcp"])])

    def test_shadowing_reports_only_effective_winners(self):
        report = self.check(rule("a", 10, 40, "https"), rule("b", 10, 40, "https"), rule("c", 10, 40, "https"))
        self.assertEqual(self.kinds(report), [
            ("shadowing", "b", ["a"]), ("redundancy", "b", ["a"]),
            ("shadowing", "c", ["a"]), ("redundancy", "c", ["a"]),
        ])

    def test_conflict_lists_every_earlier_opposite_rule(self):
        report = self.check(
            rule("deny-udp", 20, 40, "dns-udp", "deny"),
            rule("deny-tcp", 20, 40, "dns-tcp", "deny"),
            rule("allow-dns", 20, 40, "dns"),
        )
        self.assertEqual(report["findings"][0]["earlier_rule_ids"], ["deny-udp", "deny-tcp"])

    def test_cli_writes_report_and_exit_code_follows_status(self):
        output = self.directory / "out" / "checker.json"
        with redirect_stdout(io.StringIO()):
            code = main(["--policy", str(ROOT / "policies/campus.yaml"), "--inventory", str(INVENTORY), "--output", str(output)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["status"], "pass")
        policy = self.directory / "blocked.yaml"
        data = {"schema_version": 1, "default_action": "deny", "services": SERVICES, "rules": [rule("x", 10, 40, "https", "deny"), rule("y", 10, 40, "https")]}
        policy.write_text(yaml.safe_dump(data), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            code = main(["--policy", str(policy), "--inventory", str(INVENTORY), "--output", str(output)])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["status"], "blocked")

    def test_cli_rejects_invalid_input_and_removes_stale_report(self):
        output = self.directory / "checker.json"
        output.write_text("{}", encoding="utf-8")
        policy = self.directory / "invalid.yaml"
        data = yaml.safe_load((ROOT / "policies/campus.yaml").read_text(encoding="utf-8"))
        data["schema_version"] = 2
        policy.write_text(yaml.safe_dump(data), encoding="utf-8")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = main(["--policy", str(policy), "--inventory", str(INVENTORY), "--output", str(output)])
        self.assertEqual(code, 2)
        self.assertFalse(output.exists())
        self.assertIn("unsupported_version", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
