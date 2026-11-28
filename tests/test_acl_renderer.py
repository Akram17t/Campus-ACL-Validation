"""Uji kontrak compiler dan rendering ACL tanpa membutuhkan Docker."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import yaml

from src import compiler


ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies/campus.yaml"
INVENTORY = ROOT / "topology/vlans.yaml"


class RendererTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.policy_path = self.root / "policy.yaml"
        self.policy, _ = compiler.load_inputs(POLICY, INVENTORY)
        self.acl = self.root / "acl.nft"
        self.report = self.root / "compiled-acl.json"
        self.checker = self.root / "checker.json"

    def write_policy(self):
        self.policy_path.write_text(yaml.safe_dump(self.policy, allow_unicode=True), encoding="utf-8")

    def invoke(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return compiler.main([
                "--policy", str(self.policy_path), "--inventory", str(INVENTORY),
                "--output", str(self.report), "--acl-output", str(self.acl),
                "--checker-output", str(self.checker),
            ])

    def compile(self):
        self.write_policy()
        return compiler.compile_policy(self.policy_path, INVENTORY, self.acl)

    def test_preserves_first_match_order_and_expands_dns_with_counter_comments(self):
        report, checker, artifact = self.compile()
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["status"], "ready")
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["backend"], compiler.BACKEND)
        self.assertEqual(checker, {"schema_version": 1, "status": "pass", "findings": []})
        self.assertEqual(report["acl_file"], str(self.acl))
        self.assertEqual(
            [(rule["rule_id"], rule["position"], rule["protocol"], rule["destination_port"]) for rule in report["rules"]],
            [
                ("staff-https", 1, "tcp", 443), ("guest-dns", 2, "udp", 53),
                ("guest-dns", 2, "tcp", 53), ("iot-mqtt", 3, "tcp", 1883),
            ],
        )
        self.assertEqual(report["rules"][1]["source_subnet"], "10.10.20.0/24")
        self.assertEqual(report["rules"][1]["destination_subnet"], "10.10.40.0/24")
        self.assertLess(artifact.index('udp dport 53 counter accept comment "guest-dns"'),
                        artifact.index('tcp dport 53 counter accept comment "guest-dns"'))

    def test_scope_and_conntrack_precede_policy_and_default_deny_only_in_subchain(self):
        self.policy["rules"][0]["action"] = "deny"
        report, _, artifact = self.compile()
        self.assertEqual(report["status"], "ready")
        guards = [
            "table ip campus_acl {",
            "type filter hook forward priority 0; policy accept;",
            "ip saddr @campus_vlans ip daddr @campus_vlans meta l4proto { tcp, udp } jump inter_vlan",
            "ip saddr 10.10.40.0/24 ip daddr 10.10.40.0/24 return",
            "ct state invalid drop",
            "ct state established ct direction reply accept",
            'ip saddr 10.10.10.0/24 ip daddr 10.10.40.0/24 tcp dport 443 counter drop comment "staff-https"',
            'counter drop comment "default-deny"',
        ]
        self.assertEqual(sorted(artifact.index(text) for text in guards), [artifact.index(text) for text in guards])
        self.assertNotIn("policy drop", artifact)
        self.assertNotIn("related", artifact)

    def test_empty_rules_keep_default_deny(self):
        self.policy["rules"] = []
        report, checker, artifact = self.compile()
        self.assertEqual(report["status"], "ready")
        self.assertEqual(report["rules"], [])
        self.assertEqual(checker["findings"], [])
        self.assertIn('counter drop comment "default-deny"', artifact)

    def test_redundancy_warning_does_not_block_or_reorder_matches(self):
        self.policy["rules"].append({**self.policy["rules"][0], "id": "shadowed"})
        report, checker, artifact = self.compile()
        self.assertEqual(report["status"], "ready")
        self.assertEqual({item["kind"] for item in checker["findings"]}, {"shadowing", "redundancy"})
        self.assertLess(artifact.index('"staff-https"'), artifact.index('"shadowed"'))

    def test_default_drop_label_avoids_rule_ids(self):
        self.policy["rules"][0]["id"] = "default-deny"
        self.policy["rules"][1]["id"] = "default-deny-2"
        report, _, artifact = self.compile()
        self.assertEqual(report["default_drop_comment"], "default-deny-3")
        self.assertIn('counter accept comment "default-deny"', artifact)
        self.assertIn('counter drop comment "default-deny-3"', artifact)

    def test_unsupported_labels_fail_with_policy_location(self):
        for rule_id in ('a"b', "a\nb", "é" * 64 + "a"):
            with self.subTest(rule_id=rule_id):
                self.policy["rules"][0]["id"] = rule_id
                report, checker, artifact = self.compile()
                self.assertEqual(report["status"], "error")
                self.assertEqual(checker["status"], "pass")
                self.assertEqual(report["errors"][0]["code"], "unsupported_rule_comment")
                self.assertTrue(report["errors"][0]["location"].endswith(":rules[0].id"))
                self.assertIsNone(artifact)
        for rule_id in ("é" * 64, r"abc\path"):
            with self.subTest(rule_id=rule_id):
                self.policy["rules"][0]["id"] = rule_id
                report, _, artifact = self.compile()
                self.assertEqual(report["status"], "ready")
                self.assertIn(f'comment "{rule_id}"', artifact)

    def test_cli_conflict_replaces_ready_report_and_removes_acl(self):
        self.write_policy()
        self.assertEqual(self.invoke(), 0)
        self.assertTrue(self.acl.is_file())
        self.assertEqual(json.loads(self.report.read_text())["status"], "ready")
        self.policy["rules"].append({**self.policy["rules"][0], "id": "conflict", "action": "deny"})
        self.write_policy()
        self.assertEqual(self.invoke(), 2)
        report = json.loads(self.report.read_text())
        self.assertEqual(report["status"], "blocked")
        self.assertIsNone(report["acl_file"])
        self.assertEqual(report["errors"][0]["code"], "policy_conflict")
        self.assertEqual(json.loads(self.checker.read_text())["status"], "blocked")
        self.assertFalse(self.acl.exists())

    def test_invalid_input_removes_old_acl_and_checker(self):
        self.write_policy()
        self.assertEqual(self.invoke(), 0)
        self.policy_path.write_text("rules: [")
        self.assertEqual(self.invoke(), 1)
        report = json.loads(self.report.read_text())
        self.assertEqual((report["status"], report["errors"][0]["code"]), ("error", "invalid_yaml"))
        self.assertEqual(report["rules"], [])
        self.assertIsNone(report["acl_file"])
        self.assertFalse(self.acl.exists())
        self.assertFalse(self.checker.exists())

    def test_cli_refuses_to_overwrite_input(self):
        self.write_policy()
        original = self.policy_path.read_bytes()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            compiler.main(["--policy", str(self.policy_path), "--acl-output", str(self.policy_path)])
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(self.policy_path.read_bytes(), original)
