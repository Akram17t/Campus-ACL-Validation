# Uji deployer dengan router nft palsu, tanpa Docker dan tanpa lab.

import io
import json
import re
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from src import deployer
from src.checker import check_policy, expand_matches
from src.compiler import compile_policy, load_inputs

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies/campus.yaml"
INVENTORY = ROOT / "topology/vlans.yaml"
TARGET = "clab-campus-acl-router"
_report, _checker, ARTIFACT = compile_policy(POLICY, INVENTORY, "results/acl.nft")
OLD_TABLE = 'table ip campus_acl {\n  chain forward {\n    type filter hook forward priority 0\n    counter accept comment "old"\n  }\n}\n'


class FakeRouter:
    def __init__(self, table=None, running=True, check_fails=False, fail_apply_calls=(), conntrack_fails=False, readback=None, readback_fails=False):
        self.table = table
        self.running = running
        self.check_fails = check_fails
        self.fail_apply_calls = set(fail_apply_calls)
        self.conntrack_fails = conntrack_fails
        self.readback = readback
        self.readback_fails = readback_fails
        self.apply_calls = 0
        self.scripts = []
        self.commands = []

    def __call__(self, command, stdin=None):
        self.commands.append(command)
        if command[:2] == ["docker", "inspect"]:
            return (0, "true\n", "") if self.running else (1, "", "No such object")
        args = command[command.index(TARGET) + 1:] if TARGET in command else command
        if args == ["nft", "list", "tables"]:
            return 0, ("table ip nat\ntable ip campus_acl\n" if self.table else "table ip nat\n"), ""
        if args == ["nft", "list", "table", "ip", "campus_acl"]:
            return (0, self.table, "") if self.table else (1, "", "Error: No such file or directory")
        if args == ["nft", "-c", "-f", "-"]:
            return (1, "", "syntax error") if self.check_fails else (0, "", "")
        if args == ["nft", "-f", "-"]:
            self.apply_calls += 1
            self.scripts.append(stdin)
            if self.apply_calls in self.fail_apply_calls:
                return 1, "", "apply error"
            body = stdin.split("delete table ip campus_acl\n", 1)[-1]
            self.table = body if body.strip() else None
            return 0, "", ""
        if args == ["nft", "-j", "list", "table", "ip", "campus_acl"]:
            if self.readback_fails or not self.table:
                return 1, "", "readback error"
            return 0, json.dumps(self.readback or self.json_for(self.table)), ""
        if args == ["conntrack", "-F"]:
            return (1, "", "conntrack error") if self.conntrack_fails else (0, "", "")
        raise AssertionError(f"perintah tidak dikenal: {command}")

    @staticmethod
    def json_for(text):
        items = [{"metainfo": {"version": "1.0"}}, {"table": {"family": "ip", "name": "campus_acl"}}]
        pattern = r'(?:ip saddr (\S+) ip daddr (\S+) (tcp|udp) dport (\d+) )?counter (accept|drop)(?: comment "([^"]+)")?$'
        chain = None
        for index, line in enumerate(text.splitlines()):
            line = line.strip()
            named = re.match(r"chain (\S+) \{", line)
            jump = re.search(r"jump (\S+)$", line)
            found = re.search(pattern, line)
            if named:
                chain = named[1]
                items.append({"chain": {"name": chain}})
            elif line.startswith("type filter hook forward"):
                items[-1]["chain"]["hook"] = "forward"
            elif line.startswith("ct state"):
                verdict = line.split()[-1]
                items.append({"rule": {"chain": chain, "handle": index + 5, "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": line.split()[2]}}, {verdict: None}]}})
            elif jump:
                items.append({"rule": {"chain": chain, "expr": [{"jump": {"target": jump[1]}}]}})
            elif found:
                saddr, daddr, protocol, port, verdict, comment = found.groups()
                exprs = []
                if saddr:
                    for field, value in (("saddr", saddr), ("daddr", daddr)):
                        addr, length = value.split("/")
                        exprs.append({"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": field}}, "right": {"prefix": {"addr": addr, "len": int(length)}}}})
                    exprs.append({"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": "dport"}}, "right": int(port)}})
                exprs += [{"counter": {"packets": index, "bytes": 0}}, {verdict: None}]
                rule = {"chain": chain, "handle": index + 5, "expr": exprs}
                if comment:
                    rule["comment"] = comment
                items.append({"rule": rule})
        return {"nftables": items}


class DeployerTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.acl = self.directory / "acl.nft"
        self.acl.write_text(ARTIFACT, encoding="utf-8")
        self.compiled = json.loads(json.dumps(_report))
        self.compiled["acl_file"] = str(self.acl)
        self.checker = check_policy(load_inputs(POLICY, INVENTORY)[0])

    def deploy(self, router, **options):
        compiled_path = self.directory / "compiled-acl.json"
        checker_path = self.directory / "checker.json"
        compiled_path.write_text(json.dumps(self.compiled), encoding="utf-8")
        checker_path.write_text(json.dumps(self.checker), encoding="utf-8")
        return deployer.deploy(compiled_path, checker_path, options.pop("target", TARGET), router, **options)

    def assert_blocked(self, report, code, router):
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["errors"][0]["code"], code)
        self.assertEqual(report["verification"], "not_run")
        self.assertEqual(report["rollback_status"], "not_needed")
        self.assertEqual(router.scripts, [])

    def test_clean_router_gets_acl_applied_and_verified(self):
        router = FakeRouter()
        report = self.deploy(router)
        self.assertEqual(report["status"], "applied")
        self.assertEqual(report["verification"], "matched")
        self.assertEqual(report["rollback_status"], "not_needed")
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["target"], TARGET)
        self.assertEqual(router.table, ARTIFACT)
        self.assertEqual(router.scripts, [ARTIFACT])
        self.assertNotIn("password", json.dumps(report).lower())

    def test_existing_table_is_replaced_in_one_transaction(self):
        router = FakeRouter(table=OLD_TABLE)
        report = self.deploy(router)
        self.assertEqual(report["status"], "applied")
        self.assertTrue(router.scripts[0].startswith("table ip campus_acl\ndelete table ip campus_acl\n"))
        self.assertEqual(router.table, ARTIFACT)
        flat = [" ".join(command) for command in router.commands]
        self.assertTrue(all("flush ruleset" not in item for item in flat))

    def test_blocked_compiler_or_checker_never_touches_router(self):
        for status in ("blocked", "error"):
            self.compiled["status"] = status
            router = FakeRouter()
            self.assert_blocked(self.deploy(router), "compiler_not_ready", router)
        self.compiled["status"] = "ready"
        self.checker["status"] = "blocked"
        router = FakeRouter()
        self.assert_blocked(self.deploy(router), "checker_not_pass", router)

    def test_checker_report_for_other_policy_is_rejected(self):
        self.checker["findings"] = [{"kind": "shadowing"}]
        router = FakeRouter()
        self.assert_blocked(self.deploy(router), "checker_mismatch", router)

    def test_compiled_rules_must_match_policy(self):
        self.compiled["rules"].pop()
        router = FakeRouter()
        self.assert_blocked(self.deploy(router), "compiled_mismatch", router)

    def test_missing_or_unreadable_inputs_are_blocked(self):
        router = FakeRouter()
        report = deployer.deploy(self.directory / "none.json", self.directory / "none2.json", TARGET, router)
        self.assertEqual(report["errors"][0]["code"], "read_error")
        self.compiled["acl_file"] = None
        self.assert_blocked(self.deploy(router), "acl_file_missing", router)
        self.compiled["acl_file"] = str(self.directory / "missing.nft")
        self.assert_blocked(self.deploy(router), "read_error", router)
        self.compiled["acl_file"] = str(self.acl)
        self.compiled["policy_file"] = str(self.directory / "missing.yaml")
        self.assert_blocked(self.deploy(router), "input_invalid", router)

    def test_artifact_touching_other_tables_or_flushing_is_blocked(self):
        for text in ("flush ruleset\n" + ARTIFACT, ARTIFACT + "table ip nat {\n}\n", "chain x {\n}\n"):
            with self.subTest(text=text[:20]):
                self.acl.write_text(text, encoding="utf-8")
                router = FakeRouter()
                self.assert_blocked(self.deploy(router), "unsafe_artifact", router)

    def test_missing_or_stopped_target_is_blocked(self):
        router = FakeRouter()
        self.assert_blocked(self.deploy(router, target=""), "target_missing", router)
        router = FakeRouter(running=False)
        self.assert_blocked(self.deploy(router), "target_unreachable", router)

    def test_nft_check_failure_does_not_apply(self):
        router = FakeRouter(table=OLD_TABLE, check_fails=True)
        report = self.deploy(router)
        self.assertEqual((report["status"], report["errors"][0]["code"], report["rollback_status"]), ("error", "acl_check_failed", "not_needed"))
        self.assertEqual(router.scripts, [])
        self.assertEqual(router.table, OLD_TABLE)

    def test_apply_failure_is_error_and_keeps_previous_table(self):
        router = FakeRouter(table=OLD_TABLE, fail_apply_calls={1})
        report = self.deploy(router)
        self.assertEqual((report["status"], report["errors"][0]["code"]), ("error", "acl_apply_failed"))
        self.assertEqual(router.table, OLD_TABLE)

    def test_readback_mismatch_restores_previous_table(self):
        wrong = FakeRouter.json_for(ARTIFACT)
        wrong["nftables"] = [item for item in wrong["nftables"] if item.get("rule", {}).get("comment") != "iot-mqtt"]
        router = FakeRouter(table=OLD_TABLE, readback=wrong)
        report = self.deploy(router)
        self.assertEqual((report["status"], report["verification"], report["rollback_status"]), ("error", "mismatch", "restored"))
        self.assertEqual(router.table, OLD_TABLE)

    def test_readback_mismatch_on_clean_router_removes_table(self):
        router = FakeRouter(readback={"nftables": [{"table": {"name": "campus_acl"}}]})
        report = self.deploy(router)
        self.assertEqual((report["verification"], report["rollback_status"]), ("mismatch", "restored"))
        self.assertIsNone(router.table)

    def test_verdict_difference_is_a_mismatch(self):
        flipped = FakeRouter.json_for(ARTIFACT.replace('accept comment "iot-mqtt"', 'drop comment "iot-mqtt"'))
        report = self.deploy(FakeRouter(readback=flipped))
        self.assertEqual(report["verification"], "mismatch")

    def test_readback_failure_is_not_run_and_rolls_back(self):
        router = FakeRouter(table=OLD_TABLE, readback_fails=True)
        report = self.deploy(router)
        self.assertEqual((report["status"], report["verification"], report["rollback_status"]), ("error", "not_run", "restored"))

    def test_failed_rollback_is_reported_as_error(self):
        router = FakeRouter(table=OLD_TABLE, readback={"nftables": []}, fail_apply_calls={2})
        report = self.deploy(router)
        codes = [error["code"] for error in report["errors"]]
        self.assertEqual((report["status"], report["rollback_status"]), ("error", "failed"))
        self.assertEqual(codes, ["verification_failed", "rollback_failed"])

    def test_conntrack_flush_is_opt_in_and_failure_is_error(self):
        router = FakeRouter()
        self.assertEqual(self.deploy(router)["status"], "applied")
        self.assertFalse(any("conntrack" in command for command in router.commands))
        router = FakeRouter()
        self.assertEqual(self.deploy(router, flush_conntrack=True)["status"], "applied")
        self.assertTrue(any("conntrack" in command for command in router.commands))
        report = self.deploy(FakeRouter(conntrack_fails=True), flush_conntrack=True)
        self.assertEqual((report["status"], report["errors"][0]["code"], report["verification"]), ("error", "conntrack_flush_failed", "matched"))

    def test_restore_baseline_removes_table(self):
        router = FakeRouter(table=ARTIFACT)
        report = deployer.restore_baseline(TARGET, router, flush_conntrack=True)
        self.assertEqual((report["status"], report["verification"], report["rollback_status"]), ("restored", "matched", "restored"))
        self.assertIsNone(router.table)
        self.assertEqual(router.scripts, ["table ip campus_acl\ndelete table ip campus_acl\n"])

    def test_restore_baseline_is_idempotent_and_checks_target(self):
        self.assertEqual(deployer.restore_baseline(TARGET, FakeRouter())["status"], "restored")
        self.assertEqual(deployer.restore_baseline(TARGET, FakeRouter(running=False))["status"], "blocked")
        self.assertEqual(deployer.restore_baseline("", FakeRouter())["status"], "blocked")

    def test_restore_baseline_failure_is_error(self):
        report = deployer.restore_baseline(TARGET, FakeRouter(table=ARTIFACT, fail_apply_calls={1}))
        self.assertEqual((report["status"], report["rollback_status"]), ("error", "failed"))

    def test_summary_ignores_unrelated_rules_counters_and_handles(self):
        rules, has_forward, reachable, unknown = deployer.summarize_rules(FakeRouter.json_for(ARTIFACT), {"staff-https", "iot-mqtt"})
        self.assertEqual([(r["rule_id"], r["verdict"], r["source_subnet"], r["destination_subnet"], r["protocol"], r["destination_port"]) for r in rules], [
            ("staff-https", "accept", "10.10.10.0/24", "10.10.40.0/24", "tcp", 443),
            ("iot-mqtt", "accept", "10.10.30.0/24", "10.10.40.0/24", "tcp", 1883),
        ])
        self.assertTrue(has_forward and reachable)
        self.assertEqual(unknown, ["guest-dns", "guest-dns"])

    def test_conntrack_and_default_drop_rules_are_not_unknown(self):
        ids = {rule["rule_id"] for rule in _report["rules"]}
        _, _, _, unknown = deployer.summarize_rules(FakeRouter.json_for(ARTIFACT), ids)
        self.assertEqual(unknown, [])

    def test_extra_rule_outside_policy_is_a_mismatch_and_rolls_back(self):
        leak = '        ip saddr 10.10.20.0/24 ip daddr 10.10.40.0/24 tcp dport 443 counter accept{}\n        counter drop'
        for comment in (' comment "bocor"', ""):
            with self.subTest(comment=comment):
                text = ARTIFACT.replace("        counter drop", leak.format(comment), 1)
                router = FakeRouter(table=OLD_TABLE, readback=FakeRouter.json_for(text))
                report = self.deploy(router)
                self.assertEqual((report["verification"], report["rollback_status"]), ("mismatch", "restored"))
                self.assertIn("di luar kebijakan", report["errors"][0]["message"])
                self.assertEqual(router.table, OLD_TABLE)

    def test_suffixed_default_drop_label_from_compiler_is_accepted(self):
        self.compiled["default_drop_comment"] = "default-deny-2"
        text = ARTIFACT.replace('comment "default-deny"', 'comment "default-deny-2"')
        self.acl.write_text(text, encoding="utf-8")
        report = self.deploy(FakeRouter(readback=FakeRouter.json_for(text)))
        self.assertEqual((report["status"], report["verification"]), ("applied", "matched"))

    def test_rules_not_reachable_from_forward_chain_are_a_mismatch(self):
        router = FakeRouter(readback=FakeRouter.json_for(ARTIFACT.replace("jump inter_vlan", "accept")))
        self.assertEqual(self.deploy(router)["verification"], "mismatch")

    def test_manual_style_rules_without_subnets_are_verified_on_available_fields(self):
        rules = [{key: rule[key] for key in ("rule_id", "action", "protocol", "destination_port")} for rule in _report["rules"]]
        router = FakeRouter(table=ARTIFACT)
        self.assertEqual(deployer.verify_installed(router, TARGET, {"rules": rules}), ("matched", ""))
        rules[0]["destination_port"] = 444
        self.assertEqual(deployer.verify_installed(router, TARGET, {"rules": rules})[0], "mismatch")

    def test_match_content_difference_is_a_mismatch(self):
        for old, new in (("tcp dport 1883", "tcp dport 1884"), ("ip saddr 10.10.30.0/24", "ip saddr 10.10.20.0/24"), ("ip daddr 10.10.40.0/24 tcp dport 1883", "ip daddr 10.10.30.0/24 tcp dport 1883")):
            with self.subTest(change=new):
                router = FakeRouter(table=OLD_TABLE, readback=FakeRouter.json_for(ARTIFACT.replace(old, new)))
                report = self.deploy(router)
                self.assertEqual((report["verification"], report["rollback_status"]), ("mismatch", "restored"))
                self.assertEqual(router.table, OLD_TABLE)

    def test_non_object_report_is_blocked(self):
        router = FakeRouter()
        (self.directory / "compiled-acl.json").write_text("[]", encoding="utf-8")
        (self.directory / "checker.json").write_text(json.dumps(self.checker), encoding="utf-8")
        report = deployer.deploy(self.directory / "compiled-acl.json", self.directory / "checker.json", TARGET, router)
        self.assertEqual((report["status"], report["errors"][0]["code"]), ("blocked", "invalid_report"))

    def test_missing_table_is_detected_from_table_list_not_error_text(self):
        self.assertIsNone(deployer.read_table(FakeRouter(), TARGET))
        self.assertEqual(deployer.read_table(FakeRouter(table=OLD_TABLE), TARGET), OLD_TABLE)

    def test_runner_sends_stdin_as_bytes_without_crlf(self):
        done = mock.Mock(returncode=0, stdout=b"ok", stderr=b"")
        with mock.patch.object(deployer.subprocess, "run", return_value=done) as run:
            self.assertEqual(deployer.docker_runner(["docker", "exec"], "a\nb\n"), (0, "ok", ""))
        self.assertEqual(run.call_args.kwargs["input"], b"a\nb\n")

    def test_cli_writes_report_and_maps_exit_codes(self):
        output = self.directory / "out" / "deployment.json"
        for status, code in (("applied", 0), ("restored", 0), ("blocked", 2), ("error", 1)):
            report = {"schema_version": 1, "status": status, "target": TARGET, "acl_file": None, "verification": "not_run", "rollback_status": "not_needed", "errors": []}
            with mock.patch.object(deployer, "deploy", return_value=report), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(deployer.main(["--output", str(output)]), code)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["status"], status)
        with mock.patch.object(deployer, "restore_baseline", return_value=report) as restore, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            deployer.main(["--restore-baseline", "--output", str(output)])
        restore.assert_called_once()


if __name__ == "__main__":
    unittest.main()
