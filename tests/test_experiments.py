"""Uji skala korpus, pembanding, dan pengamanan alur eksperimen."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

from experiments import benchmark, run
from src import verifier
from src.checker import expand_matches
from src.compiler import load_inputs
from topology.baseline import load_config


class BenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = load_config()
        cls.suite = benchmark.build_suite(cls.config)

    def test_corpus_is_deterministic_and_covers_full_scale(self):
        self.assertEqual(self.suite, benchmark.build_suite(self.config))
        self.assertEqual(len(self.suite), 25)
        self.assertCountEqual([len(item.policy["rules"]) for item in self.suite], list(benchmark.SIZES) * 5)
        self.assertEqual(len({item.name for item in self.suite}), 25)
        self.assertEqual((benchmark.REPETITIONS, benchmark.PACKETS), (10, 1000))
        for item in self.suite:
            with self.subTest(policy=item.name):
                self.assertEqual(len(item.scenarios), 24)
                for protocol in ("tcp", "udp"):
                    self.assertCountEqual(benchmark.PAIRS, [
                        (case["source_vlan"], case["destination_vlan"]) for case in item.scenarios
                        if case["protocol"] == protocol and case["destination_port"] == 1053
                    ])
                self.assertEqual({case["expected"] for case in item.scenarios}, {"allow", "deny"})
                self.assertTrue(any(case["expected"] == "deny" and case["rule_id"] for case in item.scenarios))

    def test_manual_acl_covers_all_native_matches_in_order(self):
        policy, _ = load_inputs(verifier.DEFAULT_POLICY, verifier.DEFAULT_INVENTORY)
        references = [(item.policy, item.manual_path) for item in self.suite]
        references.append((policy, benchmark.MANUAL / "campus-smoke.nft"))
        for policy, file in references:
            with self.subTest(reference=file.name):
                source = file.read_text(encoding="utf-8")
                expected = [
                    {key: value for key, value in match.items() if key != "position"}
                    for match in expand_matches(policy)
                ]
                self.assertEqual(benchmark.manual_matches(source), expected)
                self.assertEqual(source.count("meta l4proto { tcp, udp } jump vlan_policy"), 4)
                self.assertEqual(source.count('counter drop comment "default-deny"'), 1)
                self.assertIn("ct state established ct direction reply accept", source)

    def test_regex_uses_literal_services_and_misses_union_shadow(self):
        item = self.suite[5]
        report = benchmark.compare_offline(item, item.policy, item.yaml_text())
        self.assertEqual(len(report["runs"]), 10)
        self.assertEqual(report["shadowed_labels"], ["r003", "r006"])
        stats = report["runs"][0]
        self.assertEqual(stats["checker"]["detected_rule_ids"], ["r003", "r006"])
        self.assertEqual(stats["regex"]["detected_rule_ids"], ["r006"])
        self.assertEqual(stats["regex"]["false_negative"], 1)

    def test_packet_metrics_keep_inconclusive_packets_in_denominators(self):
        report = {"cases": [
            {"expected": "allow", "packets": {"requested": 5, "sent": 5, "allow": 2, "deny": 2, "unknown": 1}},
            {"expected": "deny", "packets": {"requested": 5, "sent": 3, "allow": 1, "deny": 2, "unknown": 2}},
        ]}
        self.assertEqual(benchmark.packet_metrics(report), {
            "packets_requested": 10, "packets_sent": 8, "expected_allow": 5, "expected_deny": 5,
            "false_accepts": 1, "false_rejects": 2, "unknown": 3,
        })


class ExperimentTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = load_config()
        self.trial = run.Trial(
            "campus-smoke", verifier.DEFAULT_POLICY, verifier.load_scenarios(verifier.DEFAULT_SCENARIOS),
            benchmark.MANUAL / "campus-smoke.nft", 1,
        )
        self.args = SimpleNamespace(
            timeout=1.0, default_drop_comment="default-deny", compiler_argv=None, method=None, mode="smoke",
        )

    def call_main(self, mode):
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            code = run.main([mode, "--results-dir", str(self.root)])
        directory, = self.root.iterdir()
        return code, json.loads((directory / "run.json").read_text())

    def test_prepare_writes_corpus_and_offline_summary_without_docker(self):
        with patch.object(run, "command", side_effect=AssertionError("unexpected command")):
            code, report = self.call_main("prepare")
        self.assertEqual(code, 0)
        self.assertEqual(report["corpus"], {
            "policies": 25, "cases_per_policy": 24, "repetitions_per_policy": 10, "packets_per_case": 1000,
        })
        directory, = self.root.iterdir()
        self.assertEqual(len(list((directory / "corpus").glob("*.yaml"))), 25)
        summary = json.loads((directory / "shadowing.json").read_text())["summary"]
        self.assertTrue(all(result["checker"]["recall"] == 1.0 for result in summary))

    def test_missing_gnu_time_blocks_automated_smoke_without_touching_lab(self):
        with (
            patch.object(run, "command", return_value=CompletedProcess([], 1, "", "")),
            patch.object(run, "lab_blockers", return_value=[]),
            patch.object(run, "run_lab") as lab,
        ):
            code, report = self.call_main("smoke")
        self.assertEqual(code, 2)
        self.assertEqual(report["status"], "blocked")
        self.assertIn("GNU time", report["blockers"][0])
        lab.assert_not_called()

    def test_benchmark_keeps_manual_method_available_without_gnu_time(self):
        self.args.mode = "benchmark"
        report = {"blockers": []}
        with patch.object(run, "command", return_value=CompletedProcess([], 1, "", "")):
            self.assertEqual(run.choose_methods(self.args, report), ["manual"])
        self.assertIn("GNU time", report["blockers"][0])

    def test_smoke_uses_builtin_compiler_by_default(self):
        gnu_time = CompletedProcess([], 0, "time (GNU Time)", "")
        with (
            patch.object(run, "command", return_value=gnu_time),
            patch.object(run, "run_lab") as lab,
        ):
            code, _ = self.call_main("smoke")
        self.assertEqual(code, 0)
        args = lab.call_args.args[0]
        self.assertEqual(args.compiler_argv, run.DEFAULT_COMPILER_ARGV)
        self.assertEqual(lab.call_args.args[-1], ["auto"])

    def test_compiler_adapter_preserves_paths_as_single_arguments(self):
        template = '["renderer", "--policy={policy}", "{inventory}", "{compiled}", "{acl}", "{checker}"]'
        args = run.parse_compiler_argv(template)
        paths = dict.fromkeys(("policy", "inventory", "compiled", "acl", "checker"), "/path with spaces/{acl}")
        self.assertEqual(run.expand_compiler_argv(args, paths)[1], "--policy=/path with spaces/{acl}")
        self.assertRaises(ValueError, run.parse_compiler_argv, '["renderer", "{policy}"]')

    def test_compiler_ready_report_must_bind_to_current_trial(self):
        template = ["renderer", "{policy}", "{inventory}", "{compiled}", "{acl}"]

        def simulate(argv, **_):
            directory = self.root
            (directory / "compiled-acl.json").write_text(json.dumps({
                "schema_version": 1, "status": "ready", "policy_file": str(self.trial.policy_file),
                "inventory_file": str(verifier.DEFAULT_INVENTORY),
                "acl_file": str(directory / "wrong.nft"),
            }))
            (directory / "acl.nft").write_text("test\n")
            (directory / "compiler-time.txt").write_text("0.02 0.01 2048\n")
            return CompletedProcess(argv, 0, "", "")

        record = {}
        with patch.object(run, "command", side_effect=simulate):
            with self.assertRaisesRegex(ValueError, "acl_file"):
                run.compile_acl(template, self.trial, self.root, record)
        self.assertEqual(record["compiler_cpu_ms"], 30.0)
        self.assertEqual(record["compiler_peak_rss_kib"], 2048)

    def test_verifier_prefers_explicit_drop_label_then_compiler_label(self):
        for override, expected in ((None, "default-deny-2"), ("custom", "custom")):
            with self.subTest(override=override):
                self.args.default_drop_comment = override
                with (
                    patch.object(run.baseline, "run_baseline", return_value={"status": "ready"}),
                    patch.object(run, "compile_acl", return_value=(
                        {"compiled": Path("compiler"), "checker": Path("checker")}, "default-deny-2",
                    )),
                    patch.object(run.deployer, "deploy", return_value={"status": "applied"}),
                    patch.object(run.deployer, "restore_baseline", return_value={"status": "restored"}),
                    patch.object(verifier, "verify", return_value={"status": "pass", "cases": []}) as verify,
                ):
                    _, restored = run.run_trial(
                        self.trial, "auto", 1, self.root / str(override), self.config, self.args, [],
                    )
                self.assertTrue(restored)
                self.assertEqual(verify.call_args.kwargs["default_drop_comment"], expected)

    def test_manual_install_failure_still_restores_baseline(self):
        with (
            patch.object(run.baseline, "run_baseline", return_value={"status": "ready"}),
            patch.object(run, "manual_deploy", side_effect=ValueError("installation failed")),
            patch.object(run.deployer, "restore_baseline", return_value={"status": "restored"}) as restore,
        ):
            record, restored = run.run_trial(self.trial, "manual", 1, self.root / "trial", self.config, self.args, [])
        self.assertTrue(restored)
        self.assertEqual(record["status"], "error")
        restore.assert_called_once_with(run.ROUTER, flush_conntrack=True)
        self.assertTrue((self.root / "trial/restore.json").is_file())

    def test_teardown_runs_after_partial_containerlab_deploy(self):
        report = {"blockers": [], "errors": []}
        with (
            patch.object(run, "lab_blockers", return_value=[]),
            patch.object(verifier, "lab_lock", side_effect=nullcontext),
            patch.object(run, "inspect_lab", return_value={}),
            patch.object(run, "command", side_effect=[
                CompletedProcess([], 1, "", "startup error"),
                CompletedProcess([], 0, "", ""),
            ]) as command,
        ):
            with self.assertRaisesRegex(ValueError, "Startup"):
                run.run_lab(self.args, self.root, report, self.config, [], None, ["manual"])
        self.assertEqual([call.args[0][1] for call in command.call_args_list], ["deploy", "destroy"])
        self.assertEqual(command.call_args_list[0].args[0][3], command.call_args_list[1].args[0][3])
        self.assertEqual(report["teardown"]["status"], "pass")

    def test_per_run_topology_isolates_management_and_preserves_data_links(self):
        file = run.prepare_lab_topology(self.root)
        original = yaml.safe_load(run.TOPOLOGY.read_text())
        generated = yaml.safe_load(file.read_text())
        self.assertEqual(generated["name"], original["name"])
        self.assertEqual(generated["topology"]["links"], original["topology"]["links"])
        self.assertEqual(generated["mgmt"]["network"], f"campus-acl-{self.root.name}")
        self.assertEqual(generated["mgmt"]["ipv4-subnet"], "auto")
        self.assertEqual(generated["topology"]["nodes"]["staff"]["binds"], [
            f"{run.TOPOLOGY.parent / 'lab'}:/opt/lab:ro",
        ])

    def test_existing_lab_never_gets_replaced_or_destroyed(self):
        report = {"blockers": [], "errors": []}
        router = self.config["container_prefix"] + self.config["router"]
        with (
            patch.object(run, "lab_blockers", return_value=[]),
            patch.object(verifier, "lab_lock", side_effect=nullcontext),
            patch.object(run, "command", return_value=CompletedProcess([], 0, router + "\n", "")) as command,
        ):
            with self.assertRaisesRegex(run.Blocked, "sudah dipakai"):
                run.run_lab(self.args, self.root, report, self.config, [], None, ["manual"])
        self.assertEqual(command.call_count, 1)
        self.assertEqual(command.call_args.args[0][:2], ["docker", "ps"])
