"""Cocokkan matriks eksperimen dengan kebijakan, host, link, dan layanan lab."""

from ipaddress import IPv4Interface
from pathlib import Path
import unittest

import yaml

from src.checker import expand_matches
from src.compiler import load_inputs


ROOT = Path(__file__).resolve().parents[1]


def read_yaml(path):
    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))


class ScenarioTests(unittest.TestCase):
    def test_seven_cases_cover_every_baseline_probe_and_match_first_rule(self):
        matrix = read_yaml("experiments/scenarios.yaml")
        baseline = read_yaml("topology/baseline.yaml")
        topology = read_yaml("topology/campus.clab.yml")["topology"]
        policy, _ = load_inputs(ROOT / "policies/campus.yaml", ROOT / "topology/vlans.yaml")
        matches = expand_matches(policy)
        fields = ("source_vlan", "destination_vlan", "protocol", "destination_port")
        cases = matrix["cases"]
        probes = {probe["id"]: probe for probe in baseline["probes"]}

        self.assertEqual(matrix["schema_version"], 1)
        self.assertEqual(len(cases), 7)
        self.assertCountEqual([case["case_id"] for case in cases], probes.keys())
        self.assertCountEqual([case["expected"] for case in cases], ["allow"] * 4 + ["deny"] * 3)
        for case in cases:
            with self.subTest(case=case["case_id"]):
                probe = probes[case["case_id"]]
                self.assertEqual(
                    [case[key] for key in ("source", "destination", "kind", "protocol", "destination_port")],
                    [probe[key] for key in ("source", "destination", "kind", "protocol", "port")],
                )
                for role in ("source", "destination"):
                    name = case[role]
                    host = baseline["hosts"][name]
                    self.assertEqual((case[f"{role}_vlan"], case[f"{role}_ip"]), (host["vlan"], host["ip"]))
                    interface = case["interface"]
                    self.assertIn(f"{name}:{interface}", {
                        endpoint for link in topology["links"] for endpoint in link["endpoints"]
                    })
                    addresses = {
                        str(IPv4Interface(command.split()[3]).ip)
                        for command in topology["nodes"][name]["exec"]
                        if command.startswith("ip address replace ") and command.endswith(f"dev {interface}")
                    }
                    self.assertIn(host["ip"], addresses)
                winner = next(
                    (match for match in matches if all(match[key] == case[key] for key in fields)),
                    {"action": policy["default_action"], "rule_id": None},
                )
                self.assertEqual((case["expected"], case["rule_id"]), (winner["action"], winner["rule_id"]))
