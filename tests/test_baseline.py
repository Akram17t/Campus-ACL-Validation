# Uji logika pemeriksaan baseline dan konsistensi konfigurasinya dengan topologi.

import importlib.util
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("baseline", ROOT / "topology/baseline.py")
baseline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(baseline)


class FakeLab:
    def __init__(self, failing=(), acl_table=False):
        self.failing = failing
        self.acl_table = acl_table
        self.calls = []

    def __call__(self, container, command):
        self.calls.append((container, command))
        joined = " ".join(command)
        if any(item in joined or item == container for item in self.failing):
            return 1, "gagal"
        if command[:3] == ["nft", "list", "tables"]:
            return 0, "table ip campus_acl\n" if self.acl_table else "table ip nat\n"
        return 0, "ok\n"


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.config = baseline.load_config()

    def run_with(self, **options):
        lab = FakeLab(**options)
        return baseline.run_baseline(self.config, lab), lab

    def test_all_checks_pass_on_clean_lab(self):
        report, _ = self.run_with()
        self.assertEqual(report["status"], "ready")
        self.assertTrue(report["acl_absent"])
        self.assertEqual(report["summary"]["fail"], 0)
        types = [check["type"] for check in report["checks"]]
        self.assertEqual(types.count("node"), 6)
        self.assertEqual(types.count("routing"), 16)
        self.assertEqual(types.count("service"), len(self.config["probes"]))

    def test_existing_acl_table_makes_baseline_not_ready(self):
        report, _ = self.run_with(acl_table=True)
        self.assertEqual(report["status"], "not_ready")
        self.assertFalse(report["acl_absent"])

    def test_failed_service_probe_is_reported_with_its_id(self):
        report, _ = self.run_with(failing=("mqtt",))
        failed = [check["id"] for check in report["checks"] if check["status"] == "fail"]
        self.assertEqual(failed, ["iot-servers-mqtt-tcp-1883"])
        self.assertEqual(report["status"], "not_ready")

    def test_failed_ping_and_stopped_node_are_reported(self):
        report, _ = self.run_with(failing=("10.10.40.1", "clab-campus-acl-switch"))
        failed = {check["id"] for check in report["checks"] if check["status"] == "fail"}
        self.assertIn("node-switch", failed)
        self.assertIn("ping-servers-gateway", failed)

    def test_probe_commands_bind_source_ip_and_target_service(self):
        _, lab = self.run_with()
        container, command = next(call for call in lab.calls if "https" in call[1] and call[0].endswith("guest"))
        self.assertEqual(container, "clab-campus-acl-guest")
        self.assertEqual(command[command.index("--source") + 1], "10.10.20.10")
        self.assertEqual(command[command.index("--target") + 1], "10.10.40.10")
        self.assertEqual(command[command.index("--port") + 1], "443")

    def test_config_rejects_missing_fields_and_unknown_hosts(self):
        data = yaml.safe_load((ROOT / "topology/baseline.yaml").read_text(encoding="utf-8"))
        broken = Path(self.id() + ".yaml")
        self.addCleanup(lambda: broken.unlink(missing_ok=True))
        for mutate in (lambda d: d.pop("hosts"), lambda d: d["probes"][0].pop("port"), lambda d: d["probes"][0].update(source="ghost")):
            candidate = yaml.safe_load(yaml.safe_dump(data))
            mutate(candidate)
            broken.write_text(yaml.safe_dump(candidate), encoding="utf-8")
            with self.assertRaises(ValueError):
                baseline.load_config(broken)

    def test_config_matches_inventory_topology_and_service_commands(self):
        inventory = yaml.safe_load((ROOT / "topology/vlans.yaml").read_text(encoding="utf-8"))["vlans"]
        topology = yaml.safe_load((ROOT / "topology/campus.clab.yml").read_text(encoding="utf-8"))["topology"]
        self.assertEqual(set(self.config["nodes"]), set(topology["nodes"]))
        for vlan in inventory:
            host = self.config["hosts"][vlan["name"].lower()]
            self.assertEqual((host["vlan"], host["gateway"]), (vlan["id"], vlan["gateway"]))
            self.assertIn(f"ip address replace {host['ip']}/24 dev eth1", topology["nodes"][vlan["name"].lower()]["exec"])
        for probe in self.config["probes"]:
            command = topology["nodes"][probe["destination"]].get("cmd", "")
            flag = {"https": "--https-port", "dns-udp": "--dns-port", "dns-tcp": "--dns-port", "mqtt": "--mqtt-port", "udp-echo": "--udp-echo-port"}[probe["kind"]]
            self.assertIn(f"{flag} {probe['port']}", command, probe["id"])

    def test_every_policy_match_has_a_baseline_probe(self):
        from src.compiler import load_inputs
        policy, inventory = load_inputs(ROOT / "policies/campus.yaml", ROOT / "topology/vlans.yaml")
        names = {vlan["id"]: vlan["name"].lower() for vlan in inventory["vlans"]}
        probed = {(p["source"], p["destination"], p["protocol"], p["port"]) for p in self.config["probes"]}
        for rule in policy["rules"]:
            for term in policy["services"][rule["service"]]:
                key = (names[rule["source_vlan"]], names[rule["destination_vlan"]], term["protocol"], term["destination_port"])
                self.assertIn(key, probed, rule["id"])

    def test_host_nodes_use_host_image_and_mount_lab_tools(self):
        topology = yaml.safe_load((ROOT / "topology/campus.clab.yml").read_text(encoding="utf-8"))["topology"]
        for name in self.config["hosts"]:
            self.assertEqual(topology["nodes"][name]["image"], "campus-acl-host:1.0")
            self.assertIn("./lab:/opt/lab:ro", topology["nodes"][name]["binds"])
        self.assertNotIn("image", topology["nodes"]["router"])
        self.assertTrue((ROOT / "topology/lab/lab_tools.py").is_file())


if __name__ == "__main__":
    unittest.main()
