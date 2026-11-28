"""Uji penilaian dan isi paket verifier tanpa akses jaringan."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scapy.all import Ether, ICMP, IP, TCP, UDP

from src import scapy_probe, verifier
from src.compiler import load_inputs
from topology.baseline import load_config
from topology.lab import lab_tools


def baseline_for(cases):
    return {
        "schema_version": 1, "status": "ready", "acl_absent": True,
        "checks": [{
            "type": "service", "status": "pass", "id": case["case_id"],
            **{key: case[key] for key in ("source", "destination", "protocol", "destination_port")},
        } for case in cases],
    }


def table(default, explicit=0):
    items = [{"chain": {"name": "forward", "hook": "forward"}}]
    for handle, label, packets in [(4, "explicit-deny", explicit), (5, "default-deny", default)]:
        items.append({"rule": {
            "chain": "forward", "handle": handle, "comment": label,
            "expr": [{"counter": {"packets": packets, "bytes": packets * 32}}, {"drop": None}],
        }})
    return {"nftables": items}


class FakeLab:
    def __init__(self, *steps):
        self.steps = iter(steps)
        self.commands = []

    def __call__(self, args, stdin=None):
        self.commands.append(args)
        value = next(self.steps)
        if args[3] == "nft":
            assert args[2] == "clab-campus-acl-router"
            assert args[-3:] == ["table", "ip", "campus_acl"]
        else:
            case = json.loads(args[-1])["case"]
            assert args[3] == "clab-campus-acl-" + case["source"]
            assert case["interface"] == "eth1" and case["gateway"].endswith(".1")
            assert "from scapy.all" in stdin
        return (0, json.dumps(value), "") if isinstance(value, dict) else value


def probe(confirmed=0, invalid=0, sent=1):
    return {"sent": sent, "confirmed": confirmed, "invalid": invalid, "message": "observasi"}


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.policy, _ = load_inputs(verifier.DEFAULT_POLICY, verifier.DEFAULT_INVENTORY)
        self.config = load_config()
        self.cases = verifier.load_scenarios(verifier.DEFAULT_SCENARIOS)

    def verify(self, cases, *steps, baseline=None, count=1):
        return verifier.verify(
            cases, self.policy, self.config, baseline or baseline_for(cases),
            runner=FakeLab(*steps), count=count,
        )

    def test_valid_response_and_drop_are_both_passes(self):
        allowed, denied = self.cases[0], self.cases[-1]
        report = self.verify([allowed, denied], table(0), probe(confirmed=1), table(3), probe(), table(4))
        self.assertEqual(report["status"], "pass")
        self.assertEqual([case["actual"] for case in report["cases"]], ["allow", "deny"])
        self.assertEqual(report["cases"][1]["evidence"][-1]["comment"], "default-deny")

    def test_timeout_unrelated_counter_and_simultaneous_counters_stay_unknown(self):
        case = self.cases[-1]
        for snapshot in (table(3), table(3, 1), table(4, 1), table(5)):
            with self.subTest(snapshot=snapshot):
                report = self.verify([case], table(3), probe(), snapshot)
                self.assertEqual(report["status"], "error")
                self.assertEqual(report["cases"][0]["actual"], "unknown")

    def test_invalid_response_and_worker_failure_never_prove_deny(self):
        for result in (probe(invalid=1), (127, "", "Scapy unavailable"), probe(sent=2)):
            with self.subTest(result=result):
                report = self.verify([self.cases[-1]], table(3), result)
                self.assertEqual(report["cases"][0]["packets"]["unknown"], 1)
                self.assertEqual(report["status"], "error")

    def test_missing_or_failed_baseline_short_circuits_lab(self):
        case = self.cases[0]
        baseline = baseline_for([case])
        candidates = [
            {**baseline, "acl_absent": False},
            {**baseline, "checks": []},
            {**baseline, "checks": [{**baseline["checks"][0], "status": "fail"}]},
            {**baseline, "checks": [{**baseline["checks"][0], "destination_port": 9}]},
        ]
        for candidate in candidates:
            with self.subTest(candidate=candidate):
                result = self.verify([case], baseline=candidate)["cases"][0]
                self.assertFalse(result["baseline_ready"])
                self.assertEqual(result["status"], "error")

    def test_explicit_deny_is_first_match_and_counter_label_must_match(self):
        self.policy["rules"].insert(0, {
            "id": "explicit-deny", "source_vlan": 20, "destination_vlan": 40,
            "service": "https", "action": "deny",
        })
        original = self.cases[4]
        changed = {**original, "rule_id": "explicit-deny"}
        self.policy["rules"].append({**self.policy["rules"][0], "id": "later", "action": "allow"})
        with self.assertRaisesRegex(ValueError, "first-match"):
            self.verify([original])
        self.assertEqual(self.verify([changed], table(0), probe(), table(0, 1))["status"], "pass")
        self.assertEqual(self.verify([changed], table(0), probe(), table(1))["status"], "error")

    def test_batch_counts_mixed_outcomes_and_report_prioritizes_discrepancy(self):
        case = self.cases[0]
        report = self.verify(
            [case, self.cases[-1]], table(0), probe(confirmed=3, sent=5), table(2),
            table(2), probe(sent=5), table(2), count=5,
        )
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["summary"], {"pass": 0, "fail": 1, "error": 1})
        self.assertEqual(report["cases"][0]["packets"], {"requested": 5, "sent": 5, "allow": 3, "deny": 2, "unknown": 0})

    def test_bad_input_overwrites_stale_output_with_error(self):
        with TemporaryDirectory() as temporary:
            output = Path(temporary) / "verification.json"
            output.write_text('{"status":"pass"}')
            with patch("builtins.print"):
                code = verifier.main(["--baseline", str(output.parent / "missing"), "--output", str(output)])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(output.read_text())["status"], "error")

    def test_inventory_hosts_must_match_lab_gateways(self):
        _, inventory = load_inputs(verifier.DEFAULT_POLICY, verifier.DEFAULT_INVENTORY)
        verifier.validate_inventory_hosts(inventory, self.config)
        inventory["vlans"][0]["gateway"] = "10.10.10.2"
        with self.assertRaisesRegex(ValueError, "staff"):
            verifier.validate_inventory_hosts(inventory, self.config)


class PacketTests(unittest.TestCase):
    def setUp(self):
        self.cases = verifier.load_scenarios(verifier.DEFAULT_SCENARIOS)

    def test_tcp_syn_ack_requires_matching_tuple_and_ack(self):
        case = self.cases[0]
        request = scapy_probe.make_probe(IP(src=case["source_ip"], dst=case["destination_ip"]), case, 20001, 97, lab_tools)
        self.assertEqual(request[TCP].flags, "S")
        reply = IP(src=case["destination_ip"], dst=case["source_ip"]) / TCP(sport=443, dport=20001, flags="SA", ack=98)
        self.assertEqual(scapy_probe.reply_port(reply, case), 20001)
        self.assertTrue(scapy_probe.valid_reply(reply, case, 97, lab_tools))
        self.assertFalse(scapy_probe.valid_reply(reply, case, 98, lab_tools))
        reply[TCP].flags = "RA"
        self.assertFalse(scapy_probe.valid_reply(reply, case, 97, lab_tools))

    def test_dns_and_echo_validate_payload_including_dns_on_nonstandard_port(self):
        case = {**self.cases[1], "destination_port": 1053}
        payload = lab_tools.build_dns_response(lab_tools.build_dns_query(query_id=97), case["destination_ip"])
        for candidate, data in ((case, payload), (self.cases[-1], lab_tools.UDP_ECHO_REPLY)):
            packet = Ether(dst="02:00:00:00:00:01", src="02:00:00:00:00:02")
            packet /= IP(src=candidate["destination_ip"], dst=candidate["source_ip"])
            packet /= UDP(sport=candidate["destination_port"], dport=20001) / data
            reply = Ether(bytes(packet))
            self.assertEqual(scapy_probe.reply_port(reply, candidate), 20001)
            self.assertTrue(scapy_probe.valid_reply(reply, candidate, 97, lab_tools))
        query = IP(src=case["destination_ip"], dst=case["source_ip"]) / UDP(sport=1053, dport=20001) / payload
        self.assertFalse(scapy_probe.valid_reply(IP(bytes(query)), case, 98, lab_tools))

    def test_correlated_icmp_error_is_observed_but_not_a_valid_response(self):
        case = self.cases[1]
        original = IP(src=case["source_ip"], dst=case["destination_ip"]) / UDP(sport=20001, dport=53)
        reply = IP(bytes(IP(src="10.10.20.1", dst=case["source_ip"]) / ICMP(type=3) / original))
        self.assertEqual(scapy_probe.reply_port(reply, case), 20001)
        self.assertFalse(scapy_probe.valid_reply(reply, case, 97, lab_tools))
