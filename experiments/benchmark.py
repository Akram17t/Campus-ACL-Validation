"""Korpus Topik 21, acuan skenario, dan ringkasan pembanding offline."""

from collections import defaultdict
from dataclasses import dataclass
from itertools import permutations, product
from math import ceil
from pathlib import Path
import re
from statistics import median
from time import perf_counter

import yaml

from src.checker import check_policy


VLAN_IDS = (10, 20, 30, 40)
PAIRS = tuple(permutations(VLAN_IDS, 2))
SIZES = (5, 10, 25, 50, 100)
VARIANTS = 5
REPETITIONS = 10
PACKETS = 1000
DNS_PORT = 1053
MANUAL = Path(__file__).with_name("manual")
LITERAL_RULE = re.compile(
    r"^- id: (?P<id>r[0-9]+)\n  source_vlan: (?P<source>[0-9]+)\n"
    r"  destination_vlan: (?P<destination>[0-9]+)\n  service: (?P<service>[a-z0-9-]+)\n"
    r"  action: (?:allow|deny)$", re.MULTILINE,
)
NFT_RULE = re.compile(
    r'^\s*ip saddr 10\.10\.(\d+)\.0/24 ip daddr 10\.10\.(\d+)\.0/24 '
    r'(tcp|udp) dport (\d+) counter (accept|drop) comment "([a-z0-9-]+)"\s*$',
    re.MULTILINE,
)


@dataclass
class PolicyCase:
    name: str
    policy: dict
    scenarios: list
    shadowed: tuple

    @property
    def manual_path(self):
        return MANUAL / f"{self.name}.nft"

    def yaml_text(self):
        return yaml.safe_dump(self.policy, sort_keys=False)


def build_suite(config):
    host_by_vlan = {host["vlan"]: (name, host["ip"]) for name, host in config["hosts"].items()}
    if set(host_by_vlan) != set(VLAN_IDS):
        raise ValueError("Benchmark menggunakan VLAN 10, 20, 30, dan 40 pada topologi kampus.")

    experiments = []
    for size_index, size in enumerate(SIZES):
        for variant in range(1, VARIANTS + 1):
            offset = (size_index * 2 + (variant - 1) * 3) % len(PAIRS)
            pairs = PAIRS[offset:] + PAIRS[:offset]
            first, second, third = pairs[:3]
            services = {
                "dns-tcp": [{"protocol": "tcp", "destination_port": DNS_PORT}],
                "dns-udp": [{"protocol": "udp", "destination_port": DNS_PORT}],
                "dns-both": [
                    {"protocol": "tcp", "destination_port": DNS_PORT},
                    {"protocol": "udp", "destination_port": DNS_PORT},
                ],
            }
            for protocol, port in product(("tcp", "udp"), range(2051, 2055)):
                services[f"{protocol}-{port}"] = [{"protocol": protocol, "destination_port": port}]

            rows = [
                (first, "dns-tcp", "allow"), (first, "dns-udp", "allow"),
                (first, "dns-both", "allow"), (second, "dns-tcp", "deny"),
                (third, "dns-udp", "allow"),
            ]
            shadowed = ("r003",)
            if size > 5:
                rows.append((second, "dns-tcp", "deny"))
                shadowed += ("r006",)
            extra = tuple(service for service in services if not service.startswith("dns-"))
            for pair, service in product(pairs, extra):
                if len(rows) == size:
                    break
                rows.append((pair, service, "deny" if (len(rows) + 1 + variant) % 3 == 0 else "allow"))
            rules = [
                {
                    "id": f"r{number:03d}", "source_vlan": source, "destination_vlan": destination,
                    "service": service, "action": action,
                }
                for number, ((source, destination), service, action) in enumerate(rows, start=1)
            ]

            # Ground truth for the sampled port, authored before expansion and rendering.
            expected = {
                (*first, "tcp"): ("allow", "r001"), (*first, "udp"): ("allow", "r002"),
                (*second, "tcp"): ("deny", "r004"), (*third, "udp"): ("allow", "r005"),
            }
            scenarios = []
            for (source_vlan, destination_vlan), protocol in product(PAIRS, ("tcp", "udp")):
                source, source_ip = host_by_vlan[source_vlan]
                destination, destination_ip = host_by_vlan[destination_vlan]
                action, rule_id = expected.get((source_vlan, destination_vlan, protocol), ("deny", None))
                scenarios.append({
                    "case_id": f"bench-{source}-{destination}-dns-{protocol}-{DNS_PORT}",
                    "source": source, "destination": destination, "interface": "eth1",
                    "source_vlan": source_vlan, "destination_vlan": destination_vlan,
                    "source_ip": source_ip, "destination_ip": destination_ip,
                    "protocol": protocol, "destination_port": DNS_PORT, "kind": f"dns-{protocol}",
                    "expected": action, "rule_id": rule_id,
                })
            name = f"rules-{size:03d}-v{variant}"
            experiments.append(PolicyCase(
                name, {"schema_version": 1, "default_action": "deny", "services": services, "rules": rules},
                scenarios, shadowed,
            ))
    return experiments


def with_benchmark_probes(config, scenarios):
    probes = [{
        "id": case["case_id"], "source": case["source"], "destination": case["destination"],
        "kind": case["kind"], "protocol": case["protocol"], "port": case["destination_port"],
    } for case in scenarios]
    return {**config, "probes": [*config["probes"], *probes]}


def regex_shadowed(policy_text):
    winners = set()
    shadowed = set()
    for match in LITERAL_RULE.finditer(policy_text):
        key = match["source"], match["destination"], match["service"]
        if key in winners:
            shadowed.add(match["id"])
        winners.add(key)
    return shadowed


def manual_matches(text):
    return [{
        "source_vlan": int(source), "destination_vlan": int(destination),
        "protocol": protocol, "destination_port": int(port), "rule_id": rule_id,
        "action": "allow" if verdict == "accept" else "deny",
    } for source, destination, protocol, port, verdict, rule_id in NFT_RULE.findall(text)]


def detection(found, expected):
    expected = set(expected)
    return {
        "true_positive": len(found & expected), "false_positive": len(found - expected),
        "false_negative": len(expected - found), "labeled_shadowed": len(expected),
        "detected_rule_ids": sorted(found),
    }


def compare_offline(item, policy, policy_text):
    runs = []
    for number in range(1, REPETITIONS + 1):
        started = perf_counter()
        report = check_policy(policy)
        checker_ms = (perf_counter() - started) * 1000
        started = perf_counter()
        literal = regex_shadowed(policy_text)
        regex_ms = (perf_counter() - started) * 1000
        found = {finding["rule_id"] for finding in report["findings"] if finding["kind"] == "shadowing"}
        runs.append({
            "repetition": number,
            "checker": {
                "status": report["status"], "duration_ms": round(checker_ms, 3), **detection(found, item.shadowed),
            },
            "regex": {"duration_ms": round(regex_ms, 3), **detection(literal, item.shadowed)},
        })
    return {"policy": item.name, "rules": len(policy["rules"]), "shadowed_labels": list(item.shadowed), "runs": runs}


def packet_metrics(report):
    result = dict.fromkeys((
        "packets_requested", "packets_sent", "expected_allow", "expected_deny",
        "false_accepts", "false_rejects", "unknown",
    ), 0)
    for case in report["cases"]:
        counts = case["packets"]
        expected = case["expected"]
        result["packets_requested"] += counts["requested"]
        result["packets_sent"] += counts["sent"]
        result[f"expected_{expected}"] += counts["requested"]
        result["unknown"] += counts["unknown"]
        if expected == "deny":
            result["false_accepts"] += counts["allow"]
        else:
            result["false_rejects"] += counts["deny"]
    return result


def distribution(samples):
    if not samples:
        return None
    samples = sorted(samples)
    return {"samples": len(samples), "p50": median(samples), "p95": samples[ceil(0.95 * len(samples)) - 1]}


def summarize_runs(runs):
    groups = defaultdict(list)
    for run in runs:
        groups[(run["method"], run["rules"])].append(run)
    return [
        {
            "method": method, "rules": size, "attempted_runs": len(records),
            "verified_runs": sum("packets" in row for row in records),
            "timings": {
                field: distribution([row[field] for row in records if row.get(field) is not None])
                for field in ("compile_ms", "compiler_cpu_ms", "compiler_peak_rss_kib", "deploy_ms", "verify_ms")
            },
            "packets": {
                key: sum(row.get("packets", {}).get(key, 0) for row in records)
                for key in packet_metrics({"cases": []})
            },
        }
        for (method, size), records in sorted(groups.items())
    ]


def summarize_offline(offline):
    groups = defaultdict(list)
    for item in offline:
        groups[item["rules"]].extend(item["runs"])

    summary = []
    for size, runs in sorted(groups.items()):
        entry = {"rules": size}
        for method in ("checker", "regex"):
            values = [run[method] for run in runs]
            totals = {
                field: sum(value[field] for value in values)
                for field in ("true_positive", "false_positive", "false_negative", "labeled_shadowed")
            }
            entry[method] = {
                "duration_ms": distribution([value["duration_ms"] for value in values]),
                **totals,
                "recall": totals["true_positive"] / totals["labeled_shadowed"] if totals["labeled_shadowed"] else None,
            }
        summary.append(entry)
    return summary
