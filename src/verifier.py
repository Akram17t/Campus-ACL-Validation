"""Verifikasi kebijakan IPv4 pada lab Campus ACL dan simpan bukti tiap kasus."""

import argparse
from collections import Counter
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
import json
import math
from pathlib import Path
import sys
import tempfile
from time import monotonic

import yaml

from src.checker import expand_matches
from src.compiler import load_inputs
from src.deployer import docker_runner
from topology.baseline import load_config

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = ROOT / "policies/campus.yaml"
DEFAULT_INVENTORY = ROOT / "topology/vlans.yaml"
DEFAULT_SCENARIOS = ROOT / "experiments/scenarios.yaml"
DEFAULT_DROP_COMMENT = "default-deny"
WORKER = Path(__file__).with_name("scapy_probe.py")
MATCH_FIELDS = ("source_vlan", "destination_vlan", "protocol", "destination_port")
REPORT_FIELDS = ("case_id", "source_ip", "destination_ip", "interface", "expected", "rule_id", *MATCH_FIELDS)
LAB_PROTOCOLS = {"https": "tcp", "dns-tcp": "tcp", "dns-udp": "udp", "mqtt": "tcp", "udp-echo": "udp"}
EXIT_CODE = {"pass": 0, "fail": 1, "error": 2}


def write_json(path, report):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


@contextmanager
def lab_lock():
    try:
        import fcntl
    except ImportError as error:
        raise ValueError("Jalankan pengujian lab pada host Linux.") from error
    lock_path = ROOT / "results/.lab.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("Lab sedang dipakai proses verifier atau eksperimen lain.") from error
        yield


def load_scenarios(path):
    matrix = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(matrix, dict) or type(matrix.get("schema_version")) is not int or matrix["schema_version"] != 1:
        raise ValueError(f"{path}: schema_version skenario harus integer 1.")
    return matrix.get("cases")


def expected_access(case, matches, default_action):
    key = tuple(case[field] for field in MATCH_FIELDS)
    match = next((rule for rule in matches if tuple(rule[field] for field in MATCH_FIELDS) == key), None)
    return (default_action, None) if match is None else (match["action"], match["rule_id"])


def validate_inventory_hosts(inventory, config):
    vlans = {vlan["id"]: vlan for vlan in inventory["vlans"]}
    for name, host in config["hosts"].items():
        vlan = vlans.get(host["vlan"])
        if vlan is None or vlan["gateway"] != host["gateway"] or IPv4Address(host["ip"]) not in IPv4Network(vlan["subnet"]):
            raise ValueError(f"Inventaris VLAN tidak cocok dengan alamat atau gateway host lab {name}.")


def validate_cases(cases, policy, config):
    if not isinstance(cases, list) or not cases:
        raise ValueError("Skenario harus berisi daftar kasus yang tidak kosong.")
    hosts = config["hosts"]
    probes = {probe["id"]: probe for probe in config["probes"]}
    matches = expand_matches(policy)
    seen = set()
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("Setiap kasus skenario harus berupa mapping.")
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or case_id in seen or case_id not in probes:
            raise ValueError(f"ID kasus tidak unik atau tidak ada di konfigurasi baseline: {case_id!r}.")
        seen.add(case_id)
        probe = probes[case_id]
        for field in ("source", "destination", "kind", "protocol", "destination_port"):
            baseline_field = "port" if field == "destination_port" else field
            if case.get(field) != probe[baseline_field]:
                raise ValueError(f"{case_id}: {field} berbeda dari konfigurasi baseline.")
        if (
            case["source"] == case["destination"] or case.get("interface") != "eth1"
            or LAB_PROTOCOLS.get(case["kind"]) != case["protocol"]
            or type(case["destination_port"]) is not int
        ):
            raise ValueError(f"{case_id}: interface atau protokol bukan konfigurasi lab yang didukung.")
        for role in ("source", "destination"):
            host = hosts[case[role]]
            if case.get(f"{role}_ip") != host["ip"] or case.get(f"{role}_vlan") != host["vlan"]:
                raise ValueError(f"{case_id}: IP/VLAN {role} berbeda dari host baseline.")
        if "rule_id" not in case or (case.get("expected"), case["rule_id"]) != expected_access(
            case, matches, policy["default_action"]
        ):
            raise ValueError(f"{case_id}: ekspektasi atau rule_id tidak cocok dengan kebijakan first-match.")


def baseline_case_ready(baseline, case):
    if (
        not isinstance(baseline, dict) or baseline.get("schema_version") != 1
        or baseline.get("status") != "ready" or baseline.get("acl_absent") is not True
        or not isinstance(baseline.get("checks"), list)
    ):
        return False
    checks = [
        check for check in baseline["checks"]
        if isinstance(check, dict) and check.get("id") == case["case_id"]
    ]
    expected = {
        "type": "service", "status": "pass", "source": case["source"],
        "destination": case["destination"], "protocol": case["protocol"],
        "destination_port": case["destination_port"],
    }
    return len(checks) == 1 and all(checks[0].get(key) == value for key, value in expected.items())


def drop_snapshot(runner, router):
    code, output, error = runner(["docker", "exec", router, "nft", "-j", "-a", "list", "table", "ip", "campus_acl"])
    if code != 0:
        raise ValueError(f"Tabel ACL pada router lab tidak dapat dibaca: {error.strip()}")
    items = json.loads(output)["nftables"]
    hooks = {
        item["chain"]["name"] for item in items
        if item.get("chain", {}).get("hook") == "forward"
    }
    if not hooks:
        raise ValueError("Tabel ACL tidak memiliki chain dengan hook forward.")
    snapshot = {}
    for item in items:
        rule = item.get("rule", {})
        if not any("drop" in expr for expr in rule.get("expr", [])):
            continue
        expressions = []
        packets = None
        for expr in rule["expr"]:
            if "counter" in expr and isinstance(expr["counter"], dict):
                packets = expr["counter"].get("packets")
                expressions.append({"counter": None})
            else:
                expressions.append(expr)
        if type(packets) is not int or packets < 0:
            continue
        identity = (rule["chain"], rule["handle"], rule.get("comment"), json.dumps(expressions, sort_keys=True))
        snapshot[identity] = packets
    return snapshot


def correlate_drops(before, after, missing, allowed_labels):
    if missing <= 0 or before.keys() != after.keys():
        return None
    changes = [(key, after[key] - previous) for key, previous in before.items() if after[key] != previous]
    if len(changes) == 1:
        (chain, handle, comment, _), count = changes[0]
        if count == missing and comment in allowed_labels:
            return {"kind": "drop_counter", "chain": chain, "handle": handle, "comment": comment, "packets": count}
    return None


def score(expected, requested, confirmed, denied):
    unknown = requested - confirmed - denied
    wrong = denied if expected == "allow" else confirmed
    status = "fail" if wrong else "error" if unknown else "pass"
    if confirmed and not denied:
        actual = "allow"
    elif denied and not confirmed:
        actual = "deny"
    else:
        actual = "unknown"
    return actual, status, unknown


def run_probe(runner, container, worker, case, count, wait_seconds):
    parameters = json.dumps({"case": case, "count": count, "wait_seconds": wait_seconds})
    code, output, error = runner(["docker", "exec", "-i", container, "python3", "-", parameters], worker)
    if code != 0:
        raise ValueError(f"Probe pada {container} gagal: {(error or output).strip()}")
    result = json.loads(output)
    if not isinstance(result, dict):
        raise ValueError("Worker tidak menghasilkan objek JSON.")
    counts = [result.get(field) for field in ("sent", "confirmed", "invalid")]
    if any(type(value) is not int or value < 0 for value in counts):
        raise ValueError("Hitungan worker tidak valid.")
    sent, confirmed, invalid = counts
    if sent != count or confirmed + invalid > sent:
        raise ValueError("Hitungan worker tidak konsisten dengan jumlah paket.")
    return result


def build_report(cases, errors=()):
    counts = Counter(case["status"] for case in cases)
    return {
        "schema_version": 1,
        "status": "fail" if counts["fail"] else "error" if counts["error"] or not cases or errors else "pass",
        "summary": {status: counts[status] for status in EXIT_CODE},
        "cases": cases,
        "errors": list(errors),
    }


def verify(
    cases, policy, config, baseline, *, runner=docker_runner, count=1, wait_seconds=1.0,
    default_drop_comment=DEFAULT_DROP_COMMENT,
):
    validate_cases(cases, policy, config)
    if type(count) is not int or not 1 <= count <= 1000 or not 0 < wait_seconds <= 10:
        raise ValueError("Gunakan 1–1000 paket dan timeout lebih dari 0 hingga 10 detik.")
    policy_labels = {rule["id"] for rule in policy["rules"]}
    if not default_drop_comment or default_drop_comment in policy_labels:
        raise ValueError("Komentar counter default deny harus terisi dan berbeda dari ID aturan.")
    prefix = config["container_prefix"]
    router = prefix + config["router"]
    worker = WORKER.read_text(encoding="utf-8")
    results = []

    for case in cases:
        started = monotonic()
        ready = baseline_case_ready(baseline, case)
        evidence = []
        sent = confirmed = denied = 0
        message = "Baseline jaringan atau cek layanan untuk kasus ini belum siap."
        if ready:
            try:
                before = drop_snapshot(runner, router)
                probe = run_probe(
                    runner, prefix + case["source"], worker,
                    {**case, "gateway": config["hosts"][case["source"]]["gateway"]},
                    count, wait_seconds,
                )
                sent, confirmed = probe["sent"], probe["confirmed"]
                evidence.append({
                    "kind": "probe", "response_packets": confirmed, "invalid_packets": probe["invalid"],
                    "duration_ms": probe.get("probe_duration_ms"), "message": probe.get("message"),
                })
                missing = sent - confirmed - probe["invalid"]
                if missing:
                    after = drop_snapshot(runner, router)
                    labels = (
                        {case["rule_id"] or default_drop_comment}
                        if case["expected"] == "deny" else policy_labels | {default_drop_comment}
                    )
                    counter = correlate_drops(before, after, missing, labels)
                    if counter:
                        evidence.append(counter)
                        denied = counter["packets"]
                message = "Bukti respons dan counter sesuai dengan jumlah paket yang dinilai."
                if probe["invalid"]:
                    message = "Ada respons paket atau layanan yang tidak valid."
                elif confirmed + denied < sent:
                    message = "Tidak ada respons valid atau bukti counter drop yang cukup untuk sebagian atau seluruh probe."
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                message = f"Pemeriksaan lab gagal: {error}"
        actual, status, unknown = score(case["expected"], count, confirmed, denied)
        if status == "fail":
            message = "Akses teramati berbeda dari ekspektasi kebijakan."
        results.append({
            **{key: case[key] for key in REPORT_FIELDS},
            "actual": actual, "status": status, "baseline_ready": ready,
            "duration_ms": round((monotonic() - started) * 1000, 3),
            "evidence": evidence, "message": message,
            "packets": {"requested": count, "sent": sent, "allow": confirmed, "deny": denied, "unknown": unknown},
        })
    return build_report(results)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verifikasi akses antar-VLAN dari host uji Containerlab.")
    parser.add_argument("--scenarios", type=Path, default=DEFAULT_SCENARIOS)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--baseline", type=Path, default=ROOT / "results/baseline.json")
    parser.add_argument("--output", type=Path, default=ROOT / "results/verification.json")
    parser.add_argument("--timeout", type=float, default=1.0, help="detik tunggu respons setelah pengiriman")
    parser.add_argument("--default-drop-comment", default=DEFAULT_DROP_COMMENT)
    args = parser.parse_args(argv)
    try:
        if not math.isfinite(args.timeout):
            raise ValueError("Timeout harus angka berhingga.")
        policy, inventory = load_inputs(args.policy, args.inventory)
        cases = load_scenarios(args.scenarios)
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        config = load_config()
        validate_inventory_hosts(inventory, config)
        with lab_lock():
            report = verify(
                cases, policy, config, baseline,
                wait_seconds=args.timeout, default_drop_comment=args.default_drop_comment,
            )
    except (OSError, ValueError, yaml.YAMLError) as error:
        report = build_report([], [str(error)])
    try:
        write_json(args.output, report)
    except OSError as error:
        print(f"Gagal menulis laporan: {error}", file=sys.stderr)
        return 2
    for error in report["errors"]:
        print(error, file=sys.stderr)
    print(f"verification: {report['status']} {report['summary']} -> {args.output}")
    return EXIT_CODE[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
