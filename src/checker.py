# Analisis konflik, shadowing, dan redundansi aturan ACL berdasarkan urutan first-match.

import argparse
import json
import sys
from pathlib import Path

from src.compiler import ValidationError, load_inputs


def expand_matches(policy: dict) -> list[dict]:
    # Satu aturan diurai menjadi satu match per pasangan protokol/port layanannya.
    matches = []
    for position, rule in enumerate(policy["rules"], start=1):
        for term in policy["services"][rule["service"]]:
            matches.append({
                "rule_id": rule["id"],
                "position": position,
                "source_vlan": rule["source_vlan"],
                "destination_vlan": rule["destination_vlan"],
                "protocol": term["protocol"],
                "destination_port": term["destination_port"],
                "action": rule["action"],
            })
    return matches


def _group_by_rule(matches: list[dict]) -> list[tuple[str, str, list[tuple]]]:
    grouped = {}
    for match in matches:
        rule = grouped.setdefault(match["rule_id"], (match["rule_id"], match["action"], []))
        rule[2].append((match["source_vlan"], match["destination_vlan"], match["protocol"], match["destination_port"]))
    return list(grouped.values())


def _finding(kind: str, severity: str, rule_id: str, earlier_ids: list[str], key: tuple, message: str) -> dict:
    source_vlan, destination_vlan, protocol, port = key
    return {
        "kind": kind,
        "severity": severity,
        "rule_id": rule_id,
        "earlier_rule_ids": earlier_ids,
        "message": message,
        "match_example": {
            "source_vlan": source_vlan,
            "destination_vlan": destination_vlan,
            "protocol": protocol,
            "destination_port": port,
        },
    }


def check_policy(policy: dict) -> dict:
    # Input harus sudah lolos load_inputs. Default deny tidak ikut dianalisis.
    rules = _group_by_rule(expand_matches(policy))
    positions = {rule_id: index for index, (rule_id, _, _) in enumerate(rules)}
    decided = {}
    earlier = []
    findings = []
    for rule_id, action, keys in rules:
        conflicts = [other for other in earlier if other[1] != action and other[2].intersection(keys)]
        if conflicts:
            ids = [other[0] for other in conflicts]
            example = next(key for key in keys if any(key in other[2] for other in conflicts))
            findings.append(_finding(
                "conflict", "error", rule_id, ids, example,
                f"Aturan {rule_id} ({action}) beririsan dengan {', '.join(ids)} ({conflicts[0][1]}). "
                f"Pada irisan itu first-match memakai aturan yang lebih awal.",
            ))
        # Pemenang first-match tiap match. Shadowing hanya jika semua match sudah punya pemenang.
        winners = [decided.get(key) for key in keys]
        if all(winners):
            ids = sorted({winner[0] for winner in winners}, key=positions.get)
            findings.append(_finding(
                "shadowing", "warning", rule_id, ids, keys[0],
                f"Seluruh match aturan {rule_id} sudah dicakup {', '.join(ids)} sehingga aturan ini tidak pernah menentukan hasil.",
            ))
            if all(winner[1] == action for winner in winners):
                findings.append(_finding(
                    "redundancy", "warning", rule_id, ids, keys[0],
                    f"Seluruh match aturan {rule_id} sudah menghasilkan {action} dari {', '.join(ids)} sehingga aturan ini tidak mengubah perilaku.",
                ))
        for key in keys:
            decided.setdefault(key, (rule_id, action))
        earlier.append((rule_id, action, set(keys)))
    status = "blocked" if any(finding["severity"] == "error" for finding in findings) else "pass"
    return {"schema_version": 1, "status": status, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Periksa konflik, shadowing, dan redundansi kebijakan ACL.")
    parser.add_argument("--policy", default="policies/campus.yaml")
    parser.add_argument("--inventory", default="topology/vlans.yaml")
    parser.add_argument("--output", default="results/checker.json")
    args = parser.parse_args(argv)
    output = Path(args.output)
    try:
        policy, _ = load_inputs(args.policy, args.inventory)
    except ValidationError as error:
        # Laporan lama dihapus agar tidak terbaca sebagai hasil untuk input yang invalid.
        output.unlink(missing_ok=True)
        print(error, file=sys.stderr)
        return 2
    report = check_policy(policy)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for finding in report["findings"]:
        print(f"[{finding['severity']}] {finding['kind']} {finding['rule_id']}: {finding['message']}")
    print(f"status: {report['status']} ({len(report['findings'])} temuan) -> {output}")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
