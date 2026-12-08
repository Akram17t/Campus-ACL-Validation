# Pasang ACL nftables hasil compiler ke router lab lewat docker exec, lengkap dengan readback dan pemulihan.
# Hanya table ip campus_acl di dalam container router yang diubah.

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from src.checker import check_policy, expand_matches
from src.compiler import ValidationError, load_inputs

TABLE = "ip campus_acl"
RULE_FIELDS = ("rule_id", "position", "source_vlan", "destination_vlan", "protocol", "destination_port", "action")
DEFAULT_TARGET = "clab-campus-acl-router"
DEFAULT_DROP_COMMENT = "default-deny"


class DeployError(Exception):
    def __init__(self, code, location, message, status="error"):
        self.code = code
        self.location = location
        self.message = message
        self.status = status
        super().__init__(f"{location}: [{code}] {message}")

    def as_dict(self):
        return {"code": self.code, "location": self.location, "message": self.message}


def docker_runner(command, stdin=None):
    # stdin dikirim sebagai bytes agar newline tidak diubah menjadi CRLF di Windows.
    data = None if stdin is None else stdin.encode("utf-8")
    try:
        done = subprocess.run(command, input=data, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, "", str(error)
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


def _exec(runner, target, args, stdin=None):
    command = ["docker", "exec"] + (["-i"] if stdin is not None else []) + [target] + args
    return runner(command, stdin)


def _read_json(path, label):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        raise DeployError("read_error", str(path), f"{label} tidak bisa dibaca: {error}", "blocked") from error
    if not isinstance(data, dict):
        raise _blocked("invalid_report", str(path), f"{label} harus berupa objek JSON.")
    return data


def _blocked(code, location, message):
    return DeployError(code, location, message, "blocked")


def _check_artifact_scope(text, location):
    # Artefak tidak boleh menyentuh table lain atau membersihkan seluruh ruleset.
    if re.search(r"^\s*(flush|delete|destroy)\s", text, re.MULTILINE):
        raise _blocked("unsafe_artifact", location, "Artefak memuat perintah flush/delete; penggantian table dilakukan oleh deployer.")
    for family, name in re.findall(r"^\s*table\s+(\S+)\s+(\S+)", text, re.MULTILINE):
        if f"{family} {name}" != TABLE:
            raise _blocked("unsafe_artifact", location, f"Artefak menyentuh table {family} {name}, bukan {TABLE}.")
    if not re.search(r"^\s*table\s+ip\s+campus_acl", text, re.MULTILINE):
        raise _blocked("unsafe_artifact", location, f"Artefak tidak mendefinisikan table {TABLE}.")


def _require_running(runner, target):
    code, output, _ = runner(["docker", "inspect", "-f", "{{.State.Running}}", target], None)
    if code != 0 or output.strip() != "true":
        raise _blocked("target_unreachable", target, "Container router tidak ditemukan atau tidak berjalan.")


def check_preconditions(compiled_path, checker_path, target, runner):
    # Semua pelanggaran prasyarat berstatus blocked dan tidak menyentuh router.
    if not target:
        raise _blocked("target_missing", "target", "Target router belum ditetapkan.")
    compiled = _read_json(compiled_path, "Laporan compiler")
    checker = _read_json(checker_path, "Laporan checker")
    if compiled.get("status") != "ready":
        raise _blocked("compiler_not_ready", str(compiled_path), f"Status compiler {compiled.get('status')}, bukan ready.")
    if checker.get("status") != "pass":
        raise _blocked("checker_not_pass", str(checker_path), f"Status checker {checker.get('status')}, bukan pass.")
    acl_file = compiled.get("acl_file")
    if not acl_file:
        raise _blocked("acl_file_missing", str(compiled_path), "Compiler ready tetapi acl_file kosong.")
    try:
        artifact = Path(acl_file).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise _blocked("read_error", str(acl_file), f"Artefak ACL tidak bisa dibaca: {error}") from error
    _check_artifact_scope(artifact, str(acl_file))
    try:
        policy, inventory = load_inputs(compiled["policy_file"], compiled["inventory_file"])
    except (KeyError, ValidationError) as error:
        raise _blocked("input_invalid", str(compiled_path), f"Input kebijakan pada laporan compiler tidak valid: {error}") from error
    if check_policy(policy) != checker:
        raise _blocked("checker_mismatch", str(checker_path), "Laporan checker bukan hasil dari kebijakan yang dikompilasi.")
    matches = expand_matches(policy)
    expected = [{key: match[key] for key in RULE_FIELDS} for match in matches]
    actual = [{key: rule.get(key) for key in RULE_FIELDS} for rule in compiled.get("rules", [])]
    if expected != actual:
        raise _blocked("compiled_mismatch", str(compiled_path), "Aturan pada laporan compiler tidak sama dengan kebijakan.")
    _require_running(runner, target)
    subnets = {vlan["id"]: vlan["subnet"] for vlan in inventory["vlans"]}
    wanted = {"rules": [
        {
            "rule_id": m["rule_id"], "action": m["action"],
            "source_subnet": subnets[m["source_vlan"]], "destination_subnet": subnets[m["destination_vlan"]],
            "protocol": m["protocol"], "destination_port": m["destination_port"],
        }
        for m in matches
    ], "default_drop_comment": compiled.get("default_drop_comment") or DEFAULT_DROP_COMMENT}
    return compiled, artifact, wanted


def read_table(runner, target):
    # Kembalikan teks table saat ini, atau None jika table belum ada.
    code, output, error = _exec(runner, target, ["nft", "list", "tables"])
    if code != 0:
        raise DeployError("table_read_failed", target, f"Gagal membaca daftar table: {error.strip()}")
    if f"table {TABLE}" not in (line.strip() for line in output.splitlines()):
        return None
    code, output, error = _exec(runner, target, ["nft", "list", "table", "ip", "campus_acl"])
    if code != 0:
        raise DeployError("table_read_failed", target, f"Gagal membaca table campus_acl: {error.strip()}")
    return output


def _replace_script(body, existing):
    # Deklarasi lalu delete membuat penggantian table terjadi dalam satu transaksi.
    return (f"table {TABLE}\ndelete table {TABLE}\n" + body) if existing else body


def restore(runner, target, previous):
    script = f"table {TABLE}\ndelete table {TABLE}\n" + (previous or "")
    code, _, _ = _exec(runner, target, ["nft", "-f", "-"], script)
    return "restored" if code == 0 else "failed"


def _rule_fields(exprs):
    # Ambil alamat, protokol, dan port tujuan dari ekspresi match satu aturan nft -j.
    found = {}
    for expr in exprs:
        match = expr.get("match")
        payload = match.get("left", {}).get("payload") if match and match.get("op") == "==" else None
        if not payload:
            continue
        right = match.get("right")
        if isinstance(right, dict) and "prefix" in right:
            right = f"{right['prefix']['addr']}/{right['prefix']['len']}"
        found[(payload.get("protocol"), payload.get("field"))] = right
    protocol = next((name for name in ("tcp", "udp") if (name, "dport") in found), None)
    return found.get(("ip", "saddr")), found.get(("ip", "daddr")), protocol, found.get((protocol, "dport"))


def _uses_conntrack(exprs):
    return any("ct" in (expr.get("match") or {}).get("left", {}) for expr in exprs)


def summarize_rules(table_json, rule_ids, default_drop_comment=DEFAULT_DROP_COMMENT):
    # Kembalikan aturan milik kebijakan, ada tidaknya chain forward, keterjangkauan, dan aturan tak dikenal.
    rules, base_chains, jumps, rule_chains, unknown = [], set(), {}, set(), []
    for item in table_json.get("nftables", []):
        if item.get("chain", {}).get("hook") == "forward":
            base_chains.add(item["chain"]["name"])
        rule = item.get("rule")
        if not rule:
            continue
        exprs = rule.get("expr", [])
        for expr in exprs:
            target = (expr.get("jump") or expr.get("goto") or {}).get("target")
            if target:
                jumps.setdefault(rule.get("chain"), set()).add(target)
        verdict = "accept" if any("accept" in expr for expr in exprs) else "drop" if any("drop" in expr for expr in exprs) else None
        if rule.get("comment") not in rule_ids:
            # Accept/drop di luar kebijakan hanya sah untuk drop penutup dan aturan conntrack.
            if verdict and rule.get("comment") != default_drop_comment and not _uses_conntrack(exprs):
                unknown.append(rule.get("comment") or f"{rule.get('chain')}#{rule.get('handle')}")
            continue
        saddr, daddr, protocol, port = _rule_fields(exprs)
        rule_chains.add(rule.get("chain"))
        rules.append({
            "rule_id": rule["comment"], "verdict": verdict, "source_subnet": saddr,
            "destination_subnet": daddr, "protocol": protocol, "destination_port": port,
        })
    reachable = all(chain in base_chains or any(chain in jumps.get(base, ()) for base in base_chains) for chain in rule_chains)
    return rules, bool(base_chains), reachable, unknown


def _same_rule(expected, actual):
    verdict = "accept" if expected["action"] == "allow" else "drop"
    if (expected["rule_id"], verdict) != (actual["rule_id"], actual["verdict"]):
        return False
    # Field opsional hanya dibandingkan jika ada pada aturan yang diharapkan.
    return all(actual[key] == expected[key] for key in ("source_subnet", "destination_subnet", "protocol", "destination_port") if key in expected)


def verify_installed(runner, target, compiled):
    code, output, error = _exec(runner, target, ["nft", "-j", "list", "table", "ip", "campus_acl"])
    if code != 0:
        return "not_run", f"Readback gagal: {error.strip()}"
    try:
        installed = json.loads(output)
    except ValueError:
        return "not_run", "Keluaran nft -j bukan JSON."
    expected = compiled["rules"]
    default_drop_comment = compiled.get("default_drop_comment") or DEFAULT_DROP_COMMENT
    actual, has_forward, reachable, unknown = summarize_rules(installed, {rule["rule_id"] for rule in expected}, default_drop_comment)
    if not has_forward:
        return "mismatch", "Table terpasang tidak memiliki chain dengan hook forward."
    if not reachable:
        return "mismatch", "Aturan kebijakan tidak terjangkau dari chain forward."
    if unknown:
        return "mismatch", f"Table terpasang memuat aturan di luar kebijakan: {', '.join(map(str, unknown))}."
    if len(actual) != len(expected) or not all(_same_rule(want, got) for want, got in zip(expected, actual)):
        return "mismatch", f"Aturan terpasang {actual} berbeda dari yang diharapkan {expected}."
    return "matched", ""


def _report(status, target, acl_file, verification, rollback, errors):
    return {
        "schema_version": 1,
        "status": status,
        "target": target,
        "acl_file": acl_file,
        "verification": verification,
        "rollback_status": rollback,
        "errors": [error.as_dict() for error in errors],
    }


def deploy(compiled_path, checker_path, target, runner=docker_runner, flush_conntrack=False):
    acl_file = None
    try:
        compiled, artifact, expected = check_preconditions(compiled_path, checker_path, target, runner)
        acl_file = compiled["acl_file"]
        previous = read_table(runner, target)
    except DeployError as error:
        return _report(error.status, target or None, acl_file, "not_run", "not_needed", [error])

    script = _replace_script(artifact, previous is not None)
    code, _, stderr = _exec(runner, target, ["nft", "-c", "-f", "-"], script)
    if code != 0:
        error = DeployError("acl_check_failed", acl_file, f"nft -c menolak artefak: {stderr.strip()}")
        return _report("error", target, acl_file, "not_run", "not_needed", [error])
    code, _, stderr = _exec(runner, target, ["nft", "-f", "-"], script)
    if code != 0:
        # Transaksi nft atomik sehingga kegagalan tidak mengubah table yang ada.
        error = DeployError("acl_apply_failed", acl_file, f"nft -f gagal: {stderr.strip()}")
        return _report("error", target, acl_file, "not_run", "not_needed", [error])

    verification, reason = verify_installed(runner, target, expected)
    if verification != "matched":
        rollback = restore(runner, target, previous)
        errors = [DeployError("verification_failed", target, reason)]
        if rollback == "failed":
            errors.append(DeployError("rollback_failed", target, "Pemulihan table sebelumnya gagal, periksa router secara manual."))
        return _report("error", target, acl_file, verification, rollback, errors)

    errors = []
    if flush_conntrack:
        code, _, stderr = _exec(runner, target, ["conntrack", "-F"])
        if code != 0:
            errors.append(DeployError("conntrack_flush_failed", target, f"conntrack -F gagal: {stderr.strip()}"))
    return _report("error" if errors else "applied", target, acl_file, "matched", "not_needed", errors)


def restore_baseline(target, runner=docker_runner, flush_conntrack=False):
    # Baseline lab adalah router tanpa table campus_acl, sesuai topologi awal.
    try:
        if not target:
            raise _blocked("target_missing", "target", "Target router belum ditetapkan.")
        _require_running(runner, target)
        read_table(runner, target)
    except DeployError as error:
        return _report(error.status, target or None, None, "not_run", "not_needed", [error])
    rollback = restore(runner, target, None)
    errors = []
    if rollback == "failed":
        errors.append(DeployError("restore_failed", target, "Penghapusan table campus_acl gagal."))
        return _report("error", target, None, "not_run", "failed", errors)
    try:
        remaining = read_table(runner, target)
    except DeployError as error:
        return _report("error", target, None, "not_run", "restored", [error])
    if remaining is not None:
        errors.append(DeployError("restore_failed", target, "Table campus_acl masih ada setelah pemulihan."))
        return _report("error", target, None, "mismatch", "failed", errors)
    if flush_conntrack:
        code, _, stderr = _exec(runner, target, ["conntrack", "-F"])
        if code != 0:
            errors.append(DeployError("conntrack_flush_failed", target, f"conntrack -F gagal: {stderr.strip()}"))
    return _report("error" if errors else "restored", target, None, "matched", "restored", errors)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Pasang ACL hasil compiler ke router lab atau pulihkan baseline.")
    parser.add_argument("--compiled", default="results/compiled-acl.json")
    parser.add_argument("--checker", default="results/checker.json")
    parser.add_argument("--target", default=DEFAULT_TARGET)
    parser.add_argument("--output", default="results/deployment.json")
    parser.add_argument("--restore-baseline", action="store_true")
    parser.add_argument("--flush-conntrack", action="store_true")
    args = parser.parse_args(argv)
    if args.restore_baseline:
        report = restore_baseline(args.target, flush_conntrack=args.flush_conntrack)
    else:
        report = deploy(args.compiled, args.checker, args.target, flush_conntrack=args.flush_conntrack)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for error in report["errors"]:
        print(f"[{error['code']}] {error['location']}: {error['message']}", file=sys.stderr)
    print(f"deployment: {report['status']} (verification {report['verification']}, rollback {report['rollback_status']}) -> {output}")
    return {"applied": 0, "restored": 0, "blocked": 2}.get(report["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
