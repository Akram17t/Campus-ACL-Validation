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
    try:
        done = subprocess.run(command, input=stdin, capture_output=True, text=True, encoding="utf-8", timeout=60)
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, "", str(error)
    return done.returncode, done.stdout, done.stderr


def _exec(runner, target, args, stdin=None):
    command = ["docker", "exec"] + (["-i"] if stdin is not None else []) + [target] + args
    return runner(command, stdin)


def _read_json(path, label):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        raise DeployError("read_error", str(path), f"{label} tidak bisa dibaca: {error}", "blocked") from error


def _blocked(code, location, message):
    return DeployError(code, location, message, "blocked")


def _check_artifact_scope(text, location):
    # Artefak tidak boleh menyentuh table lain atau membersihkan seluruh ruleset.
    if re.search(r"^\s*flush\s+ruleset", text, re.MULTILINE):
        raise _blocked("unsafe_artifact", location, "Artefak memuat flush ruleset.")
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
        policy, _ = load_inputs(compiled["policy_file"], compiled["inventory_file"])
    except (KeyError, ValidationError) as error:
        raise _blocked("input_invalid", str(compiled_path), f"Input kebijakan pada laporan compiler tidak valid: {error}") from error
    if check_policy(policy) != checker:
        raise _blocked("checker_mismatch", str(checker_path), "Laporan checker bukan hasil dari kebijakan yang dikompilasi.")
    expected = [{key: match[key] for key in RULE_FIELDS} for match in expand_matches(policy)]
    actual = [{key: rule.get(key) for key in RULE_FIELDS} for rule in compiled.get("rules", [])]
    if expected != actual:
        raise _blocked("compiled_mismatch", str(compiled_path), "Aturan pada laporan compiler tidak sama dengan kebijakan.")
    _require_running(runner, target)
    return compiled, artifact


def read_table(runner, target):
    # Kembalikan teks table saat ini, atau None jika table belum ada.
    code, output, error = _exec(runner, target, ["nft", "list", "table", "ip", "campus_acl"])
    if code == 0:
        return output
    if "No such file or directory" in error:
        return None
    raise DeployError("table_read_failed", target, f"Gagal membaca table campus_acl: {error.strip()}")


def _replace_script(body, existing):
    # Deklarasi lalu delete membuat penggantian table terjadi dalam satu transaksi.
    return (f"table {TABLE}\ndelete table {TABLE}\n" + body) if existing else body


def restore(runner, target, previous):
    script = f"table {TABLE}\ndelete table {TABLE}\n" + (previous or "")
    code, _, _ = _exec(runner, target, ["nft", "-f", "-"], script)
    return "restored" if code == 0 else "failed"


def summarize_rules(table_json, rule_ids):
    # Ambil urutan (komentar, verdict) aturan milik kebijakan dari keluaran nft -j.
    rules, forward_hook = [], False
    for item in table_json.get("nftables", []):
        if item.get("chain", {}).get("hook") == "forward":
            forward_hook = True
        rule = item.get("rule")
        if not rule or rule.get("comment") not in rule_ids:
            continue
        exprs = rule.get("expr", [])
        verdict = "accept" if any("accept" in expr for expr in exprs) else "drop" if any("drop" in expr for expr in exprs) else None
        rules.append((rule["comment"], verdict))
    return rules, forward_hook


def verify_installed(runner, target, compiled):
    code, output, error = _exec(runner, target, ["nft", "-j", "list", "table", "ip", "campus_acl"])
    if code != 0:
        return "not_run", f"Readback gagal: {error.strip()}"
    try:
        installed = json.loads(output)
    except ValueError:
        return "not_run", "Keluaran nft -j bukan JSON."
    expected = [(rule["rule_id"], "accept" if rule["action"] == "allow" else "drop") for rule in compiled["rules"]]
    actual, forward_hook = summarize_rules(installed, {rule_id for rule_id, _ in expected})
    if not forward_hook:
        return "mismatch", "Table terpasang tidak memiliki chain dengan hook forward."
    if actual != expected:
        return "mismatch", f"Urutan aturan terpasang {actual} berbeda dari yang diharapkan {expected}."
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
        compiled, artifact = check_preconditions(compiled_path, checker_path, target, runner)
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

    verification, reason = verify_installed(runner, target, compiled)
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
