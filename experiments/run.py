"""Jalankan eksperimen pada lab Campus ACL yang dibuat untuk satu run."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from time import perf_counter

import yaml

from experiments import benchmark
from src import deployer, verifier
from src.checker import check_policy
from src.compiler import load_inputs
from topology import baseline


ROOT = verifier.ROOT
TOPOLOGY = ROOT / "topology/campus.clab.yml"
ROUTER = deployer.DEFAULT_TARGET
GNU_TIME = "/usr/bin/time"
SUMMARY = "run.json"
PLACEHOLDER = re.compile(r"\{(policy|inventory|compiled|acl|checker)\}")
DEFAULT_COMPILER_ARGV = (
    sys.executable, "-B", "-m", "src.compiler", "--policy", "{policy}",
    "--inventory", "{inventory}", "--output", "{compiled}", "--acl-output", "{acl}",
    "--checker-output", "{checker}",
)


class Blocked(ValueError):
    """Prasyarat eksperimen belum tersedia."""


@dataclass
class Trial:
    name: str
    policy_file: Path
    scenarios: list
    manual_file: Path
    count: int


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def command(argv, *, stdin=None, timeout=60):
    try:
        return subprocess.run(
            argv, input=stdin, cwd=ROOT, encoding="utf-8", errors="replace",
            capture_output=True, timeout=timeout, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(argv, 127, "", str(error))


def require_success(result, operation):
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise ValueError(f"{operation} gagal ({result.returncode}): {detail[-1500:]}")


def parse_compiler_argv(text):
    if not text:
        return None
    args = json.loads(text)
    if not isinstance(args, list) or not args or not all(isinstance(arg, str) and arg for arg in args):
        raise ValueError("--compiler-argv harus array JSON dengan argumen string tidak kosong.")
    missing = {"policy", "inventory", "compiled", "acl"} - {
        key for key in ("policy", "inventory", "compiled", "acl")
        if any("{" + key + "}" in arg for arg in args)
    }
    if missing:
        raise ValueError(f"Placeholder renderer belum lengkap: {', '.join(sorted(missing))}.")
    return args


def expand_compiler_argv(template, paths):
    # Path yang kebetulan berisi placeholder tetap diperlakukan sebagai nilai literal.
    return [
        PLACEHOLDER.sub(lambda match: str(paths[match[1]]), argument)
        for argument in template
    ]


def compile_acl(template, trial, directory, record):
    paths = {
        "policy": trial.policy_file, "inventory": verifier.DEFAULT_INVENTORY,
        "compiled": directory / "compiled-acl.json", "acl": directory / "acl.nft",
        "checker": directory / "checker.json",
    }
    timing = directory / "compiler-time.txt"
    args = expand_compiler_argv(template, paths)
    started = perf_counter()
    result = command([GNU_TIME, "-f", "%U %S %M", "-o", str(timing), "--", *args], timeout=180)
    record["compile_ms"] = elapsed_ms(started)
    if timing.is_file():
        values = timing.read_text(encoding="utf-8").splitlines()[-1:]
        if values:
            try:
                user, system, rss = values[0].split()
                record["compiler_cpu_ms"] = round((float(user) + float(system)) * 1000, 3)
                record["compiler_peak_rss_kib"] = int(rss)
            except ValueError:
                record["metrics_note"] = "Keluaran CPU/RSS dari GNU time tidak dapat dibaca."
    (directory / "compiler.log").write_text(result.stdout + result.stderr, encoding="utf-8")
    report = read_json(paths["compiled"]) if paths["compiled"].is_file() else {}
    if not isinstance(report, dict):
        raise ValueError("Renderer harus menulis objek JSON compiler.")
    if report.get("status") == "blocked":
        raise Blocked("Renderer melaporkan prasyarat kompilasi belum siap. Lihat compiled-acl.json.")
    require_success(result, "Renderer")
    if report.get("schema_version") != 1 or report.get("status") != "ready":
        raise ValueError("Renderer harus menulis compiled-acl.json versi 1 dengan status ready.")
    for field, key in (("acl_file", "acl"), ("policy_file", "policy"), ("inventory_file", "inventory")):
        value = report.get(field)
        if not isinstance(value, str) or (ROOT / value).resolve() != paths[key].resolve():
            raise ValueError(f"Renderer harus mengikat {field} ke path percobaan ini: {paths[key]}.")
    if not paths["acl"].is_file():
        raise ValueError("Renderer belum menulis artefak ACL.")
    default_label = report.get("default_drop_comment", verifier.DEFAULT_DROP_COMMENT)
    if not isinstance(default_label, str) or not default_label:
        raise ValueError("Komentar default deny pada laporan compiler harus berupa string tidak kosong.")
    return paths, default_label


def elapsed_ms(started):
    return round((perf_counter() - started) * 1000, 3)


def prepare_corpus(directory, config):
    corpus = directory / "corpus"
    corpus.mkdir()
    suite = benchmark.build_suite(config)
    bench_config = benchmark.with_benchmark_probes(config, suite[0].scenarios)
    offline = []
    trials = []
    for item in suite:
        policy_file = corpus / f"{item.name}.yaml"
        policy_text = item.yaml_text()
        policy_file.write_text(policy_text, encoding="utf-8")
        policy, inventory = load_inputs(policy_file, verifier.DEFAULT_INVENTORY)
        verifier.validate_inventory_hosts(inventory, bench_config)
        verifier.validate_cases(item.scenarios, policy, bench_config)
        verifier.write_json(corpus / f"{item.name}.scenarios.json", {"schema_version": 1, "cases": item.scenarios})
        if not item.manual_path.is_file():
            raise ValueError(f"ACL acuan tidak ditemukan: {item.manual_path}.")
        if not benchmark.manual_matches(item.manual_path.read_text(encoding="utf-8")):
            raise ValueError(f"ACL acuan tidak memuat aturan layanan: {item.manual_path}.")
        trials.append(Trial(item.name, policy_file, item.scenarios, item.manual_path, benchmark.PACKETS))
        offline.append(benchmark.compare_offline(item, policy, policy_text))
    verifier.write_json(directory / "shadowing.json", {
        "schema_version": 1, "policies": offline, "summary": benchmark.summarize_offline(offline),
    })
    return trials, bench_config


def lab_blockers():
    blockers = []
    if not sys.platform.startswith("linux"):
        blockers.append("Containerlab proyek memerlukan host Linux.")
    if shutil.which("containerlab") is None:
        blockers.append("Perintah containerlab belum tersedia.")
    result = command(["docker", "info", "--format", "{{.ServerVersion}} {{.OSType}}"], timeout=10)
    if result.returncode != 0 or not result.stdout.strip().endswith(" linux"):
        blockers.append("Docker Engine Linux tidak dapat dijangkau.")
    return blockers


def inspect_lab(config):
    existing = command(["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=10)
    require_success(existing, "Pemeriksaan container")
    if any(name.startswith(config["container_prefix"]) for name in existing.stdout.splitlines()):
        raise Blocked("Nama container lab sudah dipakai. Gunakan host lab kosong untuk eksperimen.")
    image_names = ["campus-acl-router:1.0", "campus-acl-host:1.0"]
    images = command(["docker", "image", "inspect", "--format", "{{json .Id}}", *image_names], timeout=15)
    if images.returncode != 0:
        raise Blocked("Bangun image campus-acl-router:1.0 dan campus-acl-host:1.0 terlebih dahulu.")
    return dict(zip(image_names, (json.loads(line) for line in images.stdout.splitlines()), strict=True))


def start_benchmark_services(config):
    for name, host in config["hosts"].items():
        require_success(
            command([
                "docker", "exec", "-d", config["container_prefix"] + name,
                "python3", "/opt/lab/lab_tools.py", "serve", "--bind", host["ip"],
                "--dns-port", str(benchmark.DNS_PORT), "--dns-answer", host["ip"],
            ], timeout=15),
            f"Memulai DNS benchmark pada {name}",
        )


def prepare_lab_topology(directory):
    topology = yaml.safe_load(TOPOLOGY.read_text(encoding="utf-8"))
    topology["mgmt"] = {
        "network": f"campus-acl-{directory.name}", "ipv4-subnet": "auto", "ipv6-subnet": "auto",
        "external-access": False,
    }
    for node in topology["topology"]["nodes"].values():
        if "binds" in node:
            node["binds"] = [
                str(TOPOLOGY.parent / source) + ":" + target
                for source, target in (bind.split(":", 1) for bind in node["binds"])
            ]
    file = directory / TOPOLOGY.name
    file.write_text(yaml.safe_dump(topology, sort_keys=False), encoding="utf-8")
    return file


def manual_deploy(trial):
    text = trial.manual_file.read_text(encoding="utf-8")
    rules = benchmark.manual_matches(text)
    if not rules:
        raise ValueError("Berkas acuan tidak memuat aturan layanan.")
    for flags, stage in ((["-c", "-f"], "Validasi"), (["-f"], "Pemasangan")):
        require_success(
            command(["docker", "exec", "-i", ROUTER, "nft", *flags, "-"], stdin=text),
            f"{stage} ACL acuan",
        )
    snapshot = verifier.drop_snapshot(deployer.docker_runner, ROUTER)
    if not any(identity[2] == verifier.DEFAULT_DROP_COMMENT for identity in snapshot):
        raise ValueError("Readback ACL acuan tidak memiliki counter default deny.")
    verification, reason = deployer.verify_installed(deployer.docker_runner, ROUTER, {"rules": rules})
    return {
        "schema_version": 1, "status": "applied" if verification == "matched" else "error",
        "verification": verification, "backend": "manual-nft",
        "acl_file": str(trial.manual_file), "errors": [reason] if reason else [],
    }


def run_trial(trial, method, repetition, directory, config, args, records):
    directory.mkdir(parents=True)
    record = {
        "policy": trial.name, "method": method, "repetition": repetition, "rules": None,
        "directory": str(directory), "status": "error", "errors": [],
    }
    mutating = False
    restored = True
    records.append(record)

    try:
        policy, inventory = load_inputs(trial.policy_file, verifier.DEFAULT_INVENTORY)
        record["rules"] = len(policy["rules"])
        verifier.validate_inventory_hosts(inventory, config)
        verifier.validate_cases(trial.scenarios, policy, config)
        checker = check_policy(policy)
        verifier.write_json(directory / "checker.json", checker)
        if method == "auto" and checker["status"] != "pass":
            raise Blocked("Checker memblokir kebijakan.")
        default_drop_comment = verifier.DEFAULT_DROP_COMMENT
        if method == "auto":
            paths, rendered_label = compile_acl(args.compiler_argv, trial, directory, record)
            default_drop_comment = args.default_drop_comment or rendered_label
        readiness = baseline.run_baseline(config)
        verifier.write_json(directory / "baseline.json", readiness)
        if readiness["status"] != "ready":
            raise Blocked("Baseline belum siap. Lihat baseline.json.")

        started = perf_counter()
        mutating = True
        if method == "auto":
            deployment = deployer.deploy(paths["compiled"], paths["checker"], ROUTER, flush_conntrack=True)
        else:
            deployment = manual_deploy(trial)
            require_success(command(["docker", "exec", ROUTER, "conntrack", "-F"]), "Pembersihan conntrack router lab")
        record["deploy_ms"] = elapsed_ms(started)
        verifier.write_json(directory / "deployment.json", deployment)
        if deployment["status"] != "applied":
            raise ValueError(f"Deployment berstatus {deployment['status']}. Lihat deployment.json.")

        started = perf_counter()
        verification = verifier.verify(
            trial.scenarios, policy, config, readiness, count=trial.count, wait_seconds=args.timeout,
            default_drop_comment=default_drop_comment,
        )
        record["verify_ms"] = elapsed_ms(started)
        record["packets"] = benchmark.packet_metrics(verification)
        record["status"] = verification["status"]
        verifier.write_json(directory / "verification.json", verification)
    except Blocked as error:
        record["status"] = "blocked"
        record["errors"].append(str(error))
    except (OSError, ValueError) as error:
        record["status"] = "error"
        record["errors"].append(str(error))
    except KeyboardInterrupt:
        record["status"] = "error"
        record["errors"].append("Percobaan dihentikan sebelum selesai.")
        raise
    finally:
        try:
            if mutating:
                cleanup = deployer.restore_baseline(ROUTER, flush_conntrack=True)
                verifier.write_json(directory / "restore.json", cleanup)
                restored = cleanup["status"] == "restored"
                if not restored:
                    record["status"] = "error"
                    record["errors"].append("Pemulihan baseline gagal. Lihat restore.json.")
        finally:
            verifier.write_json(directory / "trial.json", record)
    return record, restored


def run_lab(args, directory, report, config, trials, bench_config, methods):
    blockers = lab_blockers()
    if blockers:
        report["blockers"].extend(blockers)
        return

    smoke = Trial(
        "campus-smoke", verifier.DEFAULT_POLICY, verifier.load_scenarios(verifier.DEFAULT_SCENARIOS),
        benchmark.MANUAL / "campus-smoke.nft", 1,
    )
    with verifier.lab_lock():
        report["images"] = inspect_lab(config)
        topology = prepare_lab_topology(directory)
        cleanup = {"status": "not_run"}
        report["teardown"] = cleanup
        try:
            deployed = command(["containerlab", "deploy", "-t", str(topology)], timeout=300)
            (directory / "containerlab-deploy.log").write_text(deployed.stdout + deployed.stderr, encoding="utf-8")
            require_success(deployed, "Startup Containerlab")
            ready_methods = []
            for method in methods:
                result, restored = run_trial(
                    smoke, method, 1, directory / method / "smoke", config, args, report["smoke"],
                )
                verifier.write_json(directory / SUMMARY, report)
                if not restored:
                    return
                if result["status"] == "pass":
                    ready_methods.append(method)
            if not trials or not ready_methods:
                return
            start_benchmark_services(config)
            for trial in trials:
                for repetition in range(1, benchmark.REPETITIONS + 1):
                    for method in ready_methods:
                        _, restored = run_trial(
                            trial, method, repetition, directory / method / trial.name / f"{repetition:02d}",
                            bench_config, args, report["runs"],
                        )
                        verifier.write_json(directory / SUMMARY, report)
                        if not restored:
                            return
        finally:
            destroyed = command(["containerlab", "destroy", "-t", str(topology), "--cleanup"], timeout=180)
            cleanup["status"] = "pass" if destroyed.returncode == 0 else "error"
            (directory / "containerlab-destroy.log").write_text(
                destroyed.stdout + destroyed.stderr, encoding="utf-8",
            )
            if cleanup["status"] == "error":
                report["errors"].append("Teardown Containerlab gagal. Lihat containerlab-destroy.log.")


def choose_methods(args, report):
    methods = args.method or ("both" if args.mode == "benchmark" else "auto")
    selection = ["auto", "manual"] if methods == "both" else [methods]
    if "auto" in selection:
        timing_tool = command([GNU_TIME, "--version"], timeout=5)
        if timing_tool.returncode or "gnu" not in timing_tool.stdout.lower():
            report["blockers"].append("Pengukuran compiler otomatis memerlukan GNU time pada /usr/bin/time.")
            selection.remove("auto")
    return selection


def report_status(report):
    statuses = {trial["status"] for trial in report["smoke"] + report["runs"]}
    if report["errors"] or "error" in statuses:
        return "error"
    if "fail" in statuses:
        return "fail"
    if report["blockers"] or "blocked" in statuses:
        return "blocked"
    return "pass"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Jalankan pengukuran Campus ACL dan simpan bukti lokal.")
    parser.add_argument("mode", choices=["prepare", "smoke", "benchmark"])
    parser.add_argument("--method", choices=["auto", "manual", "both"], help="default smoke: auto, benchmark: both")
    parser.add_argument("--compiler-argv", help="array JSON argumen renderer alternatif, tanpa shell")
    parser.add_argument("--timeout", type=float, default=1.0, help="detik tunggu respons setelah pengiriman")
    parser.add_argument("--default-drop-comment", help="override komentar drop bawaan untuk renderer alternatif")
    parser.add_argument("--results-dir", type=Path, default=ROOT / "results/experiments")
    args = parser.parse_args(argv)
    try:
        args.compiler_argv = parse_compiler_argv(args.compiler_argv) or DEFAULT_COMPILER_ARGV
        if not math.isfinite(args.timeout) or not 0 < args.timeout <= 10:
            raise ValueError("Timeout harus lebih dari 0 dan paling lama 10 detik.")
    except ValueError as error:
        parser.error(str(error))

    timestamp = datetime.now(timezone.utc)
    args.results_dir.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix=timestamp.strftime("%Y%m%dT%H%M%SZ-"), dir=args.results_dir.resolve()))
    report = {
        "schema_version": 1, "started_at": timestamp.isoformat(), "mode": args.mode, "status": "running",
        "errors": [], "blockers": [], "smoke": [], "runs": [],
    }
    verifier.write_json(directory / SUMMARY, report)
    try:
        config = baseline.load_config()
        trials, bench_config = [], None
        if args.mode in ("prepare", "benchmark"):
            trials, bench_config = prepare_corpus(directory, config)
            report["corpus"] = {
                "policies": len(trials), "cases_per_policy": len(trials[0].scenarios),
                "repetitions_per_policy": benchmark.REPETITIONS, "packets_per_case": benchmark.PACKETS,
            }
        if args.mode != "prepare":
            methods = choose_methods(args, report)
            if methods:
                run_lab(args, directory, report, config, trials, bench_config, methods)
            else:
                report["blockers"].extend(lab_blockers())
    except Blocked as error:
        report["blockers"].append(str(error))
    except (OSError, ValueError, yaml.YAMLError) as error:
        report["errors"].append(str(error))
    except KeyboardInterrupt:
        report["errors"].append("Eksperimen dihentikan sebelum selesai.")
    finally:
        report["status"] = report_status(report)
        # Sebagian percobaan bisa terhenti sebelum policy dimuat.
        report["summary"] = benchmark.summarize_runs([row for row in report["runs"] if row["rules"] is not None])
        verifier.write_json(directory / SUMMARY, report)

    print(f"{args.mode}: {report['status']} -> {directory / SUMMARY}")
    for message in report["blockers"] + report["errors"]:
        print(message, file=sys.stderr)
    return {"pass": 0, "fail": 1, "blocked": 2, "error": 2}[report["status"]]


def _interrupt_on_term(_signal_number, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _interrupt_on_term)
    sys.exit(main())
