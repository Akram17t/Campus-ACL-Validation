# Pemeriksaan kesiapan lab sebelum ACL dipasang: node, tabel ACL, routing, dan layanan.
# Dijalankan di host lab Linux. Hasilnya dipakai untuk membedakan blokir ACL dari lingkungan rusak.

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

import yaml

CONFIG = Path(__file__).with_name("baseline.yaml")
LAB_TOOLS = "/opt/lab/lab_tools.py"


def load_config(path=CONFIG):
    config = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    for key in ("schema_version", "container_prefix", "router", "nodes", "hosts", "probes"):
        if key not in config:
            raise ValueError(f"{path}: field {key} belum diisi")
    if config["schema_version"] != 1:
        raise ValueError(f"{path}: schema_version harus 1")
    for probe in config["probes"]:
        for key in ("id", "source", "destination", "kind", "protocol", "port"):
            if key not in probe:
                raise ValueError(f"{path}: probe {probe.get('id')} kehilangan field {key}")
        if probe["source"] not in config["hosts"] or probe["destination"] not in config["hosts"]:
            raise ValueError(f"{path}: probe {probe['id']} memakai host yang tidak dikenal")
    return config


def docker_runner(container, command):
    try:
        done = subprocess.run(["docker", "exec", container] + command, capture_output=True, text=True, encoding="utf-8", timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, str(error)
    return done.returncode, done.stdout + done.stderr


def _last_line(output):
    lines = output.strip().splitlines()
    return lines[-1] if lines else ""


def _check(runner, container, command, **fields):
    started = time.monotonic()
    code, output = runner(container, command)
    return {
        **fields,
        "status": "pass" if code == 0 else "fail",
        "duration_ms": round((time.monotonic() - started) * 1000),
        "message": _last_line(output),
    }


def run_baseline(config, runner=docker_runner):
    prefix = config["container_prefix"]
    hosts = config["hosts"]
    router = prefix + config["router"]
    checks = []
    for node in config["nodes"]:
        checks.append(_check(runner, prefix + node, ["true"], id=f"node-{node}", type="node", source=node))

    started = time.monotonic()
    code, output = runner(router, ["nft", "list", "tables"])
    absent = code == 0 and "table ip campus_acl" not in output
    checks.append({
        "id": "acl-absent",
        "type": "acl",
        "source": config["router"],
        "status": "pass" if absent else "fail",
        "duration_ms": round((time.monotonic() - started) * 1000),
        "message": "tabel campus_acl belum ada" if absent else "tabel campus_acl sudah ada atau nft gagal dibaca",
    })

    for name, host in hosts.items():
        container = prefix + name
        targets = [("gateway", host["gateway"])] + [(other, data["ip"]) for other, data in hosts.items() if other != name]
        for label, address in targets:
            command = ["ping", "-I", "eth1", "-c", "2", "-W", "2", address]
            checks.append(_check(runner, container, command, id=f"ping-{name}-{label}", type="routing", source=name, destination=label))

    for probe in config["probes"]:
        command = [
            "python3", LAB_TOOLS, "probe", probe["kind"],
            "--target", hosts[probe["destination"]]["ip"],
            "--port", str(probe["port"]),
            "--source", hosts[probe["source"]]["ip"],
            "--timeout", "3",
        ]
        checks.append(_check(
            runner, prefix + probe["source"], command,
            id=probe["id"], type="service", source=probe["source"], destination=probe["destination"],
            protocol=probe["protocol"], destination_port=probe["port"],
        ))

    passed = sum(1 for check in checks if check["status"] == "pass")
    return {
        "schema_version": 1,
        "status": "ready" if passed == len(checks) else "not_ready",
        "acl_absent": absent,
        "summary": {"pass": passed, "fail": len(checks) - passed},
        "checks": checks,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Periksa routing dan layanan lab sebelum ACL dipasang.")
    parser.add_argument("--config", default=str(CONFIG))
    parser.add_argument("--output", default="results/baseline.json")
    args = parser.parse_args(argv)
    report = run_baseline(load_config(args.config))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for check in report["checks"]:
        if check["status"] == "fail":
            print(f"gagal {check['id']}: {check['message']}")
    print(f"baseline: {report['status']} ({report['summary']['pass']} lolos, {report['summary']['fail']} gagal) -> {output}")
    return 0 if report["status"] == "ready" else 1


if __name__ == "__main__":
    sys.exit(main())
