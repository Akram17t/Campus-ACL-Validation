"""Validasi kebijakan versi 1 dan kompilasi ACL nftables untuk lab."""

import argparse
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

import yaml


BACKEND = {
    "image": "campus-acl-router:1.0",
    "access_method": "docker_exec",
    "return_traffic_mode": "conntrack_reply",
}
DEFAULT_DROP_COMMENT = "default-deny"


class ValidationError(ValueError):
    """Kesalahan input dengan kode, lokasi, dan alasan yang dapat dilaporkan."""

    def __init__(self, code: str, location: str, message: str):
        self.code = code
        self.location = location
        self.message = message
        super().__init__(f"{location}: [{code}] {message}")


def _read_yaml(path: str | Path):
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValidationError("read_error", str(path), str(error)) from error

    try:
        # safe_load menerima key duplikat; periksa node sebelum konstruksi nilai.
        pending = [yaml.compose(text, Loader=yaml.SafeLoader)]
        visited = set()
        while pending:
            node = pending.pop()
            if node is None or id(node) in visited:
                continue
            visited.add(id(node))
            if isinstance(node, yaml.MappingNode):
                keys = set()
                for key, value in node.value:
                    location = f"{path}:{key.start_mark.line + 1}:{key.start_mark.column + 1}"
                    if not isinstance(key, yaml.ScalarNode) or key.tag != "tag:yaml.org,2002:str":
                        raise ValidationError("invalid_key", location, "Key YAML harus string; merge key tidak didukung.")
                    if key.value in keys:
                        raise ValidationError("duplicate_key", location, f"Key YAML duplikat: {key.value}.")
                    keys.add(key.value)
                    pending.append(value)
            elif isinstance(node, yaml.SequenceNode):
                pending.extend(node.value)
        return yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError) as error:
        mark = getattr(error, "problem_mark", None)
        location = str(path) if mark is None else f"{path}:{mark.line + 1}:{mark.column + 1}"
        message = getattr(error, "problem", None) or "YAML tidak valid atau bersarang terlalu dalam."
        raise ValidationError("invalid_yaml", location, message) from error


def _object(value, fields: set[str], location: str):
    if not isinstance(value, dict):
        raise ValidationError("invalid_type", location, "Harus berupa mapping YAML.")
    missing = fields - value.keys()
    extra = value.keys() - fields
    if missing:
        field = sorted(missing)[0]
        raise ValidationError("missing_field", f"{location}.{field}", "Field wajib belum diisi.")
    if extra:
        field = sorted(extra)[0]
        raise ValidationError("unknown_field", f"{location}.{field}", "Field tidak dikenal pada versi 1.")


def _string(value, location: str):
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValidationError("invalid_string", location, "Harus string tidak kosong tanpa spasi awal/akhir.")


def _integer(value, minimum: int, maximum: int, location: str):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValidationError("invalid_integer", location, f"Harus integer {minimum}-{maximum}, bukan boolean atau string.")


def _list(value, location: str, *, nonempty: bool = True):
    if not isinstance(value, list) or (nonempty and not value):
        message = "Harus list tidak kosong." if nonempty else "Harus berupa list."
        raise ValidationError("invalid_type", location, message)


def _version(data: dict, source: str):
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValidationError("unsupported_version", f"{source}:schema_version", "Versi yang didukung adalah integer 1.")


def _validate_inventory(data, source: str):
    _object(data, {"schema_version", "vlans"}, f"{source}:root")
    _version(data, source)
    _list(data["vlans"], f"{source}:vlans")
    ids, names, networks = set(), set(), []
    for index, vlan in enumerate(data["vlans"]):
        location = f"{source}:vlans[{index}]"
        _object(vlan, {"id", "name", "subnet", "gateway"}, location)
        _integer(vlan["id"], 1, 4094, f"{location}.id")
        _string(vlan["name"], f"{location}.name")
        if vlan["id"] in ids:
            raise ValidationError("duplicate_vlan_id", f"{location}.id", f"ID VLAN {vlan['id']} sudah dipakai.")
        if vlan["name"] in names:
            raise ValidationError("duplicate_vlan_name", f"{location}.name", f"Nama VLAN {vlan['name']} sudah dipakai.")
        _string(vlan["subnet"], f"{location}.subnet")
        try:
            _, separator, prefix = vlan["subnet"].partition("/")
            if not separator or not prefix.isascii() or not prefix.isdecimal():
                raise ValueError("Gunakan prefix CIDR numerik, misalnya /24.")
            network = IPv4Network(vlan["subnet"], strict=True)
        except ValueError as error:
            raise ValidationError("invalid_subnet", f"{location}.subnet", f"Subnet harus CIDR IPv4 dengan alamat network yang benar: {error}") from error
        for previous_id, previous in networks:
            if network.overlaps(previous):
                raise ValidationError("overlapping_subnet", f"{location}.subnet", f"Subnet bertumpang tindih dengan VLAN {previous_id} ({previous}).")
        _string(vlan["gateway"], f"{location}.gateway")
        try:
            gateway = IPv4Address(vlan["gateway"])
        except ValueError as error:
            raise ValidationError("invalid_gateway", f"{location}.gateway", "Gateway harus alamat IPv4.") from error
        if gateway not in network or gateway in (network.network_address, network.broadcast_address):
            raise ValidationError("invalid_gateway", f"{location}.gateway", f"Gateway harus alamat host dalam subnet {network}, bukan network/broadcast.")
        ids.add(vlan["id"])
        names.add(vlan["name"])
        networks.append((vlan["id"], network))


def _validate_policy(data, inventory: dict, source: str):
    _object(data, {"schema_version", "default_action", "services", "rules"}, f"{source}:root")
    _version(data, source)
    if data["default_action"] != "deny":
        raise ValidationError("invalid_default_action", f"{source}:default_action", "Default action versi 1 harus deny.")
    services = data["services"]
    if not isinstance(services, dict) or not services:
        raise ValidationError("invalid_type", f"{source}:services", "Harus mapping layanan yang tidak kosong.")
    for name, terms in services.items():
        location = f"{source}:services.{name}"
        _string(name, f"{source}:services")
        _list(terms, location)
        pairs = set()
        for index, term in enumerate(terms):
            term_location = f"{location}[{index}]"
            _object(term, {"protocol", "destination_port"}, term_location)
            if term["protocol"] not in ("tcp", "udp"):
                raise ValidationError("invalid_protocol", f"{term_location}.protocol", "Protokol harus tcp atau udp.")
            _integer(term["destination_port"], 1, 65535, f"{term_location}.destination_port")
            pair = (term["protocol"], term["destination_port"])
            if pair in pairs:
                raise ValidationError("duplicate_service_term", term_location, "Pasangan protokol/port layanan duplikat.")
            pairs.add(pair)
    _list(data["rules"], f"{source}:rules", nonempty=False)
    vlan_ids = {vlan["id"] for vlan in inventory["vlans"]}
    rule_ids = set()
    for index, rule in enumerate(data["rules"]):
        location = f"{source}:rules[{index}]"
        _object(rule, {"id", "source_vlan", "destination_vlan", "service", "action"}, location)
        _string(rule["id"], f"{location}.id")
        if rule["id"] in rule_ids:
            raise ValidationError("duplicate_rule_id", f"{location}.id", f"ID aturan {rule['id']} sudah dipakai.")
        for field in ("source_vlan", "destination_vlan"):
            _integer(rule[field], 1, 4094, f"{location}.{field}")
            if rule[field] not in vlan_ids:
                raise ValidationError("unknown_vlan", f"{location}.{field}", f"VLAN {rule[field]} tidak ada dalam inventaris.")
        if rule["source_vlan"] == rule["destination_vlan"]:
            raise ValidationError("same_vlan", location, "VLAN sumber dan tujuan harus berbeda.")
        _string(rule["service"], f"{location}.service")
        if rule["service"] not in services:
            raise ValidationError("unknown_service", f"{location}.service", f"Layanan {rule['service']} tidak didefinisikan.")
        if rule["action"] not in ("allow", "deny"):
            raise ValidationError("invalid_action", f"{location}.action", "Tindakan harus allow atau deny.")
        rule_ids.add(rule["id"])


def load_inputs(policy_path: str | Path, inventory_path: str | Path) -> tuple[dict, dict]:
    """Kembalikan (policy, inventory) tervalidasi tanpa mengubah urutan atau data.

    Berhenti pada kesalahan pertama dengan ValidationError. Tidak menghasilkan
    atau menerapkan ACL, dan tidak menjalankan analisis konflik/shadowing.
    """
    inventory = _read_yaml(inventory_path)
    _validate_inventory(inventory, str(inventory_path))
    policy = _read_yaml(policy_path)
    _validate_policy(policy, inventory, str(policy_path))
    return policy, inventory


def _issue(code, location, message):
    return {"code": code, "location": str(location), "message": message}


def _default_drop_label(rule_ids):
    label = DEFAULT_DROP_COMMENT
    suffix = 2
    while label in rule_ids:
        label = f"{DEFAULT_DROP_COMMENT}-{suffix}"
        suffix += 1
    return label


def _render_nftables(subnets, matches, default_drop_comment):
    lines = [
        "table ip campus_acl {",
        "    set campus_vlans {",
        "        type ipv4_addr",
        "        flags interval",
        "        elements = { " + ", ".join(subnets) + " }",
        "    }",
        "",
        "    chain forward {",
        "        type filter hook forward priority 0; policy accept;",
        "        ip saddr @campus_vlans ip daddr @campus_vlans meta l4proto { tcp, udp } jump inter_vlan",
        "    }",
        "",
        "    chain inter_vlan {",
    ]
    for subnet in subnets:
        lines.append(f"        ip saddr {subnet} ip daddr {subnet} return")
    lines.extend(("        ct state invalid drop", "        ct state established ct direction reply accept"))
    for match in matches:
        verdict = "accept" if match["action"] == "allow" else "drop"
        lines.append(
            f'        ip saddr {match["source_subnet"]} ip daddr {match["destination_subnet"]} '
            f'{match["protocol"]} dport {match["destination_port"]} counter {verdict} comment "{match["rule_id"]}"'
        )
    lines.extend((f'        counter drop comment "{default_drop_comment}"', "    }", "}", ""))
    return "\n".join(lines)


def compile_policy(policy_path, inventory_path, acl_path):
    """Kembalikan laporan compiler, laporan checker, dan teks ACL tanpa menulis file."""
    # Checker memakai load_inputs untuk CLI-nya.
    from src.checker import check_policy, expand_matches

    report = {
        "schema_version": 1,
        "status": "error",
        "policy_file": str(Path(policy_path).absolute()),
        "inventory_file": str(Path(inventory_path).absolute()),
        "backend": BACKEND.copy(),
        "rules": [],
        "default_action": "deny",
        "default_drop_comment": None,
        "acl_file": None,
        "errors": [],
    }
    try:
        policy, inventory = load_inputs(policy_path, inventory_path)
    except ValidationError as error:
        report["errors"].append(_issue(error.code, error.location, error.message))
        return report, None, None

    subnets = {vlan["id"]: vlan["subnet"] for vlan in inventory["vlans"]}
    report["rules"] = [
        {
            **match,
            "source_subnet": subnets[match["source_vlan"]],
            "destination_subnet": subnets[match["destination_vlan"]],
        }
        for match in expand_matches(policy)
    ]
    checker = check_policy(policy)
    if checker["status"] != "pass":
        report["status"] = "blocked"
        report["errors"] = [
            _issue("policy_conflict", f"{policy_path}:rules.{finding['rule_id']}", finding["message"])
            for finding in checker["findings"] if finding["severity"] == "error"
        ]
        return report, checker, None

    for index, rule in enumerate(policy["rules"]):
        label = rule["id"]
        # Komentar nftables native literal. Parser menutup string pada tanda kutip berikutnya.
        if '"' in label or not label.isprintable() or len(label.encode("utf-8")) > 128:
            report["errors"].append(_issue(
                "unsupported_rule_comment", f"{policy_path}:rules[{index}].id",
                "ID aturan harus dapat ditulis sebagai komentar nftables, tanpa kutip ganda "
                "atau karakter kontrol, dengan panjang maksimal 128 byte UTF-8.",
            ))
            return report, checker, None

    default_label = _default_drop_label({rule["id"] for rule in policy["rules"]})
    artifact = _render_nftables(list(subnets.values()), report["rules"], default_label)
    report.update(status="ready", acl_file=str(Path(acl_path).absolute()), default_drop_comment=default_label)
    return report, checker, artifact


def _write_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(content)
            file.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _write_report(path, report):
    _write_text(path, json.dumps(report, indent=2, ensure_ascii=False) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Kompilasi kebijakan VLAN menjadi ACL nftables.")
    parser.add_argument("--policy", type=Path, default=Path("policies/campus.yaml"))
    parser.add_argument("--inventory", type=Path, default=Path("topology/vlans.yaml"))
    parser.add_argument("--output", type=Path, default=Path("results/compiled-acl.json"))
    parser.add_argument("--acl-output", type=Path, default=Path("results/acl.nft"))
    parser.add_argument("--checker-output", type=Path, default=Path("results/checker.json"))
    args = parser.parse_args(argv)
    outputs = (args.output, args.acl_output, args.checker_output)
    targets = {path.resolve() for path in outputs}
    if len(targets) != len(outputs) or targets & {args.policy.resolve(), args.inventory.resolve()}:
        parser.error("Path keluaran harus berbeda satu sama lain dan berbeda dari berkas input.")

    report, checker, artifact = compile_policy(args.policy, args.inventory, args.acl_output)
    try:
        # Cabut status siap lama sebelum mengganti artefak. Publikasikan status baru terakhir.
        for path in outputs:
            path.unlink(missing_ok=True)
        if checker is not None:
            _write_report(args.checker_output, checker)
        if artifact is not None:
            _write_text(args.acl_output, artifact)
        _write_report(args.output, report)
    except OSError as error:
        issue = _issue("write_error", error.filename or args.output, str(error))
        print(f"[{issue['code']}] {issue['location']}: {issue['message']}", file=sys.stderr)
        try:
            args.acl_output.unlink(missing_ok=True)
            report.update(status="error", acl_file=None, default_drop_comment=None)
            report["errors"].append(issue)
            _write_report(args.output, report)
        except OSError as report_error:
            print(f"Gagal menyimpan laporan compiler: {report_error}", file=sys.stderr)
        return 1

    for finding in checker["findings"] if checker else ():
        if finding["severity"] == "warning":
            print(f"[{finding['kind']}] {finding['rule_id']}: {finding['message']}")
    for issue in report["errors"]:
        print(f"[{issue['code']}] {issue['location']}: {issue['message']}", file=sys.stderr)
    print(f"compiler: {report['status']} -> {args.output}")
    return {"ready": 0, "error": 1, "blocked": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
