"""Dijalankan oleh verifier di dalam host sumber Containerlab."""

import json
import secrets
import subprocess
import sys
from threading import Event
from time import monotonic, sleep

from scapy.all import ARP, DNS, Ether, ICMP, IP, TCP, UDP, AsyncSniffer
from scapy.all import conf, get_if_hwaddr, srp1


def make_probe(frame, case, source_port, token, lab):
    if case["protocol"] == "tcp":
        return frame / TCP(sport=source_port, dport=case["destination_port"], flags="S", seq=token)
    payload = lab.build_dns_query(query_id=token) if case["kind"] == "dns-udp" else lab.UDP_ECHO_PROBE
    return frame / UDP(sport=source_port, dport=case["destination_port"]) / payload


def reply_port(packet, case):
    ip = packet.getlayer(IP)
    if ip is None or ip.dst != case["source_ip"]:
        return None
    transport = TCP if case["protocol"] == "tcp" else UDP
    layer = ip.payload
    if isinstance(layer, ICMP) and layer.type in (3, 11, 12):
        original = layer.payload
        header = original.payload
        if (
            isinstance(original, IP)
            and original.src == case["source_ip"]
            and original.dst == case["destination_ip"]
            and isinstance(header, transport)
            and header.dport == case["destination_port"]
        ):
            return header.sport
    if ip.src == case["destination_ip"] and isinstance(layer, transport) and layer.sport == case["destination_port"]:
        return layer.dport
    return None


def valid_reply(packet, case, token, lab):
    layer = packet[IP].payload
    if isinstance(layer, TCP):
        return int(layer.flags) & 0x17 == 0x12 and layer.ack == (token + 1) % (1 << 32)
    if not isinstance(layer, UDP):
        return False
    payload = bytes(layer.payload)[:max(0, layer.len - 8)]
    if case["kind"] == "udp-echo":
        return payload == lab.UDP_ECHO_REPLY
    if not lab.dns_response_ok(payload, query_id=token):
        return False
    try:
        response = DNS(payload)
        return any(
            getattr(answer, "type", None) == 1
            and answer.rrname == (lab.DNS_NAME + ".").encode()
            and answer.rdata == case["destination_ip"]
            for answer in response.an
        )
    except (IndexError, ValueError):
        return False


def verify_route(case):
    result = subprocess.run(
        ["ip", "-j", "route", "get", case["destination_ip"], "from", case["source_ip"]],
        capture_output=True, text=True, check=True, timeout=3,
    )
    route, *_ = json.loads(result.stdout)
    if route.get("dev") != case["interface"] or route.get("gateway") != case["gateway"]:
        raise ValueError("Route lab tidak cocok dengan interface dan gateway skenario.")


def exchange(case, count, wait_seconds, lab):
    verify_route(case)
    interface = case["interface"]
    mac = get_if_hwaddr(interface)
    neighbor = srp1(
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / ARP(hwsrc=mac, psrc=case["source_ip"], pdst=case["gateway"]),
        iface=interface, timeout=wait_seconds, retry=0, verbose=False,
    )
    if neighbor is None or not neighbor.haslayer(ARP) or neighbor[ARP].psrc != case["gateway"]:
        raise ValueError("Gateway lab tidak menjawab ARP.")
    frame = Ether(src=mac, dst=neighbor[ARP].hwsrc) / IP(src=case["source_ip"], dst=case["destination_ip"])
    first_port = 20000 + secrets.randbelow(10001 - count)
    token_bits = 32 if case["protocol"] == "tcp" else 16
    tokens = {port: secrets.randbits(token_bits) for port in range(first_port, first_port + count)}

    observed = {}
    ready = Event()
    done = Event()

    def observe(packet):
        port = reply_port(packet, case)
        if port in tokens:
            valid = valid_reply(packet, case, tokens[port], lab)
            observed[port] = valid or observed.get(port, False)
            if len(observed) == count:
                done.set()

    with conf.L2socket(iface=interface, promisc=False) as wire:
        monitor = AsyncSniffer(opened_socket=wire, store=False, prn=observe, started_callback=ready.set)
        monitor.start()
        try:
            if not ready.wait(3):
                raise RuntimeError("Capture Scapy belum siap.")
            for port, token in tokens.items():
                if wire.send(make_probe(frame, case, port, token, lab)) <= 0:
                    raise RuntimeError("Scapy gagal mengirim frame.")
                if count > 1:
                    sleep(0.001)
            done.wait(wait_seconds)
        finally:
            if ready.is_set() and monitor.running:
                monitor.stop(join=False)
            monitor.join(timeout=3)
            if monitor.running:
                raise RuntimeError("Capture Scapy gagal dihentikan.")

    confirmed = sum(observed.values())
    invalid = len(observed) - confirmed
    message = "Respons paket dicocokkan dengan tuple dan token probe."
    if count == 1 and confirmed and case["protocol"] == "tcp":
        try:
            message = lab.run_probe(
                case["kind"], case["destination_ip"], case["destination_port"],
                case["source_ip"], wait_seconds,
            )
        except lab.ProbeError as error:
            confirmed, invalid = 0, 1
            message = f"SYN-ACK diterima, pemeriksaan layanan gagal: {error}"
    return {"sent": count, "confirmed": confirmed, "invalid": invalid, "message": message}


def main():
    sys.path.insert(0, "/opt/lab")
    import lab_tools

    try:
        params = json.loads(sys.argv[1])
        started = monotonic()
        report = exchange(params["case"], params["count"], params["wait_seconds"], lab_tools)
        report["probe_duration_ms"] = round((monotonic() - started) * 1000, 3)
    except Exception as error:
        print(f"{type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
