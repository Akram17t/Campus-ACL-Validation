# Layanan uji dan probe klien lab: HTTPS, DNS lewat UDP dan TCP, MQTT, serta echo UDP.

import argparse
import os
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HTTPS_BODY = b"campus-acl-lab https ok\n"
UDP_ECHO_PROBE = b"lab-udp-probe"
UDP_ECHO_REPLY = b"lab-udp-echo"
MQTT_CONNACK = b"\x20\x02\x00\x00"
DNS_NAME = "lab.campus.test"
DNS_QUERY_ID = 0x1234


class ProbeError(Exception):
    pass


def build_dns_query(name=DNS_NAME, query_id=DNS_QUERY_ID):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)


def build_dns_response(query, address):
    # Kembalikan None jika paket bukan query dengan satu pertanyaan yang utuh.
    if len(query) < 12:
        return None
    query_id, flags, question_count = struct.unpack("!HHH", query[:6])
    if flags & 0x8000 or question_count != 1:
        return None
    end = 12
    while end < len(query) and query[end] != 0:
        end += query[end] + 1
    if end + 5 > len(query):
        return None
    question = query[12:end + 5]
    answered = struct.unpack("!H", question[-4:-2])[0] == 1
    header = struct.pack("!HHHHHH", query_id, 0x8180, 1, 1 if answered else 0, 0, 0)
    if not answered:
        return header + question
    return header + question + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(address)


def dns_response_ok(data, query_id=DNS_QUERY_ID):
    if len(data) < 12:
        return False
    response_id, flags, _, answer_count = struct.unpack("!HHHH", data[:8])
    return response_id == query_id and bool(flags & 0x8000) and flags & 0xF == 0 and answer_count >= 1


def build_mqtt_connect(client_id="lab-probe"):
    body = b"\x00\x04MQTT\x04\x02\x00\x0a" + struct.pack("!H", len(client_id)) + client_id.encode()
    return b"\x10" + bytes([len(body)]) + body


def _read_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("koneksi ditutup sebelum data lengkap")
        data += chunk
    return data


def _read_remaining_length(sock):
    value, shift = 0, 0
    for _ in range(4):
        byte = _read_exact(sock, 1)[0]
        value += (byte & 0x7F) << shift
        if not byte & 0x80:
            return value
        shift += 7
    raise ValueError("panjang paket MQTT tidak valid")


class MqttHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            while True:
                first = _read_exact(self.request, 1)[0]
                _read_exact(self.request, _read_remaining_length(self.request))
                packet_type = first >> 4
                if packet_type == 1:
                    self.request.sendall(MQTT_CONNACK)
                elif packet_type == 12:
                    self.request.sendall(b"\xd0\x00")
                else:
                    return
        except (OSError, ValueError):
            return


class DnsUdpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        response = build_dns_response(data, self.server.dns_answer)
        if response:
            sock.sendto(response, self.client_address)


class DnsTcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            size = struct.unpack("!H", _read_exact(self.request, 2))[0]
            response = build_dns_response(_read_exact(self.request, size), self.server.dns_answer)
            if response:
                self.request.sendall(struct.pack("!H", len(response)) + response)
        except OSError:
            return


class UdpEchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if data == UDP_ECHO_PROBE:
            sock.sendto(UDP_ECHO_REPLY, self.client_address)


class HttpsHandler(BaseHTTPRequestHandler):
    def setup(self):
        # Handshake dijalankan di thread koneksi agar klien yang diam tidak memblokir server.
        self.request.do_handshake()
        super().setup()

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(HTTPS_BODY)))
        self.end_headers()
        self.wfile.write(HTTPS_BODY)

    def log_message(self, *args):
        pass


class TlsHttpServer(ThreadingHTTPServer):
    ssl_context = None

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(10)
        return self.ssl_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, request, client_address):
        pass


class TcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class UdpServer(socketserver.ThreadingUDPServer):
    daemon_threads = True


def _start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def make_certificate(directory):
    cert, key = Path(directory) / "lab.crt", Path(directory) / "lab.key"
    # Sertifikat lab memakai -subj; jangan bergantung pada openssl.cnf mesin host.
    command = ["openssl", "req", "-config", os.devnull, "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "7", "-subj", "/CN=campus-lab"]
    subprocess.run(command, check=True, capture_output=True)
    return cert, key


def start_https(host, port, cert, key):
    server = TlsHttpServer((host, port), HttpsHandler)
    server.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.ssl_context.load_cert_chain(cert, key)
    return _start(server)


def start_dns(host, port, answer):
    servers = [UdpServer((host, port), DnsUdpHandler), TcpServer((host, port), DnsTcpHandler)]
    for server in servers:
        server.dns_answer = answer
    return [_start(server) for server in servers]


def start_mqtt(host, port):
    return _start(TcpServer((host, port), MqttHandler))


def start_udp_echo(host, port):
    return _start(UdpServer((host, port), UdpEchoHandler))


def _connect(target, port, source, timeout):
    return socket.create_connection((target, port), timeout=timeout, source_address=(source, 0) if source else None)


def _udp_exchange(target, port, payload, source, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        if source:
            sock.bind((source, 0))
        sock.sendto(payload, (target, port))
        return sock.recvfrom(4096)[0]


def probe_https(target, port, source=None, timeout=3.0):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    data = b""
    with _connect(target, port, source, timeout) as raw:
        with context.wrap_socket(raw, server_hostname="campus-lab") as tls:
            tls.sendall(b"GET / HTTP/1.0\r\nHost: campus-lab\r\n\r\n")
            try:
                while len(data) < 8192:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except ssl.SSLEOFError:
                # Server menutup tanpa close_notify; respons yang sudah diterima tetap dinilai.
                pass
    status = data.split(b"\r\n", 1)[0]
    if not status.startswith(b"HTTP/1.") or b" 200" not in status:
        raise ProbeError(f"status HTTP tidak sesuai: {status!r}")
    if HTTPS_BODY not in data:
        raise ProbeError("isi respons bukan layanan lab")
    return "HTTPS 200"


def probe_dns_udp(target, port, source=None, timeout=3.0):
    if not dns_response_ok(_udp_exchange(target, port, build_dns_query(), source, timeout)):
        raise ProbeError("respons DNS UDP tidak valid")
    return "DNS UDP jawaban A"


def probe_dns_tcp(target, port, source=None, timeout=3.0):
    query = build_dns_query()
    with _connect(target, port, source, timeout) as sock:
        sock.sendall(struct.pack("!H", len(query)) + query)
        size = struct.unpack("!H", _read_exact(sock, 2))[0]
        data = _read_exact(sock, size)
    if not dns_response_ok(data):
        raise ProbeError("respons DNS TCP tidak valid")
    return "DNS TCP jawaban A"


def probe_mqtt(target, port, source=None, timeout=3.0):
    with _connect(target, port, source, timeout) as sock:
        sock.sendall(build_mqtt_connect())
        reply = _read_exact(sock, 4)
        sock.sendall(b"\xe0\x00")
    if reply != MQTT_CONNACK:
        raise ProbeError(f"CONNACK MQTT tidak sesuai: {reply!r}")
    return "MQTT CONNACK diterima"


def probe_udp_echo(target, port, source=None, timeout=3.0):
    if _udp_exchange(target, port, UDP_ECHO_PROBE, source, timeout) != UDP_ECHO_REPLY:
        raise ProbeError("respons echo UDP tidak sesuai")
    return "UDP echo diterima"


PROBES = {
    "https": probe_https,
    "dns-udp": probe_dns_udp,
    "dns-tcp": probe_dns_tcp,
    "mqtt": probe_mqtt,
    "udp-echo": probe_udp_echo,
}


def run_probe(kind, target, port, source=None, timeout=3.0):
    try:
        return PROBES[kind](target, port, source, timeout)
    except ProbeError:
        raise
    except (OSError, ValueError, struct.error) as error:
        raise ProbeError(f"{type(error).__name__}: {error}") from error


def serve(args):
    servers = []
    if args.https_port is not None:
        cert, key = make_certificate(tempfile.mkdtemp(prefix="lab-cert-"))
        servers.append(start_https(args.bind, args.https_port, cert, key))
    if args.dns_port is not None:
        servers.extend(start_dns(args.bind, args.dns_port, args.dns_answer))
    if args.mqtt_port is not None:
        servers.append(start_mqtt(args.bind, args.mqtt_port))
    if args.udp_echo_port is not None:
        servers.append(start_udp_echo(args.bind, args.udp_echo_port))
    for server in servers:
        kind = "udp" if isinstance(server, UdpServer) else "tcp"
        print(f"listening {kind} {server.server_address[0]}:{server.server_address[1]}", flush=True)
    threading.Event().wait()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Layanan uji dan probe klien lab Campus ACL.")
    commands = parser.add_subparsers(dest="command", required=True)
    serve_parser = commands.add_parser("serve", help="jalankan layanan uji")
    serve_parser.add_argument("--bind", default="0.0.0.0")
    serve_parser.add_argument("--https-port", type=int)
    serve_parser.add_argument("--dns-port", type=int)
    serve_parser.add_argument("--mqtt-port", type=int)
    serve_parser.add_argument("--udp-echo-port", type=int)
    serve_parser.add_argument("--dns-answer", default="10.10.40.10")
    probe_parser = commands.add_parser("probe", help="uji satu layanan dari sisi klien")
    probe_parser.add_argument("kind", choices=sorted(PROBES))
    probe_parser.add_argument("--target", required=True)
    probe_parser.add_argument("--port", type=int, required=True)
    probe_parser.add_argument("--source")
    probe_parser.add_argument("--timeout", type=float, default=3.0)
    args = parser.parse_args(argv)
    if args.command == "serve":
        serve(args)
        return 0
    try:
        print("ok " + run_probe(args.kind, args.target, args.port, args.source, args.timeout))
    except ProbeError as error:
        print(f"gagal {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
