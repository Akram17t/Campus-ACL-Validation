# Uji layanan uji lab dan probe klien lewat loopback, tanpa Containerlab.

import importlib.util
import os
import shutil
import socket
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("lab_tools", ROOT / "topology/lab/lab_tools.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

LOCAL = "127.0.0.1"


class ProtocolTests(unittest.TestCase):
    def test_dns_response_answers_a_query_with_configured_address(self):
        response = lab.build_dns_response(lab.build_dns_query(), "10.10.40.10")
        self.assertTrue(lab.dns_response_ok(response))
        self.assertTrue(response.endswith(socket.inet_aton("10.10.40.10")))

    def test_dns_response_rejects_malformed_or_non_query_packets(self):
        query = lab.build_dns_query()
        self.assertIsNone(lab.build_dns_response(b"short", "10.10.40.10"))
        self.assertIsNone(lab.build_dns_response(lab.build_dns_response(query, "10.10.40.10"), "10.10.40.10"))
        self.assertIsNone(lab.build_dns_response(query[:-3], "10.10.40.10"))

    def test_dns_non_a_question_gets_empty_answer_that_is_not_ok(self):
        query = bytearray(lab.build_dns_query())
        query[-4:-2] = struct.pack("!H", 28)
        response = lab.build_dns_response(bytes(query), "10.10.40.10")
        self.assertFalse(lab.dns_response_ok(response))

    def test_dns_response_ok_checks_id_and_flags(self):
        response = lab.build_dns_response(lab.build_dns_query(), "10.10.40.10")
        self.assertFalse(lab.dns_response_ok(response, query_id=1))
        self.assertFalse(lab.dns_response_ok(lab.build_dns_query()))
        self.assertFalse(lab.dns_response_ok(b""))

    def test_mqtt_connect_packet_has_valid_remaining_length(self):
        packet = lab.build_mqtt_connect("abc")
        self.assertEqual(packet[0], 0x10)
        self.assertEqual(packet[1], len(packet) - 2)


class LoopbackServiceTests(unittest.TestCase):
    def serve(self, servers):
        servers = servers if isinstance(servers, list) else [servers]
        for server in servers:
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        return [server.server_address[1] for server in servers]

    def test_dns_udp_and_tcp_probes_succeed(self):
        udp_port, tcp_port = self.serve(lab.start_dns(LOCAL, 0, "10.10.40.10"))
        self.assertIn("UDP", lab.run_probe("dns-udp", LOCAL, udp_port, LOCAL))
        self.assertIn("TCP", lab.run_probe("dns-tcp", LOCAL, tcp_port, LOCAL))

    def test_mqtt_probe_succeeds(self):
        (port,) = self.serve(lab.start_mqtt(LOCAL, 0))
        self.assertIn("CONNACK", lab.run_probe("mqtt", LOCAL, port))

    def test_udp_echo_probe_succeeds(self):
        (port,) = self.serve(lab.start_udp_echo(LOCAL, 0))
        self.assertIn("echo", lab.run_probe("udp-echo", LOCAL, port))

    @unittest.skipUnless(shutil.which("openssl"), "openssl tidak tersedia")
    def test_https_probe_succeeds_and_survives_idle_client(self):
        with TemporaryDirectory() as directory, patch.dict(os.environ, {"OPENSSL_CONF": str(ROOT / "missing-openssl.cnf")}):
            cert, key = lab.make_certificate(directory)
            (port,) = self.serve(lab.start_https(LOCAL, 0, str(cert), str(key)))
            with socket.create_connection((LOCAL, port)):
                self.assertEqual(lab.run_probe("https", LOCAL, port, timeout=5), "HTTPS 200")

    def test_probe_to_closed_port_reports_failure(self):
        with socket.socket() as sock:
            sock.bind((LOCAL, 0))
            port = sock.getsockname()[1]
        for kind in ("https", "dns-tcp", "mqtt"):
            with self.subTest(kind=kind), self.assertRaises(lab.ProbeError):
                lab.run_probe(kind, LOCAL, port, timeout=1)

    def test_udp_probe_without_reply_times_out_as_failure(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
            silent.bind((LOCAL, 0))
            with self.assertRaises(lab.ProbeError):
                lab.run_probe("udp-echo", LOCAL, silent.getsockname()[1], timeout=0.3)

    def test_wrong_service_reply_is_not_accepted(self):
        (port,) = self.serve(lab.start_udp_echo(LOCAL, 0))
        with self.assertRaises(lab.ProbeError):
            lab.run_probe("dns-udp", LOCAL, port, timeout=0.5)

    def test_cli_prints_result_and_exit_code(self):
        (port,) = self.serve(lab.start_mqtt(LOCAL, 0))
        self.assertEqual(lab.main(["probe", "mqtt", "--target", LOCAL, "--port", str(port)]), 0)
        self.assertEqual(lab.main(["probe", "mqtt", "--target", LOCAL, "--port", "1", "--timeout", "0.5"]), 1)


if __name__ == "__main__":
    unittest.main()
