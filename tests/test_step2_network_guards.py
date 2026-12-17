"""
Step 2 (scanner network guards) regression tests:
- DNS rebinding: the address is validated when the socket opens, not only before
- response bodies are streamed and capped (plain, chunked, gzip bomb)
- oversized responses are still reported (truncated), HEAD is never body-limited
- TLS scanner sockets go through the same guard
- the DNS-over-HTTPS lookup verifies TLS
- scanner sessions are closed after each scanner
"""
import gzip
import os
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanners import base as base_mod
from scanners import safe_http
from scanners.base import BaseScanner

LIMIT = 256 * 1024
BIG = 4 * 1024 * 1024


class _Probe(BaseScanner):
    def scan(self):
        return []


def _addrinfo(*ips, port=443):
    out = []
    for ip in ips:
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sa = (ip, port, 0, 0) if fam == socket.AF_INET6 else (ip, port)
        out.append((fam, socket.SOCK_STREAM, 6, "", sa))
    return out


class TestConnectTimeAddressValidation(unittest.TestCase):
    """The pre-flight check passes (first DNS answer was public); the connect-time one must still block."""

    def setUp(self):
        self.precheck = patch.object(base_mod, "is_safe_target_url", return_value=(True, ""))
        self.precheck.start()
        self.connect = patch.object(safe_http.urllib3_connection, "create_connection",
                                    side_effect=ConnectionRefusedError("test: no network"))
        self.mock_connect = self.connect.start()

    def tearDown(self):
        self.precheck.stop()
        self.connect.stop()

    def _get(self, url="https://rebind.example.com/"):
        scanner = _Probe("https://rebind.example.com")
        try:
            return scanner._get(url)
        finally:
            scanner.close()

    def test_rebinding_to_metadata_is_blocked(self):
        with patch.object(safe_http.socket, "getaddrinfo", return_value=_addrinfo("169.254.169.254")):
            self.assertIsNone(self._get())
        self.mock_connect.assert_not_called()

    def test_rebinding_to_private_or_loopback_is_blocked(self):
        for ip in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "::1", "::ffff:127.0.0.1"):
            with self.subTest(ip=ip):
                with patch.object(safe_http.socket, "getaddrinfo", return_value=_addrinfo(ip)):
                    self.assertIsNone(self._get())
        self.mock_connect.assert_not_called()

    def test_mixed_public_and_private_records_are_blocked(self):
        with patch.object(safe_http.socket, "getaddrinfo",
                          return_value=_addrinfo("93.184.216.34", "10.0.0.5")):
            self.assertIsNone(self._get())
        self.mock_connect.assert_not_called()

    def test_public_address_is_connected_by_ip(self):
        with patch.object(safe_http.socket, "getaddrinfo", return_value=_addrinfo("93.184.216.34")):
            self.assertIsNone(self._get())  # refused by the mock, so no response
        self.mock_connect.assert_called()
        self.assertEqual(self.mock_connect.call_args[0][0], ("93.184.216.34", 443))

    def test_metadata_blocked_even_with_test_allowlist(self):
        with patch.dict(os.environ, {"WSA_TEST_TARGET_ALLOWLIST": "rebind.example.com", "ENVIRONMENT": "development"}):
            with patch.object(safe_http.socket, "getaddrinfo", return_value=_addrinfo("169.254.169.254")):
                self.assertIsNone(self._get())
        self.mock_connect.assert_not_called()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body: bytes, headers=None, chunked=False):
        self.send_response(200)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "HEAD":
            return
        if chunked:
            for i in range(0, len(body), 65536):
                part = body[i:i + 65536]
                try:
                    self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                except (BrokenPipeError, ConnectionResetError):
                    return
            self.wfile.write(b"0\r\n\r\n")
        else:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def do_GET(self):
        if self.path == "/big":
            self._send(b"A" * BIG, {"Content-Type": "application/octet-stream"})
        elif self.path == "/chunked":
            self._send(b"B" * BIG, {"Content-Type": "text/plain"}, chunked=True)
        elif self.path == "/bomb":
            self._send(gzip.compress(b"\0" * (64 * 1024 * 1024)), {"Content-Encoding": "gzip"})
        else:
            self._send(b"hello world", {"Content-Type": "text/plain"})

    do_HEAD = do_GET


class TestCappedBodies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.env = patch.dict(os.environ, {
            "WSA_TEST_TARGET_ALLOWLIST": f"127.0.0.1:{self.port},127.0.0.1",
            "ENVIRONMENT": "development",
        })
        self.env.start()
        self.limit = patch.object(base_mod, "MAX_HTTP_RESPONSE_BYTES", LIMIT)
        self.limit.start()
        self.scanner = _Probe(f"http://127.0.0.1:{self.port}")

    def tearDown(self):
        self.scanner.close()
        self.limit.stop()
        self.env.stop()

    def _url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def test_small_body_is_complete(self):
        resp = self.scanner._get(self._url("/small"))
        self.assertEqual(resp.text, "hello world")
        self.assertFalse(resp.body_truncated)

    def test_large_body_is_truncated_but_reported(self):
        resp = self.scanner._get(self._url("/big"))
        self.assertIsNotNone(resp)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.body_truncated)
        self.assertEqual(len(resp.content), LIMIT)

    def test_chunked_body_without_length_is_capped(self):
        resp = self.scanner._get(self._url("/chunked"))
        self.assertTrue(resp.body_truncated)
        self.assertEqual(len(resp.content), LIMIT)

    def test_decompression_bomb_is_capped(self):
        resp = self.scanner._get(self._url("/bomb"))
        self.assertTrue(resp.body_truncated)
        self.assertEqual(len(resp.content), LIMIT)

    def test_head_is_not_rejected_for_large_content_length(self):
        resp = self.scanner._head(self._url("/big"))
        self.assertIsNotNone(resp)
        self.assertEqual(int(resp.headers["Content-Length"]), BIG)

    def test_loopback_without_allowlist_is_refused(self):
        os.environ.pop("WSA_TEST_TARGET_ALLOWLIST")
        self.assertIsNone(self.scanner._get(self._url("/small")))


class TestOtherNetworkPaths(unittest.TestCase):
    def test_tls_scanner_sockets_are_guarded(self):
        from scanners.tls_scanner import TLSScanner

        scanner = TLSScanner("https://rebind.example.com")
        with patch.object(safe_http.socket, "getaddrinfo", return_value=_addrinfo("10.0.0.1")), \
             patch.object(safe_http.urllib3_connection, "create_connection") as mock_connect:
            scanner._check_certificate("rebind.example.com", 443)
            scanner._check_protocols("rebind.example.com", 443)
        mock_connect.assert_not_called()
        scanner.close()

    def test_doh_lookup_verifies_tls(self):
        from scanners.dns_scanner import DNSScanner

        scanner = DNSScanner("https://example.com")
        with patch.object(scanner, "_get", return_value=None) as mock_get:
            scanner._query_doh_txt("example.com")
        self.assertTrue(mock_get.call_args.kwargs.get("verify"))
        scanner.close()

    def test_scanner_session_ignores_env_proxies_by_default(self):
        scanner = _Probe("https://example.com")
        self.assertFalse(scanner.session.trust_env)
        self.assertIsInstance(scanner.session.get_adapter("https://example.com"), safe_http.GuardedHTTPAdapter)
        scanner.close()

    def test_orchestrator_closes_every_scanner(self):
        from scanners.orchestrator import run_scan

        closed = []

        class Tracking(BaseScanner):
            def scan(self):
                return []

            def close(self):
                closed.append(self.__class__.__name__)
                super().close()

        class Failing(Tracking):
            def scan(self):
                raise RuntimeError("boom")

        with patch.object(base_mod, "is_safe_target_url", return_value=(True, "")):
            run_scan("https://example.com", scanner_classes=[Tracking, Failing], persist=False)
        self.assertEqual(closed, ["Tracking", "Failing"])


if __name__ == "__main__":
    unittest.main()
