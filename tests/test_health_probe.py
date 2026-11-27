import hashlib
import http.client
import json
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import gateway_health


class ProbeTest(unittest.TestCase):
    def start_server(self, respond):
        paths = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path)
                respond(self, len(paths))

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        settings = patch.object(gateway_health, "GATEWAY_PORT", server.server_port)
        settings.start()
        self.addCleanup(settings.stop)
        return paths

    def test_retries_until_gateway_reports_expected_digest(self):
        target = "a" * 64

        def respond(request, attempt):
            payload = {"status": "healthy", "loaded_config_sha256": target if attempt > 1 else "b" * 64}
            raw = json.dumps(payload).encode()
            request.send_response(200)
            request.send_header("Content-Length", str(len(raw)))
            request.end_headers()
            request.wfile.write(raw)

        paths = self.start_server(respond)
        gateway_health.verify_gateway_health(target)
        self.assertEqual(paths, ["/health", "/health"])

    def test_redirect_is_rejected_without_following_location(self):
        def respond(request, _):
            request.send_response(302)
            request.send_header("Location", "/another-service")
            request.end_headers()

        paths = self.start_server(respond)
        with self.assertRaisesRegex(ValueError, "HTTP 302"):
            gateway_health.verify_gateway_health("a" * 64)
        self.assertEqual(paths, ["/health"])

    def test_slow_trickling_headers_cannot_extend_retry_window(self):
        stop = threading.Event()

        def respond(request, _):
            try:
                request.wfile.write(b"HTTP/1.0 200 OK\r\nX-Slow: ")
                while not stop.wait(0.035):
                    request.wfile.write(b".")
            except OSError:
                pass  # The check deadline closes each connection.

        self.start_server(respond)
        self.addCleanup(stop.set)
        started = time.monotonic()
        with self.assertRaises(ValueError):
            gateway_health.verify_gateway_health("a" * 64)
        self.assertLess(time.monotonic() - started, gateway_health.CHECK_WINDOW + 1.5)


class GatewayFaultTest(unittest.TestCase):
    def test_only_health_fails_for_armed_logging_level(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "gateway.json"
            marker = root / "health-fault.txt"

            def set_level(level):
                raw = json.dumps({"logging": {"level": level}}).encode()
                config.write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()

            info_hash = set_level("INFO")
            process = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve().parents[1] / "gateway_demo.py"),
                 "--config", str(config), "--port", "0", "--health-fault-file", str(marker)],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                line = process.stdout.readline()
                port_match = re.search(r"127\.0\.0\.1:(\d+)/demo", line)
                self.assertIsNotNone(port_match, line)
                port = int(port_match.group(1))

                def get(path):
                    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as conn:
                        conn.request("GET", path)
                        with conn.getresponse() as response:
                            return response.status, json.loads(response.read())

                self.assertEqual(get("/health")[0], 200)
                marker.write_text("INFO\n", encoding="utf-8")
                code, payload = get("/health")
                self.assertEqual((code, payload["status"], payload["loaded_config_sha256"]),
                                 (503, "degraded", info_hash))
                self.assertIn("Rehearsal", payload["warning"])
                self.assertEqual(get("/demo")[0], 200)
                debug_hash = set_level("DEBUG")
                with patch.object(gateway_health, "GATEWAY_PORT", port):
                    gateway_health.verify_gateway_health(debug_hash)
                set_level("INFO")
                marker.unlink()
                self.assertEqual(get("/health")[0], 200)
            finally:
                process.terminate()
                process.wait(timeout=5)
                process.stdout.close()
