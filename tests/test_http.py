"""Faculty demo using the running HTTP server, its HTML forms, and real managed files."""

import csv
import io
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
SERVICE = "/service?id=gateway"


class Forms(HTMLParser):
    """Read the hidden values a browser would submit, including tokens and revisions."""

    def __init__(self, html):
        super().__init__()
        self.forms = {}
        self.active = None
        self.textarea = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.active = {}
            self.forms.setdefault(attrs["action"], []).append(self.active)
        if self.active is not None and "name" in attrs:
            if tag == "input":
                self.active[attrs["name"]] = attrs.get("value", "")
            elif tag == "textarea":
                self.textarea = attrs["name"]
                self.active[self.textarea] = ""

    def handle_endtag(self, tag):
        if tag == "form":
            self.active = None
        elif tag == "textarea":
            self.textarea = None

    def handle_data(self, data):
        if self.textarea:
            self.active[self.textarea] += data


class DashboardWorkflow(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name)
        self.db = directory / "driftguard.db"
        self.managed = directory / "managed"
        self.gateway = self.managed / "gateway.json"
        self.client = build_opener(ProxyHandler({}))
        self.process = None
        self.addCleanup(self.stop)
        self.start()

    def start(self):
        self.process = subprocess.Popen(
            [sys.executable, "-u", str(ROOT / "app.py"), "--host", "0.0.0.0", "--port", "0",
             "--database", str(self.db), "--managed", str(self.managed)],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace")
        line = self.process.stdout.readline()
        match = re.search(r"http://127\.0\.0\.1:\d+", line)
        self.assertIsNotNone(match, f"Missing startup URL. Output: {line!r}")
        self.url = match.group()

    def stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
            self.process.stdout.close()
            self.process = None

    def request(self, path, fields=None):
        data = None if fields is None else urlencode(fields).encode()
        with self.client.open(Request(self.url + path, data=data), timeout=8) as response:
            return response.read().decode("utf-8-sig")

    def test_render_host_is_allowed_and_untrusted_host_is_rejected(self):
        response = self.client.open(Request(
            self.url + "/", headers={"Host": "driftguard.onrender.com"}), timeout=8)
        with response:
            self.assertEqual(response.status, 200)
            self.assertIn("Operations overview", response.read().decode("utf-8"))
        with self.assertRaises(HTTPError) as caught:
            self.client.open(Request(
                self.url + "/", headers={"Host": "untrusted.example"}), timeout=8)
        self.assertEqual(caught.exception.code, 403)
        caught.exception.close()

    def submit(self, page, action, **updates):
        fields = Forms(page).forms[action][0]
        fields.update(updates)
        return self.request(action, fields)

    def config(self):
        return json.loads(self.gateway.read_text(encoding="utf-8"))

    def rows(self, sql):
        with closing(sqlite3.connect(self.db, timeout=5)) as db:
            return db.execute(sql).fetchall()

    def test_faculty_demo(self):
        home = self.request("/")
        self.assertIn("Operations overview", home)
        self.assertIn("Start scheduler", home)
        self.assertIn("Enable auto-remediation", home)
        self.assertIn("In sync", self.request("/service?id=worker"))
        self.assertIn("In sync", self.request("/service?id=cache"))
        self.assertIn("In sync", self.request(SERVICE))
        self.assertTrue(self.request("/style.css").strip())
        config = self.config()
        config["logging"].update(level="DEBUG", enabled=False)
        config["service"]["timeout_seconds"] = 90
        self.gateway.write_text(json.dumps(config), encoding="utf-8")
        self.submit(home, "/automatic")
        self.submit(self.request("/"), "/scheduler")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.config()["logging"]["level"] == "INFO":
                break
            time.sleep(0.2)
        self.assertEqual(self.config()["logging"], {"level": "INFO", "enabled": False})
        self.assertEqual(self.config()["service"]["timeout_seconds"], 90)
        home = self.submit(self.request("/"), "/scheduler")
        self.assertIn("Scheduled", home)
        self.assertIn("Verified", home)
        self.assertEqual(self.rows("SELECT count FROM scans WHERE service='gateway' AND source='Scheduled' ORDER BY id LIMIT 1"), [(3,)])
        unresolved = "SELECT path FROM incidents WHERE resolved IS NULL ORDER BY path"
        self.assertEqual(self.rows(unresolved), [("/logging/enabled",), ("/service/timeout_seconds",)])
        service = self.submit(self.request(SERVICE), "/scan")
        preview = self.submit(service, "/preview")
        section = preview.split('id="preview">', 1)[1].split("</section>", 1)[0]
        self.assertIn("/service/timeout_seconds", section)
        self.assertNotIn("/logging/enabled", section)
        before_fix = self.gateway.read_bytes()
        fixed = self.submit(preview, "/remediate")
        self.assertEqual(self.config()["service"]["timeout_seconds"], 30)
        self.assertIs(self.config()["logging"]["enabled"], False)
        restored = self.submit(fixed, "/rollback")
        self.assertEqual(self.gateway.read_bytes(), before_fix)
        baseline = json.loads(Forms(restored).forms["/baseline"][0]["config"])
        baseline["service"]["timeout_seconds"] = 90
        self.submit(restored, "/baseline", config=json.dumps(baseline))
        self.submit(self.request(SERVICE), "/scan")
        incidents = self.rows("SELECT id,path,detected,resolved FROM incidents ORDER BY id")
        self.assertEqual(self.rows(unresolved), [("/logging/enabled",)])
        versions = self.rows("SELECT version,config FROM baselines WHERE service='gateway' ORDER BY version")
        self.assertEqual([row[0] for row in versions], [1, 2])
        audit = list(csv.DictReader(io.StringIO(self.request("/audit.csv"))))
        self.assertTrue(any("rollback" in row["action"].lower() for row in audit))
        self.stop()
        self.start()
        self.assertEqual(self.gateway.read_bytes(), before_fix)
        self.assertEqual(self.rows("SELECT id,path,detected,resolved FROM incidents ORDER BY id"), incidents)
        self.assertEqual(self.rows("SELECT version,config FROM baselines WHERE service='gateway' ORDER BY version"), versions)
        exported = list(csv.DictReader(io.StringIO(self.request("/audit.csv"))))
        self.assertTrue(all(row in exported for row in audit))
        self.assertIn("v2", self.request(SERVICE))
        self.assertIn("Start scheduler", self.request("/"))
        self.assertIn("Enable auto-remediation", self.request("/"))

    def test_stale_preview_cannot_overwrite_external_edit(self):
        changed = self.submit(self.request(SERVICE), "/simulate")
        preview = self.submit(self.submit(changed, "/scan"), "/preview")
        config = self.config()
        config["service"]["timeout_seconds"] = 105
        updated = json.dumps(config).encode()
        self.gateway.write_bytes(updated)
        with self.assertRaises(HTTPError) as caught:
            self.submit(preview, "/remediate")
        with caught.exception as response:
            self.assertEqual(response.code, 409)
            self.assertIn("scan", response.read().decode().lower())
        self.assertEqual(self.gateway.read_bytes(), updated)


if __name__ == "__main__":
    unittest.main()
