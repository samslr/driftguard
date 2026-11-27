"""Measure two running local DriftGuard judging services using fresh rehearsal data.

Start app.py on 8001 with --database DATA/driftguard.db and --managed DATA/managed.
Start gateway_demo.py on 8002 with --config DATA/managed/gateway.json and
--health-fault-file DATA/health-fault.txt. Leave all dashboard switches off.
Run py tests/judging_rehearsal.py --data DATA --output NEW_RESULTS.md.
"""

import argparse
import hashlib
import html
import json
import os
import re
import sqlite3
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = "http://127.0.0.1:8001"
GATEWAY = "http://127.0.0.1:8002"
HTTP = build_opener(ProxyHandler({}))
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def timestamp_ns(stamp):
    value = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    require(value.tzinfo is not None, f"Timestamp needs an explicit UTC offset: {stamp}")
    delta = value - EPOCH
    return ((delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds) * 1000


class Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.fields = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.fields = {}
            self.forms.append((attrs.get("action"), self.fields))
        elif tag == "input" and self.fields is not None and attrs.get("name"):
            self.fields[attrs["name"]] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.fields = None


def request(url, fields=None):
    body = urlencode(fields).encode() if fields is not None else None
    with HTTP.open(url, body, timeout=12) as response:
        return response.read().decode("utf-8")


def form(page, action):
    parsed = Forms()
    parsed.feed(page)
    for path, fields in parsed.forms:
        if path == "/" + action and fields.get("service") in ("gateway", "", None):
            return fields
    raise RuntimeError(f"Dashboard form /{action} unavailable")


def switch(name, enabled):
    page = request(DASHBOARD + "/")
    fields = form(page, name)
    target = str(int(enabled))
    if fields["enabled"] == target:
        page = request(DASHBOARD + "/" + name, fields)
    require(form(page, name)["enabled"] != target, f"Dashboard did not switch {name} to {enabled}")


def manual_scan():
    page = request(DASHBOARD + "/service?id=gateway")
    fields = {**form(page, "scan"), "service": "gateway"}
    request(DASHBOARD + "/scan", fields)


def check_running(raw, level):
    for route in ("/health", "/demo"):
        state = json.loads(request(GATEWAY + route))
        require(state["status"] == "healthy" and not state["warning"], f"{route} unhealthy: {state}")
        require(state["loaded_config_sha256"] == digest(raw), f"{route} loaded a different file")
        require(state["logging_level"] == level, f"{route} reported {state['logging_level']}")
        if route == "/demo":
            emitted = [message["level"] for message in state["emitted_messages"]]
            expected = ["INFO", "DEBUG"] if level == "DEBUG" else ["INFO"]
            require(emitted == expected, f"Unexpected /demo messages: {emitted}")


def set_field(path, key, old, new):
    """Replace the single literal's bytes; preserve every other setting and all formatting."""
    before = path.read_bytes()
    desired = json.loads(before)
    section, field = key
    require(desired[section][field] == old, f"Expected {section}.{field} to be {old!r}")
    desired[section][field] = new
    prefix = rb'("' + field.encode() + rb'"\s*:\s*)'
    pattern = prefix + re.escape(json.dumps(old).encode()) + rb"(?=\s*[,}])"
    edited, count = re.subn(pattern, lambda m: m[1] + json.dumps(new).encode(), before)
    require(count == 1 and json.loads(edited) == desired, f"Cannot edit just {section}.{field}")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as work:
        temporary = Path(work.name)
        try:
            work.write(edited)
            work.flush()
            os.fsync(work.fileno())
        except BaseException:
            work.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        require(path.read_bytes() == before, "Configuration changed while staging the external save")
        start = time.time_ns()
        os.replace(temporary, path)
        end = time.time_ns()
    finally:
        temporary.unlink(missing_ok=True)
    return edited, start, end


def one(db, sql, *args):
    row = db.execute(sql, args).fetchone()
    require(row is not None, "Missing judging evidence: " + sql)
    return row


def watermarks(db):
    return tuple(one(db, f"SELECT COALESCE(MAX(id),0) FROM {table}")[0]
                 for table in ("scans", "operations", "audit"))


def await_row(db, sql, args, description, seconds=40):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        row = db.execute(sql, args).fetchone()
        if row is not None:
            return row
        time.sleep(0.08)
    raise RuntimeError(f"Timed out waiting for {description}")


def pending_timeout(db, incident_id=None):
    row = one(db, """SELECT * FROM incidents WHERE service='gateway'
                     AND path='/service/timeout_seconds' AND resolved IS NULL""")
    require(row["policy"] == "Approval required" and json.loads(row["actual"]) == 90
            and json.loads(row["expected"]) == 30, "Incorrect timeout approval evidence")
    require(incident_id is None or row["id"] == incident_id, "Pending timeout incident changed")
    return row["id"]


def initial_checks(db, path, marker):
    require(not marker.exists(), "Fresh data must have no health fault marker")
    require(one(db, "SELECT COUNT(*) FROM scans")[0] == 3, "Fresh data must have exactly three scans")
    require(one(db, "SELECT COUNT(DISTINCT service) FROM scans WHERE source='Startup' AND count=0")[0] == 3,
            "Three initial in-sync services required")
    for table in ("incidents", "operations", "plans", "scheduled_holds"):
        require(one(db, f"SELECT COUNT(*) FROM {table}")[0] == 0, f"Fresh {table} required")
    require(one(db, "SELECT COUNT(*) FROM baselines")[0] == 3 and
            one(db, "SELECT COUNT(*) FROM services WHERE version=1")[0] == 3,
            "Three original baseline versions required")
    live = path.read_bytes()
    baseline = json.loads(one(db, "SELECT config FROM baselines WHERE service='gateway' AND version=1")[0])
    sample = json.loads((ROOT / "samples" / "gateway.json").read_bytes())
    require(json.loads(live) == sample == baseline, "Expected the bundled gateway baseline")
    page = request(DASHBOARD + "/service?id=gateway")
    require(str(path).casefold() in html.unescape(page).casefold(),
            f"The running dashboard does not show {path}; refusing to change it")
    page = request(DASHBOARD + "/")
    for name in ("automatic", "gateway_health", "scheduler"):
        require(form(page, name)["enabled"] == "1", f"Turn off {name} before starting")
    check_running(live, "INFO")
    return baseline


def evidence(db, marks, before, status, source="Scheduled"):
    scan_id, op_id, audit_id = marks
    scan = await_row(db, """SELECT * FROM scans WHERE service='gateway' AND id>?
                            AND source=? AND count=2 AND live_hash=? ORDER BY id""",
                     (scan_id, source, digest(before)), source + " drift detection")
    operation = await_row(db, """SELECT * FROM operations WHERE service='gateway' AND id>?
                                 AND status!='Pending' ORDER BY id""", (op_id,), "terminal operation")
    require(operation["action"] == "Automatic remediation" and operation["status"] == status,
            f"Operation #{operation['id']} {operation['status']}: {operation['details']}")
    require(operation["health_required"] == 1 and operation["before_bytes"] == before,
            "Operation did not capture the health-checked original bytes")
    plan = one(db, "SELECT * FROM plans WHERE id=?", operation["plan"])
    changes = json.loads(plan["changes"])
    require(plan["live_hash"] == digest(before) and len(changes) == 1 and
            changes[0]["path"] == "/logging/level", "Plan should select only logging.level")
    audit = one(db, """SELECT * FROM audit WHERE service='gateway' AND id>? AND action=?
                       AND details=? ORDER BY id LIMIT 1""", audit_id,
                "Automatic remediation \u00b7 " + status, operation["details"])
    return scan, operation, audit


def verify_success(db, path, before, op, expected, timeout_id):
    actual = path.read_bytes()
    require(actual == op["proposed"] and json.loads(actual) == expected, "Incorrect verified config")
    require(json.loads(before)["logging"]["level"] == "DEBUG", "Expected pre-fix DEBUG")
    check_running(actual, "INFO")
    pending_timeout(db, timeout_id)
    require(one(db, "SELECT COUNT(*) FROM incidents WHERE resolved IS NULL")[0] == 1,
            "Expected only the timeout incident to remain open")
    return actual


def scheduled_successes(db, path, expected, timeout_id):
    trials = []
    for number, delay in enumerate((0, 3, 6, 9, 12), 1):
        time.sleep(delay)
        marks = watermarks(db)
        before, start, end = set_field(path, ("logging", "level"), "INFO", "DEBUG")
        check_running(before, "DEBUG")
        scan, op, audit = evidence(db, marks, before, "Verified")
        current = verify_success(db, path, before, op, expected, timeout_id)
        saved = (start + end) // 2
        detected = timestamp_ns(scan["time"])
        verified = timestamp_ns(audit["time"])
        require(start <= end <= detected <= verified, "Save and database event times out of order")
        item = dict(number=number, save=saved, detect=scan["time"], verify=audit["time"],
                    detect_ms=(detected - saved) / 1e6, fix_ms=(verified - detected) / 1e6,
                    bracket_ms=(end - start) / 1e6, scan=scan["id"], op=op["id"], audit=audit["id"],
                    sha=digest(current))
        trials.append(item)
        print(f"Trial {number}: {item['detect_ms']:.3f} ms to detect, "
              f"{item['fix_ms']:.3f} ms to verified remediation; operation #{op['id']}", flush=True)
    return trials


def recovery_trial(db, path, marker, expected, timeout_id):
    switch("scheduler", False)
    before, _, _ = set_field(path, ("logging", "level"), "INFO", "DEBUG")
    check_running(before, "DEBUG")
    marks = watermarks(db)
    with marker.open("x", encoding="ascii") as handle:
        handle.write("INFO")
    try:
        switch("scheduler", True)
        scan, op, audit = evidence(db, marks, before, "Rollback recovered")
        require(path.read_bytes() == before, "Rollback did not restore original bytes")
        require(json.loads(op["proposed"]) == expected, "Unexpected proposed config in failed trial")
        check_running(before, "DEBUG")
        pending_timeout(db, timeout_id)
        held = await_row(db, """SELECT * FROM scans WHERE service='gateway' AND source='Scheduled'
                                AND id>? AND live_hash=? AND details LIKE '%on hold%' ORDER BY id""",
                         (scan["id"], digest(before)), "suppressed repeated fix")
        switch("scheduler", False)
        require(one(db, "SELECT COUNT(*) FROM operations WHERE id>?", op["id"])[0] == 0,
                "Same failed fix was attempted again")
        hold = one(db, "SELECT * FROM scheduled_holds WHERE service='gateway'")
        require(hold["operation"] == op["id"] and hold["live_hash"] == digest(before)
                and hold["health_required"] == 1 and hold["rules_hash"] == scan["rules_hash"]
                and hold["version"] == scan["version"], "Suppression inputs do not match failed fix")
        print(f"Controlled failure: rollback recovered, operation #{op['id']}; "
              f"scheduled scan #{held['id']} held", flush=True)
    finally:
        if marker.read_bytes() == b"INFO":
            marker.unlink()
    marks = watermarks(db)
    manual_scan()
    _, retry, retry_audit = evidence(db, marks, before, "Verified", source="Manual")
    verify_success(db, path, before, retry, expected, timeout_id)
    return dict(scan=scan["id"], op=op["id"], audit=audit["id"], held=held["id"],
                hash=digest(before), detail=audit["details"], retry=retry["id"],
                retry_audit=retry_audit["id"])


def utc_ns(ns):
    seconds, remainder = divmod(ns, 1_000_000_000)
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{remainder:09d}Z"


def report(trials, recovery, timeout_id, data):
    lines = [
        "# DriftGuard judging rehearsal", "",
        f"Fresh rehearsal directory: \x60{data.name}\x60. Dashboard 8001 and gateway 8002 ran continuously.",
        "", "## Scheduled automatic remediation", "",
        "| Run | External save (UTC) | Save to detection (ms) | Detection to verified fix (ms) | Scan / operation / audit IDs |",
        "|---:|---|---:|---:|---|",
    ]
    for trial in trials:
        lines.append(f"| {trial['number']} | {utc_ns(trial['save'])} | {trial['detect_ms']:.3f} | "
                     f"{trial['fix_ms']:.3f} | {trial['scan']} / {trial['op']} / {trial['audit']} |")
    widest = max(trial["bracket_ms"] for trial in trials)
    lines.extend([
        "", "All five scheduled fixes passed. The gateway emitted INFO and DEBUG before each fix and only INFO "
        "afterward. For every fix, the complete expected JSON and the exact proposed bytes matched the live "
        "file. Independent requests to /health and /demo confirmed that the process loaded those bytes.",
        "", f"Verified INFO file SHA-256: \x60{trials[-1]['sha']}\x60.",
        "", "Save time is the midpoint of two local UTC clock reads bracketing the atomic external file "
        f"replacement (widest bracket {widest:.3f} ms). Detection is the scheduled gateway scan's "
        "recorded evaluation time. Verification is the completion audit timestamp after disk and "
        "running-gateway checks. Both come from the rehearsal SQLite database on the same machine. "
        "The scheduler interval was 15 seconds. Edits were staggered by 0, 3, 6, 9 and 12 seconds "
        "after enabling the scheduler or observing the previous verified result.", "",
        "## Controlled health failure", "",
        f"**Passed.** Scheduled scan #{recovery['scan']} detected DEBUG. Operation #{recovery['op']} "
        f"recorded **Rollback recovered** (audit #{recovery['audit']}).", "",
        f"> {recovery['detail']}", "",
        "The gateway loaded the restored pre-fix bytes, was healthy and emitted both INFO and DEBUG. "
        f"Restored SHA-256: \x60{recovery['hash']}\x60.", "",
        f"Scheduled scan #{recovery['held']} held the identical fix without creating another operation. "
        f"After the fault was disarmed, an explicit service scan retried the eligible fix. Operation "
        f"#{recovery['retry']} verified INFO (audit #{recovery['retry_audit']}).", "",
        f"Timeout incident #{timeout_id} stayed open under **Approval required**, with expected 30 and "
        "actual 90. The scheduler, automatic remediation and gateway health verification finished off.", "",
    ])
    return "\n".join(lines)


def run(data, output):
    data = data.resolve(strict=True)
    path = data / "managed" / "gateway.json"
    database = data / "driftguard.db"
    marker = data / "health-fault.txt"
    require(database.is_file() and path.is_file(), "Start the services with fresh judging data first")
    require(data != ROOT and data != ROOT / "faculty-demo", "Use a new judging data directory")
    require(not output.exists() and output.parent.is_dir(), "Use a new results path in an existing directory")
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=8)) as db:
        db.row_factory = sqlite3.Row
        expected = initial_checks(db, path, marker)
        expected["service"]["timeout_seconds"] = 90
        set_field(path, ("service", "timeout_seconds"), 30, 90)
        manual_scan()
        timeout_id = pending_timeout(db)
        try:
            for name in ("gateway_health", "automatic", "scheduler"):
                switch(name, True)
            trials = scheduled_successes(db, path, expected, timeout_id)
            recovery = recovery_trial(db, path, marker, expected, timeout_id)
        finally:
            for name in ("scheduler", "automatic", "gateway_health"):
                switch(name, False)
        pending_timeout(db, timeout_id)
    with output.open("x", encoding="utf-8") as handle:
        handle.write(report(trials, recovery, timeout_id, data))
    print(f"PASS. Results written to {output.resolve()}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True, help="Fresh running instance's data directory")
    parser.add_argument("--output", type=Path, required=True, help="New Markdown results path")
    args = parser.parse_args()
    run(args.data, args.output)
