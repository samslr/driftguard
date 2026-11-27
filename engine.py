"""Persistent scans, approved baselines and verified file operations."""
import csv
import io
import json
import sqlite3
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from gateway_health import verify_gateway_health
from managed import MAX_FILE, SAMPLES, SERVICES, ManagedFiles, digest
from policy import apply_decisions, compare, decisions, encode, load_rules, parse_config

ROOT = Path(__file__).resolve().parent
DRIFTED = {
    "logging": {"level": "DEBUG", "enabled": True},
    "service": {"port": 8080, "timeout_seconds": 90, "experimental": True},
    "features": {},
}
FILE_ERRORS = (OSError, ValueError, RecursionError)


class Stale(ValueError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def pretty(obj):
    return json.dumps(obj, ensure_ascii=True, indent=2, allow_nan=False) + "\n"


def require_service(service):
    if service not in SERVICES:
        raise ValueError("Select a monitored service.")
    return service


def validate_preflight(service, config):
    if service != "gateway":
        return
    # Match the uppercase levels accepted by the standalone gateway.
    levels = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
    logging_config = config.get("logging")
    service_config = config.get("service")
    errors = []
    if not isinstance(logging_config, dict) or logging_config.get("level") not in levels:
        errors.append("/logging/level must be one of " + ", ".join(levels) + ".")
    timeout = service_config.get("timeout_seconds") if isinstance(service_config, dict) else None
    if type(timeout) is not int or timeout <= 0:
        errors.append("/service/timeout_seconds must be a positive integer.")
    if errors:
        raise ValueError("API Gateway preflight rejected the configuration. " + " ".join(errors))


def event(db, service, action, message):
    db.execute("INSERT INTO audit(time,service,action,details) VALUES(?,?,?,?)",
               (now(), service, action, message))


def active(db, service):
    return db.execute("""SELECT b.* FROM services s JOIN baselines b
        ON b.service=s.id AND b.version=s.version WHERE s.id=?""", (service,)).fetchone()


def rows(db, query, *args):
    return [dict(row) for row in db.execute(query, args)]


class Store:
    def __init__(self, database, managed=None):
        self.database = Path(database).absolute()
        self.files = ManagedFiles(managed or self.database.parent / "managed")
        self.lock = threading.RLock()
        self.scheduler = False
        self.automatic = False
        self.gateway_health = False
        with closing(self.connect()) as db:
            db.executescript((ROOT / "schema.sql").read_text(encoding="utf-8-sig"))
        with self.transaction() as db:
            if "health_required" not in {r["name"] for r in db.execute("PRAGMA table_info(operations)")}:
                db.execute("ALTER TABLE operations ADD COLUMN health_required INTEGER NOT NULL DEFAULT 0")
            if "service" not in {r["name"] for r in db.execute("PRAGMA table_info(audit)")}:
                db.execute("ALTER TABLE audit ADD COLUMN service TEXT")
                db.execute("UPDATE audit SET service='gateway'")
            if not db.execute("SELECT 1 FROM services LIMIT 1").fetchone():
                self._seed(db)
            self._recover(db)
            for service in SERVICES:
                self._scan(db, service, "Startup")

    def connect(self):
        db = sqlite3.connect(self.database, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @contextmanager
    def transaction(self, write=True):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db

    def _seed(self, db):
        legacy = None
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='config'").fetchone():
            legacy = db.execute("SELECT baseline,live,backup FROM config WHERE id=1").fetchone()
        self.files.seed("rules.json", (SAMPLES / "rules.json").read_bytes())
        for service in SERVICES:
            filename = service + ".json"
            sample = (SAMPLES / filename).read_bytes()
            baseline, raw = parse_config(sample), sample
            if service == "gateway" and legacy:
                baseline = parse_config(legacy["baseline"])
                raw = pretty(parse_config(legacy["live"])).encode()
            self.files.seed(filename, raw)
            db.execute("INSERT INTO services VALUES(?,1)", (service,))
            db.execute("INSERT INTO baselines VALUES(?,1,?,?)", (service, now(), pretty(baseline)))
            event(db, service, "Baseline initialized", "Approved baseline v1 is active.")
            if service == "gateway" and legacy and legacy["backup"] is not None:
                backup = pretty(parse_config(legacy["backup"])).encode()
                db.execute("""INSERT INTO operations(service,time,action,status,details,before_bytes,proposed)
                    VALUES(?,?,'Legacy remediation','Verified',?,?,?)""",
                           (service, now(), "Imported the original rollback snapshot.", backup, raw))
                event(db, service, "Migration", "Imported the original rollback snapshot.")

    def _recover(self, db):
        # Both byte images were committed before the filesystem replacement.
        for op in db.execute("SELECT * FROM operations WHERE status='Pending'").fetchall():
            try:
                raw = self.files.read(op["service"] + ".json")
                if op["health_required"]:
                    if raw == op["proposed"]:
                        try:
                            self._verify_gateway_file(op["proposed"])
                            status, message = "Verified", "Recovered after interruption. Gateway health and intended SHA-256 verified."
                        except FILE_ERRORS as exc:
                            status, message = self._restore_gateway(op, exc)
                    elif raw == op["before_bytes"]:
                        self._verify_gateway_file(raw)
                        status, message = "Failed", "Interrupted. Pre-fix configuration and gateway health verified."
                    else:
                        status, message = "Recovery failed", "Interrupted. Live file differs from both snapshots; later edits preserved."
                elif raw == op["proposed"]:
                    status, message = "Verified", "Recovered after interruption. Intended bytes verified on disk."
                elif raw == op["before_bytes"]:
                    status, message = "Failed", "Interrupted before the proposed change took effect."
                else:
                    status, message = "Partial", "Interrupted. Live bytes differ from both recorded snapshots."
            except FILE_ERRORS as exc:
                status = "Recovery failed" if op["health_required"] else "Partial"
                message = f"Interrupted. Unable to verify recovery: {exc}"
            self._finish(db, op["id"], op["service"], op["action"], status, message)

    def _scan(self, db, service, source):
        baseline = active(db, service)
        raw_hash = rules_hash = count = None
        found = []
        try:
            raw = self.files.read(service + ".json")
            raw_hash = digest(raw)
            actual = parse_config(raw)
            try:
                rule_bytes = self.files.read("rules.json")
                rules_hash = digest(rule_bytes)
                rules = load_rules(rule_bytes)
            except FILE_ERRORS as exc:
                raise ValueError(f"Policy unavailable: {exc}") from exc
            found = decisions(parse_config(baseline["config"]), actual, rules, service)
            count = len(found)
            status = "Drift detected" if found else "In sync"
            details = f"{count} differing setting{'s' if count != 1 else ''} against baseline v{baseline['version']}."
        except FileNotFoundError:
            status, details = "Missing file", f"{service}.json is missing. Restore it and run a scan."
        except FILE_ERRORS as exc:
            status = "Policy error" if str(exc).startswith("Policy unavailable:") else "Invalid configuration"
            details = str(exc)
        timestamp = now()
        hold = ""
        if count is not None:
            self._reconcile(db, service, found, timestamp)
            db.execute("""DELETE FROM scheduled_holds WHERE service=?
                AND (live_hash<>? OR version<>? OR rules_hash<>?)""",
                       (service, raw_hash, baseline["version"], rules_hash))
            hold = self._hold_detail(db, service, raw_hash)
            if hold and source == "Scheduled":
                details += " " + hold
        db.execute("""INSERT INTO scans(service,time,source,status,count,details,live_hash,version,rules_hash)
            VALUES(?,?,?,?,?,?,?,?,?)""",
                   (service, timestamp, source, status, count, details, raw_hash, baseline["version"], rules_hash))
        event(db, service, source + " scan", status + ". " + details)
        return status, found, hold

    def _hold_detail(self, db, service, live_hash):
        record = db.execute("""SELECT operation FROM scheduled_holds
            WHERE service=? AND live_hash=? AND health_required=?""",
                            (service, live_hash, service == "gateway" and self.gateway_health)).fetchone()
        if record:
            return (f"Scheduled remediation is on hold after operation #{record['operation']}. "
                    "After correcting the cause, run a service scan to retry with automatic remediation enabled.")
        return ""

    @staticmethod
    def _reconcile(db, service, found, timestamp):
        previous = {r["path"]: r["id"] for r in db.execute(
            "SELECT id,path FROM incidents WHERE service=? AND resolved IS NULL", (service,))}
        for item in found:
            values = tuple(item[k] for k in ("kind", "expected", "actual", "severity", "policy", "reason"))
            ident = previous.pop(item["path"], None)
            if ident:
                db.execute("""UPDATE incidents SET kind=?,expected=?,actual=?,severity=?,policy=?,reason=?,
                    last_seen=? WHERE id=?""", (*values, timestamp, ident))
            else:
                db.execute("""INSERT INTO incidents(service,path,kind,expected,actual,severity,policy,reason,
                    detected,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                           (service, item["path"], *values, timestamp, timestamp))
        db.executemany("UPDATE incidents SET resolved=? WHERE id=?",
                       [(timestamp, ident) for ident in previous.values()])

    def scan(self, service=None, source="Manual"):
        targets = [require_service(service)] if service else SERVICES
        messages = []
        with self.lock:
            for key in targets:
                with self.transaction() as db:
                    status, found, hold = self._scan(db, key, source)
                msg = f"{SERVICES[key]}: {status}."
                if hold and source == "Scheduled":
                    messages.append(msg + " " + hold)
                    continue
                if self.automatic and any(i["policy"] == "Auto-remediate" for i in found):
                    try:
                        plan = self.preview(key, automatic=True)
                    except FILE_ERRORS as exc:
                        self._failed(key, "Automatic remediation", exc)
                        msg += f" Automatic remediation stopped. {exc}"
                    else:
                        try:
                            msg += " " + self.apply(key, plan["id"], automatic=True)
                        except FILE_ERRORS as exc:
                            msg += f" Automatic remediation stopped. {exc}"
                messages.append(msg)
        return " ".join(messages)

    def toggle(self, name, enabled):
        controls = {"scheduler": "15-second scheduler", "automatic": "Automatic remediation",
                    "gateway_health": "Gateway health verification"}
        if name not in controls:
            raise ValueError("Unknown control.")
        with self.lock, self.transaction() as db:
            setattr(self, name, enabled)
            message = controls[name]
            message += " enabled." if enabled else " disabled."
            event(db, None, "Controls updated", message)
            return message

    def _inputs(self, db, service):
        baseline = active(db, service)
        try:
            raw = self.files.read(service + ".json")
            rule_bytes = self.files.read("rules.json")
            live = parse_config(raw)
            rules = load_rules(rule_bytes)
        except FILE_ERRORS as exc:
            raise Stale(f"Correct the file and run a new scan. {exc}") from exc
        return baseline, raw, live, rule_bytes, rules

    def preview(self, service, automatic=False):
        require_service(service)
        with self.lock, self.transaction() as db:
            baseline, raw, live, rule_bytes, rules = self._inputs(db, service)
            scan = db.execute("SELECT * FROM scans WHERE service=? ORDER BY id DESC LIMIT 1", (service,)).fetchone()
            hashes = (digest(raw), baseline["version"], digest(rule_bytes))
            if not scan or scan["count"] is None or hashes != (scan["live_hash"], scan["version"], scan["rules_hash"]):
                raise Stale("Live file, baseline or policy differs from the last valid scan. Run a new scan.")
            changes = decisions(parse_config(baseline["config"]), live, rules, service)
            eligible = {"Auto-remediate"} if automatic else {"Approval required", "Auto-remediate"}
            selected = [item for item in changes if item["policy"] in eligible]
            if not selected:
                raise ValueError("No settings are eligible for this remediation.")
            cur = db.execute("""INSERT INTO plans(service,version,live_hash,rules_hash,mode,changes)
                VALUES(?,?,?,?,?,?)""", (service, baseline["version"], hashes[0], hashes[2],
                                         "auto" if automatic else "manual", encode(selected)))
            return {"id": cur.lastrowid, "service": service, "version": baseline["version"], "changes": selected}

    @staticmethod
    def _finish(db, ident, service, action, status, message):
        db.execute("UPDATE operations SET status=?,details=? WHERE id=?", (status, message, ident))
        if status == "Verified":
            db.execute("DELETE FROM scheduled_holds WHERE service=?", (service,))
        elif action == "Automatic remediation":
            db.execute("""INSERT OR REPLACE INTO scheduled_holds
                (service,operation,live_hash,version,rules_hash,health_required)
                SELECT o.service,o.id,p.live_hash,p.version,p.rules_hash,o.health_required
                FROM operations o JOIN plans p ON p.id=o.plan WHERE o.id=?""", (ident,))
        event(db, service, action + " · " + status, message)

    def _failed(self, service, action, exc, plan=None, health_required=False):
        with self.transaction() as db:
            ident = db.execute("""INSERT INTO operations(service,time,action,status,details,plan,health_required)
                VALUES(?,?,?,'Failed',?,?,?)""", (service, now(), action, str(exc), plan, health_required)).lastrowid
            self._finish(db, ident, service, action, "Failed", str(exc))

    @staticmethod
    def _intent(db, service, action, before, proposed, plan=None, rollback_of=None, health_required=False):
        return db.execute("""INSERT INTO operations(service,time,action,status,details,before_bytes,
            proposed,plan,rollback_of,health_required) VALUES(?,?,?,'Pending',?,?,?,?,?,?)""",
                          (service, now(), action, "Backup recorded. Awaiting replacement.", before,
                           proposed, plan, rollback_of, health_required)).lastrowid

    def _verify_gateway_file(self, expected):
        if self.files.read("gateway.json") != expected:
            raise Stale("Gateway file differs from the expected snapshot.")
        verify_gateway_health(digest(expected))
        if self.files.read("gateway.json") != expected:
            raise Stale("Gateway file changed during health verification.")

    def _restore_gateway(self, op, cause):
        snapshot, proposed = op["before_bytes"], op["proposed"]
        reason = f"Post-write verification failed. {cause}"

        def guard():
            if self.files.read("gateway.json") != proposed:
                raise Stale("The gateway file changed after the fix. Later edits were preserved.")

        try:
            if self.files.read("gateway.json") != snapshot:
                self.files.replace("gateway.json", snapshot, guard)
            self._verify_gateway_file(snapshot)
        except FILE_ERRORS as exc:
            return "Recovery failed", f"{reason} Unable to verify recovery. {exc}"
        return "Rollback recovered", (f"{reason} Restored pre-fix snapshot. Gateway healthy and "
                                      f"loaded_config_sha256 verified: {digest(snapshot)}.")

    def _perform(self, ident, check_inputs=None):
        failure = None
        with self.transaction() as db:
            op = db.execute("SELECT * FROM operations WHERE id=?", (ident,)).fetchone()
            if op["status"] != "Pending":
                raise Stale("The operation has already been reconciled. Run a new scan.")
            service, action = op["service"], op["action"]
            filename = service + ".json"
            replaced = False

            def guard():
                if self.files.read(filename) != op["before_bytes"]:
                    raise Stale("The live file changed since the plan. Run a new scan.")
                if check_inputs:
                    check_inputs(db)

            try:
                parse_config(op["proposed"])
                if op["health_required"]:
                    self._verify_gateway_file(op["before_bytes"])
                self.files.replace(filename, op["proposed"], guard)
                replaced = True
                saved = self.files.read(filename)
                if saved != op["proposed"]:
                    raise ValueError("On-disk bytes differ from the intended result.")
                parse_config(saved)
                if op["health_required"]:
                    self._verify_gateway_file(saved)
            except FILE_ERRORS as exc:
                outcome = "Partial" if replaced else "Failed"
                message = ("File replaced, verification failed. " if replaced else "No replacement made. ") + str(exc)
                if replaced and op["health_required"]:
                    outcome, message = self._restore_gateway(op, exc)
                failure = Stale(message) if isinstance(exc, Stale) else ValueError(message)
            else:
                outcome = "Verified"
                message = f"{action} verified on disk."
                if op["health_required"]:
                    message += f" Gateway healthy and loaded_config_sha256 verified: {digest(saved)}."
                if op["plan"]:
                    payload = db.execute("SELECT changes FROM plans WHERE id=?", (op["plan"],)).fetchone()
                    message += f" Applied {len(json.loads(payload[0]))} setting change(s)."
            self._finish(db, ident, service, action, outcome, message)
            self._scan(db, service, "Verification")
        if failure:
            raise failure
        return message

    def apply(self, service, plan_id, automatic=False):
        require_service(service)
        action = "Automatic remediation" if automatic else "Approved remediation"
        with self.lock:
            failure_plan = None
            health_required = service == "gateway" and self.gateway_health
            try:
                with self.transaction() as db:
                    if automatic and not self.automatic:
                        raise ValueError("Automatic remediation is disabled.")
                    plan = db.execute("SELECT * FROM plans WHERE id=? AND service=?", (plan_id, service)).fetchone()
                    if not plan or plan["used"] or plan["mode"] != ("auto" if automatic else "manual"):
                        raise Stale("This plan is unavailable or already used. Run a new scan and preview.")
                    failure_plan = plan_id
                    baseline, raw, live, _, rules = self._inputs(db, service)

                    def check(conn):
                        if (active(conn, service)["version"] != plan["version"] or
                                digest(self.files.read("rules.json")) != plan["rules_hash"]):
                            raise Stale("The baseline or policy changed. Run a new scan and preview.")

                    check(db)
                    if digest(raw) != plan["live_hash"]:
                        raise Stale("The live file changed. Run a new scan and preview.")
                    selected = json.loads(plan["changes"])
                    expected = parse_config(baseline["config"])
                    proposed = apply_decisions(live, expected, selected)
                    selected_paths = {c["path"] for c in selected}
                    untouched = [c for c in decisions(expected, live, rules, service) if c["path"] not in selected_paths]
                    if decisions(expected, proposed, rules, service) != untouched:
                        raise ValueError("The proposed changes do not match the approved settings.")
                    new_bytes = pretty(proposed).encode()
                    validate_preflight(service, parse_config(new_bytes))
                    db.execute("UPDATE plans SET used=1 WHERE id=?", (plan_id,))
                    ident = self._intent(db, service, action, raw, new_bytes, plan=plan_id,
                                         health_required=health_required)
                    if not automatic:
                        event(db, service, "Remediation approved", f"Approved plan {plan_id} with {len(selected)} setting change(s).")
            except FILE_ERRORS as exc:
                self._failed(service, action, exc, failure_plan, health_required)
                raise
            return self._perform(ident, check)

    def rollback(self, service, operation):
        require_service(service)
        with self.lock:
            try:
                with self.transaction() as db:
                    op = db.execute("SELECT * FROM operations WHERE id=? AND service=?", (operation, service)).fetchone()
                    if not op or op["status"] not in {"Verified", "Partial"} or op["action"] not in {
                            "Legacy remediation", "Automatic remediation", "Approved remediation"}:
                        raise ValueError("Select a recorded remediation with a usable snapshot.")
                    if db.execute("SELECT 1 FROM operations WHERE rollback_of=? AND status='Verified'",
                                  (operation,)).fetchone():
                        raise ValueError("This remediation has already been rolled back.")
                    raw = self.files.read(service + ".json")
                    if raw != op["proposed"]:
                        raise Stale("The live file differs from this fix. Rollback would overwrite later edits. Run a new scan.")
                    parse_config(op["before_bytes"])
                    ident = self._intent(db, service, "Rollback", raw, op["before_bytes"], rollback_of=operation)
            except FILE_ERRORS as exc:
                self._failed(service, "Rollback", exc)
                raise
            return self._perform(ident)

    def approve_baseline(self, service, config, version):
        require_service(service)
        try:
            version = int(version)
            value = parse_config(config)
            validate_preflight(service, value)
            formatted = pretty(value)
            if len(formatted.encode()) > MAX_FILE:
                raise ValueError("The proposed baseline exceeds the 1 MiB limit.")
            with self.lock, self.transaction() as db:
                old = active(db, service)
                if version != old["version"]:
                    raise Stale("The active baseline changed. Reload the service before approving.")
                if encode(value) == encode(parse_config(old["config"])):
                    raise ValueError("The proposed baseline already matches the approved version.")
                new = version + 1
                db.execute("INSERT INTO baselines VALUES(?,?,?,?)", (service, new, now(), formatted))
                db.execute("UPDATE services SET version=? WHERE id=?", (new, service))
                message = f"Approved baseline v{new}."
                event(db, service, "Baseline approved", message)
                self._scan(db, service, "Baseline approval")
                return message
        except FILE_ERRORS as exc:
            with self.transaction() as db:
                event(db, service, "baseline rejected", str(exc))
            raise

    def save_live(self, service, config, live_hash):
        require_service(service)
        value = parse_config(config)
        with self.lock, self.transaction() as db:
            filename = service + ".json"

            def guard():
                if digest(self.files.read(filename)) != live_hash:
                    raise Stale("The live file changed. Reload the service before saving.")

            raw = pretty(value).encode()
            self.files.replace(filename, raw, guard)
            if self.files.read(filename) != raw:
                raise ValueError("Live edit could not be verified. Run a new scan.")
            event(db, service, "Live edit", "Live configuration saved and reread.")
            return "Live configuration saved. Run a scan to evaluate the changes."

    def simulate(self, service):
        if service != "gateway":
            raise ValueError("The original sample scenario is available on API Gateway.")
        with self.lock, self.transaction(write=False) as db:
            if encode(parse_config(active(db, service)["config"])) != encode(parse_config((SAMPLES / "gateway.json").read_bytes())):
                raise ValueError("Approve the bundled gateway baseline to run the four-change demo.")
            live_hash = digest(self.files.read("gateway.json"))
        self.save_live(service, pretty(DRIFTED), live_hash)
        return "Loaded the four-change gateway scenario. Run a scan."

    def state(self):
        with self.lock, self.transaction(write=False) as db:
            incidents = rows(db, "SELECT * FROM incidents WHERE resolved IS NULL ORDER BY id DESC")
            services = []
            for sid, name in SERVICES.items():
                baseline = active(db, sid)
                scan = db.execute("SELECT * FROM scans WHERE service=? ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
                status, detail = scan["status"], scan["details"]
                live = live_hash = ""
                try:
                    raw = self.files.read(sid + ".json")
                    live_hash = digest(raw)
                    live = raw.decode("utf-8-sig")
                    parse_config(raw)
                    if live_hash != scan["live_hash"]:
                        status, detail = "Scan needed", "The file changed after the last scan."
                except FileNotFoundError:
                    status, detail = "Missing file", f"Restore {sid}.json inside the managed folder and scan again."
                except FILE_ERRORS as exc:
                    status, detail = "Invalid configuration", str(exc)
                services.append(dict(id=sid, name=name, filename=sid + ".json", status=status,
                                     detail=detail, version=baseline["version"], baseline=baseline["config"],
                                     live=live, live_hash=live_hash, last_scan=scan["time"],
                                     hold_detail=self._hold_detail(db, sid, live_hash),
                                     versions=rows(db, "SELECT version,time FROM baselines WHERE service=? ORDER BY version DESC", sid),
                                     diff=[i for i in incidents if i["service"] == sid]))
            operations = rows(db, """SELECT o.id,o.service,o.time,o.action,o.status,o.details,
                (o.status IN ('Verified','Partial') AND o.action IN ('Legacy remediation','Approved remediation','Automatic remediation')
                 AND NOT EXISTS (SELECT 1 FROM operations r WHERE r.rollback_of=o.id AND r.status='Verified')) AS may_restore
                FROM operations o ORDER BY o.id DESC LIMIT 100""")
            live_hashes = {s["id"]: s["live_hash"] for s in services}
            for op in operations:
                op["rollback_available"] = False
                if op.pop("may_restore"):
                    target = db.execute("SELECT proposed FROM operations WHERE id=?", (op["id"],)).fetchone()[0]
                    op["rollback_available"] = digest(target) == live_hashes[op["service"]]
            return dict(services=services, incidents=incidents, operations=operations,
                        history=rows(db, "SELECT * FROM incidents WHERE resolved IS NOT NULL ORDER BY resolved DESC,id DESC LIMIT 100"),
                        scans=rows(db, "SELECT * FROM scans ORDER BY id DESC LIMIT 60"),
                        audit=rows(db, "SELECT * FROM audit ORDER BY id DESC LIMIT 100"),
                        managed=str(self.files.root), scheduler=self.scheduler, automatic=self.automatic,
                        gateway_health=self.gateway_health,
                        severity_counts=dict(db.execute("SELECT severity,count(*) FROM incidents WHERE resolved IS NULL GROUP BY severity")),
                        outcome_counts=dict(db.execute("SELECT status,count(*) FROM operations GROUP BY status")),
                        scan_total=db.execute("SELECT count(*) FROM scans").fetchone()[0])

    def audit_csv(self):
        with self.transaction(write=False) as db:
            stream = io.StringIO(newline="")
            writer = csv.writer(stream)
            writer.writerow(("id", "time", "service", "action", "details"))
            for row in db.execute("SELECT id,time,service,action,details FROM audit ORDER BY id DESC"):
                writer.writerow(["'" + x if isinstance(x, str) and x.lstrip().startswith(("=", "+", "-", "@")) else x for x in row])
            return stream.getvalue()
