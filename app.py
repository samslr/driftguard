import argparse
import logging
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from dashboard import render
from engine import FILE_ERRORS, ROOT, Stale, Store, event, require_service
from managed import MAX_FILE

STORE_ERRORS = FILE_ERRORS + (sqlite3.Error,)


class Scheduler:
    interval = 15

    def __init__(self, store):
        self.store = store
        self.condition = threading.Condition()
        self.stopping = False
        self.generation = 0
        self.thread = threading.Thread(target=self.run, name="driftguard-scanner", daemon=True)

    def set_enabled(self, value):
        with self.condition:
            msg = self.store.toggle("scheduler", value)
            self.generation += 1
            self.condition.notify_all()
            return msg

    def run(self):
        while True:
            with self.condition:
                self.condition.wait_for(lambda: self.stopping or self.store.scheduler)
                if self.stopping:
                    return
                generation = self.generation
                if self.condition.wait_for(lambda: self.stopping or self.generation != generation, self.interval):
                    continue
            try:
                with self.store.lock:
                    if self.store.scheduler and not self.stopping:
                        self.store.scan(source="Scheduled")
            except STORE_ERRORS as exc:
                logging.exception("Scheduled scan failed")
                try:
                    with self.store.transaction() as db:
                        event(db, None, "Scheduled scan failed", str(exc))
                except sqlite3.Error:
                    logging.exception("Cannot record scheduler error")

    def stop(self):
        with self.condition:
            self.stopping = True
            self.condition.notify_all()
        self.thread.join()


def serve(port, database, managed=None, host="127.0.0.1"):
    store = Store(database, managed)
    scheduler = Scheduler(store)
    token = secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        def reply(self, data, kind, status=200, attachment=None):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if attachment:
                self.send_header("Content-Disposition", f'attachment; filename="{attachment}"')
            self.end_headers()
            self.wfile.write(data)

        def valid_host(self):
            host = self.headers.get("Host", "")
            hostname = host.split(":", 1)[0].lower()
            allowed_hosts = {"127.0.0.1", "localhost"}
            allowed_suffixes = (
                ".serveousercontent.com",
                ".trycloudflare.com",
                ".ngrok-free.app",
                ".ngrok.io",
                ".onrender.com",
            )
            return (
                hostname in allowed_hosts
                or hostname.endswith(allowed_suffixes)
            )

        def page(self, service=None, status="", error="", preview=None, code=200):
            html = render(store.state(), token, service=service, status=status, error=error, preview=preview)
            self.reply(html.encode("utf-8", errors="xmlcharrefreplace"), "text/html; charset=utf-8", code)

        def do_GET(self):
            if not self.valid_host():
                self.send_error(403)
                return
            url = urlsplit(self.path)
            if url.path == "/style.css":
                self.reply((ROOT / "style.css").read_bytes(), "text/css; charset=utf-8")
            elif url.path == "/audit.csv":
                self.reply(store.audit_csv().encode("utf-8-sig"), "text/csv; charset=utf-8", attachment="driftguard-audit.csv")
            elif url.path in {"/", "/service"}:
                query = parse_qs(url.query)
                service = query.get("id", [""])[0] if url.path == "/service" else None
                try:
                    if service is not None:
                        require_service(service)
                    self.page(service=service, status=query.get("status", [""])[0])
                except ValueError:
                    self.send_error(404, "Unknown service")
            else:
                self.send_error(404)

        def do_POST(self):
            if not self.valid_host():
                self.send_error(403)
                return
            action = urlsplit(self.path).path.removeprefix("/")
            service = None
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 3 * MAX_FILE + 2048:
                    raise ValueError("The form exceeds the supported size or is empty.")
                form = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True, max_num_fields=8)
                def field(key, default=""):
                    return form.get(key, [default])[0]
                if not secrets.compare_digest(field("token").encode(), token.encode()):
                    self.send_error(403)
                    return
                if field("service"):
                    service = require_service(field("service"))
                if action == "scan":
                    msg = store.scan(service)
                elif action in {"scheduler", "automatic", "gateway_health"}:
                    if field("enabled") not in {"0", "1"}:
                        raise ValueError("Choose an automation setting.")
                    enabled = field("enabled") == "1"
                    msg = scheduler.set_enabled(enabled) if action == "scheduler" else store.toggle(action, enabled)
                elif action == "preview":
                    self.page(service=service, preview=store.preview(service))
                    return
                elif action == "remediate":
                    msg = store.apply(service, int(field("plan")))
                elif action == "rollback":
                    msg = store.rollback(service, int(field("operation")))
                elif action == "baseline":
                    msg = store.approve_baseline(service, field("config"), field("baseline_version"))
                elif action == "live":
                    msg = store.save_live(service, field("config"), field("live_hash"))
                elif action == "simulate":
                    service = service or "gateway"
                    msg = store.simulate(service)
                else:
                    self.send_error(404)
                    return
            except STORE_ERRORS as exc:
                code = 409 if isinstance(exc, Stale) else 400
                if action in {"live", "simulate", "preview"} or (action == "baseline" and not service):
                    with store.transaction() as db:
                        event(db, service, action + " rejected", str(exc))
                self.page(service=service, error=str(exc), code=code)
                return
            self.send_response(303)
            path = "/service?" + urlencode({"id": service, "status": msg}) if service else "/?" + urlencode({"status": msg})
            self.send_header("Location", path)
            self.end_headers()

    with ThreadingHTTPServer((host, port), Handler) as server:
        scheduler.thread.start()
        print(f"DriftGuard is running at http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            scheduler.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the local DriftGuard dashboard.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--database", type=Path, default=ROOT / "driftguard.db")
    parser.add_argument("--managed", type=Path, help="Managed JSON directory (default: managed beside the database)")
    args = parser.parse_args()
    serve(args.port, args.database, args.managed, args.host)
