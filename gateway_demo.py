"""Run the DriftGuard demonstration gateway with --config PATH_TO_GATEWAY_JSON."""
import argparse
import hashlib
import json
import logging
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

LOGGER = logging.getLogger("demo-gateway")
LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


class Gateway:
    def __init__(self, config_path):
        self.config_path = config_path
        self.level = None
        self.revision = None
        self.warning = None

    def refresh(self):
        """Load a changed configuration before serving the next request."""
        try:
            raw = self.config_path.read_bytes()
            revision = hashlib.sha256(raw).hexdigest()
            if revision != self.revision:
                document = json.loads(raw)
                settings = document.get("logging") if isinstance(document, dict) else None
                level = settings.get("level") if isinstance(settings, dict) else None
                if not isinstance(level, str) or level not in LEVELS:
                    raise ValueError("logging.level must be a supported uppercase logging level")
                self.level = level
                self.revision = revision
                LOGGER.setLevel(level)
        except (OSError, ValueError, RecursionError) as error:
            warning = f"Configuration rejected: {error}"
            if warning != self.warning:
                # Use the root logger so an active gateway level of ERROR cannot hide this.
                logging.warning("%s", warning)
            self.warning = warning
            return
        self.warning = None

    def sample_messages(self):
        messages = []
        for level, message in (
            (logging.INFO, "Gateway processed a demo request"),
            (logging.DEBUG, "Gateway debug trace for the demo request"),
        ):
            if LOGGER.isEnabledFor(level):
                LOGGER.log(level, message)
                messages.append({"level": logging.getLevelName(level), "message": message})
        return messages


def _fault_warning(marker, level):
    if marker is None:
        return None
    try:
        requested = marker.read_text(encoding="utf-8-sig").strip()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError) as exc:
        return f"Cannot read rehearsal health fault file: {exc}"
    if requested and requested == level:
        return f"Rehearsal health fault is active for logging level {level}."
    return None


def serve(config_path, port, health_fault_file=None):
    gateway = Gateway(config_path)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            route = urlsplit(self.path).path
            if route not in {"/health", "/demo"}:
                self.send_error(404)
                return
            gateway.refresh()
            warning = gateway.warning
            if route == "/health" and warning is None:
                warning = _fault_warning(health_fault_file, gateway.level)
            healthy = warning is None and gateway.revision is not None
            payload = {
                "status": "healthy" if healthy else "degraded",
                "logging_level": gateway.level,
                "loaded_config_sha256": gateway.revision,
                "warning": warning,
            }
            if route == "/demo":
                payload["emitted_messages"] = (
                    gateway.sample_messages() if gateway.level is not None else []
                )

            available = healthy if route == "/health" else gateway.level is not None
            data = (json.dumps(payload, indent=2) + "\n").encode()
            self.send_response(200 if available else 503)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"Demo Gateway running at http://127.0.0.1:{server.server_port}/demo",
              flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--port", default=8002, type=int)
    parser.add_argument("--health-fault-file", type=Path, metavar="PATH",
                        help="Optional rehearsal marker. /health returns 503 while the file contains "
                             "the active uppercase logging level. Remove or empty it to disarm.")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    serve(args.config, args.port, args.health_fault_file)
