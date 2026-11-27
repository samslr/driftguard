"""Bounded, direct health checks for the local demonstration gateway."""
import http.client
import json
import socket
import threading
import time
from contextlib import closing, suppress

GATEWAY_PORT = 8002
CHECK_WINDOW = 2.0
ATTEMPT_TIMEOUT = 0.45
RETRY_INTERVAL = 0.20
MAX_BODY = 8192


class _RedirectRefused(ValueError):
    pass


def _interrupt(stream):
    with suppress(OSError):
        stream.shutdown(socket.SHUT_RDWR)


def _probe(expected_digest, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("health check timed out")
    with closing(http.client.HTTPConnection("127.0.0.1", GATEWAY_PORT, timeout=remaining)) as conn:
        conn.connect()
        # A socket timeout covers an idle read. Bound the entire exchange too,
        # including a peer that sends headers or a JSON body one byte at a time.
        with conn.sock.dup() as watchdog_socket:
            timer = threading.Timer(max(0, deadline - time.monotonic()), _interrupt, args=(watchdog_socket,))
            timer.daemon = True
            timer.start()
            try:
                conn.request("GET", "/health", headers={"Connection": "close"})
                with conn.getresponse() as response:
                    if 300 <= response.status < 400:
                        raise _RedirectRefused(f"/health returned HTTP {response.status}; redirects are disabled")
                    if response.status != 200:
                        raise ValueError(f"/health returned HTTP {response.status}")
                    body = response.read(MAX_BODY + 1)
            finally:
                timer.cancel()
    if len(body) > MAX_BODY:
        raise ValueError("/health response is too large")
    payload = json.loads(body)
    if not isinstance(payload, dict) or payload.get("status") != "healthy":
        raise ValueError("/health did not report healthy")
    if payload.get("loaded_config_sha256") != expected_digest:
        raise ValueError(f"/health loaded_config_sha256 does not match expected {expected_digest}")


def verify_gateway_health(expected_digest):
    """Return after healthy + exact hash, or raise ValueError within the retry window."""
    deadline = time.monotonic() + CHECK_WINDOW
    response_error = None
    while True:
        try:
            _probe(expected_digest, min(deadline, time.monotonic() + ATTEMPT_TIMEOUT))
            return
        except _RedirectRefused as exc:
            raise ValueError(f"Gateway health verification failed: {exc}") from exc
        except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
            if isinstance(exc, ValueError):
                response_error = exc
            remaining = deadline - time.monotonic()
            if remaining < RETRY_INTERVAL + ATTEMPT_TIMEOUT:
                # Keep the last status or payload error if a later connection timed out.
                reason = response_error or exc
                raise ValueError(f"Gateway health verification failed: {reason}") from exc
        time.sleep(RETRY_INTERVAL)
