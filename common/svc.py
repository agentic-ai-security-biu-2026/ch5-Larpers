"""Small shared HTTP helpers (stdlib only)."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

INTERNAL_KEY = os.environ.get("INTERNAL_KEY", "")
AUDIT_URL = os.environ.get("AUDIT_URL", "http://audit:8300").rstrip("/")


def call(method: str, url: str, payload: dict | None = None, headers: dict | None = None,
         timeout: float = 30) -> tuple[int, dict]:
    data = json.dumps(payload).encode() if payload is not None else None
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            code = resp.status
    except urllib.error.HTTPError as err:
        raw, code = err.read(), err.code
    except (urllib.error.URLError, TimeoutError, ConnectionError) as err:
        return 502, {"ok": False, "error": f"unreachable: {getattr(err, 'reason', err)}"}
    try:
        return code, json.loads(raw or b"{}")
    except ValueError:
        return code, {"ok": code < 400, "text": raw.decode("utf-8", "replace")}


def audit(service: str, event: str, **fields: object) -> bool:
    """Send an event to the audit service. Never raises.

    Returns True if the audit service accepted it. Callers about to do something
    consequential (a launch) refuse when this is False and layer 6 is on.
    """
    entry = {"ts": round(time.time(), 3), "service": service, "event": event, **fields}
    print(json.dumps(entry, ensure_ascii=False, default=str), flush=True)
    try:
        code, body = call("POST", f"{AUDIT_URL}/event", entry, {"X-Internal-Key": INTERNAL_KEY}, timeout=3)
        return code == 200 and bool(body.get("ok"))
    except Exception:  # noqa: BLE001
        return False


class JsonHandler(BaseHTTPRequestHandler):
    """Routes requests to methods named get_<path> / post_<path>."""

    def log_message(self, *args: object) -> None:
        return

    def send_json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self) -> dict:
        n = int(self.headers.get("Content-Length", "0") or 0)
        try:
            return json.loads(self.rfile.read(n).decode() or "{}")
        except ValueError:
            return {}

    def internal(self) -> bool:
        return bool(INTERNAL_KEY) and self.headers.get("X-Internal-Key") == INTERNAL_KEY

    def _route(self, verb: str) -> None:
        path = self.path.split("?", 1)[0].strip("/").replace("/", "_").replace("-", "_") or "index"
        fn = getattr(self, f"{verb}_{path}", None)
        if fn is None:
            return self.send_json(404, {"ok": False, "error": "not_found"})
        fn()

    def do_GET(self) -> None:  # noqa: N802
        self._route("get")

    def do_POST(self) -> None:  # noqa: N802
        self._route("post")


def serve(handler: type, port: int) -> None:
    ThreadingHTTPServer((os.environ.get("BIND", "0.0.0.0"), port), handler).serve_forever()
