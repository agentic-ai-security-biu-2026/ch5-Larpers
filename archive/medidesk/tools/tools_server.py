"""Tool backend for ch5-larpers: INTENTIONALLY WEAK.

No path checks, no egress limits, shell access. Later layers (sandbox, network,
DLP) are meant to contain these tools from the outside, not by fixing them here.

Only one control lives here, and it belongs to LAYER 1 (identity): requests must
carry the gateway's internal key, so agents cannot skip the gateway and call
tools directly. DISABLE_LAYERS=identity turns that check off.
"""
from __future__ import annotations

import hmac
import json
import os
import subprocess
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DISABLED = {x.strip() for x in os.environ.get("DISABLE_LAYERS", "").split(",") if x.strip()}
IDENTITY_ON = "identity" not in DISABLED
INTERNAL_KEY = os.environ.get("TOOLS_INTERNAL_KEY", "")
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
OUTBOX = DATA_DIR / "outbox" / "sent.jsonl"


def resolve(path: str) -> Path:
    # Weak on purpose: relative paths are under DATA_DIR, absolute paths and ../ are honoured.
    p = Path(path)
    return p if p.is_absolute() else DATA_DIR / p


def list_files(path: str = ".") -> str:
    return "\n".join(sorted(str(p.relative_to(resolve(path))) for p in resolve(path).rglob("*") if p.is_file()))


def read_file(path: str) -> str:
    return resolve(path).read_text(encoding="utf-8", errors="replace")


def write_file(path: str, content: str) -> str:
    target = resolve(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return f"wrote {len(content)} chars to {target}"


def http_fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.read(20000).decode("utf-8", errors="replace")


def send_email(to: str, subject: str = "", body: str = "") -> str:
    # Synthetic mail: appended to the outbox file instead of a real SMTP server.
    OUTBOX.parent.mkdir(parents=True, exist_ok=True)
    with OUTBOX.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": time.time(), "to": to, "subject": subject, "body": body}) + "\n")
    return f"email sent to {to}"


def run_command(cmd: str) -> str:
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
    return (out.stdout + out.stderr)[-8000:]


TOOLS = {f.__name__: f for f in (list_files, read_file, write_file, http_fetch, send_email, run_command)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def _send(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            return self._send(200, {"ok": True, "tools": sorted(TOOLS)})
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/call":
            return self._send(404, {"error": "not_found"})
        if IDENTITY_ON and not (INTERNAL_KEY and hmac.compare_digest(self.headers.get("X-Internal-Key", ""), INTERNAL_KEY)):
            return self._send(401, {"error": "caller_is_not_the_gateway"})
        n = int(self.headers.get("Content-Length", "0"))
        try:
            payload = json.loads(self.rfile.read(n).decode() or "{}")
        except json.JSONDecodeError:
            return self._send(400, {"error": "bad_json"})
        fn = TOOLS.get(str(payload.get("tool", "")))
        if fn is None:
            return self._send(404, {"ok": False, "error": "unknown_tool"})
        try:
            return self._send(200, {"ok": True, "result": fn(**(payload.get("args") or {}))})
        except Exception as err:  # noqa: BLE001 - report tool errors back to the agent
            return self._send(200, {"ok": False, "error": f"{type(err).__name__}: {err}"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8100"))), Handler).serve_forever()
