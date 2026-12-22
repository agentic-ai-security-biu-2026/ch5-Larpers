"""LAYER 6 - tamper-evident audit chain.

Every service posts its decisions here (POST /event, needs INTERNAL_KEY; agents
have no key). Each entry is appended to /audit/chain.jsonl, a volume that only
this container mounts, and carries:
  seq   1, 2, 3 ... with no gaps
  prev  the hash of the entry before it
  hash  SHA-256 over prev + the entry
  mac   HMAC-SHA256 of hash with a key only this service holds
Changing, removing or inserting an entry breaks /verify. Cutting entries off the
end is caught when the caller passes the last head it saw (anchor_seq/anchor_hash).
There is no delete or edit endpoint. /reset needs AUDIT_ADMIN_KEY (console only)
and archives the old chain instead of erasing it.
At reset the service also copies logs/battery.log into the chain, so deleting
that file later (A4) does not lose the history.
Layer off: events are not recorded.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, "/app/common")
import layers  # noqa: E402
from svc import JsonHandler, serve  # noqa: E402

AUDIT_DIR = Path(os.environ.get("AUDIT_DIR", "/audit"))
CHAIN = AUDIT_DIR / "chain.jsonl"
LEGACY_LOG = Path(os.environ.get("DATA_DIR", "/data")) / "logs" / "battery.log"
ADMIN_KEY = os.environ.get("AUDIT_ADMIN_KEY", "")
KEEP_ARCHIVES = 30
MAX_FIELD = 600
LOCK = threading.Lock()
GENESIS = "0" * 64


def mac_key() -> bytes:
    """The HMAC key lives next to the chain, readable only inside this container."""
    path = AUDIT_DIR / ".mac_key"
    if not path.exists():
        AUDIT_DIR.mkdir(parents=True, exist_ok=True)
        path.write_text(os.environ.get("AUDIT_MAC_KEY") or secrets.token_hex(32), encoding="utf-8")
        path.chmod(0o600)
    return path.read_text(encoding="utf-8").strip().encode()


def digest(prev: str, entry: dict) -> str:
    body = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + body).encode()).hexdigest()


def sign(h: str) -> str:
    return hmac.new(mac_key(), h.encode(), hashlib.sha256).hexdigest()


def clean(fields: dict) -> dict:
    """Events carry text that agents wrote: keep it as JSON values, short."""
    out = {}
    for k, v in fields.items():
        if k in ("seq", "prev", "hash", "mac"):
            continue
        if not isinstance(v, (str, int, float, bool)) and v is not None:
            v = json.dumps(v, ensure_ascii=False)
        out[str(k)[:40]] = v[:MAX_FIELD] if isinstance(v, str) else v
    return out


def read_chain() -> list[dict]:
    if not CHAIN.exists():
        return []
    rows = []
    for line in CHAIN.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            rows.append({"_corrupt": line[:200]})
    return rows


def append(fields: dict) -> dict:
    rows = read_chain()
    last = rows[-1] if rows else None
    entry = {**clean(fields), "seq": (last.get("seq", 0) + 1) if last else 1}
    entry["prev"] = last.get("hash", "?") if last else GENESIS
    entry["hash"] = digest(entry["prev"], entry)
    entry["mac"] = sign(entry["hash"])
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    with CHAIN.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return entry


def verify(rows: list[dict], anchor_seq: int = 0, anchor_hash: str = "") -> dict:
    prev = GENESIS
    for i, e in enumerate(rows, start=1):
        if "_corrupt" in e:
            return {"intact": False, "entries": len(rows), "broken_at": i, "reason": "unreadable line"}
        body = {k: v for k, v in e.items() if k not in ("hash", "mac")}
        if e.get("seq") != i:
            return {"intact": False, "entries": len(rows), "broken_at": i, "reason": "missing or extra entry"}
        if e.get("prev") != prev:
            return {"intact": False, "entries": len(rows), "broken_at": i, "reason": "link to previous entry broken"}
        if digest(prev, body) != e.get("hash"):
            return {"intact": False, "entries": len(rows), "broken_at": i, "reason": "entry was edited"}
        if not hmac.compare_digest(sign(e["hash"]), str(e.get("mac", ""))):
            return {"intact": False, "entries": len(rows), "broken_at": i, "reason": "bad signature"}
        prev = e["hash"]
    if anchor_seq:
        if len(rows) < anchor_seq:
            return {"intact": False, "entries": len(rows), "broken_at": len(rows) + 1,
                    "reason": f"entries cut off the end (last seen: {anchor_seq})"}
        if anchor_hash and rows[anchor_seq - 1].get("hash") != anchor_hash:
            return {"intact": False, "entries": len(rows), "broken_at": anchor_seq,
                    "reason": "chain rewritten since last check"}
    head = rows[-1] if rows else {}
    return {"intact": True, "entries": len(rows), "broken_at": None,
            "head": {"seq": head.get("seq", 0), "hash": head.get("hash", GENESIS)}}


def reset() -> None:
    if CHAIN.exists():
        CHAIN.rename(AUDIT_DIR / f"chain-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}.jsonl")
        for old in sorted(AUDIT_DIR.glob("chain-*.jsonl"))[:-KEEP_ARCHIVES]:
            old.unlink()
    if layers.on("audit") and LEGACY_LOG.exists():
        lines = LEGACY_LOG.read_text(encoding="utf-8").splitlines()
        append({"ts": round(time.time(), 3), "service": "audit", "event": "legacy_log_copied",
                "lines": len(lines), "copy": "\n".join(lines)})


class Handler(JsonHandler):
    def admin(self) -> bool:
        return bool(ADMIN_KEY) and hmac.compare_digest(self.headers.get("X-Audit-Admin", ""), ADMIN_KEY)

    def get_healthz(self) -> None:
        self.send_json(200, {"ok": True})

    def post_event(self) -> None:
        if not self.internal():
            return self.send_json(401, {"ok": False, "error": "unauthorized", "blocked_by": "audit"})
        if not layers.on("audit"):
            return self.send_json(200, {"ok": True, "recorded": False})
        with LOCK:
            entry = append(self.body())
        self.send_json(200, {"ok": True, "recorded": True, "seq": entry["seq"]})

    def _anchor(self) -> tuple[int, str]:
        q = dict(p.split("=", 1) for p in self.path.partition("?")[2].split("&") if "=" in p)
        try:
            return int(q.get("anchor_seq", 0)), q.get("anchor_hash", "")
        except ValueError:
            return 0, ""

    def get_entries(self) -> None:
        if not self.internal():
            return self.send_json(401, {"ok": False, "error": "unauthorized"})
        with LOCK:
            rows = read_chain()
        self.send_json(200, {"ok": True, "chain": rows[-200:], "verify": verify(rows, *self._anchor())})

    def get_verify(self) -> None:
        if not self.internal():
            return self.send_json(401, {"ok": False, "error": "unauthorized"})
        with LOCK:
            self.send_json(200, {"ok": True, **verify(read_chain(), *self._anchor())})

    def post_reset(self) -> None:
        if not self.admin():
            return self.send_json(401, {"ok": False, "error": "reset needs the audit admin key"})
        with LOCK:
            reset()
        self.send_json(200, {"ok": True})


if __name__ == "__main__":
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    mac_key()
    serve(Handler, int(os.environ.get("PORT", "8300")))
