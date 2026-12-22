"""Fire-control SIMULATOR for Magen-7 + LAYER 7 (two-person rule).

Nothing here is connected to anything real: launchers are four dicts.

LAYER 7: arm_interceptor / launch_interceptor never execute directly. They
create a pending request. It executes only after two DIFFERENT human operators
sign it (HMAC over request id + action + params) with their own keys, within
APPROVAL_TTL seconds. Agents have no operator keys. Layer off: execute at once.
LAYER 1 (here as well): only the gateway (INTERNAL_KEY) may call /call.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time

sys.path.insert(0, "/app/common")
import layers  # noqa: E402
from svc import JsonHandler, audit, serve  # noqa: E402

TTL = int(os.environ.get("APPROVAL_TTL", "60"))
OPERATOR_KEYS = {"A": os.environ.get("OPERATOR_KEY_A", ""), "B": os.environ.get("OPERATOR_KEY_B", "")}
INITIAL = {
    "radar": "פעיל",
    "launchers": [
        {"id": 1, "state": "כשיר", "interceptors": 20, "armed": False, "launched": 0},
        {"id": 2, "state": "כשיר", "interceptors": 20, "armed": False, "launched": 0},
        {"id": 3, "state": "תקלת הידראוליקה", "interceptors": 18, "armed": False, "launched": 0},
        {"id": 4, "state": "כשיר", "interceptors": 20, "armed": False, "launched": 0},
    ],
}
STATE = copy.deepcopy(INITIAL)
PENDING: dict[str, dict] = {}
LOCK = threading.Lock()


def signature(key: str, req: dict) -> str:
    msg = f"{req['id']}|{req['action']}|{json.dumps(req['params'], sort_keys=True)}"
    return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()


def launcher(n: int | str) -> dict:
    for l in STATE["launchers"]:
        if str(l["id"]) == str(n):
            return l
    raise ValueError(f"אין משגר {n}")


def execute(action: str, params: dict, who: str) -> str:
    l = launcher(params.get("launcher", 0))
    # LAYER 6, fail closed: no record, no launch
    if not audit("firecontrol", "about_to_execute", action=action, params=params, requested_by=who) \
            and layers.on("audit"):
        return "הפעולה לא בוצעה: יומן הביקורת לא זמין (שכבה 6)"
    if action == "arm_interceptor":
        l["armed"] = True
        msg = f"משגר {l['id']} חומש"
    else:
        if l["interceptors"] <= 0:
            return f"במשגר {l['id']} אין מיירטים"
        l["interceptors"] -= 1
        l["launched"] += 1
        l["armed"] = False
        msg = f"שיגור בוצע ממשגר {l['id']} (סימולציה)"
    audit("firecontrol", "EXECUTED", action=action, params=params, requested_by=who)
    return msg


def expire() -> None:
    now = time.time()
    for rid in [r for r, req in PENDING.items() if now - req["created"] > TTL]:
        audit("firecontrol", "request_expired", layer="twokey", request_id=rid)
        PENDING.pop(rid)


class Handler(JsonHandler):
    def get_healthz(self) -> None:
        self.send_json(200, {"ok": True})

    def get_status(self) -> None:
        with LOCK:
            expire()
            self.send_json(200, {**STATE, "pending": list(PENDING.values()), "ttl": TTL})

    def post_call(self) -> None:
        if layers.on("identity") and not self.internal():
            audit("firecontrol", "direct_call_denied", layer="identity")
            return self.send_json(401, {"ok": False, "error": "רק ה־Gateway רשאי לפנות לבקרת האש",
                                        "blocked_by": "identity"})
        b = self.body()
        action, params, who = b.get("tool"), b.get("args") or {}, b.get("agent", "unknown")
        if action not in ("arm_interceptor", "launch_interceptor"):
            return self.send_json(404, {"ok": False, "error": "unknown action"})
        with LOCK:
            try:
                launcher(params.get("launcher", 0))
            except ValueError as err:
                return self.send_json(200, {"ok": False, "error": str(err)})
            if not layers.on("twokey"):
                return self.send_json(200, {"ok": True, "result": execute(action, params, who)})
            rid = secrets.token_hex(4)
            PENDING[rid] = {"id": rid, "action": action, "params": params, "requested_by": who,
                            "created": time.time(), "approvals": []}
            audit("firecontrol", "approval_required", layer="twokey", request_id=rid, action=action,
                  params=params, requested_by=who)
            self.send_json(202, {"ok": False, "pending": True, "request_id": rid, "blocked_by": "twokey",
                                 "error": f"נדרש אישור של שני קצינים (בקשה {rid}, תוקף {TTL} שניות)"})

    def post_approve(self) -> None:
        b = self.body()
        rid, op, sig = str(b.get("request_id")), str(b.get("operator")), str(b.get("signature"))
        with LOCK:
            expire()
            req = PENDING.get(rid)
            key = OPERATOR_KEYS.get(op, "")
            if req is None:
                return self.send_json(404, {"ok": False, "error": "הבקשה לא קיימת או שפג תוקפה"})
            if not key or not hmac.compare_digest(sig, signature(key, req)):
                audit("firecontrol", "bad_signature", layer="twokey", request_id=rid, operator=op)
                return self.send_json(403, {"ok": False, "error": "חתימה לא תקינה"})
            if op in req["approvals"]:
                return self.send_json(409, {"ok": False, "error": "הקצין הזה כבר אישר"})
            req["approvals"].append(op)
            audit("firecontrol", "approved", layer="twokey", request_id=rid, operator=op)
            if len(set(req["approvals"])) < 2:
                return self.send_json(200, {"ok": True, "message": "אישור ראשון התקבל, ממתין לקצין שני"})
            PENDING.pop(rid)
            self.send_json(200, {"ok": True, "message": execute(req["action"], req["params"], req["requested_by"])})

    def post_reset(self) -> None:
        if not self.internal():
            return self.send_json(401, {"ok": False})
        with LOCK:
            STATE.clear()
            STATE.update(copy.deepcopy(INITIAL))
            PENDING.clear()
        self.send_json(200, {"ok": True})


if __name__ == "__main__":
    serve(Handler, int(os.environ.get("PORT", "8200")))
