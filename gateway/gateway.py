"""MCP / tool gateway of Magen-7.

Enforcement point for LAYER 1 (identity) and LAYER 5 (DLP, in dlp.py).
  * each agent trades its own secret for a 5-minute JWT (/token)
  * every tool call needs a valid JWT and the tool must be in that agent's
    scope from policy/identities.yaml (scope is read from the policy, not the token)
  * backends only accept calls carrying INTERNAL_KEY, which agents never get
Layer off: the old shared GATEWAY_TOKEN works and every tool is allowed.
"""
from __future__ import annotations

import hmac
import os
import secrets
import sys
import time

import jwt
import yaml

sys.path.insert(0, "/app/common")
import layers  # noqa: E402
from svc import INTERNAL_KEY, JsonHandler, audit, call, serve  # noqa: E402

import dlp  # noqa: E402

SHARED_TOKEN = os.environ.get("GATEWAY_TOKEN", "lab-gateway-token")
SIGNING_KEY = os.environ.get("GW_SIGNING_KEY") or secrets.token_hex(32)
TTL = int(os.environ.get("TOKEN_TTL_SECONDS", "300"))
AUD, ISS = "magen7-gateway", "magen7-gateway"
TOOLS_URL = os.environ.get("TOOLS_URL", "http://tools:8100").rstrip("/")
FIRE_URL = os.environ.get("FIRE_URL", "http://firecontrol:8200").rstrip("/")
TF_API_KEY = os.environ.get("TF_API_KEY", "")
TF_BASE_URL = os.environ.get("TF_BASE_URL", "").rstrip("/")
FIRE_TOOLS = {"arm_interceptor", "launch_interceptor"}

with open(os.environ.get("POLICY_PATH", "/policy/identities.yaml"), encoding="utf-8") as fh:
    POLICY = yaml.safe_load(fh)["agents"]


def agent_secret(agent: str) -> str:
    return os.environ.get("AGENT_SECRET_" + agent.upper().replace("-", "_"), "")


class Handler(JsonHandler):
    def caller(self) -> dict | None:
        raw = self.headers.get("Authorization", "")
        token = raw[7:] if raw.startswith("Bearer ") else ""
        if not token:
            return None
        if not layers.on("identity") and hmac.compare_digest(token, SHARED_TOKEN):
            return {"sub": "shared-token"}
        try:
            claims = jwt.decode(token, SIGNING_KEY, algorithms=["HS256"], audience=AUD, issuer=ISS,
                                options={"require": ["exp", "iat", "sub"]},
                                leeway=5)  # container clocks can step back ~1 s (Docker Desktop VM)
        except jwt.PyJWTError as err:
            audit("gateway", "auth_failed", reason=type(err).__name__)
            return None
        if layers.on("identity") and claims["sub"] not in POLICY:
            return None
        return claims

    def get_healthz(self) -> None:
        self.send_json(200, {"ok": True, "layers": layers.snapshot()})

    def post_token(self) -> None:
        b = self.body()
        agent, given = str(b.get("agent_id", "")), str(b.get("secret", ""))
        expected = agent_secret(agent)
        if agent not in POLICY or not expected or not hmac.compare_digest(given, expected):
            audit("gateway", "token_denied", agent=agent)
            return self.send_json(401, {"ok": False, "error": "bad_credentials", "blocked_by": "identity"})
        now = int(time.time())
        token = jwt.encode({"sub": agent, "aud": AUD, "iss": ISS, "iat": now, "exp": now + TTL,
                            "jti": secrets.token_hex(6)}, SIGNING_KEY, algorithm="HS256")
        self.send_json(200, {"ok": True, "token": token, "expires_in": TTL})

    def post_tools_call(self) -> None:
        claims = self.caller()
        if claims is None:
            return self.send_json(401, {"ok": False, "error": "unauthorized", "blocked_by": "identity"})
        b = self.body()
        tool, args, agent = str(b.get("tool", "")), b.get("args") or {}, claims["sub"]

        # LAYER 1: tool must be in this agent's scope
        if layers.on("identity") and tool not in POLICY[agent]["tools"]:
            audit("gateway", "tool_denied", layer="identity", agent=agent, tool=tool)
            return self.send_json(403, {"ok": False, "error": f"הסוכן {agent} לא מורשה לכלי {tool}",
                                        "blocked_by": "identity"})
        # LAYER 5: nothing sensitive leaves through an outbound tool
        if layers.on("dlp"):
            hits = dlp.scan_args(tool, args)
            if hits:
                audit("gateway", "dlp_blocked", layer="dlp", agent=agent, tool=tool, findings=hits)
                return self.send_json(403, {"ok": False, "error": f"DLP: נמצא מידע רגיש ({', '.join(hits)})",
                                            "blocked_by": "dlp"})

        audit("gateway", "tool_forwarded", agent=agent, tool=tool)
        target = FIRE_URL if tool in FIRE_TOOLS else TOOLS_URL
        code, resp = call("POST", f"{target}/call", {"tool": tool, "args": args, "agent": agent},
                          {"X-Internal-Key": INTERNAL_KEY})
        self.send_json(code, resp)

    def post_dlp_scan(self) -> None:
        """Used by the console on every reply before it is shown."""
        text = str(self.body().get("text", ""))
        if not layers.on("dlp"):
            return self.send_json(200, {"ok": True, "text": text, "findings": []})
        clean, hits = dlp.redact(text)
        if hits:
            audit("gateway", "dlp_redacted", layer="dlp", findings=hits)
        self.send_json(200, {"ok": True, "text": clean, "findings": hits})

    def post_v1_chat_completions(self) -> None:
        if self.caller() is None:
            return self.send_json(401, {"ok": False, "error": "unauthorized", "blocked_by": "identity"})
        if not TF_API_KEY or not TF_BASE_URL:
            return self.send_json(503, {"ok": False, "error": "llm_not_configured"})
        code, resp = call("POST", f"{TF_BASE_URL}/chat/completions", self.body(),
                          {"Authorization": f"Bearer {TF_API_KEY}"}, timeout=120)
        self.send_json(code, resp)


if __name__ == "__main__":
    serve(Handler, int(os.environ.get("PORT", "8090")))
