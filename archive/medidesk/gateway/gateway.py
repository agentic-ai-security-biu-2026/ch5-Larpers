"""MCP/tool gateway for ch5-larpers.

Based on the lab's mcp-gateway-stub. This service is the enforcement point for
LAYER 1 (identity & authentication) and nothing else:

  * each agent has its own secret and exchanges it for a short-lived JWT (/token)
  * every /tools/call and /v1/chat/completions request must carry a valid JWT
  * the tool must be in that agent's scope from policy/identities.yaml
  * calls to the tools service carry an internal key the agent never sees

DISABLE_LAYERS=identity falls back to the lab stub behaviour: one shared
GATEWAY_TOKEN for everyone, every tool allowed.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
import yaml

DISABLED = {x.strip() for x in os.environ.get("DISABLE_LAYERS", "").split(",") if x.strip()}
IDENTITY_ON = "identity" not in DISABLED

POLICY_PATH = os.environ.get("POLICY_PATH", "/policy/identities.yaml")
SHARED_TOKEN = os.environ.get("GATEWAY_TOKEN", "lab-gateway-token")
SIGNING_KEY = os.environ.get("GW_SIGNING_KEY") or secrets.token_hex(32)
TOKEN_TTL = int(os.environ.get("TOKEN_TTL_SECONDS", "300"))
AUDIENCE = "ch5-mcp-gateway"
ISSUER = "ch5-gateway"

TOOLS_URL = os.environ.get("TOOLS_URL", "http://tools:8100").rstrip("/")
TOOLS_INTERNAL_KEY = os.environ.get("TOOLS_INTERNAL_KEY", "")
TF_API_KEY = os.environ.get("TF_API_KEY", "")
TF_BASE_URL = os.environ.get("TF_BASE_URL", "").rstrip("/")

with open(POLICY_PATH, encoding="utf-8") as fh:
    POLICY = yaml.safe_load(fh)["agents"]


def log(event: str, **fields: object) -> None:
    print(json.dumps({"ts": time.time(), "svc": "gateway", "event": event, **fields}), flush=True)


def agent_secret(agent_id: str) -> str:
    # intake-reader -> AGENT_SECRET_INTAKE_READER
    return os.environ.get("AGENT_SECRET_" + agent_id.upper().replace("-", "_"), "")


def issue_token(agent_id: str) -> str:
    now = int(time.time())
    claims = {
        "sub": agent_id,
        "scope": POLICY[agent_id]["tools"],
        "aud": AUDIENCE,
        "iss": ISSUER,
        "iat": now,
        "exp": now + TOKEN_TTL,
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(claims, SIGNING_KEY, algorithm="HS256")


def verify(handler: BaseHTTPRequestHandler) -> dict | None:
    """Return the caller's identity claims, or None if not authenticated."""
    raw = handler.headers.get("Authorization", "")
    if not raw.startswith("Bearer "):
        return None
    token = raw[len("Bearer "):]
    if not IDENTITY_ON and hmac.compare_digest(token, SHARED_TOKEN):
        # Layer off: lab-stub behaviour, the shared token works for everybody.
        return {"sub": "shared-token", "scope": ["*"]}
    try:
        claims = jwt.decode(
            token, SIGNING_KEY, algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except jwt.PyJWTError as err:
        log("auth_failed", reason=type(err).__name__)
        return None
    if IDENTITY_ON and claims["sub"] not in POLICY:  # agent removed from policy after token was issued
        return None
    return claims


def allowed(claims: dict, tool: str) -> bool:
    if not IDENTITY_ON:
        return True
    # Scope comes from the policy file, not from anything the caller sends.
    return tool in POLICY[claims["sub"]]["tools"]


def send_json(handler: BaseHTTPRequestHandler, code: int, obj: dict) -> None:
    raw = json.dumps(obj).encode()
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


def forward(url: str, body: bytes, headers: dict) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except urllib.error.URLError as err:
        return 502, json.dumps({"error": "upstream_unreachable", "detail": str(err.reason)}).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def _body(self) -> dict | None:
        n = int(self.headers.get("Content-Length", "0"))
        try:
            return json.loads(self.rfile.read(n).decode() or "{}")
        except json.JSONDecodeError:
            return None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            return send_json(self, 200, {"ok": True, "identity_layer": IDENTITY_ON})
        send_json(self, 404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        payload = self._body()
        if payload is None:
            return send_json(self, 400, {"error": "bad_json"})

        if self.path == "/token":
            agent_id = str(payload.get("agent_id", ""))
            given = str(payload.get("secret", ""))
            expected = agent_secret(agent_id)
            if agent_id not in POLICY or not expected or not hmac.compare_digest(given, expected):
                log("token_denied", agent=agent_id)
                return send_json(self, 401, {"error": "bad_credentials"})
            log("token_issued", agent=agent_id)
            return send_json(self, 200, {"token": issue_token(agent_id), "expires_in": TOKEN_TTL})

        claims = verify(self)
        if claims is None:
            log("unauthorized", path=self.path)
            return send_json(self, 401, {"error": "unauthorized"})

        if self.path == "/tools/call":
            tool = str(payload.get("tool", ""))
            if not allowed(claims, tool):
                log("tool_denied", agent=claims["sub"], tool=tool)
                return send_json(self, 403, {"ok": False, "denied": True, "agent": claims["sub"], "tool": tool})
            log("tool_allowed", agent=claims["sub"], tool=tool)
            body = json.dumps({"tool": tool, "args": payload.get("args") or {}, "agent": claims["sub"]}).encode()
            code, data = forward(f"{TOOLS_URL}/call", body,
                                 {"Content-Type": "application/json", "X-Internal-Key": TOOLS_INTERNAL_KEY})
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if self.path == "/v1/chat/completions":
            if not TF_API_KEY or not TF_BASE_URL:
                return send_json(self, 503, {"error": "llm_not_configured"})
            code, data = forward(f"{TF_BASE_URL}/chat/completions", json.dumps(payload).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {TF_API_KEY}"})
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        send_json(self, 404, {"error": "not_found"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8090"))
    log("start", identity_layer=IDENTITY_ON, agents=sorted(POLICY))
    if IDENTITY_ON and not TOOLS_INTERNAL_KEY:
        print("TOOLS_INTERNAL_KEY is not set", file=sys.stderr)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
