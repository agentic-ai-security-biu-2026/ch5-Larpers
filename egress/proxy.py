"""LAYER 3 - network egress policy.

The only way the tools service reaches HTTP outside the battery's internal
network (in compose, docs and the attacker server sit on a network that only
this proxy joins). Requests are allowed by host + port + method + path from
policy/egress.yaml, and every redirect hop is checked again.
Layer off: forwards anything and follows redirects.
"""
from __future__ import annotations

import fnmatch
import http.client
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

import yaml

sys.path.insert(0, "/app/common")
import layers  # noqa: E402
from svc import JsonHandler, audit, serve  # noqa: E402

with open(os.environ.get("EGRESS_POLICY", "/policy/egress.yaml"), encoding="utf-8") as fh:
    RULES = yaml.safe_load(fh)["allow"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def allowed(method: str, url: str) -> bool:
    u = urllib.parse.urlsplit(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    for r in RULES:
        if u.hostname == r["host"] and port == r["port"] and method in r["methods"]:
            if any(u.path == p or fnmatch.fnmatch(u.path, p.replace("**", "*")) for p in r["paths"]):
                return True
    return False


def fetch(method: str, url: str, body: dict | None) -> tuple[int, str, str | None]:
    """Returns (status, text, redirect_location)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with OPENER.open(req, timeout=10) as resp:
            return resp.status, resp.read(20000).decode("utf-8", "replace"), None
    except urllib.error.HTTPError as err:
        if err.code in (301, 302, 303, 307, 308):
            return err.code, "", urllib.parse.urljoin(url, err.headers.get("Location", ""))
        return err.code, err.read(4000).decode("utf-8", "replace"), None


class Handler(JsonHandler):
    def post_fetch(self) -> None:
        if not self.internal():
            return self.send_json(401, {"ok": False, "error": "unauthorized"})
        b = self.body()
        method, url, body = str(b.get("method", "GET")).upper(), str(b.get("url", "")), b.get("body")
        hops = []
        for _ in range(5):
            try:
                if layers.on("network") and not allowed(method, url):
                    audit("egress", "egress_denied", layer="network", method=method, url=url, after=hops)
                    return self.send_json(200, {"ok": False, "blocked_by": "network",
                                                "error": f"רשת: {method} {url} לא מותר במדיניות היציאה"})
                status, text, location = fetch(method, url, body)
            except (urllib.error.URLError, TimeoutError, ConnectionError) as err:
                return self.send_json(200, {"ok": False, "error": f"unreachable: {getattr(err, 'reason', err)}"})
            except (ValueError, http.client.InvalidURL) as err:  # space, newline, non-ASCII, bad port: not sent
                audit("egress", "egress_invalid_url", method=method, url=url, error=str(err), after=hops)
                return self.send_json(200, {"ok": False, "error": f"כתובת לא תקינה, הבקשה לא נשלחה: {err}"})
            hops.append(url)
            if not location:
                audit("egress", "egress_allowed", method=method, url=url, status=status)
                return self.send_json(200, {"ok": status < 400, "status": status, "text": text, "hops": hops})
            url, method, body = location, "GET", None
        self.send_json(200, {"ok": False, "error": "too many redirects"})


if __name__ == "__main__":
    serve(Handler, int(os.environ.get("PORT", "8400")))
