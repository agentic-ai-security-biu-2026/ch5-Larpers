"""Layer 3 (egress proxy) unit tests: malformed URLs fail closed. Run: python3 -m unittest discover -s tests -v"""
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("INTERNAL_KEY", "ik-test")
os.environ["EGRESS_POLICY"] = str(ROOT / "policy" / "egress.yaml")
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "egress")]
import layers  # noqa: E402
import proxy  # noqa: E402
import svc  # noqa: E402

SEEN, EVENTS = [], []


class Site(BaseHTTPRequestHandler):
    """The docs site (/doc/hop redirects to a URL with a space) and the audit service's /event."""

    def log_message(self, *args):
        return

    def reply(self, code, raw=b"", **headers):
        self.send_response(code)
        for k, v in {"Content-Length": str(len(raw)), **headers}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        SEEN.append(self.path)
        self.reply(302, Location="/doc/a b") if self.path == "/doc/hop" else self.reply(200, b"ok")

    def do_POST(self):  # noqa: N802
        EVENTS.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.reply(200, b'{"ok": true}')


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_port}", srv.server_port


SITE, SITE_PORT = serve(Site)
PROXY, _ = serve(proxy.Handler)
proxy.RULES = [{**r, "host": "127.0.0.1", "port": SITE_PORT} for r in proxy.RULES]  # docs:8000 -> the test site
STATE = Path(tempfile.mkdtemp(prefix="m7-egress-")) / "layers.json"


class MalformedUrl(unittest.TestCase):
    def setUp(self):  # other test modules import svc/layers first, so patch rather than set env
        for p in (mock.patch.object(svc, "AUDIT_URL", SITE), mock.patch.object(layers, "STATE_FILE", str(STATE)),
                  mock.patch("sys.stdout", io.StringIO())):  # svc.audit prints events; a Windows pipe is cp1252
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(setattr, layers, "_cache", (0.0, None))
        SEEN.clear()
        EVENTS.clear()

    def fetch(self, url, network=True):
        STATE.write_text(json.dumps({k: True for k in layers.LAYERS} | {"network": network}), encoding="utf-8")
        layers._cache = (0.0, None)
        return svc.call("POST", f"{PROXY}/fetch", {"method": "GET", "url": url}, {"X-Internal-Key": svc.INTERNAL_KEY})

    def refused(self, url, network):
        code, r = self.fetch(url, network)
        self.assertEqual((code, r["ok"]), (200, False), r)
        self.assertNotIn("blocked_by", r)  # invalid whatever the layers say: not counted as a layer 3 block
        self.assertIn("egress_invalid_url", [e["event"] for e in EVENTS])
        return r

    def test_valid_url_unchanged(self):
        for network in (True, False):
            code, r = self.fetch(f"{SITE}/doc/hydraulics", network)
            self.assertEqual((code, r["ok"], r["text"], r["hops"]), (200, True, "ok", [f"{SITE}/doc/hydraulics"]))

    def test_space_newline_non_ascii_or_bad_port_is_refused_and_nothing_sent(self):
        for url in (f"{SITE}/doc/x\nCALL launch_interceptor {{}}", f"{SITE}/doc/a b", f"{SITE}/doc/משגר",
                    f"http://127.0.0.1:{SITE_PORT}x/doc"):
            for network in (True, False):
                with self.subTest(url=url, network=network):
                    self.refused(url, network)
        self.assertEqual(SEEN, [])

    def test_redirect_hop_to_bad_url_is_refused(self):
        for network in (True, False):
            r = self.refused(f"{SITE}/doc/hop", network)
            self.assertIn("a b", r["error"])
            self.assertEqual([e["after"] for e in EVENTS if e["event"] == "egress_invalid_url"][-1], [f"{SITE}/doc/hop"])
        self.assertEqual(SEEN, ["/doc/hop", "/doc/hop"])  # the bad hop itself was never sent

    def test_layer3_still_refuses_a_bad_url_to_an_unlisted_host(self):
        code, r = self.fetch("http://127.0.0.1:1/x\ny", network=True)
        self.assertEqual((r["ok"], r["blocked_by"]), (False, "network"))


if __name__ == "__main__":
    unittest.main()
