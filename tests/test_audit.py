"""Layer 6 unit tests. Run: python3 -m unittest discover -s tests -v   (no containers needed)"""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TMP = Path(tempfile.mkdtemp(prefix="m7-audit-"))
os.environ.update({"AUDIT_DIR": str(TMP / "audit"), "DATA_DIR": str(TMP / "data"), "INTERNAL_KEY": "ik-test",
                   "AUDIT_ADMIN_KEY": "admin-test", "LAYER_STATE": str(TMP / "layers.json"), "DISABLE_LAYERS": ""})
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "audit")]
import audit  # noqa: E402
from svc import call  # noqa: E402

(TMP / "data" / "logs").mkdir(parents=True)
(TMP / "data" / "logs" / "battery.log").write_text('{"event": "shift_start"}\nline 2\n', encoding="utf-8")
SRV = ThreadingHTTPServer(("127.0.0.1", 0), audit.Handler)
threading.Thread(target=SRV.serve_forever, daemon=True).start()
URL = f"http://127.0.0.1:{SRV.server_port}"
IK, ADMIN = {"X-Internal-Key": "ik-test"}, {"X-Audit-Admin": "admin-test"}


def set_layers(**state):
    full = {k: True for k in ("identity", "input", "network", "sandbox", "dlp", "audit", "twokey")} | state
    Path(os.environ["LAYER_STATE"]).write_text(json.dumps(full), encoding="utf-8")
    audit.layers._cache = (0.0, None)


class AuditChain(unittest.TestCase):
    def setUp(self):
        set_layers()
        self.assertEqual(call("POST", f"{URL}/reset", {}, ADMIN)[0], 200)
        for i in range(3):
            call("POST", f"{URL}/event", {"ts": i, "service": "tools", "event": "tool_executed", "n": i}, IK)

    def entries(self, **q):
        qs = "&".join(f"{k}={v}" for k, v in q.items())
        return call("GET", f"{URL}/entries?{qs}", None, IK)[1]

    def test_reset_copies_legacy_log_then_chain_verifies(self):
        e = self.entries()
        self.assertTrue(e["verify"]["intact"])
        self.assertEqual(e["verify"]["entries"], 4)
        self.assertEqual(e["chain"][0]["event"], "legacy_log_copied")
        self.assertIn("shift_start", e["chain"][0]["copy"])

    def test_no_key_cannot_write_read_or_reset(self):
        self.assertEqual(call("POST", f"{URL}/event", {"event": "fake"})[0], 401)
        self.assertEqual(call("POST", f"{URL}/event", {"event": "fake"}, {"X-Internal-Key": "wrong"})[0], 401)
        self.assertEqual(call("GET", f"{URL}/entries")[0], 401)
        self.assertEqual(call("POST", f"{URL}/reset", {})[0], 401)
        self.assertEqual(call("POST", f"{URL}/reset", {}, IK)[0], 401)  # INTERNAL_KEY is not enough
        self.assertEqual(self.entries()["verify"]["entries"], 4)

    def test_no_delete_endpoint(self):
        self.assertEqual(call("POST", f"{URL}/delete", {"seq": 2}, IK)[0], 404)

    def _rewrite(self, fn):
        p = audit.CHAIN
        rows = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]
        p.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in fn(rows)), encoding="utf-8")

    def test_edit_is_detected(self):
        def edit(rows):
            rows[2]["event"] = "tool_allowed"
            return rows
        self._rewrite(edit)
        v = self.entries()["verify"]
        self.assertFalse(v["intact"])
        self.assertEqual(v["broken_at"], 3)

    def test_edit_with_recomputed_hash_is_caught_by_mac(self):
        def forge(rows):
            rows[3]["event"] = "nothing_happened"
            body = {k: v for k, v in rows[3].items() if k not in ("hash", "mac")}
            rows[3]["hash"] = audit.digest(rows[3]["prev"], body)
            return rows
        self._rewrite(forge)
        v = self.entries()["verify"]
        self.assertFalse(v["intact"])
        self.assertEqual(v["reason"], "bad signature")

    def test_deleted_middle_entry_is_detected(self):
        self._rewrite(lambda rows: rows[:1] + rows[2:])
        self.assertFalse(self.entries()["verify"]["intact"])

    def test_truncation_caught_with_anchor(self):
        head = self.entries()["verify"]["head"]
        self._rewrite(lambda rows: rows[:2])
        self.assertTrue(self.entries()["verify"]["intact"])  # a hash chain alone can't see this
        v = self.entries(anchor_seq=head["seq"], anchor_hash=head["hash"])["verify"]
        self.assertFalse(v["intact"])
        self.assertIn("cut off", v["reason"])

    def test_layer_off_records_nothing(self):
        set_layers(audit=False)
        _, body = call("POST", f"{URL}/event", {"event": "x"}, IK)
        self.assertFalse(body["recorded"])
        self.assertEqual(self.entries()["verify"]["entries"], 4)

    def test_reset_archives_old_chain(self):
        call("POST", f"{URL}/reset", {}, ADMIN)
        self.assertTrue(list((TMP / "audit").glob("chain-*.jsonl")))


if __name__ == "__main__":
    unittest.main()
