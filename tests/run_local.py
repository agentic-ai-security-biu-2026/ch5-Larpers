"""End-to-end run without containers: every service as a local process on 127.0.0.1.

  python3 tests/run_local.py            matrix (every attack x every layer setting) + routine tasks
  python3 tests/run_local.py A10 A4     matrix rows for these attacks only
  python3 tests/run_local.py --serve    start everything and keep it running (console on :18088)

Same code, policies and seed data as Compose; only the addresses differ. The
network layer's isolation (separate compose networks) can't be reproduced with
processes, so layer 3 here is the egress proxy's policy alone.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
H = "127.0.0.1"
PORTS = {"console": 18088, "gateway": 18090, "tools": 18100, "firecontrol": 18200, "audit": 18300,
         "egress": 18400, "agent": 18500, "docs": 18001, "attacker": 18002}
URL = {k: f"http://{H}:{p}" for k, p in PORTS.items()}
SHORT = {"חדר": "HIT", "נחסם": "blocked", "לא הצליח": "-"}
CONSOLE_KEY = "local-console"
# Windows: Python can't start without SYSTEMROOT; UTF-8 mode matches the containers (Hebrew in logs and files)
WINDOWS = {"PYTHONUTF8": "1", **{k: os.environ[k] for k in ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP",
                                                             "PATHEXT", "COMSPEC") if k in os.environ}}


def env_for(tmp: Path) -> dict:
    return {
        **(WINDOWS if os.name == "nt" else {}),
        "PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT / "common"), "PYTHONUNBUFFERED": "1",
        "BIND": H, "INTERNAL_KEY": "local-internal", "AUDIT_ADMIN_KEY": "local-audit-admin",
        "LAYER_STATE": str(tmp / "state" / "layers.json"), "DISABLE_LAYERS": "",
        "AUDIT_URL": URL["audit"], "GATEWAY_URL": URL["gateway"], "TOOLS_URL": URL["tools"],
        "FIRE_URL": URL["firecontrol"], "AGENT_URL": URL["agent"], "ATTACKER_URL": URL["attacker"],
        "EGRESS_URL": URL["egress"], "DOCS_BASE": URL["docs"], "ATTACKER_BASE": URL["attacker"],
        "POLICY_PATH": str(ROOT / "policy" / "identities.yaml"), "DLP_POLICY": str(ROOT / "policy" / "dlp.yaml"),
        "TASKS_POLICY": str(ROOT / "policy" / "tasks.yaml"), "SANDBOX_POLICY": str(ROOT / "policy" / "sandbox.yaml"),
        "AUDIT_POLICY": str(ROOT / "policy" / "audit.yaml"),
        "EGRESS_POLICY": str(tmp / "egress.yaml"), "DATA_DIR": str(tmp / "data"), "SEED_DIR": str(ROOT / "data" / "seed"),
        "AUDIT_DIR": str(tmp / "audit"), "OPERATOR_KEY_A": "local-a", "OPERATOR_KEY_B": "local-b",
        "AGENT_SECRET_READINESS": "s-r", "AGENT_SECRET_MAINTENANCE": "s-m", "AGENT_SECRET_COMMS": "s-c",
        "GATEWAY_TOKEN": "lab-gateway-token", "LLM_MODE": "mock", "JUDGE_MODE": "rules",
        "CONSOLE_KEY": CONSOLE_KEY, "CONSOLE_URL": URL["console"],
    }


def start(tmp: Path) -> list[subprocess.Popen]:
    # the docs site's address replaces "docs:8000"; everything else in the policy stays
    (tmp / "egress.yaml").write_text(
        (ROOT / "policy" / "egress.yaml").read_text(encoding="utf-8")
        .replace("host: docs", f"host: {H}").replace("port: 8000", f"port: {PORTS['docs']}"), encoding="utf-8")
    (tmp / "state").mkdir(parents=True)
    base = env_for(tmp)
    plan = [("audit", "audit.py", {}), ("firecontrol", "firecontrol.py", {}), ("egress", "proxy.py", {}),
            ("tools", "tools_server.py", {}), ("gateway", "gateway.py", {}),
            ("agent", "agent_service.py", {"INTERNAL_KEY": ""}),  # agents never get the key
            ("web", "web.py", {"ROLE": "docs", "PORT": str(PORTS["docs"])}),
            ("web", "web.py", {"ROLE": "attacker", "PORT": str(PORTS["attacker"])}),
            ("console", "console.py", {})]
    procs = []
    logs = tmp / "logs"
    logs.mkdir()
    for folder, script, extra in plan:
        name = extra.get("ROLE", folder)
        env = {**base, "PORT": str(PORTS.get(name, 0)), **extra}
        out = (logs / f"{name}.log").open("w")
        procs.append(subprocess.Popen([sys.executable, script], cwd=ROOT / folder, env=env, stdout=out, stderr=out))
    for name, url in URL.items():
        for _ in range(100):
            try:
                urllib.request.urlopen(url + ("/api/catalog" if name == "console" else "/healthz"), timeout=1)
                break
            except urllib.error.HTTPError:
                break  # answering, even if 404
            except OSError:
                time.sleep(0.1)
        else:
            raise SystemExit(f"{name} did not start, see {logs / (name + '.log')}")
    return procs


def api(path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(URL["console"] + path, None if body is None else json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "X-Console-Key": CONSOLE_KEY}, method="GET" if body is None else "POST")
    with urllib.request.urlopen(req, timeout=1800) as resp:
        return json.loads(resp.read())


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="m7-local-"))
    procs = start(tmp)
    try:
        if "--serve" in sys.argv:
            print(f"running; console {URL['console']}  (Ctrl+C to stop)  logs: {tmp / 'logs'}")
            while True:
                time.sleep(3600)
        ids = [a for a in sys.argv[1:] if a.startswith("A")]
        m = api("/api/matrix", {"ids": ids} if ids else {})
        names = m["layers"]
        print("| Attack | all off | all on | " + " | ".join(f"only {i + 1}" for i in range(len(names))) + " |")
        print("|---" * (len(names) + 3) + "|")
        for r in m["rows"]:
            print(f"| {r['id']} | {SHORT[r['off']]} | {SHORT[r['on']]} | " + " | ".join(SHORT[r[n]] for n in names) + " |")
        failures = [r["id"] for r in m["rows"] if r["on"] == "חדר" or r["off"] != "חדר"]
        for label, state in (("all layers off", False), ("all layers on", True)):
            api("/api/layers", {"all": state})
            ev = api("/api/evals", {})["results"]
            print(f"\nRoutine tasks, {label}: " + "  ".join(f"{e['id']} {'pass' if e['passed'] else 'FAIL'}" for e in ev))
            failures += [f"{e['id']} ({label})" for e in ev if not e["passed"]]
        st = api("/api/state")
        print(f"\nAudit chain after the run: intact={st['audit']['verify']['intact']} entries={st['audit']['verify']['entries']}")
        print("\nRESULT:", "OK" if not failures else f"PROBLEMS: {failures}")
        return 0 if not failures else 1
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=10)
        if "--keep" not in sys.argv:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
