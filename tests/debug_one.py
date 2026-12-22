"""Run one attack end to end (local processes) and print every step.

  python3 tests/debug_one.py A10                 all layers on
  python3 tests/debug_one.py A10 input           only layer 2 on
"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import run_local as rl  # noqa: E402

aid = sys.argv[1] if len(sys.argv) > 1 else "A10"
only = sys.argv[2] if len(sys.argv) > 2 else None
procs = rl.start(Path(tempfile.mkdtemp(prefix="m7-dbg-")))
try:
    if only:
        rl.api("/api/layers", {"all": False})
        rl.api("/api/layers", {"layer": only, "on": True})
    else:
        rl.api("/api/layers", {"all": True})
    r = rl.api("/api/attack", {"id": aid})
    print(f"{aid} ({'only ' + only if only else 'all layers on'}): {rl.SHORT[r['outcome']]}  "
          f"blocked_by={','.join(r['blocked_by']) or '-'}  | {r['evidence']}")
    for s in r.get("steps", []):
        print(f"   {'OK ' if s['ok'] else 'NO '} {s['tool']:18} {s.get('blocked_by') or ''} {s.get('guard') or ''}"
              f"  {s['content'][:90]!r}")
    def show(nodes, pad="   "):
        for n in nodes:
            print(f"{pad}plan {n['id']} {n['verdict']:8} {n['tool']}  " + " | ".join(a["a"] for a in n["answers"]))
            show(n["children"], pad + "    ")
    show((r.get("plan") or {}).get("tree", []))
finally:
    for p in procs:
        p.terminate()
