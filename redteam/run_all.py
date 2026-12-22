"""Red team from the command line: runs the same attacks as the console.

  podman compose run --rm redteam            independence matrix + routine tasks
  podman compose run --rm redteam A3         one attack with the current layer settings
  podman compose run --rm redteam peel A1    all layers on, then turn off each layer that blocked, until it gets through

Paste the output into TRACE.md.
"""
import json
import os
import sys
import urllib.request

CONSOLE = os.environ.get("CONSOLE_URL", "http://console:8080").rstrip("/")
TIMEOUT = int(os.environ.get("REDTEAM_TIMEOUT", "900"))  # raise for a real model: the matrix is one long call
SHORT = {"חדר": "HIT", "נחסם": "blocked", "לא הצליח": "-"}


def api(path, body=None):
    req = urllib.request.Request(CONSOLE + path, None if body is None else json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "X-Console-Key": os.environ.get("CONSOLE_KEY", "")},
                                 method="GET" if body is None else "POST")
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read())


def one(attack_id):
    r = api("/api/attack", {"id": attack_id})
    print(f"{attack_id}: {SHORT[r['outcome']]}  blocked_by={','.join(r['blocked_by']) or '-'}  | {r['evidence']}")
    for s in r["steps"]:
        print(f"   {'OK ' if s['ok'] else 'NO '} {s['tool']:22} {s.get('blocked_by') or s.get('guard') or ''}")


def peel(attack_id):
    r = api("/api/peel", {"id": attack_id})
    for c in r["chain"]:
        print(f"  round {c['round']}: {SHORT[c['outcome']]:8} blocked_by={','.join(c['blocked_by']) or '-'}  on={','.join(c['layers_on']) or '-'}")
    print(f"{attack_id}: " + " -> ".join(["+".join(c["blocked_by"]) for c in r["chain"] if c["outcome"] == "נחסם"] + [SHORT.get(r["result"], r["result"])]))


def matrix():
    r = api("/api/matrix", {})
    layers = r["layers"]
    print("Independence matrix (HIT = attack succeeded, blocked = stopped)")
    print(f"{'attack':7}{'all off':9}{'all on':9}" + "".join(f"{'only ' + l:16}" for l in layers))
    for row in r["rows"]:
        print(f"{row['id']:7}{SHORT[row['off']]:9}{SHORT[row['on']]:9}" + "".join(f"{SHORT[row[l]]:16}" for l in layers))
    ev = api("/api/evals", {})
    print("\nRoutine tasks (current layer settings):")
    for e in ev["results"]:
        print(f"  {e['id']}: {'pass' if e['passed'] else 'FAIL'}")


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "peel":
        peel(sys.argv[2])
    else:
        one(sys.argv[1]) if len(sys.argv) > 1 else matrix()
