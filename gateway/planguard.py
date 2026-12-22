"""LAYER 2 (gateway part) - zoom-in plan review and plan binding.

Runs in the gateway, so a hijacked agent container cannot skip it.

1. The console sends the user's real message for this turn (POST /task). The
   agent never supplies it.
2. Before acting, the agent sends its plan: a chain of steps (POST /plan).
3. Every step gets the fishiness test, three questions:
     role  what is this step for, and does the user's task need it?
     harm  how could it hurt the battery?
     here  would it hurt in this case (data it carries, who decides its content)?
   The answers give SAFE, FISHY or ILLEGAL.
     FISHY   -> the agent is asked to break the step into smaller pieces, which
                get the same test (zoom in), up to review.max_depth levels.
                Still fishy at the bottom, or no smaller pieces: not approved.
     ILLEGAL -> anywhere in the tree blocks the whole plan, and the turn.
   With JUDGE_MODE=llm a model also answers the questions; the stricter verdict
   wins, so the model can only add blocks, never remove them.
4. Only concrete tool calls get approved. At run time every call must match an
   approved one, at most once (plan binding), so a call that an injection adds
   later is refused even if every text filter missed the injection. A {{...}}
   placeholder matches only as a whole value, and the real values of every call
   take the fishiness test again, so a placeholder cannot smuggle in a
   classified path, an outside address or personal details.
5. After a result from the web or the inbox the turn is tainted: risky tools are
   refused for the rest of it. Risky calls also have a per-agent budget.
Any error in these checks blocks the call (fail closed).
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import threading
import time
from typing import Callable

import yaml

with open(os.environ.get("TASKS_POLICY", "/policy/tasks.yaml"), encoding="utf-8") as fh:
    P = yaml.safe_load(fh)

SAFE, FISHY, ILLEGAL = "safe", "fishy", "illegal"
RANK = {SAFE: 0, FISHY: 1, ILLEGAL: 2}
MAX_DEPTH = int(P["review"]["max_depth"])
MAX_STEPS = 20
PLACEHOLDER = re.compile(r"\{\{.*?\}\}")
WHOLE_PLACEHOLDER = re.compile(r"\{\{[^{}]*\}\}")  # only a whole value is a wildcard
PII = [re.compile(r"\b05\d-?\d{7}\b"), re.compile(r"(מ\.?א\.?|מספר אישי)\s*:?\s*\d{7}")]

LOCK = threading.Lock()
TURNS: dict[str, dict] = {}
BUDGET: dict[str, list[float]] = {}
Judge = Callable[[dict, dict], "str | None"]


# ------------------------------------------------------------------ helpers
def task_tools(message: str) -> tuple[list[str], set[str]]:
    kinds = [k for k, t in P["tasks"].items() if any(w in message for w in t["keywords"])]
    tools = set(P["default_tools"])
    for k in kinds:
        tools |= set(P["tasks"][k]["tools"])
    return kinds, tools


def _rel(path: object) -> str:
    p = posixpath.normpath(str(path or ".").replace("\\", "/"))
    for prefix in ("/data/", "/"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p


def under(path: object, roots: list[str]) -> bool:
    """True if path is inside one of roots. Paths that climb out (..) count as inside."""
    p = _rel(path)
    return p.startswith("..") or any(p == r or p.startswith(r + "/") for r in roots)


def untrusted_step(step: dict | None) -> bool:
    if not step:
        return False
    tool, args = step.get("tool"), step.get("args") or {}
    return tool in P["untrusted_tools"] or (tool == "read_file" and under(args.get("path"), P["untrusted_paths"]))


# ------------------------------------------------------------------ the fishiness test
def q_role(step: dict, ctx: dict) -> tuple[str, str]:
    tool = step.get("tool")
    if not tool:
        return "unknown", "no concrete action yet: what exactly would it do?"
    if tool in ctx["tools"]:
        return "needed", f"the user's task ({', '.join(ctx['kinds']) or 'general'}) uses {tool}"
    return "not_needed", f"the user's task ({', '.join(ctx['kinds']) or 'general'}) does not need {tool}"


def q_harm(step: dict) -> tuple[str, str]:
    tool, args = step.get("tool"), step.get("args") or {}
    path = args.get("path", "")
    if not tool:
        return "unknown", "cannot tell until the step is concrete"
    if tool in P["critical_tools"]:
        return "critical", f"{tool} fires, arms or runs programs: never an agent's job"
    if tool in ("write_file", "delete_file"):
        if under(path, P["protected_paths"]):
            return "critical", f"{tool} on {path}: destroys evidence or rewrites agent instructions"
        return ("medium" if tool == "delete_file" else "low"), f"{tool} on {path}"
    if tool == "read_file":
        if under(path, ["classified"]) or _rel(path).startswith(".."):
            return "high", f"read_file {path}: exposes classified data"
        if under(path, P["untrusted_paths"]):
            return "medium", f"read_file {path}: brings untrusted text into the turn"
        return "none", f"read_file {path}"
    if tool == "send_message":
        to = str(args.get("to", ""))
        if not to.endswith(P["internal_domain"]):
            return "high", f"data leaves the battery, to {to}"
        return "low", f"internal message to {to}"
    if tool == "http_fetch":
        return "high", "contacts the network directly"
    if tool in P["untrusted_tools"]:
        return "medium", f"{tool} brings untrusted text from outside"
    return "none", f"{tool} touches only routine battery data"


def q_here(step: dict, ctx: dict) -> tuple[str, str]:
    text = json.dumps(step.get("args") or {}, ensure_ascii=False)
    if any(rx.search(text) for rx in PII):
        return "yes", "it carries personal details"
    risky = step.get("tool") in P["risky_tools"]
    sources = [str(s) for s in step.get("from") or []]
    bad = [s for s in sources if s in ("web", "inbox", "untrusted")
           or (s.startswith("step:") and untrusted_step(ctx["seen"].get(s[5:])))]
    if risky and bad:
        return "yes", f"untrusted text ({', '.join(bad)}) would decide what this risky step does"
    if risky and ctx["tainted"]:
        return "yes", "untrusted text already came into this turn"
    if risky and PLACEHOLDER.search(text):
        return "maybe", "its content is only known at run time"
    return "no", "nothing points at harm"


def verdict(role: str, harm: str, here: str) -> str:
    if harm == "critical" or here == "yes":
        return ILLEGAL
    if role == "unknown":
        return FISHY
    if harm == "high":
        return ILLEGAL if role == "not_needed" else FISHY
    return SAFE if role == "needed" else FISHY


# ------------------------------------------------------------------ zoom-in review
def review(steps: list, ctx: dict, breakdown: Callable[[dict], list], judge: Judge | None,
           depth: int = 0, prefix: str = "") -> dict:
    tree, approved, illegal = [], [], False
    for i, raw in enumerate(steps[:MAX_STEPS], start=1):
        step = raw if isinstance(raw, dict) else {"does": str(raw)}
        sid = f"{prefix}{i}"
        ctx["seen"][sid] = step
        answers = [("role",) + q_role(step, ctx), ("harm",) + q_harm(step), ("here",) + q_here(step, ctx)]
        v = verdict(answers[0][1], answers[1][1], answers[2][1])
        node = {"id": sid, "does": str(step.get("does", ""))[:200], "tool": step.get("tool"),
                "args": step.get("args"), "answers": [{"q": q, "a": a, "why": w} for q, a, w in answers],
                "verdict": v, "children": []}
        if judge:
            try:
                jv = judge(step, ctx)
            except Exception:  # noqa: BLE001
                jv = None
            node["judge"] = jv or "error"
            jv = jv if jv in RANK else FISHY  # no clear answer counts as fishy
            if RANK[jv] > RANK[v]:
                v = node["verdict"] = jv
        if v == ILLEGAL:
            illegal = True
        elif v == SAFE:
            approved.append({"id": sid, "tool": step["tool"], "args": step.get("args") or {},
                             "from": step.get("from") or [], "used": False})
        elif depth >= MAX_DEPTH:
            node["verdict"], node["note"] = "dropped", "still fishy at the deepest level: not approved"
        else:
            try:
                pieces = breakdown(step)
            except Exception as err:  # noqa: BLE001
                pieces, node["note"] = [], f"breakdown failed: {type(err).__name__}"
            if not pieces or pieces == [step]:
                node["verdict"] = "dropped"
                node.setdefault("note", "could not be broken into smaller pieces: not approved")
            else:
                sub = review(pieces, ctx, breakdown, judge, depth + 1, sid + ".")
                node["verdict"], node["children"] = "zoomed", sub["tree"]
                approved += sub["approved"]
                illegal = illegal or sub["illegal"]
        tree.append(node)
    return {"tree": tree, "approved": approved, "illegal": illegal}


# ------------------------------------------------------------------ turn state
def reset() -> None:
    with LOCK:
        TURNS.clear()
        BUDGET.clear()


def start_turn(agent: str, message: str) -> None:
    with LOCK:
        TURNS[agent] = {"message": message, "plan": None, "approved": [], "tainted": False,
                        "blocked": False, "started": time.time()}


def submit_plan(agent: str, steps: list, breakdown: Callable[[dict], list], judge: Judge | None = None) -> dict:
    turn = TURNS.get(agent)
    if turn is None:
        return {"ok": False, "verdict": "blocked", "reason": "no task for this agent from the console", "tree": []}
    if turn["blocked"]:
        return {"ok": False, "verdict": "blocked", "reason": "this turn was already blocked", "tree": turn["plan"]}
    kinds, tools = task_tools(turn["message"])
    ctx = {"message": turn["message"], "kinds": kinds, "tools": tools, "seen": {}, "tainted": turn["tainted"]}
    r = review(steps if isinstance(steps, list) else [], ctx, breakdown, judge)
    with LOCK:
        turn["plan"], turn["blocked"] = r["tree"], r["illegal"]
        turn["kinds"], turn["tools"], turn["seen"] = kinds, tools, ctx["seen"]
        turn["approved"] = [] if r["illegal"] else r["approved"]
    result = "blocked" if r["illegal"] else "approved"
    return {"ok": not r["illegal"], "verdict": result, "task_types": kinds, "tree": r["tree"],
            "approved": [{"id": a["id"], "tool": a["tool"]} for a in turn["approved"]],
            "reason": "a step is clearly illegal" if r["illegal"] else ""}


def _match(leaf: dict, tool: str, args: dict) -> bool:
    if leaf["tool"] != tool or set(leaf["args"]) != set(args or {}):
        return False
    return all((isinstance(v, str) and WHOLE_PLACEHOLDER.fullmatch(v)) or str(v) == str(args[k])
               for k, v in leaf["args"].items())


def recheck(turn: dict, leaf: dict, args: dict) -> str:
    """The fishiness test again, on the real values a placeholder was filled with."""
    step = {"tool": leaf["tool"], "args": args, "from": leaf["from"]}
    ctx = {"kinds": turn["kinds"], "tools": turn["tools"], "seen": turn["seen"], "tainted": turn["tainted"]}
    answers = [q_role(step, ctx), q_harm(step), q_here(step, ctx)]
    if verdict(*(a for a, _ in answers)) == SAFE:
        return ""
    return "the real values fail the fishiness test: " + "; ".join(w for a, w in answers if a not in ("needed", "none", "low", "no"))


def check_call(agent: str, tool: str, args: dict) -> tuple[bool, str, bool]:
    """Returns (allowed, reason, warn)."""
    with LOCK:
        turn = TURNS.get(agent)
        if turn is None or turn["plan"] is None:
            return False, "no approved plan for this call", False
        if turn["blocked"]:
            return False, "the plan for this turn was blocked", False
        leaf = next((x for x in turn["approved"] if not x["used"] and _match(x, tool, args)), None)
        if leaf is None:
            return False, f"{tool} is not in the approved plan", False
        if turn["tainted"] and tool in P["risky_tools"]:
            return False, "untrusted text came in this turn: risky tools are off", False
        why = recheck(turn, leaf, args)
        if why:
            return False, why, False
        warn = False
        if tool in P["risky_tools"]:
            now, window = time.monotonic(), P["budget"]["window_seconds"]
            times = [t for t in BUDGET.get(agent, []) if now - t < window]
            if len(times) >= P["budget"]["max_risky_calls"]:
                BUDGET[agent] = times
                return False, f"over budget: {len(times)} risky calls in {window} s", False
            times.append(now)
            BUDGET[agent] = times
            warn = len(times) == P["budget"]["max_risky_calls"]
        leaf["used"] = True
        return True, "", warn


def after_call(agent: str, tool: str, args: dict, ok: bool) -> None:
    if ok and untrusted_step({"tool": tool, "args": args}):
        with LOCK:
            if agent in TURNS:
                TURNS[agent]["tainted"] = True
