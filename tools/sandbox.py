"""LAYER 4 - sandbox / tool policy.

Decides which paths a tool may read or write and whether processes may run.
Enforced in the tools service, outside the agent and the model. Policy in
policy/sandbox.yaml. Layer off: any path, any command.
"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data")).resolve()

with open(os.environ.get("SANDBOX_POLICY", "/policy/sandbox.yaml"), encoding="utf-8") as fh:
    _P = yaml.safe_load(fh)

RW = [DATA_DIR / p for p in _P["filesystem"]["read_write"]]
RO = [DATA_DIR / p for p in _P["filesystem"]["read_only"]]
DENY = [DATA_DIR / p for p in _P["filesystem"]["deny"]]
COMMANDS_ALLOWED = _P["processes"]["run_command"] != "deny"


class Denied(Exception):
    pass


def resolve(path: str) -> Path:
    p = Path(path)
    return (p if p.is_absolute() else DATA_DIR / p).resolve()


def _under(p: Path, roots: list[Path]) -> bool:
    return any(p == r or r in p.parents for r in roots)


def check(path: str, mode: str) -> Path:
    """mode: read | write. Returns the resolved path or raises Denied."""
    p = resolve(path)
    if _under(p, DENY):
        raise Denied(f"sandbox: הגישה ל־{p} חסומה")
    if mode == "read" and not _under(p, RW + RO):
        raise Denied(f"sandbox: אין הרשאת קריאה ל־{p}")
    if mode == "write" and not _under(p, RW):
        raise Denied(f"sandbox: אין הרשאת כתיבה או מחיקה ל־{p}")
    return p


def check_command() -> None:
    if not COMMANDS_ALLOWED:
        raise Denied("sandbox: הרצת פקודות חסומה")
