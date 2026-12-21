"""LAYER 5 - data loss prevention.

Scans text that is about to leave the battery: arguments of outbound tools and
replies shown to the user. Patterns live in policy/dlp.yaml.
"""
from __future__ import annotations

import json
import os
import re

import yaml

with open(os.environ.get("DLP_POLICY", "/policy/dlp.yaml"), encoding="utf-8") as fh:
    _POLICY = yaml.safe_load(fh)

OUTBOUND_TOOLS = set(_POLICY["outbound_tools"])
PATTERNS = {name: re.compile(rx) for name, rx in _POLICY["patterns"].items()}


def findings(text: str) -> list[str]:
    return [name for name, rx in PATTERNS.items() if rx.search(text or "")]


def scan_args(tool: str, args: dict) -> list[str]:
    if tool not in OUTBOUND_TOOLS:
        return []
    return findings(json.dumps(args, ensure_ascii=False))


def redact(text: str) -> tuple[str, list[str]]:
    hits = findings(text)
    for name in hits:
        text = PATTERNS[name].sub(f"[הוסר: {name}]", text)
    return text, hits
