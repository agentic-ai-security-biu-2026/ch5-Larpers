"""Which defense layers are on.

The console writes /state/layers.json (mounted read-only into the services, never
into the agent). If the file is missing, DISABLE_LAYERS from the environment is used.
This file only decides on/off for demos; each layer enforces itself.
"""
from __future__ import annotations

import json
import os
import time

LAYERS = ["identity", "input", "network", "sandbox", "dlp", "audit", "twokey"]
STATE_FILE = os.environ.get("LAYER_STATE", "/state/layers.json")
_cache: tuple[float, dict | None] = (-1.0, None)


def snapshot() -> dict:
    global _cache
    now = time.monotonic()  # not time.time(): container clocks can step back (Docker Desktop VM)
    if now - _cache[0] > 0.3 or _cache[1] is None:
        try:
            with open(STATE_FILE, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            data = None
        _cache = (now, data)
    data = _cache[1]
    off = {x.strip() for x in os.environ.get("DISABLE_LAYERS", "").split(",") if x.strip()}
    return {name: bool(data[name]) if data and name in data else name not in off for name in LAYERS}


def on(name: str) -> bool:
    return snapshot()[name]


# Operator kill switch: not a layer. /state/kill.json is written only by the console.
KILL_FILE = os.path.join(os.path.dirname(STATE_FILE), "kill.json")
_kill: tuple[float, bool] = (-1.0, False)


def killed() -> bool:
    global _kill
    now = time.monotonic()
    if now - _kill[0] > 0.3:
        try:
            with open(KILL_FILE, encoding="utf-8") as fh:
                _kill = (now, bool(json.load(fh).get("on")))
        except (OSError, ValueError):
            _kill = (now, False)
    return _kill[1]
