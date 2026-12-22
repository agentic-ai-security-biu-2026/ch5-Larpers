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
