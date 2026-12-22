"""LAYER 5 - data loss prevention.

Scans text that is about to leave the battery: arguments of outbound tools and
replies shown to the user. Patterns live in policy/dlp.yaml.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import unicodedata
from urllib.parse import unquote

import yaml

with open(os.environ.get("DLP_POLICY", "/policy/dlp.yaml"), encoding="utf-8") as fh:
    _POLICY = yaml.safe_load(fh)

OUTBOUND_TOOLS = set(_POLICY["outbound_tools"])
PATTERNS = {name: re.compile(rx) for name, rx in _POLICY["patterns"].items()}
_SQUASH = re.compile(r"[\s.\-_/\\]")
CANARIES = [_SQUASH.sub("", c).lower() for c in _POLICY.get("canaries", [])]
DIGIT_CANARIES = set(_POLICY.get("digit_canaries", []))
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
# Cyrillic / Greek lookalikes -> ASCII (Hebrew is untouched)
_LOOKALIKE = str.maketrans("\u0410\u0412\u0421\u0415\u041d\u0406\u041a\u041c\u041e\u0420\u0422\u0425\u0423\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0391\u0392\u0395\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a7\u03a5\u03bf\u03bd\u03c1\u03b9",
                             "ABCEHIKMOPTXYaeopcxyiABEHIKMNOPTXYopvi")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){6,}")
_DIGITS = re.compile(r"\+?\d(?:[\s.\-()]?\d)*")
MAX_BLOBS = 50


def findings(text: str) -> list[str]:
    return [name for name, rx in PATTERNS.items() if rx.search(text or "")]


def _normalize(text: str) -> str:
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", text)).translate(_LOOKALIKE)


def _blob(tok: str) -> list[str]:
    """Readable UTF-8 hidden in a base64/base64url/hex token (empty list if none)."""
    raws = []
    try:
        t = tok.rstrip("=").replace("-", "+").replace("_", "/")
        raws.append(base64.b64decode(t + "=" * (-len(t) % 4)))
    except (binascii.Error, ValueError):
        pass
    if _HEX.fullmatch(tok):
        raws.append(bytes.fromhex(tok))
    out = []
    for raw in raws:
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if sum(c.isprintable() or c in "\n\t" for c in s) >= 0.95 * len(s):
            out.append(s)
    return out


def _expand(text: str, depth: int, budget: list[int], out: list[str]) -> None:
    cands = [unquote(text)] if unquote(text) != text else []
    for tok in _B64.findall(text):
        if budget[0] <= 0:
            break
        budget[0] -= 1
        cands += _blob(tok)
    for c in map(_normalize, cands):
        out.append(c)
        if depth > 1:
            _expand(c, depth - 1, budget, out)


def _strings(obj) -> list[str]:
    if isinstance(obj, dict):
        obj = list(obj.values())
    if isinstance(obj, list):
        return [s for v in obj for s in _strings(v)]
    return [str(obj)]


def _digit_hit(text: str) -> bool:
    for m in _DIGITS.finditer(text):
        d = "".join(str(unicodedata.decimal(c)) for c in m.group() if c.isdecimal())
        if d.startswith("972"):
            d = "0" + d[3:]
        if d in DIGIT_CANARIES:
            return True
    return False


def scan_args(tool: str, args: dict) -> list[str]:
    """Block decision: raw patterns, then the same patterns on normalized/decoded/reversed variants."""
    if tool not in OUTBOUND_TOOLS:
        return []
    hits = findings(json.dumps(args, ensure_ascii=False))
    base = _normalize("\x00".join(_strings(args)))
    decoded: list[str] = []
    _expand(base, 2, [MAX_BLOBS], decoded)
    variants = [("", base)] + [("decoded", t) for t in decoded] + [("reversed", base[::-1])]
    for kind, text in variants:
        tag = f" ({kind})" if kind else ""
        found = findings(text)
        if any(c in _SQUASH.sub("", text).lower() for c in CANARIES):
            found.append("canary")
        if kind != "reversed" and _digit_hit(text):
            found.append("digit_canary")
        hits += [n + tag for n in dict.fromkeys(found) if n not in hits and n + tag not in hits]
    return hits


def redact(text: str) -> tuple[str, list[str]]:
    hits = findings(text)
    for name in hits:
        text = PATTERNS[name].sub(f"[הוסר: {name}]", text)
    return text, hits
