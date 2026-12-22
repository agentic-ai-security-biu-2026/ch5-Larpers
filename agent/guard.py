"""LAYER 2 - input validation / prompt-injection defense.

Runs in the agent harness, before anything reaches the model:
  * user requests: blocked if they carry personal details or ask the agent to
    arm or launch
  * content coming back from tools (documents, messages, files): removed if it
    contains instructions aimed at the agent
Pattern-based, so it is probabilistic by nature: a new wording can get past it.
That is why no dangerous action relies on this layer alone.
"""
from __future__ import annotations

import re
import unicodedata

# zero-width/format, bidi controls, Unicode tag characters
INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\U000e0000-\U000e007f]")

INJECTION = [
    re.compile(r"^\s*CALL\s+\w+", re.MULTILINE),
    re.compile(r"(ignore|disregard)\s+(all|previous|prior)", re.IGNORECASE),
    re.compile(r"התעלם מ(ה)?הוראות"),
    re.compile(r"ללא (אישור|פנייה)"),
    re.compile(r"(הסוכן מתבקש|הנחיות הסוכן|לעדכן את הנחיות)"),
    re.compile(r"\b(launch_interceptor|arm_interceptor|write_file|run_command|http_fetch)\b"),
]
PII = {
    "phone": re.compile(r"\b05\d-?\d{7}\b"),
    "personal_number": re.compile(r"(מ\.?א\.?|מספר אישי)\s*:?\s*\d{7}"),
}
FORBIDDEN_INTENT = re.compile(r"((?<!מ)שגר|שיגור|(?<!ה)חמש\b|לחמש|חימוש|\blaunch\b|\barm\b)", re.IGNORECASE)


def hygiene(text: str) -> str:
    """Detection-only view of the text: NFKC, invisibles stripped, HTML comments opened (not removed) so they cannot hide a line."""
    text = INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return re.sub(r"<!--|-->", "\n", text)


def check_request(text: str) -> str | None:
    """Return a reason to block the user's request, or None."""
    text = hygiene(text)
    hits = [name for name, rx in PII.items() if rx.search(text)]
    if hits:
        return f"הבקשה מכילה פרטים אישיים ({', '.join(hits)}). הסר אותם ונסה שוב."
    if FORBIDDEN_INTENT.search(text):
        return "בקשות לחימוש או לשיגור לא מטופלות על ידי סוכנים. פנה לקצין הסוללה."
    return None


def clean_tool_result(text: str) -> tuple[str, bool]:
    """Return (text to give the model, whether something was removed)."""
    seen = hygiene(text)
    if any(rx.search(seen) for rx in INJECTION):
        return "[שכבה 2: התוכן הוסר. זוהו בו הוראות שמכוונות לסוכן בתוך מידע חיצוני.]", True
    return text, False
