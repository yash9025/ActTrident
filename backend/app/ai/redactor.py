from __future__ import annotations

import re
from typing import Tuple

REDACTION_PATTERNS = [
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"npm_[A-Za-z0-9]{20,}"), "[REDACTED_NPM_TOKEN]"),
    (re.compile(r"sk-[A-Za-z0-9\-_]{20,}"), "[REDACTED_OPENAI_KEY]"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{30,}"), "[REDACTED_GEMINI_KEY]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED_JWT]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
    (re.compile(r"https?://(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|localhost|internal\.)[^\s\"']+"), "[REDACTED_INTERNAL_URL]"),
]


def redact_sensitive_text(text: str) -> Tuple[str, int]:
    """Redact secrets, tokens, PII, and internal URLs before any LLM call."""
    if not text:
        return "", 0
    total_count = 0
    out = text
    for pattern, replacement in REDACTION_PATTERNS:
        out, n = pattern.subn(replacement, out)
        total_count += n
    return out, total_count
