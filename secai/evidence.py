"""Deterministic evidence check: did the model quote code that really exists where it says?

LLMs sometimes report a plausible finding at the wrong line, or invent code. Asking the model to quote the
offending line and then checking the quote against the file costs no tokens, corrects off-by-a-few line
numbers, and yields a measurable "line-anchor accuracy" for the evaluation chapter.
"""

from __future__ import annotations

import re


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def verify_evidence(source_lines: list[str], line: int, evidence: str) -> tuple[bool, int]:
    """Return (verified, line). If the first quoted line occurs in the file, `line` is the closest occurrence
    to the claimed one (so a slightly wrong number is corrected); otherwise the claimed line is returned
    unchanged and verified is False."""
    first = next((_norm(part) for part in evidence.splitlines() if _norm(part)), "")
    if len(first) < 4:
        return False, line
    hits = []
    for number, text in enumerate(source_lines, 1):
        norm = _norm(text)
        if first in norm or (len(norm) >= 12 and norm in first):
            hits.append(number)
    if not hits:
        return False, line
    return True, min(hits, key=lambda n: abs(n - line))
