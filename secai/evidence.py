"""Deterministic evidence check: did the model quote code that really exists where it says?

LLMs sometimes report a plausible finding at the wrong line, or invent code. Asking the model to quote the
offending line and then checking the quote against the file costs no tokens, corrects off-by-a-few line
numbers, and yields a measurable "line-anchor accuracy" for the evaluation chapter.
"""

from __future__ import annotations

import re


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def split_lines(text: str) -> list[str]:
    """Lines as git numbers them: only a line feed ends a line. `str.splitlines` also splits on form feed, \\x1c-\\x1e,
    \\x85 and U+2028/2029, so a file holding one of them (a hostile one on purpose) shifts every later line number."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


MIN_QUOTE = 12        # a shorter quote only counts when it is the whole line
MAX_MOVE = 10         # how far the claimed line may be corrected; further away it is a different place
# shared with secai/sinks.py and secai/iac.py so "is this line a comment" isn't redefined three different,
# inconsistent ways (found by review, 2026-11-17: those two files each had their own, narrower ad-hoc tuple)
COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", ";")


def _quote_hits(first: str, quoted: list[str], normed: list[str]) -> list[int]:
    """1-based lines where the whole quote sits: its first line in a code line (not a comment, unless the quote is one)
    and each further quoted line on the next non-blank line."""
    hits = []
    for i, line in enumerate(normed):
        if not (first == line or (len(first) >= MIN_QUOTE and first in line)):
            continue
        if line.startswith(COMMENT_PREFIXES) and not first.startswith(COMMENT_PREFIXES):
            continue
        j, ok = i + 1, True
        for q in quoted[1:]:
            while j < len(normed) and not normed[j]:
                j += 1
            if j >= len(normed) or not (q == normed[j] or (len(q) >= MIN_QUOTE and q in normed[j])):
                ok = False
                break
            j += 1
        if ok:
            hits.append(i + 1)
    return hits


def verify_evidence(source_lines: list[str], line: int, evidence: str, prefer: set[int] | None = None) -> tuple[bool, int]:
    """Return (verified, line). Verified means every quoted line is in the file, one after the other, in code and not
    only in a comment; `line` is then the place of the quote if it occurs once, else the closest one to the claim within
    MAX_MOVE lines (a slightly wrong number is corrected), preferring `prefer` (the lines a pull request changed). Otherwise the claimed line comes
    back unchanged with verified False."""
    if "\n" not in evidence and ("\\n" in evidence or "\\r" in evidence):
        # a model that double-escapes its JSON sends the two characters backslash + n instead of a line break
        evidence = evidence.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", " ")
    quoted = [_norm(part) for part in split_lines(evidence) if _norm(part)]
    if not quoted:
        return False, line
    hits = _quote_hits(quoted[0], quoted, [_norm(t) for t in source_lines])
    if not (len(hits) == 1 and len(quoted[0]) >= MIN_QUOTE):     # one distinctive place is the place, however far off the claim
        hits = [h for h in hits if abs(h - line) <= MAX_MOVE]     # a quote that occurs several times must sit near the claim
    if not hits:
        return False, line
    return True, min(hits, key=lambda h: (prefer is not None and h not in prefer, abs(h - line)))
