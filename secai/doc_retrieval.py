"""Which parts of a long design document to show the judge for one requirement.

A design may be up to 0.5 MB per file (the limit AWS Security Agent documents), far more than a small model can read in
one request. Instead of cutting the document blindly, the sections are ranked against the requirement and its criteria
with BM25 (plain keyword scoring: BEIR, arXiv 2104.08663, found it a strong zero-shot baseline that dense retrievers
often fail to beat), and the best ones are sent in their original order until the budget is used.

Only the VIEW is shortened. The quote check still runs on the whole document, so a quote can never come from text
the judge did not see, and a quote that is not in the document is still rejected. Silence in the excerpts is not
evidence of absence: the judge is told the document is longer, and an unanswered condition stays `needs_review`.
No dependencies and no network.
"""

from __future__ import annotations

import math
import re
from collections import Counter

DEFAULT_BUDGET = 24_000          # characters (about 6k tokens) of document per judge call
CHUNK_CHARS = 1_800
_WORD = re.compile(r"[a-z0-9][a-z0-9_.-]*")
_STOP = {"the", "a", "an", "and", "or", "of", "to", "in", "is", "are", "be", "that", "for", "on", "with", "as", "by", "it",
         "this", "must", "if", "not", "no", "design", "demonstrates", "compliant", "evidence", "insufficient", "report",
         "needs_review", "list", "items", "stated", "do", "does", "mark", "applicable", "use", "from", "at", "any", "all"}


def _terms(text: str) -> list[str]:
    return [w for w in _WORD.findall(text.lower()) if w not in _STOP and len(w) > 2]


def split_sections(text: str, chunk_chars: int = CHUNK_CHARS) -> list[str]:
    """Pieces of the document: at markdown headings and blank lines, long paragraphs cut at sentence ends."""
    pieces: list[str] = []
    for block in re.split(r"\n(?=#{1,6} )|\n\s*\n", text):
        block = block.strip("\n")
        if not block.strip():
            continue
        while len(block) > chunk_chars:
            cut = max(block.rfind(". ", 0, chunk_chars), block.rfind("\n", 0, chunk_chars))
            cut = cut + 1 if cut > chunk_chars // 3 else chunk_chars
            pieces.append(block[:cut].strip())
            block = block[cut:].strip()
        if block:
            pieces.append(block)
    # a heading alone is useless to the judge: keep it with what follows
    merged: list[str] = []
    for piece in pieces:
        if merged and re.fullmatch(r"#{1,6} [^\n]*", merged[-1]):
            merged[-1] = merged[-1] + "\n" + piece
        else:
            merged.append(piece)
    return merged


def rank_sections(sections: list[str], query: str, k1: float = 1.5, b: float = 0.75) -> list[float]:
    """BM25 score of every section for the query."""
    docs = [_terms(s) for s in sections]
    n = len(docs)
    avg = (sum(len(d) for d in docs) / n) if n else 0
    df = Counter(t for d in docs for t in set(d))
    q = set(_terms(query))
    scores = []
    for d in docs:
        tf = Counter(d)
        score = 0.0
        for t in q:
            if t in tf:
                idf = math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
                score += idf * tf[t] * (k1 + 1) / (tf[t] + k1 * (1 - b + b * len(d) / (avg or 1)))
        scores.append(score)
    return scores


def select_excerpts(text: str, query: str, budget: int = DEFAULT_BUDGET) -> tuple[str, bool]:
    """(view, shortened). The whole text when it fits; otherwise the best-ranked sections in document order."""
    if len(text) <= budget:
        return text, False
    sections = split_sections(text)
    scores = rank_sections(sections, query)
    order = sorted(range(len(sections)), key=lambda i: (-scores[i], i))
    chosen, used = [], 0
    for i in order:
        if used + len(sections[i]) + 2 > budget:
            continue
        chosen.append(i)
        used += len(sections[i]) + 2
    if not chosen:                                           # one section alone exceeds the budget: its start is the best we can do
        return sections[order[0]][:budget], True
    return "\n\n".join(sections[i] for i in sorted(chosen)), True
