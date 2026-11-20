"""Module 4: once a finding is confirmed, search the rest of the repo for the same vulnerable pattern - one
verified bug becomes a search vector for its siblings, the way a single-file-at-a-time review would otherwise
only catch a duplicated bug once.

Idea: Lazarus-AI/clearwing (MIT, https://github.com/Lazarus-AI/clearwing, commit `975c23d`,
`clearwing/sourcehunt/variant_loop.py`'s "Variant Hunter Loop") - ask the model for a cheap regex + a one-line
description from the verified finding, then grep the codebase for structural matches, excluding the finding's
own file:line. Re-implemented here for secai's own `Finding` model and file-walking convention
(`code_scan.iter_source_files`, not clearwing's own `os.walk` loop); no code copied, see docs/related_work.md §22.

The results are new UNVERIFIED candidate findings (no `verdict` set) - this module only proposes where to look
again, it never confirms anything itself; the caller still runs them through the normal triage/verify pass."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel

from .code_scan import iter_source_files
from .evidence import split_lines
from .models import Finding

MAX_FILE_SIZE = 1_000_000          # skip huge generated/vendored files that happen to dodge iter_source_files' filters
MAX_MATCHES = 50                   # a pattern that matches more than this is too broad to be a useful hypothesis list
MAX_LINE_LEN = 2_000                # an LLM-written regex is untrusted; cap the input to bound worst-case backtracking


class VariantPattern(BaseModel):
    grep_regex: str
    semantic_description: str


PATTERN_SYSTEM = (
    "You turn one confirmed vulnerability into a search pattern for finding the SAME bug class elsewhere in the "
    "same codebase. Given the finding, return a single-line regular expression that matches the vulnerable "
    "pattern (match the vulnerable API call or construct itself, not the specific variable names; prefer broad "
    "over narrow - a human reviewer will weed out false positives) and a one-sentence description of what a "
    "match means for whoever reviews it next."
)


class _StructuredLLM(Protocol):
    def structured(self, system: str, user: str, schema: type) -> VariantPattern: ...


def generate_pattern(finding: Finding, llm: _StructuredLLM) -> VariantPattern | None:
    """Ask the model for a search pattern from one already-confirmed finding. None on any LLM failure or an
    empty pattern - the caller should treat that the same as "no variants found", not an error."""
    user = (f"Confirmed finding:\nfile: {finding.file}\nline: {finding.line}\ncwe: {finding.cwe or 'n/a'}\n"
            f"message: {finding.message}\ncode:\n{finding.snippet}")
    try:
        pattern = llm.structured(PATTERN_SYSTEM, user, VariantPattern)
    except Exception:
        return None
    return pattern if pattern.grep_regex else None


def search_variants(root: Path, pattern: VariantPattern, exclude_file: str,
                     exclude_line: int) -> list[tuple[str, int, str]]:
    """(file, line, matched line text) for every other place under `root` that matches `pattern.grep_regex`,
    skipping the finding's own file:line and any file over MAX_FILE_SIZE, capped at MAX_MATCHES."""
    try:
        rx = re.compile(pattern.grep_regex)
    except re.error:
        return []
    matches: list[tuple[str, int, str]] = []
    for path in iter_source_files(root):
        try:
            if path.stat().st_size > MAX_FILE_SIZE:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        for i, line in enumerate(split_lines(text), 1):
            if rel == exclude_file and i == exclude_line:
                continue
            if rx.search(line[:MAX_LINE_LEN]):
                matches.append((rel, i, line.strip()))
                if len(matches) >= MAX_MATCHES:
                    return matches
    return matches


def find_variants(root: Path, finding: Finding, llm: _StructuredLLM) -> list[Finding]:
    """New, UNVERIFIED candidate Findings at locations structurally similar to one already-confirmed `finding`
    elsewhere in `root`. Each needs the normal triage/verification pass like any other finding - this only
    proposes where to look again, not called from anywhere in the pipeline yet (see docs/related_work.md §22
    for the wiring left as future work: a `review --variants` opt-in, run once per confirmed true_positive)."""
    pattern = generate_pattern(finding, llm)
    if pattern is None:
        return []
    hits = search_variants(root, pattern, finding.file, finding.line)
    return [Finding(id=f"{finding.id}-variant-{i}", source="variant-search",
                    rule_id=f"variant-of:{finding.rule_id}", file=f, line=ln, severity=finding.severity,
                    message=f"{pattern.semantic_description} (same pattern as {finding.file}:{finding.line})",
                    cwe=finding.cwe, snippet=text)
            for i, (f, ln, text) in enumerate(hits, 1)]
