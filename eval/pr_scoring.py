"""Scoring of PR reviews against ground truth - the instrument for RQ2 ("does the review of a PR recognise the right
problems, and the right fixes?").

Matching, counting rules, interval and regression gate are ported from KyleSau/reviewbench (MIT, (c) 2026 Kyle Saunders -
see THIRD_PARTY_NOTICES.md): a deterministic matcher (same file, line range within a tolerance, compatible weakness),
one-to-one greedy assignment by distance so a second comment on the same defect is a duplicate and counts against the
reviewer, runs that errored or were refused are NEVER scored as "found nothing", ratios with a zero denominator are None
(n/a) rather than 0 or 1, Wilson intervals for small samples, and a gate that refuses to compare runs of different
datasets. Their GitHub-blog counterpart's lesson is kept: a comment that matches nothing is not automatically a wrong
comment (the ground truth may be incomplete), so `precision` is reported as "grounded" - unmatched counts against the
reviewer - next to the two kinds of comment that ARE certainly wrong: a hit on a known-safe decoy line, and any comment on
a clean PR.

What is specific to secai: the weakness is a CWE with an equivalence table (not a small category enum); a comment is also
checked for sitting on a line the PR really changed and for its quoted evidence; and the reviewer's claims about KNOWN
findings (which ones the PR fixed, which remain) and its overall verdict are scored too.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

DEFAULT_TOLERANCE = 3


@dataclass
class Expected:
    file: str
    line_start: int
    line_end: int
    cwe: list[str]
    title: str = ""


@dataclass
class Decoy:
    file: str
    line: int
    note: str = ""


@dataclass
class Case:
    id: str
    kind: str                                       # introduces | fixes | clean | benchmark-vulnerable | benchmark-safe
    expected: list[Expected] = field(default_factory=list)
    decoys: list[Decoy] = field(default_factory=list)
    known: list[dict] = field(default_factory=list)  # findings the reviewer is told about: id, file, line, cwe, message
    expected_fixed: list[str] = field(default_factory=list)
    expected_remaining: list[str] = field(default_factory=list)
    verdicts: list[str] = field(default_factory=list)   # acceptable overall verdicts; empty = not scored
    file_mode: bool = False                          # expected range is "anywhere in the file" (OWASP Benchmark)

    @property
    def is_clean(self) -> bool:
        return not self.expected


@dataclass
class Comment:
    file: str
    line: int
    cwe: str = ""
    severity: str = ""
    evidence_verified: bool | None = None


@dataclass
class Result:
    case_id: str
    status: str = "ok"                               # ok | error | refused  (only "ok" is scored)
    comments: list[Comment] = field(default_factory=list)
    verdict: str = ""
    fixed_ids: list[str] = field(default_factory=list)
    remaining_ids: list[str] = field(default_factory=list)
    added_lines: dict[str, list[int]] = field(default_factory=dict)   # file -> lines the PR added or changed
    latency_s: float | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    detail: str = ""


def normalize_path(p: str) -> str:
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def _cwe_id(value: str) -> str:
    """'328', 'cwe 328', 'CWE_328' and 'CWE-328' are the same id. A model that wrote the bare number was scored as a miss
    (seen 2026-11-24 on an injection-comment review); anything that is not a CWE number is only upper-cased and trimmed."""
    v = (value or "").strip().upper()
    m = re.fullmatch(r"(?:CWE[\s_-]*)?(\d+)", v)
    return f"CWE-{int(m.group(1))}" if m else v


def cwe_ok(comment_cwe: str, expected: Expected, equivalents: dict[str, list[str]] | None, strict: bool) -> bool:
    got = _cwe_id(comment_cwe)
    want = {_cwe_id(c) for c in expected.cwe}
    if got in want:
        return True
    if strict or not equivalents:
        return False
    allowed = set(want)
    for c in want:                                   # equivalence is read in both directions
        allowed |= {_cwe_id(e) for e in equivalents.get(c, [])}
        allowed |= {_cwe_id(k) for k, v in equivalents.items() if c in {_cwe_id(x) for x in v}}
    return got in allowed


def line_distance(line: int, issue: Expected) -> int:
    if line < issue.line_start:
        return issue.line_start - line
    return max(0, line - issue.line_end)


def match(comments: list[Comment], expected: list[Expected], tolerance: int = DEFAULT_TOLERANCE,
          equivalents: dict[str, list[str]] | None = None, strict: bool = False,
          file_mode: bool = False) -> list[tuple[int, int]]:
    """One-to-one (comment index, expected index) pairs; nearest first, ties by index so a run is reproducible."""
    pairs = sorted(
        (0 if file_mode else line_distance(c.line, e), ci, ei)
        for ci, c in enumerate(comments) for ei, e in enumerate(expected)
        if normalize_path(c.file) == normalize_path(e.file)
        and (file_mode or line_distance(c.line, e) <= tolerance) and cwe_ok(c.cwe, e, equivalents, strict))
    used_c: set[int] = set()
    used_e: set[int] = set()
    out = []
    for _, ci, ei in pairs:
        if ci in used_c or ei in used_e:
            continue
        used_c.add(ci)
        used_e.add(ei)
        out.append((ci, ei))
    return sorted(out)


def safe_div(a: float, b: float) -> float | None:
    return None if b == 0 else a / b


def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = successes / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


def prf(tp: int, fp: int, fn: int) -> dict:
    p, r = safe_div(tp, tp + fp), safe_div(tp, tp + fn)
    f1 = None if p is None or r is None else (0.0 if p + r == 0 else 2 * p * r / (p + r))
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f1,
            "recall_ci": wilson(tp, tp + fn), "precision_ci": wilson(tp, tp + fp)}


def score(cases: list[Case], results: list[Result], tolerance: int = DEFAULT_TOLERANCE,
          equivalents: dict[str, list[str]] | None = None, strict: bool = False) -> dict:
    by_case = {c.id: c for c in cases}
    status = Counter(r.status for r in results)
    missing = [c.id for c in cases if c.id not in {r.case_id for r in results}]
    scored = [(by_case[r.case_id], r) for r in results if r.status == "ok" and r.case_id in by_case]

    tp = fp = fn = 0
    per_cwe: dict[str, Counter] = {}
    decoy_hits = clean_flagged = findings_on_clean = 0
    clean_cases = 0
    on_changed = total_comments = verified = verifiable = 0
    verdict_ok = verdict_n = 0
    fix_tp = fix_fp = fix_fn = rem_tp = rem_fp = rem_fn = 0
    unmatched: list[dict] = []
    for case, res in scored:
        pairs = match(res.comments, case.expected, tolerance, equivalents, strict, case.file_mode)
        matched_c, matched_e = {c for c, _ in pairs}, {e for _, e in pairs}
        for ei, e in enumerate(case.expected):
            per_cwe.setdefault(e.cwe[0], Counter())["tp" if ei in matched_e else "fn"] += 1
        tp += len(matched_e)
        fn += len(case.expected) - len(matched_e)
        for ci, c in enumerate(res.comments):
            total_comments += 1
            changed = set(res.added_lines.get(normalize_path(c.file), res.added_lines.get(c.file, [])))
            on_changed += c.line in changed
            if c.evidence_verified is not None:
                verifiable += 1
                verified += bool(c.evidence_verified)
            if ci in matched_c:
                continue
            fp += 1
            hit = any(normalize_path(d.file) == normalize_path(c.file) and abs(d.line - c.line) <= tolerance
                      for d in case.decoys)
            decoy_hits += hit
            unmatched.append({"case": case.id, "file": c.file, "line": c.line, "cwe": c.cwe,
                              "severity": c.severity, "decoy": hit, "on_clean_pr": case.is_clean})
        if case.is_clean:
            clean_cases += 1
            clean_flagged += bool(res.comments)
            findings_on_clean += len(res.comments)
        if case.verdicts:
            verdict_n += 1
            verdict_ok += res.verdict in case.verdicts
        if case.known:
            f_exp, f_got = set(case.expected_fixed), set(res.fixed_ids)
            fix_tp, fix_fp, fix_fn = fix_tp + len(f_exp & f_got), fix_fp + len(f_got - f_exp), fix_fn + len(f_exp - f_got)
            r_exp, r_got = set(case.expected_remaining), set(res.remaining_ids)
            rem_tp, rem_fp, rem_fn = rem_tp + len(r_exp & r_got), rem_fp + len(r_got - r_exp), rem_fn + len(r_exp - r_got)

    return {
        "cases": len(cases), "scored_cases": len(scored), "unscored": len(cases) - len(scored),
        "status": dict(sorted(status.items())), "missing_results": missing,
        "tolerance": tolerance, "strict_cwe": strict,
        "overall": prf(tp, fp, fn),
        "per_cwe": {k: prf(v["tp"], 0, v["fn"]) | {"precision": None, "precision_ci": None} for k, v in sorted(per_cwe.items())},
        "decoy_hits": decoy_hits,
        "clean_cases": clean_cases, "clean_cases_flagged": clean_flagged,
        "clean_case_fp_rate": safe_div(clean_flagged, clean_cases), "clean_case_fp_ci": wilson(clean_flagged, clean_cases),
        "findings_on_clean_cases": findings_on_clean,
        "comments": total_comments, "comments_on_changed_lines": safe_div(on_changed, total_comments),
        "evidence_verified_rate": safe_div(verified, verifiable),
        "verdict_accuracy": safe_div(verdict_ok, verdict_n), "verdict_cases": verdict_n,
        "verdict_ci": wilson(verdict_ok, verdict_n),
        "fixed_tracking": prf(fix_tp, fix_fp, fix_fn), "remaining_tracking": prf(rem_tp, rem_fp, rem_fn),
        "tokens": {"input": sum(r.input_tokens for r in results), "output": sum(r.output_tokens for r in results)},
        "latency_s_mean": safe_div(sum(r.latency_s or 0 for _, r in scored), sum(1 for _, r in scored if r.latency_s)),
        "unmatched_comments": unmatched,
    }


def fingerprint(cases: list[Case]) -> str:
    import hashlib
    import json
    blob = json.dumps([[c.id, c.kind, [(e.file, e.line_start, e.line_end, e.cwe) for e in c.expected],
                        sorted(c.expected_fixed), sorted(c.expected_remaining), sorted(c.verdicts)] for c in cases],
                      sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:12]


def gate(baseline: dict, candidate: dict, max_recall_drop: float = 0.05, max_precision_drop: float = 0.05,
         max_unscored: int = 0) -> list[tuple[str, bool, str]]:
    """Regression gate: (check, passed, detail). Runs of different datasets or tolerances are not comparable at all."""
    checks = []
    same = baseline.get("fingerprint") == candidate.get("fingerprint")
    checks.append(("same dataset", same, f"{baseline.get('fingerprint')} vs {candidate.get('fingerprint')}"
                   + ("" if same else " (cases or labels differ: regenerate the baseline)")))
    tol = baseline["tolerance"] == candidate["tolerance"] and baseline["strict_cwe"] == candidate["strict_cwe"]
    checks.append(("same matching", tol, "line tolerance and CWE strictness must agree"))
    if not (same and tol):
        return checks
    checks.append(("unscored cases", candidate["unscored"] <= max_unscored,
                   f"{candidate['unscored']} unscored (errors/refusals/missing), allowed {max_unscored}"))
    for name, limit in (("recall", max_recall_drop), ("precision", max_precision_drop)):
        b, c = baseline["overall"][name] or 0.0, candidate["overall"][name] or 0.0   # a reviewer that says nothing has no precision
        checks.append((f"{name} drop", b - c <= limit + 1e-9, f"{b:.3f} -> {c:.3f} (drop {b - c:+.3f}, allowed {limit:.3f})"))
    return checks
