"""Compare two SAVED PR-review report directories against the SAME ground truth, with NO new LLM calls - e.g. an
old `reports/pr_vote_full_v2/` from before a scoring-logic fix and a new one after it, to see exactly which cases
flipped from wrong to right (or vice versa) because of the fix, without re-running the (expensive, quota-limited)
LLM reviews.

`eval/evaluate_pr.py` already re-scores ONE saved report directory fully offline (it only reads `reports/<dir>/*.json`
and ground truth via `eval/pr_cases.py::load()` - no LLM, no API key). The gap this script fills is comparing TWO
such directories case-by-case: evaluate_pr.py's `--baseline` only checks AGGREGATE recall/precision for a regression
gate (pass/fail), it does not say which individual cases changed.

    python eval/diff_pr_reports.py reports/pr_vote_full_v2_old reports/pr_vote_full_v2_new --benchmark
    python eval/diff_pr_reports.py reports/old reports/new --benchmark --json diff.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate_pr as ep  # noqa: E402
import pr_cases  # noqa: E402
import pr_scoring as ps  # noqa: E402


def case_outcome(case: ps.Case, res: ps.Result | None, tolerance: int, equivalents: dict | None, strict: bool) -> dict:
    """One case's outcome under one report directory: the same matching `ps.score()` does internally, exposed per
    case so two directories can be diffed case-by-case. `correct` is None when the case wasn't scored at all (no
    result file, or an error/refusal) - never conflated with a scored-and-wrong case."""
    if res is None or res.status != "ok":
        return {"status": res.status if res is not None else "missing", "correct": None,
                "tp": 0, "fn": len(case.expected), "fp": 0, "verdict_ok": None}
    pairs = ps.match(res.comments, case.expected, tolerance, equivalents, strict, case.file_mode)
    matched_e = {e for _, e in pairs}
    tp, fn, fp = len(matched_e), len(case.expected) - len(matched_e), len(res.comments) - len(pairs)
    verdict_ok = res.verdict in case.verdicts if case.verdicts else None
    correct = fn == 0 and fp == 0 and verdict_ok is not False
    return {"status": "ok", "correct": correct, "tp": tp, "fn": fn, "fp": fp, "verdict_ok": verdict_ok}


def classify(old_correct: bool | None, new_correct: bool | None) -> str:
    if old_correct is None and new_correct is None:
        return "unscored (both)"
    if old_correct is None:
        return "newly scored: correct" if new_correct else "newly scored: wrong"
    if new_correct is None:
        return "no longer scored (was correct)" if old_correct else "no longer scored (was wrong)"
    if old_correct == new_correct:
        return "unchanged: correct" if old_correct else "unchanged: wrong"
    return "wrong -> right" if new_correct else "right -> wrong"


def diff(cases: list[ps.Case], old_results: list[ps.Result], new_results: list[ps.Result], tolerance: int,
         equivalents: dict | None = None, strict: bool = False) -> list[dict]:
    """Per case_id (every case in `cases`, plus any result-only id neither side's ground truth loaded), the old and
    new outcome and how they differ. Order follows `cases`, then any extra ids sorted."""
    old_by_id = {r.case_id: r for r in old_results}
    new_by_id = {r.case_id: r for r in new_results}
    by_case = {c.id: c for c in cases}
    known_ids = [c.id for c in cases]
    extra_ids = sorted((set(old_by_id) | set(new_by_id)) - set(known_ids))
    rows = []
    for cid in known_ids + extra_ids:
        case = by_case.get(cid)
        if case is None:
            rows.append({"case_id": cid, "old": {"status": "unknown case", "correct": None},
                         "new": {"status": "unknown case", "correct": None}, "flip": "unknown case (not in ground truth)"})
            continue
        old = case_outcome(case, old_by_id.get(cid), tolerance, equivalents, strict)
        new = case_outcome(case, new_by_id.get(cid), tolerance, equivalents, strict)
        rows.append({"case_id": cid, "old": old, "new": new, "flip": classify(old["correct"], new["correct"])})
    return rows


def render(rows: list[dict], old_rep: dict, new_rep: dict) -> str:
    from collections import Counter
    counts = Counter(r["flip"] for r in rows)
    lines = [f"{len(rows)} cases compared",
             f"overall recall:    {old_rep['overall']['recall']!s:>6} -> {new_rep['overall']['recall']!s}",
             f"overall precision: {old_rep['overall']['precision']!s:>6} -> {new_rep['overall']['precision']!s}",
             f"overall f1:        {old_rep['overall']['f1']!s:>6} -> {new_rep['overall']['f1']!s}", ""]
    for flip, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"  {n:4d}  {flip}")
    for label in ("wrong -> right", "right -> wrong"):
        ids = [r["case_id"] for r in rows if r["flip"] == label]
        if ids:
            lines.append(f"\n{label} ({len(ids)}):")
            lines += [f"  {cid}" for cid in ids]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("old", type=Path, help="the earlier report directory (e.g. before a scoring-logic fix)")
    ap.add_argument("new", type=Path, help="the later report directory (e.g. after the fix) - same cases, re-scored")
    ap.add_argument("--benchmark", action="store_true", help="the run included the OWASP Benchmark PRs")
    ap.add_argument("--benchmark-java", action="store_true", help="the run included the OWASP BenchmarkJava PRs")
    ap.add_argument("--ossf", action="store_true", help="the run included the OpenSSF CVE Benchmark PRs")
    ap.add_argument("--tolerance", type=int)
    ap.add_argument("--strict-cwe", action="store_true")
    ap.add_argument("--json", type=Path, help="also write the full per-case diff here")
    args = ap.parse_args()

    for d in (args.old, args.new):
        if not d.is_dir():
            print(f"{d} does not exist or is not a directory")
            return 1

    truth = pr_cases.load(args.benchmark, args.benchmark_java, args.ossf)
    cases = pr_cases.to_cases(truth["cases"])
    tolerance = args.tolerance or truth["tolerance"]
    equivalents = truth.get("cwe_equivalents")

    old_results, new_results = ep.load_results(args.old), ep.load_results(args.new)
    ran = {r.case_id for r in old_results} | {r.case_id for r in new_results}
    scored_cases = [c for c in cases if c.id in ran] or cases   # a partial run (--limit/--only/--sample) is diffed on what ran

    old_rep = ps.score(scored_cases, old_results, tolerance, equivalents, args.strict_cwe)
    new_rep = ps.score(scored_cases, new_results, tolerance, equivalents, args.strict_cwe)
    rows = diff(scored_cases, old_results, new_results, tolerance, equivalents, args.strict_cwe)
    print(render(rows, old_rep, new_rep))
    if args.json:
        args.json.write_text(json.dumps({"rows": rows, "old": old_rep, "new": new_rep}, indent=1, default=list),
                             encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
