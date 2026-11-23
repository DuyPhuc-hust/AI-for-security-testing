"""Offline experiment: majority quorum vs unanimous quorum, recomputed from the SAME per-pass review data - zero
extra LLM calls (docs/de_cuong.md / docs/related_work.md's proposal to compare vote_merge()'s quorum behaviour
at `votes // 2 + 1` (the current default) against `quorum == votes`).

secai/pr_review.py's review_pr_voted() does not persist each pass's raw PRReview on its own - only the merged
result is visible to a caller. So this only works for data logged with the new, additive, default-off
`raw_passes_dir=` parameter (CLI: `secai pr --vote N --vote-raw-passes-dir DIR ...`), which writes one
`pass_<i>.json` per independent pass, per PR, BEFORE vote_merge() runs:

    reports/quorum_raw/<case_id>/pass_0.json
    reports/quorum_raw/<case_id>/pass_1.json
    ...

Usage:

    python eval/quorum_experiment.py reports/quorum_raw [--benchmark] [--tolerance 3]

No such logging has been done yet (this parameter did not exist before), so there is no real data to run this
on - the script is meant to be ready to consume a future run, and to print a clear message (not crash) when
`reports/quorum_raw` is empty or missing.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pr_cases  # noqa: E402
import pr_scoring as ps  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from secai.models import PRReview  # noqa: E402
from secai.pr_review import vote_merge  # noqa: E402


def load_case_passes(case_dir: Path) -> list[PRReview]:
    """Every `pass_*.json` in one case's directory, in a stable (numeric where possible) order."""
    files = sorted(case_dir.glob("pass_*.json"), key=lambda p: p.name)
    return [PRReview.model_validate(json.loads(f.read_text(encoding="utf-8"))) for f in files]


def load_raw_passes(root: Path) -> dict[str, list[PRReview]]:
    """{case_id: [each independent pass's raw PRReview]}, one sub-directory per case."""
    out = {}
    for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        passes = load_case_passes(case_dir)
        if passes:
            out[case_dir.name] = passes
    return out


def to_result(case_id: str, review: PRReview) -> ps.Result:
    return ps.Result(
        case_id=case_id, status="ok", verdict=review.verdict,
        comments=[ps.Comment(c.file, c.line, c.cwe or "", c.severity, c.evidence_verified) for c in review.comments],
        fixed_ids=list(review.fixed_finding_ids), remaining_ids=list(review.remaining_finding_ids))


def recompute(raw: dict[str, list[PRReview]]) -> tuple[list[ps.Result], list[ps.Result]]:
    """Each case's logged passes, re-merged at majority quorum (today's default) and at unanimous quorum, with
    no new LLM calls - same input, two different vote_merge() calls."""
    majority, unanimous = [], []
    for case_id, passes in raw.items():
        votes = len(passes)
        if votes == 1:               # vote_merge() is only meaningful with 2+ passes; a lone pass stands as-is for both
            majority.append(to_result(case_id, passes[0]))
            unanimous.append(to_result(case_id, passes[0]))
            continue
        majority.append(to_result(case_id, vote_merge(passes, quorum=votes // 2 + 1)))
        unanimous.append(to_result(case_id, vote_merge(passes, quorum=votes)))
    return majority, unanimous


def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2f}"


def render_side_by_side(cases: list, majority: list[ps.Result], unanimous: list[ps.Result], tolerance: int,
                        equivalents: dict | None) -> str:
    rm = ps.score(cases, majority, tolerance, equivalents)
    ru = ps.score(cases, unanimous, tolerance, equivalents)
    om, ou = rm["overall"], ru["overall"]
    lines = [f"{'':24s} {'majority (current default)':>28s} {'unanimous':>14s}",
             f"{'cases scored':24s} {rm['scored_cases']:>28d} {ru['scored_cases']:>14d}",
             f"{'precision (grounded)':24s} {pct(om['precision']):>28s} {pct(ou['precision']):>14s}",
             f"{'recall':24s} {pct(om['recall']):>28s} {pct(ou['recall']):>14s}",
             f"{'f1':24s} {pct(om['f1']):>28s} {pct(ou['f1']):>14s}",
             f"{'clean-PR false-alarm rate':24s} {pct(rm['clean_case_fp_rate']):>28s} {pct(ru['clean_case_fp_rate']):>14s}",
             f"{'comments total':24s} {rm['comments']:>28d} {ru['comments']:>14d}"]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("raw_passes_dir", type=Path, help="directory with one sub-directory of pass_*.json per case "
                    "(as written by `secai pr --vote N --vote-raw-passes-dir DIR`)")
    ap.add_argument("--benchmark", action="store_true", help="also match against the OWASP Benchmark cases")
    ap.add_argument("--tolerance", type=int)
    ap.add_argument("--json", type=Path, help="also write the two full score() reports here")
    args = ap.parse_args()

    if not args.raw_passes_dir.is_dir():
        print(f"no data yet: {args.raw_passes_dir} does not exist. Log raw per-pass reviews first with "
              f"`secai pr --vote N --vote-raw-passes-dir {args.raw_passes_dir}` (one such run per case), "
              "then re-run this script.")
        return 0
    raw = load_raw_passes(args.raw_passes_dir)
    if not raw:
        print(f"no data yet: {args.raw_passes_dir} has no case sub-directory with pass_*.json files in it.")
        return 0

    truth = pr_cases.load(args.benchmark)
    cases = pr_cases.to_cases(truth["cases"])
    cases = [c for c in cases if c.id in raw] or cases     # score only the cases we actually have raw passes for
    majority, unanimous = recompute(raw)
    print(f"{len(raw)} case(s) with logged raw passes\n")
    print(render_side_by_side(cases, majority, unanimous, args.tolerance or truth["tolerance"], truth.get("cwe_equivalents")))
    if args.json:
        rm = ps.score(cases, majority, args.tolerance or truth["tolerance"], truth.get("cwe_equivalents"))
        ru = ps.score(cases, unanimous, args.tolerance or truth["tolerance"], truth.get("cwe_equivalents"))
        args.json.write_text(json.dumps({"majority": rm, "unanimous": ru}, indent=1, default=list), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
