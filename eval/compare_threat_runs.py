"""Compare two conditions of `secai threats` (e.g. baseline vs --actors) on the STRIDE ground truth of eval/ground_truth_threats.

    python eval/compare_threat_runs.py RUNS_DIR_A RUNS_DIR_B --runs 3 [--out eval/results/2026-11-24-actors_threats.json]

Each RUNS_DIR holds k<run>_m3_<d>/threat_model.json (d = d1..d4), the layout of summarize_repeats.py. Scores come from `evaluate_design._score` (strict recall:
same STRIDE category and every keyword). Per condition: recall per run (found / 22 items) and the mean; then the difference B - A with a 95% bootstrap interval
over the runs (paired by run index, runs are 3 so the interval is wide and says so) and an exact sign statement. No LLM. The ground truth was drafted by an AI
and adopted by the thesis author; this scores against that list, and a threat outside it is not necessarily wrong.
"""

from __future__ import annotations

import argparse
import itertools
import json
import statistics as st
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluate_design import _score  # noqa: E402

TRUTH_DIR = Path(__file__).resolve().parent / "ground_truth_threats"


def condition(runs_dir: Path, runs: int, truth_dir: Path = TRUTH_DIR) -> dict:
    designs = sorted(p.stem for p in truth_dir.glob("d*.yaml"))
    per_run, threats = [], []
    for r in range(1, runs + 1):
        found = total = n = 0
        for d in designs:
            truth = yaml.safe_load((truth_dir / f"{d}.yaml").read_text(encoding="utf-8"))["threats"]
            tm = json.loads((runs_dir / f"k{r}_m3_{d}" / "threat_model.json").read_text(encoding="utf-8"))
            found += len(_score(truth, tm["threats"], ("title", "description"), by_stride=True)["found"])
            total += len(truth)
            n += len(tm["threats"])
        per_run.append(found / total)
        threats.append(n)
    return {"recall_per_run": per_run, "recall_mean": st.mean(per_run), "threats_per_run": threats, "items": total}


def paired_interval(a: list[float], b: list[float]) -> dict:
    """Difference B - A, paired by run index. With k runs there are k^k bootstrap resamples; all of them are enumerated (no randomness) for k <= 6."""
    diffs = [y - x for x, y in zip(a, b)]
    means = sorted(st.mean(c) for c in itertools.product(diffs, repeat=len(diffs)))
    lo, hi = means[int(0.025 * len(means))], means[min(len(means) - 1, int(0.975 * len(means)))]
    return {"diff_mean": st.mean(diffs), "ci95": [lo, hi], "diffs": diffs, "interval_excludes_zero": lo > 0 or hi < 0}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("a", type=Path)
    ap.add_argument("b", type=Path)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    a, b = condition(args.a, args.runs), condition(args.b, args.runs)
    cmp_ = paired_interval(a["recall_per_run"], b["recall_per_run"])
    out = {"a": str(args.a.name), "b": str(args.b.name), "A": a, "B": b, "B_minus_A": cmp_}
    print(json.dumps(out, indent=2))
    if args.out:
        args.out.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
