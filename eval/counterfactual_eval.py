"""Does the counterfactual label (secai/pr_counterfactual.py) separate real findings from false alarms?

    python eval/run_pr_eval.py --reviewer llm --benchmark --only benchmark-vulnerable,benchmark-safe --sample 14 --out reports/pr_cf \\
        --global-args "..." --pr-args="--counterfactual"
    python eval/counterfactual_eval.py reports/pr_cf --out eval/results/2026-11-24-counterfactual.json

    # same, but also match result files against the Java OWASP BenchmarkJava cases (bench-*-java-vuln/-safe ids), run with
    # `run_pr_eval.py --benchmark-java` instead of (or alongside) `--benchmark`:
    python eval/counterfactual_eval.py reports/pr_cf_java --java --out eval/results/pr_cf_java.json

Truth per comment, from the benchmark's own labels: a comment is REAL when it matches an expected issue of its PR (file + CWE-equivalent,
one-to-one, as in pr_scoring) and a FALSE ALARM otherwise (every comment on a clean PR, plus a duplicate or off-target one on a vulnerable PR).
Output: the label x truth table and what `--counterfactual-drop` would have done to recall and false alarms on exactly these comments.
Comments are few, so the table is a first look with wide uncertainty, not an estimate of the check's quality.

This is pure bookkeeping: it reads already-saved review result files (no LLM calls here, `secai/pr_counterfactual.py`'s own checks
run earlier, inside `run_pr_eval.py --pr-args="--counterfactual"`) and matches `c["file"]`/`c["cwe"]` against ground truth, so it
never cared what language the reviewed file was in; `--java` only changes which case ids `pr_cases.load()` knows about (opt-in, like
`run_pr_eval.py --benchmark-java`, so a Python-only results directory is scored exactly as before without it).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pr_cases  # noqa: E402
from pr_scoring import Comment, match, wilson  # noqa: E402


def _cwe(raw: str) -> str:
    raw = str(raw or "").strip().upper()
    return f"CWE-{raw}" if raw.isdigit() else raw


def tabulate(results: list[dict], cases: dict, equivalents: dict) -> dict:
    table: Counter = Counter()
    kept_real = dropped_real = kept_false = dropped_false = 0
    expected_total = expected_found = expected_found_after_drop = 0
    for res in results:
        if res.get("status") != "ok":
            continue
        case = cases[res["case_id"]]
        comments = [Comment(c["file"], c["line"], _cwe(c.get("cwe", "")), c.get("severity", "")) for c in res["comments"]]
        pairs = match(comments, case.expected, equivalents=equivalents, file_mode=True)
        real = {ci for ci, _ in pairs}
        expected_total += len(case.expected)
        expected_found += len(pairs)
        dropped = {i for i, c in enumerate(res["comments"]) if c.get("counterfactual") == "not_attributed"}
        expected_found_after_drop += len(match([c for i, c in enumerate(comments) if i not in dropped], case.expected,
                                               equivalents=equivalents, file_mode=True))
        for i, c in enumerate(res["comments"]):
            truth = "real" if i in real else "false_alarm"
            table[(c.get("counterfactual") or "none", truth)] += 1
            if i in dropped:
                dropped_real += truth == "real"
                dropped_false += truth == "false_alarm"
            else:
                kept_real += truth == "real"
                kept_false += truth == "false_alarm"
    labels = sorted({k[0] for k in table})
    return {"table": {lab: {"real": table[(lab, "real")], "false_alarm": table[(lab, "false_alarm")]} for lab in labels},
            "comments": sum(table.values()), "real": kept_real + dropped_real, "false_alarms": kept_false + dropped_false,
            "if_not_attributed_were_dropped": {"real_comments_lost": dropped_real, "false_alarms_removed": dropped_false,
                                               "recall_before": f"{expected_found}/{expected_total}",
                                               "recall_after": f"{expected_found_after_drop}/{expected_total}"},
            "real_share_attributed_ci95": wilson(table[("attributed", "real")], table[("attributed", "real")] + table[("attributed", "false_alarm")])}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("results", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--java", action="store_true", help="also match against the Java OWASP BenchmarkJava case ids (bench-*-java-vuln/-safe)")
    args = ap.parse_args()
    truth = pr_cases.load(include_benchmark=True, include_benchmark_java=args.java)
    cases = {c.id: c for c in pr_cases.to_cases(truth["cases"])}
    results = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(args.results.glob("*.json"))]
    summary = tabulate(results, cases, truth.get("cwe_equivalents", {}))
    print(json.dumps(summary, indent=1))
    if args.out:
        args.out.write_text(json.dumps({"summary": summary, "results": results}, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
