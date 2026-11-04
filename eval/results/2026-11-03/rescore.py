"""Re-derive the 2026-11-03 numbers of docs/chuong4_ket_qua_thuc_nghiem.md from the archived raw results, with no model call.

    python eval/results/2026-11-03/rescore.py
"""

from __future__ import annotations

import glob
import json
import re
import subprocess
import sys
from math import sqrt
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
sys.path.insert(0, str(ROOT / "eval"))
sys.path.insert(0, str(ROOT))
import criteria_eval as ce  # noqa: E402
from evaluate_design import run_stability  # noqa: E402

DESIGNS = ("d1", "d2", "d3", "d4")


def wilson(k: int, n: int, z: float = 1.96) -> str:
    p, d = k / n, 1 + z * z / n
    c, h = p + z * z / (2 * n), z * sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return f"{max(0, (c - h) / d):.2f}-{min(1, (c + h) / d):.2f}"


def module3(label: str, pattern: str) -> None:
    strict = anyc = total = 0
    for d in DESIGNS:
        truth = glob.glob(str(ROOT / "eval" / "ground_truth_threats" / f"{d}_*.yaml"))[0]
        files = sorted(glob.glob(pattern.replace("{d}", d)))
        for f in files:                     # one run at a time, with the project's own scorer (not a reimplementation)
            out = subprocess.run([sys.executable, str(ROOT / "eval" / "evaluate_design.py"), "--truth", truth, "--threats", f],
                                 capture_output=True, text=True).stdout
            m = re.search(r"recall [\d.]+ \((\d+)/(\d+)\)", out)
            strict += int(m.group(1)); total += int(m.group(2))
            other = re.search(r"recall counting them: ([\d.]+)", out)
            anyc += round(float(other.group(1)) * int(m.group(2))) if other else int(m.group(1))
    print(f"{label}: strict {strict}/{total} = {strict / total:.3f} [{wilson(strict, total)}]   any-STRIDE {anyc}/{total} = {anyc / total:.3f} [{wilson(anyc, total)}]")


def main() -> None:
    print("== module 3 (docs: chapter 4, 'Module 3: đo chế độ agent kèm completeness')")
    module3("pipeline k1-k5          ", str(HERE / "module3_pipeline_k1_k5" / "k*_{d}_*" / "threat_model.json"))
    module3("pipeline --complete     ", str(HERE / "module3_pipeline_complete" / "{d}_r*" / "threat_model.json"))
    module3("agent + completeness    ", str(HERE / "module3_agent_plus_completeness" / "{d}_r*" / "threat_model.json"))
    runs = [json.loads(Path(f).read_text())["threats"] for f in sorted(glob.glob(str(HERE / "module3_agent_without_completion_d1" / "d1_r*" / "threat_model.json")))]
    if runs:
        st = run_stability(runs, True)
        print(f"agent without completeness, d1, loose stability: Dice {st['dice']:.2f}, in every run {st['recurrence_full']:.2f}, count CV {st['count_cv']:.2f}")

    print("\n== module 2 (hardened code, one run per design)")
    res = {}
    for d in ("d1_shop_monolith", "d2_sso_internal_tool", "d3_api_service", "d4_batch_tool"):
        review = json.loads((HERE / "module2_agent_hardened" / d / "design_review.json").read_text())
        res[d] = {x["policy_id"]: [x["status"]] for x in review["checklist"]}
    gold = ce.load_labels(ROOT / "eval" / "labelling" / "criteria_labels_A.csv")
    m = ce.score_method(res, gold)
    m.pop("_correct")
    print(m, "(labels as adopted today; before the 2026-11-03 relabel of d4 POL-51 agreement was 0.849)")
    print("   python eval/abstention_report.py --labels eval/labelling/criteria_labels_A.csv eval/results/2026-11-03/module2_agent_hardened")

    print("\n== module 4 (19 of 30 benchmark cases, no --verify; stopped by the daily quota)")
    print("   python eval/evaluate_pr.py eval/results/2026-11-03/module4_pr_benchmark_partial_plain --benchmark   (needs targets/BenchmarkPython)")


if __name__ == "__main__":
    main()
