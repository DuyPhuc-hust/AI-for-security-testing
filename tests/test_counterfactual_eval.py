"""eval/counterfactual_eval.py: tabulating already-saved review results (secai/pr_counterfactual.py's label) against ground
truth. Pure bookkeeping - no LLM call happens here, so these tests build result dicts by hand, the same shape run_pr_eval.py's
`llm_review` writes, instead of invoking the reviewer. The `--java` flag only changes which case ids `pr_cases.load()` knows
about (see eval/pr_cases.py::benchmark_java_cases, already committed ground truth, no targets/ fetch needed), so a test that
exercises it can run in any environment.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import counterfactual_eval as cfe  # noqa: E402
import pr_cases  # noqa: E402


def _result(case_id, comments, status="ok"):
    return {"case_id": case_id, "status": status, "comments": comments}


def test_tabulate_matches_a_java_case_id_only_when_java_cases_were_loaded():
    truth_no_java = pr_cases.load(include_benchmark=True)
    java_recipe = next(r for r in pr_cases.benchmark_java_cases() if r["kind"] == "benchmark-vulnerable")
    cases_with_java = {c.id: c for c in pr_cases.to_cases(truth_no_java["cases"] + [java_recipe])}
    cwe = java_recipe["expected_issues"][0]["cwe"][0]
    comment = {"file": java_recipe["expected_issues"][0]["file"], "line": 1, "cwe": cwe, "severity": "high",
               "counterfactual": "attributed"}
    results = [_result(java_recipe["id"], [comment])]

    summary = cfe.tabulate(results, cases_with_java, {})
    assert summary["comments"] == 1 and summary["real"] == 1 and summary["false_alarms"] == 0
    assert summary["table"]["attributed"]["real"] == 1


def test_load_with_java_true_includes_the_java_benchmark_case_ids():
    without = pr_cases.load(include_benchmark=True)
    with_java = pr_cases.load(include_benchmark=True, include_benchmark_java=True)
    java_ids = {c["id"] for c in with_java["cases"]} - {c["id"] for c in without["cases"]}
    assert java_ids and all("-java-" in cid for cid in java_ids)


def test_tabulate_still_scores_a_false_alarm_and_the_counterfactual_drop_columns():
    recipe = next(r for r in pr_cases.benchmark_java_cases() if r["kind"] == "benchmark-safe")   # a clean PR: every comment is a false alarm
    cases = {c.id: c for c in pr_cases.to_cases([recipe])}
    false_alarm = {"file": "whatever.java", "line": 1, "cwe": "CWE-79", "severity": "low", "counterfactual": "not_attributed"}
    summary = cfe.tabulate([_result(recipe["id"], [false_alarm])], cases, {})
    assert summary["false_alarms"] == 1 and summary["real"] == 0
    assert summary["if_not_attributed_were_dropped"]["false_alarms_removed"] == 1
    assert summary["if_not_attributed_were_dropped"]["real_comments_lost"] == 0


def test_tabulate_skips_results_that_are_not_ok():
    cases = {c.id: c for c in pr_cases.to_cases(pr_cases.load()["cases"])}
    summary = cfe.tabulate([_result("vuln-shop-introduces", [], status="error")], cases, {})
    assert summary["comments"] == 0
