"""eval/diff_pr_reports.py: comparing two SAVED PR-review report directories against the same ground truth,
offline and with no LLM calls - verifying a scoring-logic fix (or a reviewer change) by diffing two already-scored
runs case-by-case, instead of re-running the (expensive, quota-limited) LLM reviews."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import diff_pr_reports as dr  # noqa: E402
import pr_scoring as ps  # noqa: E402


def E(file="app.py", a=10, b=10, cwe=("CWE-89",)):
    return ps.Expected(file, a, b, list(cwe))


def C(file="app.py", line=10, cwe="CWE-89", sev="high"):
    return ps.Comment(file, line, cwe, sev)


def case(cid, **kw):
    return ps.Case(id=cid, kind=kw.pop("kind", "introduces"), **kw)


def res(case_id, comments=(), verdict="", status="ok", **kw):
    return ps.Result(case_id=case_id, comments=list(comments), verdict=verdict, status=status, **kw)


def _write(root: Path, result: ps.Result) -> None:
    body = {"case_id": result.case_id, "status": result.status, "verdict": result.verdict,
            "comments": [{"file": c.file, "line": c.line, "cwe": c.cwe, "severity": c.severity} for c in result.comments],
            "fixed_finding_ids": result.fixed_ids, "remaining_finding_ids": result.remaining_ids}
    (root / f"{result.case_id}.json").write_text(json.dumps(body), encoding="utf-8")


# ---------------- case_outcome ----------------

def test_case_outcome_missing_result_is_correct_none_not_false():
    c = case("a", expected=[E()])
    out = dr.case_outcome(c, None, 3, None, False)
    assert out == {"status": "missing", "correct": None, "tp": 0, "fn": 1, "fp": 0, "verdict_ok": None}


def test_case_outcome_error_status_is_also_correct_none():
    c = case("a", expected=[E()])
    out = dr.case_outcome(c, res("a", status="error"), 3, None, False)
    assert out["status"] == "error" and out["correct"] is None


def test_case_outcome_correct_needs_full_recall_no_extra_comments_and_an_ok_verdict():
    c = case("a", expected=[E()], verdicts=["request_changes"])
    assert dr.case_outcome(c, res("a", comments=[C()], verdict="request_changes"), 3, None, False)["correct"] is True
    assert dr.case_outcome(c, res("a", comments=[], verdict="request_changes"), 3, None, False)["correct"] is False   # missed it
    extra = dr.case_outcome(c, res("a", comments=[C(), C(file="b.py", line=1)], verdict="request_changes"), 3, None, False)
    assert extra["correct"] is False and extra["fp"] == 1   # an unmatched extra comment
    wrong_verdict = dr.case_outcome(c, res("a", comments=[C()], verdict="approve"), 3, None, False)
    assert wrong_verdict["correct"] is False and wrong_verdict["verdict_ok"] is False


def test_case_outcome_unscored_verdict_does_not_block_correct():
    c = case("clean", kind="clean")   # no verdicts list => not scored, verdict_ok stays None
    out = dr.case_outcome(c, res("clean", comments=[], verdict="approve"), 3, None, False)
    assert out["correct"] is True and out["verdict_ok"] is None


# ---------------- classify ----------------

def test_classify_every_combination():
    assert dr.classify(None, None) == "unscored (both)"
    assert dr.classify(None, True) == "newly scored: correct"
    assert dr.classify(None, False) == "newly scored: wrong"
    assert dr.classify(True, None) == "no longer scored (was correct)"
    assert dr.classify(False, None) == "no longer scored (was wrong)"
    assert dr.classify(True, True) == "unchanged: correct"
    assert dr.classify(False, False) == "unchanged: wrong"
    assert dr.classify(False, True) == "wrong -> right"
    assert dr.classify(True, False) == "right -> wrong"


# ---------------- diff() ----------------

def test_diff_flags_a_case_that_flipped_wrong_to_right_after_a_scoring_fix():
    cases = [case("a", expected=[E()], verdicts=["request_changes"])]
    old = [res("a", comments=[], verdict="request_changes")]          # missed the finding under the old (buggy) scoring
    new = [res("a", comments=[C()], verdict="request_changes")]       # same underlying review, now matched correctly
    rows = dr.diff(cases, old, new, 3, None, False)
    assert len(rows) == 1 and rows[0]["case_id"] == "a" and rows[0]["flip"] == "wrong -> right"


def test_diff_flags_a_regression_right_to_wrong():
    cases = [case("a", expected=[E()])]
    old = [res("a", comments=[C()])]
    new = [res("a", comments=[])]
    rows = dr.diff(cases, old, new, 3, None, False)
    assert rows[0]["flip"] == "right -> wrong"


def test_diff_an_unknown_case_id_in_a_results_file_is_reported_not_crashed_on():
    cases = [case("a", expected=[E()])]
    old = [res("a", comments=[C()])]
    new = [res("a", comments=[C()]), res("ghost", comments=[])]
    rows = dr.diff(cases, old, new, 3, None, False)
    ghost = next(r for r in rows if r["case_id"] == "ghost")
    assert ghost["flip"] == "unknown case (not in ground truth)"


def test_diff_a_case_with_no_result_in_either_directory_is_unscored_both():
    cases = [case("a", expected=[E()]), case("b", expected=[E()])]
    rows = dr.diff(cases, [res("a", comments=[C()])], [res("a", comments=[C()])], 3, None, False)
    b = next(r for r in rows if r["case_id"] == "b")
    assert b["flip"] == "unscored (both)"


# ---------------- end-to-end via main(), synthetic fixture dirs (no real ground truth / no LLM) ----------------

def test_main_end_to_end_with_synthetic_report_directories(tmp_path, monkeypatch, capsys):
    cases = [case("a", expected=[E()], verdicts=["request_changes"]),
             case("b", expected=[E(file="b.py")])]
    truth = {"tolerance": 3, "cwe_equivalents": {}, "cases": cases}
    monkeypatch.setattr(dr.pr_cases, "load", lambda benchmark=False, benchmark_java=False, ossf=False: truth)
    monkeypatch.setattr(dr.pr_cases, "to_cases", lambda recipes: recipes)

    old_dir, new_dir = tmp_path / "old", tmp_path / "new"
    old_dir.mkdir()
    new_dir.mkdir()
    _write(old_dir, res("a", comments=[], verdict="request_changes"))             # missed under old scoring
    _write(old_dir, res("b", comments=[C(file="b.py")]))                          # correct already, stays correct
    _write(new_dir, res("a", comments=[C()], verdict="request_changes"))          # fixed: now matched
    _write(new_dir, res("b", comments=[C(file="b.py")]))

    old_argv = sys.argv
    try:
        sys.argv = ["diff_pr_reports.py", str(old_dir), str(new_dir), "--json", str(tmp_path / "diff.json")]
        assert dr.main() == 0
    finally:
        sys.argv = old_argv

    out = capsys.readouterr().out
    assert "wrong -> right" in out and "a" in out
    saved = json.loads((tmp_path / "diff.json").read_text())
    flips = {r["case_id"]: r["flip"] for r in saved["rows"]}
    assert flips == {"a": "wrong -> right", "b": "unchanged: correct"}
    assert saved["old"]["overall"]["recall"] == 0.5 and saved["new"]["overall"]["recall"] == 1.0


def test_main_reports_missing_directories_instead_of_crashing(tmp_path, capsys):
    old_argv = sys.argv
    try:
        sys.argv = ["diff_pr_reports.py", str(tmp_path / "nope"), str(tmp_path)]
        assert dr.main() == 1
    finally:
        sys.argv = old_argv
    assert "does not exist" in capsys.readouterr().out
