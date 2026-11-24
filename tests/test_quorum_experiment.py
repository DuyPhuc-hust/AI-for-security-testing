"""eval/quorum_experiment.py: recomputing vote_merge() at majority vs unanimous quorum from logged raw passes,
offline and with no LLM calls - a small synthetic fixture only, no real ground truth or model calls."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import pr_scoring as ps  # noqa: E402
import quorum_experiment as qe  # noqa: E402
from secai.models import PRComment, PRReview  # noqa: E402


def _review(comments, verdict="comment"):
    return PRReview(summary="s", verdict=verdict, comments=comments, fixed_finding_ids=[], remaining_finding_ids=[])


def _c(file="a.py", line=3, sev="high", cwe="CWE-89"):
    return PRComment(file=file, line=line, severity=sev, cwe=cwe, policy_ids=[], comment="c", suggestion="s", evidence="e")


def _write_case(root: Path, case_id: str, passes: list[PRReview]) -> None:
    d = root / case_id
    d.mkdir(parents=True)
    for i, r in enumerate(passes):
        (d / f"pass_{i}.json").write_text(r.model_dump_json(), encoding="utf-8")


def test_main_prints_no_data_yet_and_does_not_crash_on_a_missing_dir(tmp_path, capsys):
    old_argv = sys.argv
    try:
        sys.argv = ["quorum_experiment.py", str(tmp_path / "nope")]
        assert qe.main() == 0
    finally:
        sys.argv = old_argv
    assert "no data yet" in capsys.readouterr().out


def test_main_prints_no_data_yet_on_an_empty_dir(tmp_path, capsys):
    old_argv = sys.argv
    try:
        sys.argv = ["quorum_experiment.py", str(tmp_path)]
        assert qe.main() == 0
    finally:
        sys.argv = old_argv
    assert "no data yet" in capsys.readouterr().out


def test_load_raw_passes_reads_one_set_of_passes_per_case_directory(tmp_path):
    _write_case(tmp_path, "case-a", [_review([_c()]), _review([_c()]), _review([])])
    raw = qe.load_raw_passes(tmp_path)
    assert list(raw) == ["case-a"]
    assert len(raw["case-a"]) == 3
    assert [(c.file, c.cwe) for c in raw["case-a"][0].comments] == [("a.py", "CWE-89")]


def test_recompute_majority_keeps_what_unanimous_drops():
    # 3 passes: two agree on the real finding, all three plus a lone outlier that only one pass makes.
    passes = [
        _review([_c(sev="high"), _c(file="b.py", line=50, cwe="CWE-79", sev="low")]),
        _review([_c(sev="critical")]),
        _review([_c(sev="high")]),
    ]
    majority, unanimous = qe.recompute({"case-a": passes})
    maj_result = next(r for r in majority if r.case_id == "case-a")
    una_result = next(r for r in unanimous if r.case_id == "case-a")
    assert [(c.file, c.cwe) for c in maj_result.comments] == [("a.py", "CWE-89")]   # 3/3 agree: majority AND unanimous keep it
    assert [(c.file, c.cwe) for c in una_result.comments] == [("a.py", "CWE-89")]
    # now make one pass disagree on the real finding too, so only 2 of 3 agree: majority keeps it, unanimous drops it
    passes[2] = _review([])
    majority, unanimous = qe.recompute({"case-a": passes})
    maj_result = next(r for r in majority if r.case_id == "case-a")
    una_result = next(r for r in unanimous if r.case_id == "case-a")
    assert len(maj_result.comments) == 1
    assert len(una_result.comments) == 0


def test_recompute_single_pass_case_stands_as_is_for_both_quorums():
    majority, unanimous = qe.recompute({"lone-case": [_review([_c()])]})
    assert len(majority) == len(unanimous) == 1
    assert [(c.file, c.cwe) for c in majority[0].comments] == [(c.file, c.cwe) for c in unanimous[0].comments] == [("a.py", "CWE-89")]


def test_to_result_carries_fields_scoring_needs():
    r = qe.to_result("case-a", _review([_c()], verdict="request_changes"))
    assert r.case_id == "case-a" and r.status == "ok" and r.verdict == "request_changes"
    assert r.comments == [ps.Comment("a.py", 3, "CWE-89", "high", None)]


def test_full_run_end_to_end_against_a_synthetic_ground_truth(tmp_path, monkeypatch):
    """Exercise main() end to end with a fake pr_cases.load/to_cases so no real ground truth file is needed."""
    _write_case(tmp_path, "case-a", [
        _review([_c(sev="high"), _c(file="b.py", line=50, cwe="CWE-79", sev="low")]),
        _review([_c(sev="critical")]),
        _review([]),   # 2 of 3 agree on the real finding: majority keeps it, unanimous does not
    ])
    case = ps.Case(id="case-a", kind="introduces",
                   expected=[ps.Expected(file="a.py", line_start=3, line_end=3, cwe=["CWE-89"])],
                   verdicts=["request_changes"])
    truth = {"tolerance": 3, "cwe_equivalents": {}, "cases": [case]}
    monkeypatch.setattr(qe.pr_cases, "load", lambda benchmark=False: truth)
    monkeypatch.setattr(qe.pr_cases, "to_cases", lambda recipes: recipes)
    old_argv = sys.argv
    try:
        sys.argv = ["quorum_experiment.py", str(tmp_path)]
        assert qe.main() == 0
    finally:
        sys.argv = old_argv
