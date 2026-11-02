"""The before/after evaluation kit for criteria-based design review."""

import csv
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import criteria_eval as ce  # noqa: E402


def test_mcnemar_exact():
    assert ce.mcnemar_exact(0, 0) == 1.0
    assert ce.mcnemar_exact(5, 5) == 1.0
    assert round(ce.mcnemar_exact(0, 8), 4) == 0.0078          # 2 * (1/256)
    assert ce.mcnemar_exact(1, 9) < 0.05


def test_gold_keeps_agreement_only():
    a = {("d", "P1"): "compliant", ("d", "P2"): "insufficient"}
    b = {("d", "P1"): "compliant", ("d", "P2"): "non_compliant"}
    assert ce.gold_from(a, b) == ({("d", "P1"): "compliant"}, [("d", "P2")])
    assert ce.gold_from(a, None) == (a, [])


def test_scores_false_pass_na_false_positive_review_and_flips():
    gold = {("d", "P1"): "compliant", ("d", "P2"): "non_compliant", ("d", "P3"): "not_applicable", ("d", "P4"): "insufficient"}
    res = {"d": {"P1": ["pass", "pass"], "P2": ["pass", "fail"], "P3": ["needs_review"], "P4": ["not_applicable"]}}
    m = ce.score_method(res, gold)
    assert m["cells"] == 4 and m["agreement"] == 0.25                       # only P1 right on the first repeat
    assert m["false_pass_rate"] == 0.333 and m["flip_rate"] == 0.25         # P2 passed a non-compliant cell (1 of 3 not compliant)
    assert m["not_applicable_false_positive_rate"] == 0.333                 # P4 said not_applicable (1 of 3 non-NA)
    assert m["sent_to_review"] == 0.25


def test_label_sheet_validates_labels(tmp_path):
    p = tmp_path / "a.csv"
    with p.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["design", "policy_id", "title", "requirement", "label", "notes"])
        w.writerow(["d1", "P1", "t", "r", "Compliant", ""])
        w.writerow(["d1", "P2", "t", "r", "", ""])
    assert ce.load_labels(p) == {("d1", "P1"): "compliant"}
    with p.open("a", newline="") as f:
        csv.writer(f).writerow(["d1", "P3", "t", "r", "maybe", ""])
    with pytest.raises(ValueError, match="not one of"):
        ce.load_labels(p)


def test_sample_designs_cover_silent_not_applicable_and_violating_cases():
    docs = {d.stem: d.read_text() for d in ce.DESIGNS.glob("*.md")}
    assert len(docs) >= 4
    assert "delegated entirely" in docs["d2_sso_internal_tool"]                         # not-applicable for passwords
    assert "do not expire" in docs["d3_api_service"] and "MD5" in docs["d3_api_service"]   # clear violations
    assert "brute" not in docs["d1_shop_monolith"].lower()                              # silent about brute force


def test_a_label_file_with_a_cell_twice_is_refused_unpaired_cells_are_listed_and_an_unknown_verdict_is_an_error(tmp_path):
    import pytest
    f = tmp_path / "a.csv"
    f.write_text("design,policy_id,label\nd1,P1,compliant\nd1,P1,insufficient\n")
    with pytest.raises(ValueError, match="labelled twice"):
        ce.load_labels(f)
    a = {("d1", "P1"): "compliant", ("d1", "P2"): "insufficient"}
    b = {("d1", "P1"): "compliant", ("d1", "P3"): "compliant"}
    assert ce.unpaired(a, b) == [("d1", "P2"), ("d1", "P3")] and ce.unpaired(a, None) == []
    with pytest.raises(ValueError, match="unknown verdict"):
        ce.score_method({"d1": {"P1": ["maybe"]}}, {("d1", "P1"): "compliant"})
