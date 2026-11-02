import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import compare_design_run as cdr  # noqa: E402


def _run(**statuses):
    return {"checklist": [{"policy_id": k, "status": v, "rationale": f"why {k}"} for k, v in statuses.items()]}


def test_agreement_and_the_four_kinds_of_disagreement_are_told_apart():
    labels = {"P1": "compliant", "P2": "non_compliant", "P3": "not_applicable", "P4": "insufficient", "P5": "compliant", "P6": "compliant"}
    r = cdr.compare(_run(P1="pass", P2="pass", P3="needs_review", P4="not_applicable", P5="fail", P6="needs_review"), labels)
    assert (r["cells"], r["agree"]) == (6, 1)
    assert [x[0] for x in r["false_pass"]] == ["P2"] and [x[0] for x in r["dropped"]] == ["P4"]
    assert [x[0] for x in r["cautious"]] == ["P3", "P6"] and [x[0] for x in r["other"]] == ["P5"]
    assert r["verdicts"] == {"pass": 2, "needs_review": 2, "not_applicable": 1, "fail": 1}


def test_a_policy_missing_from_the_run_is_not_counted_and_an_unknown_status_is_an_error():
    assert cdr.compare(_run(P1="pass"), {"P1": "compliant", "P2": "compliant"})["cells"] == 1
    with pytest.raises(ValueError, match="unknown status"):
        cdr.compare(_run(P1="maybe"), {"P1": "compliant"})


def test_labels_are_read_per_design_and_a_duplicate_cell_is_refused(tmp_path):
    f = tmp_path / "l.csv"
    f.write_text("design,policy_id,label\nd1,P1,compliant\nd2,P1,insufficient\nd1,P2,\n")
    assert cdr.load_design_labels(f, "d1") == {"P1": "compliant"}                 # an empty label is not a label
    f.write_text("design,policy_id,label\nd1,P1,compliant\nd1,P1,insufficient\n")
    with pytest.raises(ValueError, match="labelled twice"):
        cdr.load_design_labels(f, "d1")
    with pytest.raises(ValueError, match="no labels"):
        cdr.load_design_labels(f, "d9")
