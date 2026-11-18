from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import abstention_report as ar  # noqa: E402


def _run(tmp_path, design, cells):
    d = tmp_path / design
    d.mkdir(parents=True)
    (d / "design_review.json").write_text(json.dumps({"checklist": [{"policy_id": p, "status": s, "rationale": r, "evidence": []} for p, s, r in cells]}))


def test_buckets_follow_the_recorded_rationale():
    assert ar.bucket("Not enough evidence for: x (the model claimed support for x but its quote is not in the document) [asked again]") == "quote_rejected"
    assert ar.bucket("Not enough evidence in the design for: no compliance condition could be checked. Missing: a") == "nothing_checkable"
    assert ar.bucket("Not enough evidence in the design for: a. Missing: no statement about b") == "missing_statement"
    assert ar.bucket("something else") == "other"


def test_a_correct_abstention_is_separated_from_a_missed_decision(tmp_path):
    _run(tmp_path, "d1", [("P1", "needs_review", "Missing: x"), ("P2", "needs_review", "its quote is not in the document"),
                          ("P3", "pass", "ok"), ("P4", "needs_review", "Missing: y")])
    gold = {("d1", "P1"): "insufficient", ("d1", "P2"): "compliant", ("d1", "P3"): "compliant", ("d1", "P4"): "not_applicable"}
    r = ar.report([tmp_path], gold)
    assert (r["cells"], r["needs_review"]) == (4, 3)
    assert r["by_bucket"]["missing_statement"] == {"insufficient": 1, "not_applicable": 1}
    assert r["by_bucket"]["quote_rejected"] == {"compliant": 1}
    assert r["missed"]["quote_rejected"] == [("d1", "P2", "compliant")]
    assert r["missed"]["missing_statement"] == [("d1", "P4", "not_applicable")]
