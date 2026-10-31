"""eval/evaluate_design.py (RQ1 scoring) and the ground truth it reads. No LLM involved - this only checks
the scoring heuristic and the ground-truth file's own shape, not any actual design-review/threat-model run
(those need an API key; see docs/related_work.md section 4)."""

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

from evaluate_design import GROUND_TRUTH, _hit, _score  # noqa: E402


def test_ground_truth_design_is_well_formed():
    truth = yaml.safe_load(GROUND_TRUTH.read_text(encoding="utf-8"))
    for section in ("design_flaws", "threats"):
        items = truth[section]
        assert items, section
        ids = [i["id"] for i in items]
        assert len(ids) == len(set(ids)), f"duplicate id in {section}"
        for item in items:
            assert item["keywords"] and all(isinstance(k, str) and k for k in item["keywords"])
            assert item.get("note"), f"{item['id']} has no note citing the design text"
    stride_cats = {t["stride"] for t in truth["threats"]}
    assert stride_cats == {"Spoofing", "Tampering", "Repudiation", "Information Disclosure",
                           "Denial of Service", "Elevation of Privilege"}, "not every STRIDE category is covered"


def test_hit_requires_every_keyword():
    assert _hit("tokens never expire, kept in localStorage", ["localstorage"])
    assert not _hit("tokens never expire", ["localstorage"])
    assert _hit("admin panel is on the public api", ["admin", "public"])
    assert not _hit("admin panel only", ["admin", "public"])


def test_score_recall_and_unmatched_reported():
    truth = [{"id": "G1", "keywords": ["alpha"]}, {"id": "G2", "keywords": ["beta"]}]
    reported = [{"id": "M1", "title": "has alpha in it", "description": ""},
               {"id": "M2", "title": "unrelated gamma finding", "description": ""}]
    r = _score(truth, reported, ("title", "description"))
    assert r["recall"] == 0.5 and r["found"] == ["G1"] and r["missed"] == ["G2"]
    assert [f["id"] for f in r["unmatched_reported"]] == ["M2"]


def test_label_free_checks_are_read_from_the_report(capsys):
    from evaluate_design import _label_free
    _label_free({"threats": [{"evidence_verified": True}, {"evidence_verified": False}],
                 "checks": {"stride_cells": {"expected": 10, "missing": [["a", "process", "Spoofing"]]},
                            "rules": [{"met": True}, {"met": False}],
                            "references": {"checked": 4, "unknown": [["T01", "CWE-99999"]]}}})
    out = capsys.readouterr().out
    assert "1/2" in out and "9/10" in out and "1/2" in out and "3/4" in out
