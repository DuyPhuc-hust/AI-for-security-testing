"""The drafted STRIDE ground truth for the four sample designs is well formed and quotes the designs it is about."""

from pathlib import Path

import yaml

from secai.criteria_judge import quote_in
from secai.models import STRIDE_CATEGORIES

ROOT = Path(__file__).resolve().parent.parent / "eval"
FILES = sorted((ROOT / "ground_truth_threats").glob("d*.yaml"))


def test_there_is_a_file_for_each_sample_design():
    assert [f.stem for f in FILES] == sorted(p.stem for p in (ROOT / "design_samples").glob("d*.md"))


def test_every_entry_is_well_formed_and_its_evidence_is_in_the_design():
    for f in FILES:
        doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        design = (ROOT / "design_samples" / f"{doc['design']}.md").read_text(encoding="utf-8")
        ids = [t["id"] for t in doc["threats"]]
        assert len(ids) == len(set(ids)) and doc["design"] == f.stem
        for t in doc["threats"]:
            assert t["stride"] in STRIDE_CATEGORIES and t["keywords"] and t["confidence"] in ("high", "medium", "low")
            assert t["kind"] in ("stated", "omission"), t["id"]
            if t["kind"] == "stated":
                assert t["evidence"] and quote_in(design, t["evidence"]), (t["id"], t["evidence"])
            else:
                assert t["evidence"] == "", t["id"]            # an omission quotes nothing: the design is silent


def test_the_scorer_accepts_these_files_as_ground_truth():
    import sys
    sys.path.insert(0, str(ROOT))
    from evaluate_design import _score
    doc = yaml.safe_load(FILES[0].read_text(encoding="utf-8"))
    r = _score(doc["threats"], [], ("title", "description"), by_stride=True)
    assert r["recall"] == 0.0 and len(r["missed"]) == len(doc["threats"])
