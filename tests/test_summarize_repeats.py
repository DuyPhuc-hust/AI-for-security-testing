import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import summarize_repeats as sr  # noqa: E402


def _setup(tmp_path, runs=2, hit_in_run=(True, False), stride="Spoofing"):
    truth = tmp_path / "truth"
    truth.mkdir()
    (truth / "d1.yaml").write_text(yaml.safe_dump({"design": "d1", "threats": [
        {"id": "T1", "stride": "Spoofing", "keywords": ["token"], "kind": "stated", "confidence": "high"},
        {"id": "T2", "stride": "Repudiation", "keywords": ["audit"], "kind": "omission", "confidence": "low"}]}))
    for r in range(1, runs + 1):
        d = tmp_path / "runs" / f"k{r}_m3_d1"
        d.mkdir(parents=True)
        threats = [{"title": "Token forged", "description": "d", "stride": stride, "evidence_verified": True}] if hit_in_run[r - 1] else []
        (d / "threat_model.json").write_text(json.dumps({"threats": threats, "assumptions": [
            "No threat identified for A: x [design: \"y\"]", "Reason not accepted for B (no sentence of the design backs it): z"], "unaddressed": ["C"]}))
    return truth, tmp_path / "runs"


def test_recall_is_taken_per_repeat_by_kind_and_confidence_and_reasons_are_counted(tmp_path):
    truth, runs = _setup(tmp_path)
    s = sr.summarize(truth, runs, 2)
    row = s["designs"]["d1"]
    assert row["strict"] == [1, 0] and row["lenient"] == [1, 0] and row["accepted"] == 2 and row["rejected"] == 2
    assert s["by"][("confidence", "high")] == [1, 1, 2] and s["by"][("kind", "omission")] == [0, 0, 2]
    assert s["per_repeat"] == [[1, 1], [0, 0]] and s["items"] == 2


def test_a_right_threat_in_another_category_counts_only_in_the_lenient_figure(tmp_path):
    truth, runs = _setup(tmp_path, hit_in_run=(True, True), stride="Elevation of Privilege")
    s = sr.summarize(truth, runs, 2)["designs"]["d1"]
    assert s["strict"] == [0, 0] and s["lenient"] == [1, 1]


def test_a_missing_run_is_an_error_not_a_silent_gap(tmp_path):
    truth, runs = _setup(tmp_path, runs=1, hit_in_run=(True,))
    with pytest.raises(FileNotFoundError, match="missing"):
        sr.summarize(truth, runs, 2)
