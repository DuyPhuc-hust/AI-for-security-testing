"""The vulpy ground truth is generated from a table of labels that were read from the code; the committed file must match it and stay internally consistent."""
import importlib.util
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
TRUTH = ROOT / "eval" / "ground_truth_vulpy.yaml"


def _module():
    spec = importlib.util.spec_from_file_location("make_vulpy_truth", ROOT / "eval" / "make_vulpy_truth.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_committed_truth_matches_a_fresh_build():
    committed = yaml.safe_load(TRUTH.read_text(encoding="utf-8"))
    fresh = _module().build(committed["source"]["commit"])
    assert fresh == committed, "run: python eval/make_vulpy_truth.py"


def test_labels_are_conservative_and_consistent():
    truth = yaml.safe_load(TRUTH.read_text(encoding="utf-8"))
    vulns, decoys = truth["vulnerabilities"], truth["decoys"]
    assert all(v["file"].startswith("bad/") for v in vulns) and all(d["file"].startswith("good/") for d in decoys)
    assert len({v["id"] for v in vulns}) == len(vulns) and len({d["id"] for d in decoys}) == len(decoys)
    by_file = {}
    for d in decoys:
        by_file.setdefault(d["file"].removeprefix("good/"), set()).update(d["cwe"])
    # a decoy never claims a CWE that its bad twin does not have, and the two files that still hold the flaw in `good/` have no decoy for it
    for name, cwes in by_file.items():
        assert cwes <= {c for v in vulns if v["file"] == f"bad/{name}" for c in v["cwe"]}, name
    assert "good/vulpy.py" not in {d["file"] for d in decoys}
    assert not any("CWE-89" in d["cwe"] and d["file"] == "good/libuser.py" for d in decoys)          # good/libuser.py still formats an INSERT
    assert "bad/db_init.py" not in {v["file"] for v in vulns}                                      # inserts a constant list: not reachable by an attacker
