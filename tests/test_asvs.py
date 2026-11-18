"""OWASP ASVS 5.0.0 import (CC BY-SA 4.0) and the stricter catalog validator."""

import importlib.util
import json
from pathlib import Path

import yaml

from secai.cli import main
from secai.library import ASVS, load_asvs, load_catalog, select_by_preset
from secai.models import Policy
from secai.requirements import validate

ROOT = Path(__file__).resolve().parent.parent


def _importer():
    spec = importlib.util.spec_from_file_location("import_asvs", ROOT / "scripts" / "import_asvs.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_asvs_file_is_complete_attributed_and_valid():
    policies = load_asvs()
    assert len(policies) == 345 and len({p.id for p in policies}) == 345
    assert validate(policies) == [] and validate(load_catalog()) == []
    head = ASVS.read_text(encoding="utf-8")[:1500]
    assert "CC BY-SA 4.0" in head or "Attribution-ShareAlike 4.0" in head
    assert "OWASP Foundation" in head and "ShareAlike applies to this file" in head
    first = next(p for p in policies if p.id == "ASVS-1.1.1")
    assert first.requirement.startswith("Verify that input is decoded") and first.references == ["ASVS 5.0.0 1.1.1"]


def test_levels_and_presets_are_cumulative():
    policies = load_asvs()
    counts = {k: len(select_by_preset(k, policies)) for k in ("asvs-l1", "asvs-l2", "asvs-l3")}
    assert counts == {"asvs-l1": 70, "asvs-l2": 253, "asvs-l3": 345}          # 70 / 70+183 / 70+183+92
    assert {p.severity for p in select_by_preset("asvs-l1", policies)} == {"high"}


def test_cwe_comes_through_the_prerelease_to_final_numbering_chain():
    gen = _importer().build()
    assert len(gen) == 345 and 150 < sum(1 for p in gen if p["cwe"]) < 345       # OWASP maps some, not all
    src = ROOT / "third_party" / "asvs"
    be_cwe = json.loads((src / "v5.0.be_cwe_mapping.json").read_text())
    be_final = yaml.safe_load((src / "mapping_v5.0.be_to_v5.0.0.yml").read_text())
    be_id = next(k for k in be_cwe if k in be_final)
    final = be_final[be_id].removeprefix("v5.0.0-")
    assert f"CWE-{be_cwe[be_id]}" in next(p for p in gen if p["id"] == f"ASVS-{final}")["cwe"]


def test_committed_file_matches_a_fresh_import():
    fresh = _importer().build()
    committed = yaml.safe_load(ASVS.read_text(encoding="utf-8"))["policies"]
    assert fresh == committed, "policies/asvs_5.0.yaml is stale: run scripts/import_asvs.py"


def test_validator_catches_what_quietly_degrades_a_review():
    def p(id="X-1", title="t", requirement="Passwords must be hashed with an adaptive function", **kw):
        return Policy(id=id, title=title, requirement=requirement, applies_to=kw.pop("applies_to", ["code"]), **kw)

    assert validate([p()]) == []
    problems = validate([
        p("A"), p("A", title="other"),                                                # duplicate id
        p("B", title="T "), p("C", title="t"),                                        # same title as A (t)
        p("D", requirement="Passwords hashed with a slow function everywhere"),       # nothing a reviewer can check
        p("E", cwe=["CWE89", "cwe-79"]),                                              # malformed CWE ids never match
        p("F", tags=["Auth", "auth"]),                                                # uppercase + duplicate
        p("G", applies_to=[])])
    text = "\n".join(problems)
    for needle in ("duplicate id A", "same title as", "no 'must'", "malformed CWE id 'CWE89'",
                   "malformed CWE id 'cwe-79'", "tags must be unique and lowercase", "applies_to is empty"):
        assert needle in text, needle


def test_cli_can_use_asvs_as_the_requirement_set(tmp_path, capsys):
    code = main(["--out", str(tmp_path), "--requirements", str(ASVS), "--preset", "asvs-l1", "requirements"])
    assert code == 0 and "70 requirements, 0 problems" in capsys.readouterr().out
