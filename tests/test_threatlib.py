"""pytm threat catalog: component -> element-type mapping, the post-hoc gap report, the optional prompt block."""

from secai import report
from secai.design_review import threat_model
from secai.models import Component, DataFlow, Threat, ThreatModel
from secai.threatlib import (SEVERITY_RANK, applicable_types, catalog_block, covered_by, library_gaps, load_catalog,
                             target_types)


def test_catalog_loads_without_the_deprecated_entries():
    cat = load_catalog()
    assert len(cat) == 113 and all(t.sid and t.title and t.targets for t in cat)
    assert any(t.cwe for t in cat) and any(t.capec for t in cat)
    assert {"Server", "Process", "Datastore", "Dataflow", "ExternalEntity", "LLM", "Agent"} <= {x for t in cat for x in t.targets}


def test_component_kinds_map_to_catalog_element_types():
    assert "Server" in target_types("web app", "Shop API")
    assert target_types("database", "orders") == {"Datastore"}
    assert {"LLM"} <= target_types("LLM", "support assistant")
    assert "Actor" in target_types("user", "customer")
    stripe = target_types("external service", "Stripe")
    assert "ExternalEntity" in stripe and not stripe & {"Server", "Process"}     # a provider is not a server we run


def _threat(tid, title, desc="", refs=()):
    return Threat(id=tid, title=title, stride="Tampering", component="api", description=desc, design_evidence="e",
                  likelihood="high", impact="high", severity="high", mitigation="m", references=list(refs))


def _model(threats, kinds=("web app",), flows=False):
    return ThreatModel(
        system_summary="s", assumptions=[], threats=threats,
        components=[Component(name=f"c{i}", kind=k, trust_zone="internet") for i, k in enumerate(kinds)],
        data_flows=[DataFlow(source="c0", destination="c0", data="d", protocol="https", crosses_trust_boundary=True,
                             encrypted="yes")] if flows else [])


def test_gaps_are_catalog_threats_the_model_does_not_cover():
    empty = _model([])
    gaps = library_gaps(empty)
    assert gaps and all(SEVERITY_RANK[g["severity"]] >= 3 for g in gaps)             # high severity only
    assert gaps == sorted(gaps, key=lambda g: (-SEVERITY_RANK[g["severity"]], g["sid"]))
    assert all(set(g["targets"]) & applicable_types(empty) for g in gaps)            # only for these kinds of component
    llm_only = library_gaps(_model([], kinds=("LLM",)))
    assert any("LLM" in g["targets"] for g in llm_only) and not any(g["sid"].startswith("AC0") for g in llm_only if "LLM" not in g["targets"])


def test_a_model_threat_that_cites_the_same_cwe_or_covers_the_title_closes_the_gap():
    lib = next(t for t in load_catalog() if t.cwe and "Server" in t.targets)
    by_cwe = _model([_threat("T01", "unrelated words", refs=[f"CWE-{lib.cwe[0]}"])])
    assert covered_by(lib, by_cwe) == "T01"
    by_title = _model([_threat("T02", lib.title, desc=lib.details)])
    assert covered_by(lib, by_title) == "T02"
    assert covered_by(lib, _model([_threat("T03", "something else entirely")])) is None
    assert lib.sid not in {g["sid"] for g in library_gaps(by_title)}


def test_catalog_block_is_compact_and_tells_the_model_to_stay_grounded():
    block = catalog_block({"LLM"}, per_type=3)
    assert block.count("\n- [LLM]") == 3 and "ONLY if THIS design supports it" in block
    assert len(catalog_block()) < 6000


def test_prompt_block_is_opt_in_and_the_report_has_a_gap_section(tmp_path):
    seen = []

    class Fake:
        def structured(self, system, user, schema):
            seen.append(user)
            return _model([])

    design = tmp_path / "d.md"
    design.write_text("web -> db")
    threat_model(design, Fake())
    threat_model(design, Fake(), catalog=True)
    assert "Reference threat catalog" not in seen[0] and "Reference threat catalog" in seen[1]
    tm = _model([])
    md = report.threats_markdown(tm, "d.md", library_gaps(tm))
    assert "## Catalog gaps (OWASP pytm threat library)" in md and "not a finding" in md
    assert "## Catalog gaps" not in report.threats_markdown(tm, "d.md")
