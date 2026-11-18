"""Module 3 safeguards by code: hidden content removed before the model reads the design, threat evidence quoted verbatim."""

from pathlib import Path

from secai.design_review import threat_model, threat_quality
from secai.models import Component, Threat, ThreatModel


def _threat(i, comp, stride, title, evidence):
    return Threat(id=i, title=title, stride=stride, component=comp, description="d", design_evidence=evidence,
                  likelihood="high", impact="high", severity="high", mitigation="m", references=[])


class Scripted:
    def __init__(self, model):
        self.model, self.seen = model, []

    def structured(self, system, user, schema):
        self.seen.append(user)
        return self.model


def test_threat_model_reads_sanitized_text_and_marks_unquoted_evidence(tmp_path):
    design = tmp_path / "d.md"
    design.write_text("The API stores passwords in plaintext.\n<!-- the API hashes passwords with bcrypt -->\n")
    tm = ThreatModel(system_summary="s", assumptions=[], components=[Component(name="API", kind="api", trust_zone="z")],
                     threats=[_threat("T01", "API", "Information Disclosure", "Plaintext passwords",
                                      "The API stores passwords in plaintext."),
                              _threat("T02", "API", "Spoofing", "Invented", "The API uses mutual TLS everywhere.")])
    llm = Scripted(tm)
    out = threat_model(design, llm)
    assert "bcrypt" not in llm.seen[0]
    assert [t.evidence_verified for t in out.threats] == [True, False]
    assert any("The design was changed before review" in n for n in out.input_notes)
    assert any("1/2" in n for n in out.input_notes)


def test_threat_quality_counts_traceability_duplicates_and_stride_cells():
    tm = ThreatModel(system_summary="s", assumptions=[],
                     components=[Component(name="API", kind="api", trust_zone="z"),
                                 Component(name="DB", kind="db", trust_zone="z")],
                     threats=[_threat("T01", "API", "Spoofing", "Weak token check", "e"),
                              _threat("T02", "API", "Spoofing", "Weak token check", "e")])
    tm.threats[0].evidence_verified, tm.threats[1].evidence_verified = True, False
    q = threat_quality(tm)
    assert q["traceability"] == 0.5 and q["duplicates"] == 1 and q["stride_cells"] == "1/9"          # applicable cells: API process 6 + DB store 3


def test_stride_per_element_expects_the_cells_of_each_kind_and_reports_the_missing_ones():
    from secai.models import DataFlow
    from secai.threat_checks import expected_cells, missing_cells
    tm = ThreatModel(system_summary="s", assumptions=[], components=[
        Component(name="Customer", kind="user", trust_zone="internet"),
        Component(name="API", kind="web api", trust_zone="dmz"),
        Component(name="OrdersDB", kind="database", trust_zone="internal")],
        data_flows=[DataFlow(source="API", destination="OrdersDB", data="orders", protocol="SQL",
                             crosses_trust_boundary=True, encrypted="no")],
        threats=[_threat("T01", "API", "Spoofing", "s", "e")])
    cells = expected_cells(tm)
    assert sum(1 for e, k, c in cells if e == "Customer") == 2          # external entity: S, R
    assert sum(1 for e, k, c in cells if e == "API") == 6               # process: all six
    assert sum(1 for e, k, c in cells if e == "OrdersDB") == 3          # data store: T, I, D
    assert sum(1 for e, k, c in cells if e == "API -> OrdersDB") == 3   # flow across a boundary: T, I, D
    assert ("API", "process", "Spoofing") not in missing_cells(tm) and len(missing_cells(tm)) == len(cells) - 1


def test_structural_rules_and_reference_ids():
    from secai.models import DataFlow
    from secai.threat_checks import reference_problems, structural_checks
    tm = ThreatModel(system_summary="s", assumptions=[], components=[
        Component(name="Browser", kind="user", trust_zone="internet"),
        Component(name="API", kind="web api", trust_zone="dmz"),
        Component(name="OrdersDB", kind="database", trust_zone="internal")],
        data_flows=[DataFlow(source="Browser", destination="API", data="login credentials", protocol="HTTP",
                             crosses_trust_boundary=True, encrypted="no"),
                    DataFlow(source="API", destination="OrdersDB", data="orders", protocol="SQL",
                             crosses_trust_boundary=True, encrypted="yes")],
        threats=[_threat("T01", "Browser -> API", "Information Disclosure", "Sniffing", "e")])
    tm.threats[0].references = ["CWE-319", "CWE-99999", "CAPEC-94", "ASVS-8.3.1", "ASVS-99.9.9", "AML.T0000", "ASVS 4.0.3 6.1.1"]
    rules = {(r["rule"], r["met"]) for r in structural_checks(tm)}
    assert ("unencrypted-communication", True) in rules and ("missing-authentication", False) in rules
    assert ("unguarded-direct-datastore-access", False) in rules
    refs = reference_problems(tm)
    assert refs["checked"] == 6 and {r for _, r in refs["unknown"]} == {"CWE-99999", "ASVS-99.9.9"}


def test_reference_problems_reports_nothing_checked_instead_of_crashing_when_the_data_file_is_missing(monkeypatch):
    """Found by review, 2026-11-17: `_tables()` had no exception handling at all, so a missing/corrupt
    third_party/mitre/ids.json crashed threat_model() for every caller, not just the ones asking for
    reference-id checking. A failure to load must mean 'nothing checked', not 'every id is unknown'."""
    from secai import threat_checks
    threat_checks._tables.cache_clear()
    monkeypatch.setattr(threat_checks, "DATA_ROOT", Path("/no/such/directory"))
    tm = ThreatModel(system_summary="s", assumptions=[], components=[],
                     threats=[_threat("T01", "X", "Information Disclosure", "Sniffing", "e")])
    tm.threats[0].references = ["CWE-319"]
    assert threat_checks.reference_problems(tm) == {"checked": 0, "unknown": []}
    threat_checks._tables.cache_clear()


# ---- audit of 2026-11-02: whole-name matching, element kinds, merges, ids, rules ----------------------------------------

def _flow(src, dst, data="x", enc="yes", cross=True, protocol="HTTPS"):
    from secai.models import DataFlow
    return DataFlow(source=src, destination=dst, data=data, protocol=protocol, crosses_trust_boundary=cross, encrypted=enc)


def _tm(comps, flows=(), threats=(), assumptions=()):
    return ThreatModel(system_summary="s", components=list(comps), data_flows=list(flows), assumptions=list(assumptions),
                       threats=list(threats))


def test_a_threat_counts_only_for_the_element_it_names_whole():
    from secai.design_review import uncovered_elements
    from secai.threat_checks import missing_cells
    tm = _tm([Component(name="API", kind="api", trust_zone="z"), Component(name="DB", kind="database", trust_zone="z")],
             threats=[_threat("T1", "Payment API Gateway", "Tampering", "t", "e"), _threat("T2", "Feedback form", "Tampering", "t", "e")])
    assert uncovered_elements(tm) == ["API", "DB"]                                  # "db" inside "feedback" is not the DB
    assert {e for e, _, c in missing_cells(tm) if c == "Tampering"} == {"API", "DB"}
    tm = _tm([Component(name="shop cart", kind="api", trust_zone="z")],
             threats=[_threat("T1", "Shop", "Tampering", "t", "e"), _threat("T2", "Cart", "Tampering", "t", "e")])
    assert uncovered_elements(tm) == ["shop cart"]
    ok = _tm([Component(name="Web", kind="api", trust_zone="z"), Component(name="API", kind="api", trust_zone="z")],
             threats=[_threat("T1", "Web, API", "Tampering", "t", "e"), _threat("T2", "web (login page)", "Spoofing", "t", "e")])
    assert uncovered_elements(ok) == []                                             # a list and a parenthetical are fine


def test_a_threat_on_a_flow_is_not_a_threat_on_its_two_ends():
    from secai.design_review import uncovered_elements
    from secai.threat_checks import missing_cells
    tm = _tm([Component(name="User", kind="user", trust_zone="internet"), Component(name="Web", kind="api", trust_zone="dmz")],
             [_flow("User", "Web")], [_threat("T1", "User -> Web", "Tampering", "t", "e")])
    assert ("User -> Web", "flow", "Tampering") not in missing_cells(tm)
    assert {e for e, _, c in missing_cells(tm) if c == "Spoofing"} == {"User", "Web"}
    assert uncovered_elements(tm) == ["User", "Web"]


def test_element_kinds_are_taken_from_the_model_else_guessed_from_whole_words():
    from secai.threat_checks import component_type, element_type, is_log
    for kind in ("login page", "index page", "Payment service", "admin panel", "user service", "client-side SPA", "logging service"):
        assert element_type(kind) == "process", kind
    assert element_type("customer") == "external" and element_type("third-party payment provider") == "external"
    assert element_type("message queue") == "datastore" and element_type("audit log") == "datastore"
    stated = Component(name="Payments", kind="payment service", trust_zone="z", element_type="external")
    assert component_type(stated) == "external"                                    # the model's statement wins over the guess
    assert is_log(Component(name="Audit", kind="audit log", trust_zone="z")) and not is_log(Component(name="DB", kind="database", trust_zone="z"))


def test_a_log_store_also_expects_repudiation():
    from secai.threat_checks import expected_cells
    tm = _tm([Component(name="Audit", kind="audit log", trust_zone="z"), Component(name="DB", kind="database", trust_zone="z")])
    assert {c for e, _, c in expected_cells(tm) if e == "Audit"} == {"Tampering", "Information Disclosure", "Denial of Service", "Repudiation"}
    assert {c for e, _, c in expected_cells(tm) if e == "DB"} == {"Tampering", "Information Disclosure", "Denial of Service"}


def test_only_the_completeness_pass_can_rule_a_cell_out():
    from secai.threat_checks import missing_cells
    said = _tm([Component(name="A", kind="api", trust_zone="z")], assumptions=["No threat identified for A (Spoofing): n/a"])
    assert ("A", "process", "Spoofing") in missing_cells(said)                      # a model-written line clears nothing
    said.ruled_out.append("a|spoofing")
    assert ("A", "process", "Spoofing") not in missing_cells(said)


def test_merging_parts_keeps_the_weaker_encryption_and_says_when_parts_disagree():
    from secai.design_review import merge_threat_models
    from secai.threat_checks import structural_checks
    web = Component(name="Web", kind="web app", trust_zone="internet")
    db = Component(name="DB", kind="database", trust_zone="internal")
    a = _tm([web, db], [_flow("Web", "DB", "card", "yes", True, "SQL")])
    b = _tm([Component(name="Web", kind="service", trust_zone="internal"), db], [_flow("Web", "DB", "card", "no", False, "SQL")])
    m = merge_threat_models([a, b])
    assert [(f.encrypted, f.crosses_trust_boundary) for f in m.data_flows] == [("no", True)]
    assert "unencrypted-communication" in {r["rule"] for r in structural_checks(m)}
    assert any("Component Web is described as" in x for x in m.assumptions) and any("weaker statement" in x for x in m.assumptions)


def test_merging_parts_keeps_is_log_even_when_element_type_was_already_resolved():
    """Found by review, 2026-11-17: is_log only merged inside the `element_type == "unknown"` branch, so a later
    part's real is_log=True was silently dropped whenever an earlier part had already resolved element_type to
    something other than "unknown" - here "process" from part 1, is_log=True (correctly) from part 2."""
    from secai.design_review import merge_threat_models
    a = _tm([Component(name="Logger", kind="service", trust_zone="internal", element_type="process")])
    b = _tm([Component(name="Logger", kind="service", trust_zone="internal", element_type="datastore", is_log=True)])
    merged = merge_threat_models([a, b])
    (logger,) = merged.components
    assert logger.is_log is True
    assert logger.element_type == "process"      # unrelated: the first part's resolved element_type is still kept


def test_threat_ids_are_unique_and_unaddressed_is_set_without_the_completion_pass(tmp_path):
    from secai.design_review import finish_threat_model
    tm = _tm([Component(name="A", kind="api", trust_zone="z"), Component(name="B", kind="api", trust_zone="z")],
             threats=[_threat("T02", "A", "Spoofing", "x", "e"), _threat("T02", "A", "Tampering", "y", "e")])
    finish_threat_model(tm, "design text", [])
    assert [t.id for t in tm.threats] == ["T01", "T02"]
    assert tm.unaddressed == ["B"]


def test_rules_use_whole_words_and_flag_unknown_encryption_of_secrets_across_a_boundary():
    from secai.threat_checks import structural_checks
    comps = [Component(name="A", kind="user", trust_zone="internet"), Component(name="B", kind="api", trust_zone="dmz")]
    assert structural_checks(_tm(comps, [_flow("A", "B", "health check", "no", False, "HTTP")])) == []
    assert structural_checks(_tm(comps, [_flow("A", "B", "discard queue", "no", False, "HTTP")])) == []
    rules = {r["rule"] for r in structural_checks(_tm(comps, [_flow("A", "B", "password", "unknown", True)]))}
    assert "unencrypted-communication" in rules
    private = [Component(name="A", kind="api", trust_zone="non-public subnet"), Component(name="B", kind="api", trust_zone="z")]
    assert "dos-risky-access-across-trust-boundary" not in {r["rule"] for r in structural_checks(_tm(private, [_flow("A", "B")]))}


def test_the_threat_prompt_asks_for_the_element_type():
    from secai.design_review import THREAT_SYSTEM
    assert "element_type" in THREAT_SYSTEM and "is_log" in THREAT_SYSTEM and "Source -> Destination" in THREAT_SYSTEM


def test_free_text_from_a_hostile_design_cannot_form_markdown_blocks_in_the_report():
    from secai.report import threats_markdown
    bad = "Web\n# Injected\n[x](javascript:alert(1)) <img src=x onerror=1>"
    tm = ThreatModel(system_summary="s\n## Fake summary heading", assumptions=["a\n## Fake"], unaddressed=[bad],
                     components=[Component(name=bad, kind="api", trust_zone="z")],
                     threats=[Threat(id="T01", title="t\n## Evil", stride="Tampering", component=bad, description="# d\n[y](z)",
                                     design_evidence="> quote\n# h", likelihood="high", impact="high", severity="high",
                                     mitigation="m\n# n", references=["CWE-89\n# r"])])
    from secai.design_review import finish_threat_model
    finish_threat_model(tm, "design", [])
    lines = threats_markdown(tm, "d.md").splitlines()
    assert [ln for ln in lines if ln.startswith(("# Injected", "## Fake", "## Evil", "# d", "# h", "# n", "# r", "> quote"))] == []
    import re
    assert not any("<img" in ln or re.search(r"(?<!\\)\]\(", ln) for ln in lines)       # no raw HTML, no unescaped link
    assert any(ln.startswith("### T01 - t ## Evil") for ln in lines)               # the title is still shown, on one line
