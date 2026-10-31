"""Module 3 safeguards by code: hidden content removed before the model reads the design, threat evidence quoted verbatim."""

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
    assert any("Hidden content was removed" in n for n in out.input_notes)
    assert any("1/2" in n for n in out.input_notes)


def test_threat_quality_counts_traceability_duplicates_and_stride_cells():
    tm = ThreatModel(system_summary="s", assumptions=[],
                     components=[Component(name="API", kind="api", trust_zone="z"),
                                 Component(name="DB", kind="db", trust_zone="z")],
                     threats=[_threat("T01", "API", "Spoofing", "Weak token check", "e"),
                              _threat("T02", "API", "Spoofing", "Weak token check", "e")])
    tm.threats[0].evidence_verified, tm.threats[1].evidence_verified = True, False
    q = threat_quality(tm)
    assert q["traceability"] == 0.5 and q["duplicates"] == 1 and q["stride_cells"] == "1/12"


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
