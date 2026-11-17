"""Completeness pass for the threat model: elements without a threat get one extra, focused call."""

from secai.design_review import complete_threat_model, uncovered_elements
from secai.models import Component, DataFlow, Threat, ThreatCompletion, ThreatModel, NotApplicable


def _t(i, comp, stride="Tampering"):
    return Threat(id=i, title=f"t{i}", stride=stride, component=comp, description="d", design_evidence="e",
                  likelihood="high", impact="high", severity="high", mitigation="m", references=[])


def _model():
    return ThreatModel(
        system_summary="s", assumptions=[],
        components=[Component(name=n, kind="k", trust_zone="z") for n in ("Web", "API", "Payment")],
        data_flows=[DataFlow(source="API", destination="Payment", data="card", protocol="HTTPS",
                             crosses_trust_boundary=True, encrypted="yes"),
                    DataFlow(source="Web", destination="API", data="x", protocol="HTTPS",
                             crosses_trust_boundary=False, encrypted="yes")],
        threats=[_t("T01", "Web"), _t("T02", "API")])


class Stub:
    def __init__(self, completion):
        self.completion, self.calls, self.user = completion, 0, ""

    def structured(self, system, user, schema):
        assert schema is ThreatCompletion
        self.calls += 1
        self.user = user
        return self.completion


def test_uncovered_elements_are_components_and_boundary_flows_without_a_threat():
    # Payment has no threat; the API->Payment flow crosses a boundary and no threat names both ends;
    # the in-boundary Web->API flow is not required to have one
    assert uncovered_elements(_model()) == ["Payment", "API -> Payment"]


def test_nothing_uncovered_means_no_extra_call():
    tm = _model()
    tm.threats += [_t("T03", "Payment"), _t("T04", "API -> Payment")]
    stub = Stub(ThreatCompletion(threats=[]))
    out = complete_threat_model(tm, "doc", stub)
    assert stub.calls == 0 and out.unaddressed == []


def test_model_adds_threats_or_states_why_none_applies():
    stub = Stub(ThreatCompletion(
        threats=[_t("T99", "Payment", "Spoofing"), _t("T98", "Payment", "Spoofing")],   # the second is a duplicate
        not_applicable=[NotApplicable(element="API -> Payment", reason="internal loopback only",
                                      evidence="The API reaches Payment over an internal loopback only."),
                        NotApplicable(element="Invented", reason="not a listed element", evidence="doc text")]))
    out = complete_threat_model(_model(), "The API reaches Payment over an internal loopback only. doc text", stub)
    assert stub.calls == 1 and "Payment" in stub.user and "doc text" in stub.user
    assert [t.id for t in out.threats] == ["T01", "T02", "T03"]            # renumbered, duplicate dropped
    assert ('No threat identified for API -> Payment: internal loopback only '
            '[design: "The API reaches Payment over an internal loopback only."]') in out.assumptions
    assert not any("Invented" in a for a in out.assumptions)               # only listed elements may be ruled out
    assert out.unaddressed == []


def test_a_differently_cased_or_spaced_echo_of_a_listed_element_is_still_accepted():
    """Found by review, 2026-11-17: the match was exact string equality while every other comparison in this
    codebase (merge_threat_models, threat_checks.py) goes through norm_name - a model that echoes back a listed
    element with different casing or extra whitespace used to have its genuine 'not applicable' answer silently
    discarded, so that element kept reappearing as a phantom gap on every later call."""
    stub = Stub(ThreatCompletion(threats=[], not_applicable=[
        NotApplicable(element="API  ->  PAYMENT", reason="internal loopback only",
                     evidence="The API reaches Payment over an internal loopback only.")]))
    out = complete_threat_model(_model(), "The API reaches Payment over an internal loopback only. doc text", stub)
    assert any("No threat identified for API  ->  PAYMENT" in a for a in out.assumptions)
    assert out.unaddressed == ["Payment"]      # ruled out, not just dropped for an exact-match mismatch; "Payment" itself got no answer at all


def test_what_the_model_leaves_unaddressed_is_recorded_not_hidden():
    out = complete_threat_model(_model(), "doc", Stub(ThreatCompletion(threats=[])))
    assert out.unaddressed == ["Payment", "API -> Payment"]


def test_cells_pass_names_the_stride_categories_that_still_hold_no_threat():
    tm = _model()
    tm.threats += [_t("T03", "Payment", "Spoofing"), _t("T04", "API -> Payment", "Tampering")]
    assert uncovered_elements(tm) == []
    stub = Stub(ThreatCompletion(
        threats=[_t("T99", "API", "Spoofing")],
        not_applicable=[NotApplicable(element="Web", category="Repudiation", reason="the page only displays static text and changes no state",
                                      evidence="The Web page only displays static text."),
                        NotApplicable(element="Web", category="Invented", reason="not offered", evidence="x")]))
    out = complete_threat_model(tm, "The Web page only displays static text.", stub, cells=True)
    assert stub.calls == 1 and "still hold no threat" in stub.user
    assert any(a.startswith("No threat identified for Web (Repudiation):") for a in out.assumptions)
    assert not any("Invented" in a for a in out.assumptions)
    from secai.threat_checks import missing_cells
    assert not any(e == "Web" and cat == "Repudiation" for e, _, cat in missing_cells(out))
    # without `cells` the same model needs no call (nothing is wholly uncovered)
    quiet = Stub(ThreatCompletion(threats=[]))
    complete_threat_model(tm, "doc", quiet)
    assert quiet.calls == 0


def test_a_long_design_is_modelled_in_parts_and_merged(tmp_path, monkeypatch):
    from secai import design_review as dr
    from secai.models import Component
    monkeypatch.setattr(dr, "FLAW_WINDOW_CHARS", 300)
    design = tmp_path / "long.md"
    design.write_text("\n\n".join(f"## Part {i}\n" + ("The API stores data. " * 20) for i in range(4)))
    calls = []

    class Parts:
        def structured(self, system, user, schema):
            calls.append(user)
            n = len(calls)
            return ThreatModel(system_summary=f"s{n}", assumptions=[f"a{n}"],
                               components=[Component(name="API", kind="api", trust_zone="z"),
                                           Component(name=f"C{n}", kind="api", trust_zone="z")],
                               threats=[_t("T01", "API", "Spoofing"), _t("T01", f"C{n}", "Tampering")])

    out = dr.threat_model(design, Parts())
    assert len(calls) > 1 and "part 1 of" in calls[0]
    assert [c.name for c in out.components][0] == "API" and len({c.name for c in out.components}) == len(calls) + 1
    assert len(out.threats) == len(calls) + 1                      # the duplicate API/Spoofing/t01 is kept once
    assert [t.id for t in out.threats] == [f"T{i:02d}" for i in range(1, len(out.threats) + 1)]


def test_a_reason_without_a_sentence_of_the_design_rules_nothing_out():
    from secai.threat_checks import missing_cells
    doc = "Browsers reach the load balancer over HTTPS. The internal services call each other over HTTP."
    tm = _model()
    tm.threats += [_t("T03", "Payment"), _t("T04", "API -> Payment", "Spoofing")]
    stub = Stub(ThreatCompletion(threats=[], not_applicable=[
        NotApplicable(element="Web", category="Repudiation", reason="handled centrally", evidence=""),                       # no sentence
        NotApplicable(element="Web", category="Spoofing", reason="authenticated", evidence="Users sign in with passkeys."),    # not in design
        NotApplicable(element="Web", category="Elevation of Privilege", reason="TLS", evidence="The internal services call each other over HTTP."),  # not about Web
        NotApplicable(element="Web", category="Information Disclosure", reason="HTTPS",
                      evidence="Browsers reach the load balancer over HTTPS."),                                                # in design, not about Web
        NotApplicable(element="Web", category="Denial of Service", reason="web is behind HTTPS",
                      evidence="Browsers reach the load balancer over HTTPS. The Web tier is separate.")]))                    # spans sentences / not in design
    out = complete_threat_model(tm, doc + " The Web tier is stateless.", stub, cells=True)
    open_cells = {(e, c) for e, _, c in missing_cells(out)}
    assert {("Web", "Repudiation"), ("Web", "Spoofing"), ("Web", "Elevation of Privilege"), ("Web", "Information Disclosure")} <= open_cells
    assert sum(a.startswith("Reason not accepted for Web") for a in out.assumptions) >= 4
    assert not any(k.startswith("web|") for k in out.ruled_out)         # nothing of Web was ruled out


def test_a_reason_must_be_backed_by_its_sentence_and_a_sentence_that_shows_a_weakness_backs_nothing():
    from secai.design_review import _shows
    doc = ("Inside the cluster the services call each other over HTTP. A REST API lets partner systems create and query shipments. "
           "Browsers reach the load balancer over HTTPS.")
    na = lambda element, reason, ev: NotApplicable(element=element, reason=reason, evidence=ev)         # noqa: E731
    # a sentence about a weakness cannot justify "trusted zone"
    assert not _shows(doc, na("Internal Service", "Internal service runs in a trusted internal zone.",
                              "Inside the cluster the services call each other over HTTP."))
    # even with a matching reason, a sentence that says HTTP (not HTTPS) is not a control
    assert not _shows(doc, na("Internal Service", "the services call each other over a protected channel",
                              "Inside the cluster the services call each other over HTTP."))
    # the sentence does not mention tokens or logs, so it does not back a claim about them
    assert not _shows(doc, na("Partner", "mitigated by access tokens and server-side logs",
                              "A REST API lets partner systems create and query shipments."))
    # a sentence that states the control and says what the reason says is accepted
    assert _shows(doc, na("Browser -> Load Balancer", "HTTPS protects the channel from browsers to the load balancer",
                          "Browsers reach the load balancer over HTTPS."))


# ---- agent mode: the submitted threat model is checked by code and sent back with the reasons ---------------------------------

def test_threat_gate_names_a_quote_not_in_the_design_and_the_elements_without_a_threat():
    from secai.agents import threat_gate
    tm = _model()
    tm.threats[0].design_evidence = "The Web tier validates every token."
    reason = threat_gate(tm, "The Web tier serves pages. The API calls Payment.")
    assert "T01" in reason and "not in the document" in reason
    assert "Payment" in reason and "API -> Payment" in reason          # elements no threat names


def test_threat_gate_asks_for_stride_cells_only_when_every_element_has_a_threat():
    from secai.agents import threat_gate
    tm = _model()
    tm.threats += [_t("T03", "Payment"), _t("T04", "API -> Payment", "Spoofing")]
    for t in tm.threats:
        t.design_evidence = "doc text"
    reason = threat_gate(tm, "doc text")
    assert reason and "STRIDE categories" in reason and "do not invent" in reason
    assert threat_gate(ThreatModel(system_summary="s", assumptions=[], components=[], data_flows=[], threats=[]), "x") is None


def test_agent_threats_is_sent_back_once_and_accepts_the_corrected_model(tmp_path):
    from secai.agents import agent_threats
    from tests.test_agent import ScriptedLLM
    design = tmp_path / "d.md"
    design.write_text("The API stores orders.\n")
    comp = [{"name": "API", "kind": "api", "trust_zone": "z"}]
    threat = lambda quote: {"id": "T01", "title": "t", "stride": "Tampering", "component": "API", "description": "d",   # noqa: E731
                            "design_evidence": quote, "likelihood": "high", "impact": "high", "severity": "high",
                            "mitigation": "m", "references": []}
    base = {"system_summary": "s", "assumptions": [], "components": comp}
    good = base | {"threats": [threat("The API stores orders.")]}
    llm = ScriptedLLM([[("submit_result", base | {"threats": [threat("The API signs every request.")]})],   # quote not in the design
                       [("submit_result", good)],                                                          # STRIDE cells still empty
                       [("submit_result", good)]])                                                         # third time: accepted
    result, run = agent_threats(design, llm, complete=False)
    assert run.gated == 2 and run.stopped == "submitted" and result.threats[0].evidence_verified
    assert "not in the document" in llm.seen[1]["last"]["results"][0]["content"]
    assert "STRIDE categories" in llm.seen[2]["last"]["results"][0]["content"]


def test_agent_threats_is_completed_by_code_after_the_agent_submits(tmp_path):
    """An agent that submits early (measured: 6 threats after two tool calls, elements uncovered) is followed by the same
    code-owned completeness pass as the pipeline's --complete: one extra call for what it left out."""
    from secai.agents import agent_threats
    from secai.models import Threat, ThreatCompletion
    from tests.test_agent import ScriptedLLM
    design = tmp_path / "d.md"
    design.write_text("The API stores orders in the database. Customers reach the API over the internet.\n")
    comps = [{"name": "API", "kind": "api", "trust_zone": "z"}, {"name": "Database", "kind": "database", "trust_zone": "z"}]
    threat = lambda comp, quote: {"id": "T01", "title": f"t {comp}", "stride": "Tampering", "component": comp, "description": "d",   # noqa: E731
                                 "design_evidence": quote, "likelihood": "high", "impact": "high", "severity": "high",
                                 "mitigation": "m", "references": []}
    one = {"system_summary": "s", "assumptions": [], "components": comps, "threats": [threat("API", "The API stores orders in the database.")]}

    class Both(ScriptedLLM):
        asked = []
        def structured(self, system, user, schema):
            Both.asked.append(user)
            assert schema is ThreatCompletion
            return ThreatCompletion(threats=[Threat(**threat("Database", "The API stores orders in the database."))])

    llm = Both([[("submit_result", one)]] * 3)
    result, run = agent_threats(design, llm)
    assert Both.asked and "Database" in Both.asked[0]
    assert {t.component for t in result.threats} == {"API", "Database"}
