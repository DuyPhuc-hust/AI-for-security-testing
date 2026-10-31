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
        not_applicable=[NotApplicable(element="API -> Payment", reason="internal loopback only"),
                        NotApplicable(element="Invented", reason="not a listed element")]))
    out = complete_threat_model(_model(), "doc text", stub)
    assert stub.calls == 1 and "Payment" in stub.user and "doc text" in stub.user
    assert [t.id for t in out.threats] == ["T01", "T02", "T03"]            # renumbered, duplicate dropped
    assert "No threat identified for API -> Payment: internal loopback only" in out.assumptions
    assert not any("Invented" in a for a in out.assumptions)               # only listed elements may be ruled out
    assert out.unaddressed == []


def test_what_the_model_leaves_unaddressed_is_recorded_not_hidden():
    out = complete_threat_model(_model(), "doc", Stub(ThreatCompletion(threats=[])))
    assert out.unaddressed == ["Payment", "API -> Payment"]


def test_cells_pass_names_the_stride_categories_that_still_hold_no_threat():
    tm = _model()
    tm.threats += [_t("T03", "Payment", "Spoofing"), _t("T04", "API -> Payment", "Tampering")]
    assert uncovered_elements(tm) == []
    stub = Stub(ThreatCompletion(
        threats=[_t("T99", "API", "Spoofing")],
        not_applicable=[NotApplicable(element="Web", category="Repudiation", reason="no state change is made here"),
                        NotApplicable(element="Web", category="Invented", reason="not offered")]))
    out = complete_threat_model(tm, "doc", stub, cells=True)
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
