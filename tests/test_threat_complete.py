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
