import json
from pathlib import Path

import pytest

from secai.models import Component, DataFlow, Threat, ThreatModel
from secai.threat_dragon import to_threat_dragon

SCHEMA = Path(__file__).resolve().parent.parent / "third_party" / "threat-dragon" / "threat-dragon-v2.schema.json"


def _tm() -> ThreatModel:
    t = dict(stride="Tampering", description="d", design_evidence="e", likelihood="high", impact="high",
             severity="critical", mitigation="m", references=["CWE-89"])
    return ThreatModel(
        system_summary="A shop", assumptions=[], trust_boundaries=["internet | internal"],
        components=[Component(name="Web app", kind="web app", trust_zone="DMZ"),
                    Component(name="Orders DB", kind="database", trust_zone="internal"),
                    Component(name="Customer", kind="user", trust_zone="internet")],
        data_flows=[DataFlow(source="Customer", destination="Web app", data="order", protocol="HTTPS",
                             crosses_trust_boundary=True, encrypted="yes"),
                    DataFlow(source="Ghost", destination="Web app", data="x", protocol="?",
                             crosses_trust_boundary=False, encrypted="unknown")],
        threats=[Threat(id="T01", title="SQL injection", component="Orders DB", **t),
                 Threat(id="T02", title="Replay", component="the whole login flow", **t)])


def test_validates_against_threat_dragons_own_schema():
    jsonschema = pytest.importorskip("jsonschema")

    def plain(node):    # the schema is written for ajv, which understands `nullable`; plain JSON Schema does not
        if isinstance(node, dict):
            node = {k: plain(v) for k, v in node.items()}
            if node.pop("nullable", False) and isinstance(node.get("type"), str):
                node["type"] = [node["type"], "null"]
        elif isinstance(node, list):
            node = [plain(v) for v in node]
        return node

    jsonschema.validate(to_threat_dragon(_tm()), plain(json.loads(SCHEMA.read_text(encoding="utf-8"))))


def test_components_flows_and_threats_survive():
    doc = to_threat_dragon(_tm())
    cells = doc["detail"]["diagrams"][0]["cells"]
    by_name = {c["data"]["name"]: c for c in cells if c["shape"] != "flow"}
    assert by_name["Orders DB"]["shape"] == "store" and by_name["Customer"]["shape"] == "actor"
    assert by_name["Web app"]["shape"] == "process"
    assert [t["title"] for t in by_name["Orders DB"]["data"]["threats"]] == ["SQL injection"]
    assert by_name["Orders DB"]["data"]["threats"][0]["severity"] == "High"      # critical has no Threat Dragon level
    assert [t["title"] for t in by_name["System-wide threats"]["data"]["threats"]] == ["Replay"]   # not dropped
    flows = [c for c in cells if c["shape"] == "flow"]
    assert len(flows) == 1                                                       # the flow with an unknown end is skipped
    assert flows[0]["source"]["cell"] == by_name["Customer"]["id"]
    assert doc["detail"]["threatTop"] == 2


def test_deterministic():
    assert to_threat_dragon(_tm()) == to_threat_dragon(_tm())


# ---- audit of 2026-11-02 -----------------------------------------------------------------------------------------

def _threat(i, component, stride="Tampering"):
    return Threat(id=i, title=f"t{i}", stride=stride, component=component, description="d", design_evidence="e",
                  likelihood="high", impact="high", severity="critical", mitigation="m", references=[])


def _cells(model):
    return to_threat_dragon(model)["detail"]["diagrams"][0]["cells"]


def test_ids_are_unique_even_for_repeated_names_and_threat_ids():
    tm = ThreatModel(system_summary="s", assumptions=[], components=[Component(name="A", kind="api", trust_zone="z"),
                                                                     Component(name="A", kind="api", trust_zone="z")],
                     threats=[_threat("T01", "A"), _threat("T01", "A", "Spoofing")])
    cells = _cells(tm)
    ids = [c["id"] for c in cells] + [t["id"] for c in cells for t in c["data"]["threats"]]
    assert len(ids) == len(set(ids)) == 4


def test_endpoints_match_case_insensitively_and_an_undrawable_flow_is_said_in_the_summary():
    tm = ThreatModel(system_summary="s", assumptions=["The DB is internal"], unaddressed=["Queue"], trust_boundaries=["internet | dmz"],
                     components=[Component(name="Web", kind="api", trust_zone="z"), Component(name="DB", kind="database", trust_zone="z")],
                     data_flows=[DataFlow(source="web", destination="db", data="x", protocol="SQL", crosses_trust_boundary=True,
                                          encrypted="unknown"),
                                 DataFlow(source="X", destination="DB", data="y", protocol="SQL", crosses_trust_boundary=True, encrypted="no")],
                     threats=[])
    out = to_threat_dragon(tm)
    flows = [c for c in out["detail"]["diagrams"][0]["cells"] if c["shape"] == "flow"]
    assert len(flows) == 1 and "[encryption not stated]" in flows[0]["data"]["name"]
    desc = out["summary"]["description"]
    assert "X -> DB (y)" in desc and "The DB is internal" in desc and "Queue" in desc and "internet | dmz" in desc


def test_a_threat_goes_to_the_cell_it_names_whole_a_flow_threat_to_the_flow():
    tm = ThreatModel(system_summary="s", assumptions=[], components=[Component(name="A", kind="api", trust_zone="z"),
                                                                     Component(name="B", kind="api", trust_zone="z")],
                     data_flows=[DataFlow(source="A", destination="B", data="x", protocol="HTTPS", crosses_trust_boundary=True,
                                          encrypted="yes")],
                     threats=[_threat("T1", "A -> B"), _threat("T2", ""), _threat("T3", "AB"), _threat("T4", "b")])
    cells = {(c["shape"], c["data"].get("name")): c for c in _cells(tm)}
    assert [t["title"] for t in cells[("flow", "x (HTTPS)")]["data"]["threats"]] == ["tT1"]
    assert [t["title"] for t in cells[("process", "A")]["data"]["threats"]] == []        # not the flow's, not "" and not "AB"
    assert [t["title"] for t in cells[("process", "B")]["data"]["threats"]] == ["tT4"]
    unplaced = next(c for c in _cells(tm) if c["data"]["name"] == "System-wide threats")
    assert sorted(t["title"] for t in unplaced["data"]["threats"]) == ["tT2", "tT3"]


def test_the_model_stated_kind_decides_the_shape_and_a_log_is_marked():
    tm = ThreatModel(system_summary="s", assumptions=[], threats=[], components=[
        Component(name="Audit", kind="audit log", trust_zone="z"),
        Component(name="Payments", kind="payment service", trust_zone="z", element_type="external"),
        Component(name="Login page", kind="login page", trust_zone="z")])
    shapes = {c["data"]["name"]: c for c in _cells(tm)}
    assert shapes["Audit"]["shape"] == "store" and shapes["Audit"]["data"]["isALog"] is True
    assert shapes["Payments"]["shape"] == "actor" and shapes["Login page"]["shape"] == "process"


def test_the_export_still_validates_for_awkward_models():
    jsonschema = pytest.importorskip("jsonschema")
    def plain(node):    # the schema is written for ajv, which understands `nullable`; plain JSON Schema does not
        if isinstance(node, dict):
            node = {k: plain(v) for k, v in node.items()}
            if node.pop("nullable", False) and isinstance(node.get("type"), str):
                node["type"] = [node["type"], "null"]
        elif isinstance(node, list):
            node = [plain(v) for v in node]
        return node
    tm = ThreatModel(system_summary="s", assumptions=[], components=[Component(name="A", kind="api", trust_zone="z")],
                     threats=[_threat("T1", "A -> B"), _threat("T1", "")])
    jsonschema.validate(to_threat_dragon(tm), plain(json.loads(SCHEMA.read_text(encoding="utf-8"))))
