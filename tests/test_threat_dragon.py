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
