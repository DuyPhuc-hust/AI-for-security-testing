import json

from secai.cli import main
from secai.models import Component, DataFlow, Threat, ThreatModel
from secai.threat_diff import diff_markdown, diff_threat_models, new_at_or_above


def threat(i, title, component="API", stride="Tampering", severity="medium"):
    return Threat(id=i, title=title, stride=stride, component=component, description="d", design_evidence="e", likelihood="medium",
                  impact="medium", severity=severity, mitigation="m", references=[])


def model(threats, comps=("API", "DB"), flows=()):
    return ThreatModel(system_summary="s", assumptions=[], components=[Component(name=c, kind="x", trust_zone="z") for c in comps],
                       data_flows=[DataFlow(source=a, destination=b, data="d", protocol="https", encrypted="yes", crosses_trust_boundary=False) for a, b in flows],
                       threats=list(threats))


def test_threats_are_paired_by_component_stride_and_title_and_the_rest_is_new_or_gone():
    old = model([threat("T01", "SQL injection in the order search"), threat("T02", "Session token not rotated", stride="Spoofing"),
                 threat("T03", "Verbose error pages leak stack traces", stride="Information Disclosure")])
    new = model([threat("T01", "SQL injection in order search endpoint", severity="high"), threat("T02", "Session token not rotated", stride="Spoofing"),
                 threat("T09", "Mass assignment on profile update", stride="Elevation of Privilege", severity="high")],
                comps=("API", "DB", "Cache"), flows=[("API", "Cache")])
    d = diff_threat_models(old, new)
    assert [t.id for t in d["new_threats"]] == ["T09"] and [t.id for t in d["gone_threats"]] == ["T03"]
    assert [(o.id, n.severity) for o, n in d["changed"]] == [("T01", "high")] and d["unchanged"] == 1
    assert d["components_added"] == ["Cache"] and d["flows_added"] == ["API -> Cache"]
    assert {t.id for t in new_at_or_above(d, "high")} == {"T09", "T01"}                 # a new one and one that rose to high
    assert new_at_or_above(d, "critical") == []
    text = diff_markdown(d, "a.json", "b.json")
    assert "1 new, 1 gone, 1 changed in rating, 1 unchanged" in text and "## Components added" in text


def test_an_unrelated_threat_on_the_same_component_is_not_paired():
    d = diff_threat_models(model([threat("T01", "Hard-coded admin password")]), model([threat("T01", "Replay of captured requests")]))
    assert len(d["new_threats"]) == 1 and len(d["gone_threats"]) == 1 and d["changed"] == []


def test_the_command_exits_non_zero_on_a_new_serious_threat(tmp_path, capsys):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(model([]).model_dump_json())
    b.write_text(json.dumps(model([threat("T01", "Open admin console", severity="critical")]).model_dump()))
    assert main(["--out", str(tmp_path / "out"), "threats-diff", str(a), str(b)]) == 0
    assert main(["--out", str(tmp_path / "out"), "threats-diff", str(a), str(b), "--fail-on", "high"]) == 1
    assert (tmp_path / "out" / "threat_model_diff.md").is_file() and "Open admin console" in capsys.readouterr().out
