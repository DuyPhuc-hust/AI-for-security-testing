"""Threat-driven code review: the design's threat model is checked against the code, file by file."""

from pathlib import Path

from secai import report
from secai.agents import agent_review
from secai.code_scan import THREAT_NOTE, summarize_threat_checks, scan_code
from secai.models import Component, Threat, ThreatCheck, ThreatModel, TriageBatch

from test_agent import ScriptedLLM  # noqa: E402  (same-directory test helper)

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "vuln_shop"


def _threat(tid, severity="high", stride="Tampering"):
    return Threat(id=tid, title=f"threat {tid}", stride=stride, component="api", description="how it works",
                  design_evidence="e", likelihood="high", impact="high", severity=severity, mitigation="m",
                  references=[])


THREATS = ThreatModel(system_summary="s", components=[Component(name="api", kind="API", trust_zone="internet")],
                      assumptions=[], threats=[_threat("T01"), _threat("T02"), _threat("T03")])


class FakeLLM:
    def __init__(self):
        self.calls = []

    def structured(self, system, user, schema):
        assert schema is TriageBatch
        self.calls.append((system, user))
        return TriageBatch(entry_points=[], verdicts=[], new_issues=[], threat_checks=[
            ThreatCheck(threat_id="T01", status="confirmed_in_code", evidence="app.py:33 string-built SQL"),
            ThreatCheck(threat_id="T02", status="mitigated", evidence="app.py:10 CSRF check"),
            ThreatCheck(threat_id="T99", status="confirmed_in_code", evidence="invented threat id")])


def test_threats_reach_the_prompt_and_come_back_as_coverage():
    llm = FakeLLM()
    scan = scan_code(SAMPLE, llm=llm, use_semgrep=False, use_bandit=False, threats=THREATS)
    system, user = llm.calls[0]
    assert THREAT_NOTE in system and "Threats from the design's threat model" in user and '"T03"' in user
    rows = {r["threat_id"]: r for r in scan.threat_coverage}
    assert set(rows) == {"T01", "T02", "T03"}                       # an id the model invented is ignored
    assert rows["T01"]["status"] == "confirmed_in_code" and rows["T01"]["evidence"]
    assert rows["T02"]["status"] == "mitigated"
    assert rows["T03"]["status"] == "not_found_in_code"             # named by the design, no code for or against it


def test_without_a_threat_model_nothing_changes():
    llm = FakeLLM()
    scan = scan_code(SAMPLE, llm=llm, use_semgrep=False, use_bandit=False)
    system, user = llm.calls[0]
    assert THREAT_NOTE not in system and "Threats from the design" not in user and scan.threat_coverage == []


def test_strongest_status_across_files_wins():
    checks = [("a.py", ThreatCheck(threat_id="T01", status="mitigated", evidence="a.py:1 guard")),
              ("b.py", ThreatCheck(threat_id="T01", status="confirmed_in_code", evidence="b.py:9 sink")),
              ("c.py", ThreatCheck(threat_id="T01", status="not_in_this_file"))]
    (row,) = [r for r in summarize_threat_checks(THREATS, checks) if r["threat_id"] == "T01"]
    assert row["status"] == "confirmed_in_code" and row["files"] == ["a.py", "b.py"]


def test_report_has_a_threat_coverage_section():
    scan = scan_code(SAMPLE, llm=FakeLLM(), use_semgrep=False, use_bandit=False, threats=THREATS)
    md = report.code_markdown(scan)
    assert "## Threat coverage" in md and "1 realised in code, 1 mitigated, 1 not tied to any code" in md
    assert "**not_found_in_code**" in md and "not proof of safety" in md


def test_agent_review_takes_threats_too():
    out = {"entry_points": [], "verdicts": [], "new_issues": [], "threat_checks": [
        {"threat_id": "T01", "status": "confirmed_in_code", "evidence": "app.py:33", "file": "app.py"}]}
    llm = ScriptedLLM([[("submit_result", out)]] * 3)   # the coverage gate refuses twice (nothing read), then accepts
    scan, run = agent_review(SAMPLE, llm, use_semgrep=False, use_bandit=False, threats=THREATS)
    assert {r["threat_id"]: r["status"] for r in scan.threat_coverage} == {
        "T01": "confirmed_in_code", "T02": "not_found_in_code", "T03": "not_found_in_code"}
    assert "Threats from the design" in llm.seen[0]["last"]["text"]
