"""Threat-driven code review: the design's threat model is checked against the code, file by file."""

from pathlib import Path

from secai import report
from secai.agents import agent_review
from secai.code_scan import THREAT_NOTE, summarize_threat_checks, scan_code, triage_checkpointed
from secai.models import Component, Finding, Threat, ThreatCheck, ThreatModel, TriageBatch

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


# ---------------- triage_checkpointed: the cache key must cover everything the prompt actually shows ----------------
# Found by review (2026-11-17): the key hashed only threat ids and (id, line, cwe, rule_id, message) per finding,
# while the prompt itself (threats_block/tool_findings) also shows each threat's stride/component/title/description
# and each finding's tool name - so a change to any of those, with the id/line unchanged, used to replay a stale answer.

class _CountingLLM:
    def __init__(self, batch):
        self.batch, self.calls = batch, 0

    def structured(self, system, user, schema):
        self.calls += 1
        return self.batch


def test_triage_checkpointed_cache_key_changes_when_a_threats_description_changes(tmp_path):
    batch = TriageBatch(entry_points=[], verdicts=[], new_issues=[], threat_checks=[])
    threat = _threat("T01")
    before = triage_checkpointed("a.py", "x = 1\n", [], _CountingLLM(batch), ThreatModel(
        system_summary="s", components=[], assumptions=[], threats=[threat]), tmp_path)
    threat.description = "a completely different attack path"       # same id, different content shown in the prompt
    llm = _CountingLLM(batch)
    triage_checkpointed("a.py", "x = 1\n", [], llm, ThreatModel(
        system_summary="s", components=[], assumptions=[], threats=[threat]), tmp_path)
    assert llm.calls == 1                                             # must ask again, not replay the first threat's cached answer
    assert before == batch


def test_triage_checkpointed_cache_key_changes_when_a_findings_tool_changes(tmp_path):
    batch = TriageBatch(entry_points=[], verdicts=[], new_issues=[], threat_checks=[])
    finding = Finding(id="F1", source="semgrep", rule_id="r1", file="a.py", line=5, severity="high", message="m")
    triage_checkpointed("a.py", "x = 1\n", [finding], _CountingLLM(batch), None, tmp_path)
    finding.source = "bandit"      # same id/line/cwe/rule_id/message - only the tool that found it changed
    llm = _CountingLLM(batch)
    triage_checkpointed("a.py", "x = 1\n", [finding], llm, None, tmp_path)
    assert llm.calls == 1


def test_agent_review_takes_threats_too():
    out = {"entry_points": [], "verdicts": [], "new_issues": [], "threat_checks": [
        {"threat_id": "T01", "status": "confirmed_in_code", "evidence": "app.py:33", "file": "app.py"}]}
    llm = ScriptedLLM([[("submit_result", out)]] * 3)   # the coverage gate refuses twice (nothing read), then accepts
    scan, run = agent_review(SAMPLE, llm, use_semgrep=False, use_bandit=False, threats=THREATS)
    assert {r["threat_id"]: r["status"] for r in scan.threat_coverage} == {
        "T01": "confirmed_in_code", "T02": "not_found_in_code", "T03": "not_found_in_code"}
    assert "Threats from the design" in llm.seen[0]["last"]["text"]
