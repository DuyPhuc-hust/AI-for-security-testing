"""Regression tests for module 5 defects found reading its code on 2026-12-07 (docs/changelog.md), other than the
oracle ones (tests/test_oracles_2026_12_07.py). Fast tests use fakes; the planner ones run real Docker like
tests/test_agent_scan_planned.py."""
import subprocess

import pytest

from secai import external_scanners as es
from secai._scenario_runner import run_scenario
from secai.agent import TargetHTTP
from secai.capability_ledger import CapabilityLedger
from secai.dynamic_scan import _cap_probes, keep_traceable, reset_tool_fields
from secai.llm import LLMBadToolCall, LLMError, LLMRefusal, LLMTransient
from secai.llm_pool import LLMPool, LLMPoolExhausted
from secai.models import Probe, ProbeRun, ScanFinding, ScanReport
from secai.retester import _resend


# --- retester ---------------------------------------------------------------------------------------------------

def test_retester_logs_in_before_replaying_an_identitys_request(tmp_path):
    """The fixed build is a fresh instance: replaying alice's request without logging in first sent it
    unauthenticated, and the denial then read as "fixed"."""
    sent = []

    def transport(req):
        sent.append((req["method"], req["path"]))
        if req["path"] == "/login":
            return {"status": 302, "headers": [["Set-Cookie", "session=alice; Path=/"]], "body": ""}
        return {"status": 200, "headers": [], "body": "ok"}
    seed = {"users": {"alice": {"username": "alice", "password": "pw"}}, "login": {"path": "/login"}}
    http = TargetHTTP(transport, seed, budget=10, log_path=tmp_path / "r.log")
    _resend(http, {"identity": "alice", "method": "GET", "path": "/orders/2"})
    assert sent == [("POST", "/login"), ("GET", "/orders/2")]


# --- capability ledger ------------------------------------------------------------------------------------------

def test_strict_capability_mode_blocks_only_on_consumed_capabilities_not_an_empty_gain():
    ledger = CapabilityLedger()
    assert ledger.check_intent([], []) == ["intent declares no capability gain"]   # still shown as advice
    assert ledger.blocking([]) == []                                                # but never a reason to skip
    assert ledger.blocking(["cap9"]) == ["intent consumes unknown capability cap9 (never registered)"]


def test_renaming_a_folded_finding_repoints_its_capability():
    ledger = CapabilityLedger()
    cap = ledger.register_held("read", "order", ["D02"])
    ledger.rename_findings({"D02": "D01"})
    assert cap.proving_finding_ids == ["D01"] and cap.evidence == "established by finding(s) D01"


# --- dedup after the evidence gates -----------------------------------------------------------------------------

def _finding(fid, status, oracle="", quote_verified=None, confidence=0.5):
    return ScanFinding(id=fid, title="IDOR", cwe="CWE-639", severity="high", entry_point="/orders/<id>",
                       evidence_probe_ids=["R01"], evidence_quote="x", status=status, oracle=oracle,
                       quote_verified=quote_verified, reproduction="r", remediation="m", confidence=confidence)


def test_dedupe_keeps_the_proven_copy_even_when_an_unproven_one_came_first():
    from secai.agents import _dedupe_findings
    report = ScanReport(findings=[_finding("D01", "hypothesis", confidence=0.9),
                                  _finding("D02", "exploited", oracle="cross_identity_read", quote_verified=True)],
                        secure_entry_points=[])
    todolist = [{"id": "I01", "status": "done"}, {"id": "I02", "status": "done"}]
    ledger = CapabilityLedger()
    _dedupe_findings(report, todolist, {"D01": "I01", "D02": "I02"}, ledger)
    assert [f.id for f in report.findings] == ["D02"]
    assert todolist[0]["duplicate_findings"] == [{"id": "D01", "same_as": "D02"}]


# --- LLM pool ---------------------------------------------------------------------------------------------------

class _Member:
    def __init__(self, *responses):
        self.model, self.provider, self.usage = "m", "fake", {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        self.wait_budget, self.on_wait, self._responses = 1.0, None, list(responses)

    def agent_turn(self, system, history, tools):
        r = self._responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    structured = lambda self, system, user, schema: self.agent_turn(system, user, schema)  # noqa: E731


def test_pool_passes_a_bad_tool_call_back_unchanged_and_keeps_the_member_healthy():
    pool = LLMPool([_Member(LLMBadToolCall("bad args")), _Member("backup")])
    with pytest.raises(LLMBadToolCall):
        pool.agent_turn("s", [], [])
    assert not pool.breaker.is_open(0)


def test_pool_fails_over_on_a_refusal_and_raises_the_refusal_when_everyone_refuses():
    assert LLMPool([_Member(LLMRefusal(None)), _Member("answered")]).agent_turn("s", [], []) == "answered"
    with pytest.raises(LLMRefusal):
        LLMPool([_Member(LLMRefusal(None)), _Member(LLMRefusal(None))]).agent_turn("s", [], [])


def test_pool_keeps_a_transient_error_retryable_and_others_exhausted():
    with pytest.raises(LLMTransient):
        LLMPool([_Member(LLMError("down")), _Member(LLMTransient("503"))]).agent_turn("s", [], [])
    with pytest.raises(LLMPoolExhausted):
        LLMPool([_Member(LLMError("down")), _Member(LLMError("down"))]).agent_turn("s", [], [])


# --- baseline scan ----------------------------------------------------------------------------------------------

def _probe(pid):
    return Probe(id=pid, entry_point="/x", rationale="r", method="GET", path="/x", identity="none", expected_if_secure="403")


def test_probe_ids_are_unique_after_merging_specialised_plans():
    probes = _cap_probes([_probe("P01"), _probe("P02"), _probe("P01"), _probe("P01")], max_per_entry=10, max_total=10)
    ids = [p.id for p in probes]
    assert len(set(ids)) == 4 and ids[:2] == ["P01", "P02"]


def test_baseline_clears_model_set_tool_fields_and_checks_quote_specificity():
    """The baseline left a model-written `reproduced=True` on a finding no replay ever checked, and never ran the
    specificity check, so a quote found in every response (`<!DOCTYPE html>`) still made a finding `exploited`."""
    page = "<!DOCTYPE html><html>page</html>"
    runs = [ProbeRun(probe=_probe(f"P0{i}"), status=200, headers={}, body_snippet=page) for i in range(1, 6)]
    f = ScanFinding(id="D01", title="t", cwe="CWE-79", severity="high", entry_point="/x", evidence_probe_ids=["P01"],
                    evidence_quote="<!DOCTYPE html>", reproduced=True, oracle="reflection", reproduction="r",
                    remediation="m", confidence=0.9)
    report = ScanReport(findings=[f], secure_entry_points=[], todolist=[{"id": "I01"}])
    keep_traceable(report, runs, [])
    assert f.reproduced is None and f.oracle == "" and report.todolist == []
    assert f.quote_specific is False and f.status == "hypothesis"


def test_reset_tool_fields_clears_every_tool_owned_field():
    f = _finding("D01", "exploited", oracle="x")
    f.fixed_status, f.quote_specific, f.poe_note = "fixed", True, "n"
    report = ScanReport(findings=[f], secure_entry_points=[], retest={"fixed": 1}, capabilities=[{"id": "c"}])
    reset_tool_fields(report)
    assert (f.oracle, f.fixed_status, f.quote_specific, f.poe_note) == ("", None, None, "")
    assert report.retest == {} and report.capabilities == []


# --- scenarios --------------------------------------------------------------------------------------------------

class _Resp:
    def __init__(self, text):
        self.status_code, self.headers, self.text = 200, {}, text


class _SessionClient:
    """One cookie session: whoever logged in last is who it sends as."""

    def __init__(self):
        self.user = None

    def sibling(self):
        return _SessionClient()

    def post(self, path, **kw):
        self.user = kw.get("data", {}).get("username")
        return _Resp("logged in")

    def get(self, path, **kw):
        return _Resp(f"sent as {self.user}")


def test_scenario_steps_are_sent_as_their_own_identity():
    scenario = {"id": "S1", "title": "t", "rationale": "r", "steps": [
        {"id": "a1", "op": "send", "method": "GET", "path": "/me", "identity": "alice"},
        {"id": "b1", "op": "send", "method": "GET", "path": "/me", "identity": "bob"},
        {"id": "a2", "op": "send", "method": "GET", "path": "/me", "identity": "alice"}]}
    sessions, logged = {}, set()
    base = _SessionClient()
    client_for = lambda who: sessions.setdefault(who, base.sibling())  # noqa: E731

    def login(who):
        if who not in logged:
            client_for(who).post("/login", data={"username": who})
            logged.add(who)
    out = run_scenario(scenario, base, login=login, client_for=client_for)
    assert [s["body_snippet"] for s in out["steps"]] == ["sent as alice", "sent as bob", "sent as alice"]


def test_budgeted_client_siblings_share_one_budget_but_not_cookies(tmp_path):
    pytest.importorskip("requests")
    from secai._http_client import BudgetedClient
    a = BudgetedClient("http://127.0.0.1:9", budget=1, log_path=tmp_path / "r.log")
    b = a.sibling()
    assert a._session is not b._session
    a.count += 1
    assert b.count == 1


# --- external scanners ------------------------------------------------------------------------------------------

def test_a_scanner_that_exits_non_zero_with_no_output_is_reported_not_silent(monkeypatch):
    monkeypatch.setattr(es.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 126, "", "exec /usr/local/bin/nuclei: exec format error"))
    out, err = es._run_tool(es.TOOLS[0], "net", "http://target:8000", 5)
    assert out == "" and "exec format error" in err


def test_a_scanner_that_exits_non_zero_but_prints_results_is_not_an_error(monkeypatch):
    monkeypatch.setattr(es.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "{\"found\": 1}", ""))
    assert es._run_tool(es.TOOLS[0], "net", "http://target:8000", 5) == ("{\"found\": 1}", None)


def test_a_timed_out_scanner_container_is_removed(monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(cmd, 5, output=b"partial")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(es.subprocess, "run", fake_run)
    out, err = es._run_tool(es.TOOLS[0], "net", "http://target:8000", 5)
    name = calls[0][calls[0].index("--name") + 1]
    assert calls[1] == ["docker", "rm", "-f", name] and out == "partial" and "timed out" in err
