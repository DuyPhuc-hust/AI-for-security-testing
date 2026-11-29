"""`secai scan --agent --planner` (secai/agents.py: agent_scan_planned) - the ARTEX-inspired planner/worker
split, as a real end-to-end run: real Docker, real HTTP against samples/vuln_shop, a scripted LLM (both the
planner's direct structured() calls and each worker's tool-calling turns) so the orchestration mechanics -
todolist bookkeeping, merging a worker's findings/coverage back in, stopping on done/budget - are tested
deterministically against real responses, the same way test_agent.py already tests agent_scan (one continuous
loop) over Docker."""

from pathlib import Path

import pytest

from secai.agent import ToolCall, Turn
from secai.agents import ClosedCapability, Intent, PlannerOutput, agent_scan_planned
from test_agent import needs_docker

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "vuln_shop"


class PlannerWorkerLLM:
    """`plans`: a PlannerOutput per planner round, consumed in order. `worker_script`: a list of WORKER TURNS
    (each a list of (tool, args) tool calls for ONE turn), consumed in order across every worker's conversation,
    not reset between workers - the caller lines them up to match how many turns each worker is expected to take."""

    def __init__(self, plans, worker_script):
        self.plans, self.script = list(plans), list(worker_script)
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        self.structured_calls, self.turns = [], []

    def structured(self, system, user, schema):
        self.usage["calls"] += 1
        self.usage["input_tokens"] += 10
        self.structured_calls.append((system, user, schema))
        if not self.plans:
            raise AssertionError("planner asked for a round this script did not provide")
        return self.plans.pop(0)

    def agent_turn(self, system, history, tools):
        self.usage["calls"] += 1
        self.usage["input_tokens"] += 10
        self.turns.append({"tools": [t.name for t in tools], "last": history[-1]})
        calls = self.script.pop(0) if self.script else [("submit_result", {"findings": [], "coverage": []})]
        return Turn("", [ToolCall(f"c{len(self.turns)}_{i}", n, a) for i, (n, a) in enumerate(calls)])


# CWE-200 (not CWE-639/IDOR), on purpose: scan_gate's extra CWE-639 discipline requires a run_oracle-confirmed
# cross_identity_read, which is tested in its own right elsewhere (tests/test_agent.py) - this test exercises
# the PLANNER/WORKER ORCHESTRATION, not that discipline, so the finding only needs to clear the ordinary
# cited-id + quote checks every CWE does.
_IDOR_FINDING = {"id": "D01", "title": "Order details readable by another customer", "cwe": "CWE-200", "severity": "high",
                 "entry_point": "/orders/<id>", "evidence_probe_ids": ["R02"], "evidence_quote": "[2,2,",
                 "reproduction": "alice GETs /orders/2", "remediation": "check ownership", "confidence": 0.9}


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_dispatches_an_intent_merges_its_finding_and_stops_when_the_planner_is_done(tmp_path):
    # gains is set so the capability ledger's shadow-mode "no capability gain" warning (see
    # test_agent_scan_planned_registers_a_capability_only_once_the_oracle_layer_confirms_it below for that
    # feature in its own right) does not show up on this todolist entry - this test is about the orchestration
    # mechanics, not the ledger.
    intent = Intent(id="I01", entry_point="/orders/<id>", risk_area="IDOR", hypothesis="alice can read bob's order via /orders/2",
                    gains=["read:bobs_order_as_alice"])
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[intent], done=False, rationale="try the obvious IDOR first"),
              PlannerOutput(intents=[], done=True, rationale="nothing further worth a worker's budget")],
        worker_script=[[("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})],
                      [("submit_result", {"findings": [_IDOR_FINDING], "coverage": []})]])
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-test-1")

    assert report.todolist == [{"id": "I01", "entry_point": "/orders/<id>", "risk_area": "IDOR",
                                "hypothesis": "alice can read bob's order via /orders/2", "status": "done"}]
    assert [f.id for f in report.findings] == ["D01"]
    assert report.findings[0].status == "exploited"       # the quote/oracle gates still ran over the merged report
    assert len(runs) == 1                                  # one worker was actually started
    assert len(llm.structured_calls) == 2                  # planner asked exactly twice (second round: done)
    assert "/orders/<id>" in llm.structured_calls[0][1]     # the planner saw the attack-surface map
    assert "I01" in llm.structured_calls[1][1]              # the second round saw the first round's todolist


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_keeps_a_clean_coverage_row_when_a_worker_finds_nothing(tmp_path):
    intent = Intent(id="I01", entry_point="/products", risk_area="SQL injection", hypothesis="category param is injectable")
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[intent], done=False), PlannerOutput(intents=[], done=True)],
        worker_script=[[("http_request", {"method": "GET", "path": "/products", "identity": "none"})],
                      [("submit_result", {"findings": [], "coverage": [
                          {"entry_point": "/products", "risk_area": "SQL injection", "outcome": "no_issue_found", "evidence_probe_ids": ["R01"]}]})]])
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/products"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-test-2")
    assert report.findings == []
    assert any(c.entry_point == "/products" and c.outcome == "no_issue_found" for c in report.coverage)
    assert report.todolist[0]["status"] == "done"


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_stops_dispatching_once_the_shared_request_budget_is_gone(tmp_path):
    """The orchestrator checks the shared TargetHTTP budget BETWEEN rounds, not just inside one worker's own
    loop: once I01's one request uses up a max_requests=1 budget, the planner is never even asked for a second
    round - no worker is left to get stuck mid-conversation, and the report says it stopped early."""
    intent = Intent(id="I01", entry_point="/products", risk_area="recon", hypothesis="see what /products returns")
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[intent], done=False)],
        worker_script=[[("http_request", {"method": "GET", "path": "/products", "identity": "none"})],
                      [("submit_result", {"findings": [], "coverage": [
                          {"entry_point": "/products", "risk_area": "recon", "outcome": "not_applicable", "evidence": "n/a"}]})]])
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/products"}], tmp_path / "scan",
                                      max_requests=1, run_id="planner-test-3")
    assert len(runs) == 1                                   # exactly one worker ever ran
    assert len(report.todolist) == 1 and report.todolist[0]["status"] == "done"
    assert any("stopped early" in n for n in report.not_probed)


# Alice owns order 1, bob owns order 2 (samples/vuln_shop/secai_target.yaml); get_order has no ownership check
# at all, so bob reading /orders/1 (alice's own order) via a real cross_identity_read run_oracle call is a true,
# oracle-confirmed IDOR - unlike _IDOR_FINDING above (plain http_request, CWE-200, deliberately NOT run through
# run_oracle), which exists to test orchestration mechanics, not the capability ledger.
_CROSS_IDENTITY_FINDING = {"id": "D01", "title": "Order details readable by another customer", "cwe": "CWE-639",
                           "severity": "high", "entry_point": "/orders/<id>", "evidence_probe_ids": ["R02", "R04"],
                           "evidence_quote": "", "reproduction": "bob GETs /orders/1 (alice's own order) and gets "
                           "back the same content alice sees", "remediation": "check ownership before returning the order",
                           "confidence": 0.9}
_CROSS_IDENTITY_ORACLE_CALL = ("run_oracle", {"kind": "cross_identity_read", "identity": "alice", "path": "/orders/1",
                               "other_identity": "bob", "control_path": "/orders/99999"})


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_registers_a_capability_only_once_the_oracle_layer_confirms_it(tmp_path):
    """secai/capability_ledger.py: Intent.gains is a plan annotation, never taken on faith - this checks the
    orchestrator (not the model) actually performs the promotion, with the right proving finding id, only after
    a real run_oracle call against samples/vuln_shop confirmed the finding citing it."""
    intent = Intent(id="I01", entry_point="/orders/<id>", risk_area="IDOR",
                    hypothesis="bob can read alice's own order (id 1) via cross_identity_read",
                    gains=["read:alice_order_as_bob"])
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[intent], done=False), PlannerOutput(intents=[], done=True)],
        worker_script=[[_CROSS_IDENTITY_ORACLE_CALL],
                      [("submit_result", {"findings": [_CROSS_IDENTITY_FINDING], "coverage": []})]])
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-cap-1")

    assert report.findings[0].status == "exploited"       # the ordinary oracle-confirmation path, unaffected
    assert report.capabilities == [{"id": "cap1", "status": "held", "verb": "read", "object": "alice_order_as_bob",
                                    "evidence": "established by finding(s) D01", "verified": True,
                                    "proving_finding_ids": ["D01"]}]
    assert report.todolist[0]["status"] == "done" and "capability_warning" not in report.todolist[0]


@pytest.mark.parametrize("capability_strict,expected_i02_status", [(False, "done"), (True, "skipped_capability")])
@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_capability_strict_mode_skips_an_intent_consuming_a_closed_capability(
        tmp_path, capability_strict, expected_i02_status):
    """Round 1 earns cap1 (same oracle-confirmed path as the test above). Round 2's planner closes cap1 (a
    judgment call, PlannerOutput.closed_capabilities - never the model's `held` claim) and dispatches an intent
    that still consumes it: shadow mode (default) dispatches I02 anyway with the warning recorded on its
    todolist entry; capability_strict=True skips it outright instead - no second worker call is ever made."""
    intent1 = Intent(id="I01", entry_point="/orders/<id>", risk_area="IDOR",
                     hypothesis="bob can read alice's own order (id 1) via cross_identity_read",
                     gains=["read:alice_order_as_bob"])
    intent2 = Intent(id="I02", entry_point="/admin/dashboard", risk_area="privilege check",
                     hypothesis="can a customer session reach the admin dashboard", consumes=["cap1"],
                     gains=["read:admin_dashboard"])
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[intent1], done=False),
              PlannerOutput(intents=[intent2], done=False,
                            closed_capabilities=[ClosedCapability(id="cap1", reason="already proven once; re-running adds no new proof")]),
              PlannerOutput(intents=[], done=True)],
        worker_script=[[_CROSS_IDENTITY_ORACLE_CALL],
                      [("submit_result", {"findings": [_CROSS_IDENTITY_FINDING], "coverage": []})],
                      [("submit_result", {"findings": [], "coverage": [
                          {"entry_point": "/admin/dashboard", "risk_area": "privilege check",
                           "outcome": "no_issue_found", "evidence": "n/a"}]})]])
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=10, run_id=f"planner-cap-2-{str(capability_strict).lower()}",
                                      capability_strict=capability_strict)

    assert len(runs) == (2 if not capability_strict else 1)   # I02's worker never runs in strict mode
    cap1 = next(c for c in report.capabilities if c["id"] == "cap1")
    assert cap1["status"] == "closed" and cap1["close_reason"] == "already proven once; re-running adds no new proof"
    i02 = next(t for t in report.todolist if t["id"] == "I02")
    assert i02["status"] == expected_i02_status
    assert "closed capability cap1" in i02["capability_warning"]


def test_scan_markdown_renders_the_capability_ledger_only_when_present():
    """No Docker needed: scan_markdown is a pure function over an already-built ScanReport."""
    from secai import report as report_mod
    from secai.models import ScanReport
    bare = ScanReport(findings=[], secure_entry_points=[])
    assert "## Capability ledger" not in report_mod.scan_markdown(bare, Path("work"))
    with_caps = bare.model_copy(update={"capabilities": [
        {"id": "cap1", "status": "held", "verb": "read", "object": "alice_order_as_bob",
         "evidence": "established by finding(s) D01", "verified": True},
        {"id": "cap2", "status": "closed", "verb": "read", "object": "admin_dashboard",
         "evidence": "n/a", "verified": False, "close_reason": "blocked by role check"}]})
    md = report_mod.scan_markdown(with_caps, Path("work"))
    assert "## Capability ledger (planner mode)" in md
    assert "cap1" in md and "held" in md and "True" in md
    assert "cap2" in md and "closed" in md and "blocked by role check" in md


def test_scan_markdown_renders_the_todolist_only_when_present():
    """No Docker needed: scan_markdown is a pure function over an already-built ScanReport."""
    from secai import report as report_mod
    from secai.models import ScanReport
    bare = ScanReport(findings=[], secure_entry_points=[])
    assert "## Todolist" not in report_mod.scan_markdown(bare, Path("work"))
    with_todolist = bare.model_copy(update={"todolist": [
        {"id": "I01", "entry_point": "/orders/<id>", "risk_area": "IDOR", "hypothesis": "h", "status": "done"}]})
    md = report_mod.scan_markdown(with_todolist, Path("work"))
    assert "## Todolist (planner mode)" in md and "I01" in md and "/orders/<id>" in md and "done" in md
