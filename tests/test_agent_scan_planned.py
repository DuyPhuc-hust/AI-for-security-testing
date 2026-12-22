"""`secai scan --agent --planner` (secai/agents.py: agent_scan_planned) - the ARTEX-inspired planner/worker
split, as a real end-to-end run: real Docker, real HTTP against samples/vuln_shop, a scripted LLM (both the
planner's direct structured() calls and each worker's tool-calling turns) so the orchestration mechanics -
todolist bookkeeping, merging a worker's findings/coverage back in, stopping on done/budget - are tested
deterministically against real responses, the same way test_agent.py already tests agent_scan (one continuous
loop) over Docker."""

import re
import threading
import time
from pathlib import Path

import pytest

from secai.agent import ToolCall, Turn
from secai.agents import PLANNER_SYSTEM, ClosedCapability, Intent, PlannerOutput, agent_scan_planned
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


_INTENT_ID_RE = re.compile(r"# Intent (\S+)")


class ConcurrentWorkerLLM:
    """Like PlannerWorkerLLM, but each worker's script is keyed by INTENT ID (parsed out of `_worker_task`'s
    own "# Intent <id>" header in `history[0]["text"]") instead of one shared queue popped in dispatch order -
    needed because --worker-concurrency>1 calls agent_turn from SEVERAL THREADS at once, so a single shared
    list would non-deterministically interleave which thread consumes which entry. `worker_scripts`: {intent_id:
    [turn, turn, ...]}. `delays`: optional {intent_id: seconds} - a real time.sleep on that intent's FIRST turn,
    used to prove two intents actually overlapped in wall-clock time, not just that the code path didn't crash."""

    def __init__(self, plans, worker_scripts: dict, delays: dict | None = None):
        self.plans = list(plans)
        self.worker_scripts = {k: list(v) for k, v in worker_scripts.items()}
        self.delays = dict(delays or {})
        self._positions = {k: 0 for k in worker_scripts}
        self._lock = threading.Lock()
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        self.structured_calls: list = []
        self.turns: list = []
        # {intent_id: (sleep_start, sleep_end)} for whichever turn actually slept - lets a test assert two
        # intents' delayed turns OVERLAPPED precisely, instead of timing the whole agent_scan_planned call
        # (which also includes unrelated Docker container start/teardown overhead, several seconds on its own
        # and NOT what a concurrency test should be asserting about).
        self.delay_windows: dict[str, tuple[float, float]] = {}

    def structured(self, system, user, schema):
        with self._lock:
            self.usage["calls"] += 1
            self.usage["input_tokens"] += 10
            self.structured_calls.append((system, user, schema))
            if not self.plans:
                raise AssertionError("planner asked for a round this script did not provide")
            return self.plans.pop(0)

    def agent_turn(self, system, history, tools):
        intent_id = _INTENT_ID_RE.search(history[0]["text"]).group(1)
        with self._lock:
            self.usage["calls"] += 1
            self.usage["input_tokens"] += 10
            pos = self._positions[intent_id]
            self._positions[intent_id] = pos + 1
            n = len(self.turns)
            self.turns.append({"intent": intent_id, "pos": pos})
            delay = self.delays.pop(intent_id, None) if pos == 0 else None
        if delay:
            start = time.monotonic()
            time.sleep(delay)   # OUTSIDE the lock: this is what lets two intents' workers truly overlap
            self.delay_windows[intent_id] = (start, time.monotonic())
        script = self.worker_scripts[intent_id]
        entry = script[pos] if pos < len(script) else [("submit_result", {"findings": [], "coverage": []})]
        # A script entry may be a CALLABLE(history) instead of a literal turn - needed when two intents race
        # for the SAME real request id (e.g. both GET /orders/2 as alice): which one actually lands on "R02"
        # vs "R03" depends on thread scheduling, so a submit turn that must cite "the id I just received"
        # reads it back out of history instead of a hardcoded literal.
        calls = entry(history) if callable(entry) else entry
        return Turn("", [ToolCall(f"c{n}_{i}", c_name, c_args) for i, (c_name, c_args) in enumerate(calls)])


_REQUEST_ID_RE = re.compile(r'"request_id":\s*"(R\d+)"')


def _last_request_id(history: list[dict]) -> str:
    """The real id secai.agent.TargetHTTP.tool()'s handler assigned the most recent http_request call in this
    worker's own history - see secai/agent.py: `wrap_artifact(f"response {rid}", json.dumps({"request_id": rid}
    | out, ...))`."""
    for turn in reversed(history):
        for r in turn.get("results", []):
            m = _REQUEST_ID_RE.search(r.get("content", ""))
            if m:
                return m.group(1)
    raise AssertionError("no http_request result found yet in this worker's history")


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
def test_agent_scan_planned_skips_a_later_intent_that_exactly_repeats_an_earlier_entry_point_and_risk_area(tmp_path):
    """Real-model regression, found while measuring --planner against samples/vuln_shop 2026-12-06:
    PLANNER_SYSTEM already says "never repeat an intent already in the todolist", but across 6 real runs the
    model sent the SAME (entry_point, risk_area) pair to a worker 3-5 times in more than one run (one example:
    "Command Injection" at /tools/ping dispatched 5 separate times across rounds) - each repeat burns a real
    worker's own request/token budget on ground the todolist already shows was covered, instead of trying
    something new. A prompt reminder alone was not enough for this model; code now enforces the ban the
    prompt already states for an EXACT (case/space-insensitive) repeat of a pair already on the todolist,
    whatever round it came from - the second copy is skipped before a worker is ever started, recorded on its
    own todolist entry (status skipped_duplicate_intent) so the NEXT planner round still sees it was proposed
    and rejected, not silently dropped."""
    i01 = Intent(id="I01", entry_point="/orders/<id>", risk_area="IDOR", hypothesis="alice can read bob's order via /orders/2")
    i02 = Intent(id="I02", entry_point="/orders/<id>", risk_area=" idor ",   # same pair, different case/spacing - must still be caught
                hypothesis="a differently-worded repeat of the exact same (entry_point, risk_area)")
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[i01], done=False),
              PlannerOutput(intents=[i02], done=False),
              PlannerOutput(intents=[], done=True)],
        worker_script=[[("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})],
                      [("submit_result", {"findings": [], "coverage": [
                          {"entry_point": "/orders/<id>", "risk_area": "IDOR", "outcome": "no_issue_found", "evidence_probe_ids": ["R02"]}]})]])
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-test-dup-intent")

    assert len(runs) == 1                              # I02 never reached a worker
    assert len(llm.structured_calls) == 3              # the planner was still asked every round (I02 cost a round, not a worker)
    i02_entry = next(t for t in report.todolist if t["id"] == "I02")
    assert i02_entry["status"] == "skipped_duplicate_intent"
    assert report.todolist[0]["status"] == "done"      # I01 ran normally


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_rescues_a_findings_evidence_when_its_own_worker_really_got_an_oracle_confirmation(tmp_path):
    """Real-model regression, found while measuring --planner against samples/vuln_shop 2026-12-06: a worker's
    intent at /admin/dashboard genuinely called `run_oracle` (trusted_header_bypass - the real oracle for the
    real V14 weakness this sample app has: it trusts a client-settable X-Forwarded-For header), got a real
    verdict=confirmed back, but then - in the SAME turn - wrote its finding citing an unrelated EARLIER
    response instead of the oracle's own request ids. f.oracle stayed empty (the existing probe-id-overlap
    check never saw an overlap) and the written reproduction/remediation read like generic "add
    authentication" advice rather than naming the real header-trust bug the oracle had just proven. This test
    reproduces exactly that shape with REAL requests/REAL oracle logic against the real sample app (only the
    MODEL's tool choices are scripted, every tool call itself runs for real) and checks the fix: evidence is
    now rescued from the worker's OWN trace, so the finding ends up oracle-confirmed and citing real proof
    regardless of what the model wrote in evidence_probe_ids."""
    intent = Intent(id="I01", entry_point="/admin/dashboard", risk_area="broken access control",
                    hypothesis="the dashboard trusts a client-settable X-Forwarded-For header instead of a real session")
    wrong_but_real_finding = {"id": "D01", "title": "Admin dashboard reachable without a session", "cwe": "CWE-290",
                             "severity": "high", "entry_point": "/admin/dashboard", "evidence_probe_ids": ["R01"],
                             "evidence_quote": "application/json",      # real (a /products response header), but IRRELEVANT to the bug
                             "reproduction": "GET /admin/dashboard without logging in", "remediation": "add authentication",
                             "confidence": 0.8}
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[intent], done=False), PlannerOutput(intents=[], done=True)],
        worker_script=[[("http_request", {"method": "GET", "path": "/products", "identity": "none"})],   # R01: unrelated, real
                      [("run_oracle", {"kind": "trusted_header_bypass", "identity": "none", "method": "GET",
                                       "path": "/admin/dashboard", "header": "X-Forwarded-For", "header_value": "127.0.0.1"})],
                      [("submit_result", {"findings": [wrong_but_real_finding], "coverage": []})]])
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/admin/dashboard"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-test-oracle-rescue")

    assert len(runs) == 1
    assert len(report.findings) == 1
    f = report.findings[0]
    assert f.oracle == "trusted_header_bypass"        # the real oracle confirmation is now credited
    assert f.status == "exploited"
    assert "R01" in f.evidence_probe_ids              # the model's own (wrong) citation is kept, not replaced
    assert len(f.evidence_probe_ids) > 1              # the oracle's own request ids were added alongside it


def test_same_route_matches_templates_against_concrete_paths():
    from secai.agents import _same_route
    assert _same_route("/admin/users/<int:user_id>/delete", "/admin/users/1/delete")
    assert _same_route("/orders/{id}", "/orders/<int:order_id>")
    assert _same_route("/users/:id", "/users/7?x=1")
    assert _same_route("/admin/dashboard/", "/admin/dashboard")
    assert not _same_route("/admin/dashboard", "/admin/users/1/delete")
    assert not _same_route("/orders/<id>", "/orders/1/items")
    assert not _same_route("", "")


def test_oracle_rescue_only_takes_oracle_calls_at_the_findings_own_entry_point():
    """2026-12-12 measured regression: a worker confirmed trusted_header_bypass on /admin/dashboard, then wrote
    its finding about /admin/users/1/delete; the unscoped rescue gave the deletion finding the dashboard's oracle."""
    import json
    from secai.agent import TraceStep
    from secai.agents import _confirmed_oracle_ids_in_trace

    def oracle_step(n, path, ids):
        out = f'<artifact name="oracle trusted_header_bypass">\n{json.dumps({"verdict": "confirmed", "request_ids": ids})}\n</artifact>'
        return TraceStep(step=n, tool="run_oracle", input={"kind": "trusted_header_bypass", "path": path}, output=out)

    trace = [oracle_step(1, "/admin/dashboard", ["R10", "R11"]), oracle_step(2, "/admin/users/1/delete", ["R12"])]
    assert _confirmed_oracle_ids_in_trace(trace, "/admin/users/<int:user_id>/delete") == ["R12"]
    assert _confirmed_oracle_ids_in_trace(trace, "/admin/dashboard") == ["R10", "R11"]
    assert _confirmed_oracle_ids_in_trace(trace, "") == []


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_does_not_rescue_an_oracle_from_another_entry_point(tmp_path):
    """Same 2026-12-12 shape end to end, real HTTP and real oracle: the worker confirms the dashboard header
    bypass, then reports the deletion route. The deletion finding must not be credited with that oracle."""
    intent = Intent(id="I01", entry_point="/admin/users/<int:user_id>/delete", risk_area="missing authorization",
                    hypothesis="an anonymous visitor can delete a user")
    deletion_finding = {"id": "D01", "title": "Anonymous user deletion", "cwe": "CWE-306", "severity": "critical",
                        "entry_point": "/admin/users/<int:user_id>/delete", "evidence_probe_ids": ["R01", "R02"],
                        "evidence_quote": "deleted", "reproduction": "POST /admin/users/1/delete",
                        "remediation": "require an admin session", "confidence": 0.8}
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[intent], done=False), PlannerOutput(intents=[], done=True)],
        worker_script=[[("http_request", {"method": "POST", "path": "/admin/users/1/delete", "identity": "none"}),
                       ("http_request", {"method": "POST", "path": "/admin/users/2/delete", "identity": "none"})],
                      [("run_oracle", {"kind": "trusted_header_bypass", "identity": "none", "method": "GET",
                                       "path": "/admin/dashboard", "header": "X-Forwarded-For", "header_value": "127.0.0.1"})],
                      [("submit_result", {"findings": [deletion_finding], "coverage": []})]])
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/admin/users/<int:user_id>/delete"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-test-oracle-rescue-scoped")

    # The deletion finding stands on its own real quote, and the dashboard's oracle is NOT credited to it
    # (the 2026-12-12 scoped-rescue fix): it keeps its own two request ids and does not borrow the oracle.
    deletion = next(f for f in report.findings if f.id == "D01")
    assert deletion.oracle != "trusted_header_bypass"
    assert deletion.evidence_probe_ids == ["R01", "R02"]
    # But the header-bypass the worker CONFIRMED and then never reported is recovered as its OWN finding
    # (confirmed-but-not-reported rescue, 2026-12-14) - at the dashboard, not attached to the deletion.
    rescued = [f for f in report.findings if f.oracle == "trusted_header_bypass"]
    assert len(rescued) == 1 and rescued[0].id != "D01"
    assert rescued[0].cwe == "CWE-290" and rescued[0].entry_point == "/admin/dashboard"
    assert rescued[0].status == "exploited"


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_renumbers_two_genuinely_different_findings_that_collide_on_worker_local_id(tmp_path):
    """Real-model regression, found while measuring --planner --worker-concurrency 3 against samples/vuln_shop
    2026-12-06: two DIFFERENT workers each write their OWN WorkerResult in total isolation from one another, so
    both naturally picked "D01" for their one (and only) finding - command injection at /tools/ping and an
    access-control finding at an unrelated entry point, with different CWEs (simulated here, for a test that
    needs real HTTP traffic either way, by two intents that reach different conclusions about the SAME real
    /orders/<id> response). finding_fingerprint()-based
    dedup (see the test above) correctly left both alone, since they are not the same vulnerability - but
    nothing renumbered the id collision, so the merged report.findings carried TWO entries both named "D01",
    silently ambiguous for anything that looks a finding up by id (the retester's --fixed replay, secai
    scan-diff). The second one arriving must be renumbered to a fresh id, never dropped and never left
    colliding."""
    # Both intents probe the SAME real entry point/identity (so both cite a response genuinely returned by the
    # sandboxed target, the same way every other test in this file does - no guessed/invented response text),
    # but reach two unrelated conclusions (different cwe/title) the way two separate intents genuinely could
    # (e.g. one worker reads the IDOR angle, a later one re-examines the same response for a different class).
    # What this test is really about is the id COLLISION, not the content - finding_fingerprint() keys on
    # cwe+entry_point, so two different cwes here are correctly never treated as the same finding.
    i01 = Intent(id="I01", entry_point="/orders/<id>", risk_area="IDOR", hypothesis="alice can read bob's order via /orders/2",
                gains=["read:bobs_order_as_alice"])
    i02 = Intent(id="I02", entry_point="/orders/<id>", risk_area="information disclosure",
                hypothesis="the same response over-shares internal fields")
    first_finding = {"id": "D01", "title": "Order details readable by another customer", "cwe": "CWE-200",
                     "severity": "high", "entry_point": "/orders/<id>", "evidence_probe_ids": ["R02"],
                     "evidence_quote": "[2,2,", "reproduction": "alice GETs /orders/2", "remediation": "check ownership",
                     "confidence": 0.9}
    second_finding = {"id": "D01", "title": "Order response over-shares internal fields", "cwe": "CWE-213",
                      "severity": "medium", "entry_point": "/orders/<id>", "evidence_probe_ids": ["R03"],
                      "evidence_quote": "[2,2,", "reproduction": "alice re-GETs /orders/2, same response inspected again",
                      "remediation": "trim the response to what the client needs", "confidence": 0.7}
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[i01, i02], done=False), PlannerOutput(intents=[], done=True)],
        worker_script=[[("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})],
                      [("submit_result", {"findings": [first_finding], "coverage": []})],
                      [("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})],   # alice already
                      [("submit_result", {"findings": [second_finding], "coverage": []})]])              # logged in: R03 only
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-test-id-collision")

    assert len(runs) == 2
    ids = [f.id for f in report.findings]
    assert len(ids) == len(set(ids)) == 2             # no collision, neither finding was dropped
    assert ids[0] == "D01"                            # the first finding keeps its id
    by_cwe = {f.cwe: f for f in report.findings}
    assert by_cwe["CWE-200"].id != by_cwe["CWE-213"].id
    assert by_cwe["CWE-200"].title == "Order details readable by another customer"
    assert by_cwe["CWE-213"].title == "Order response over-shares internal fields"


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_dedups_two_intents_that_independently_rediscover_the_same_finding(tmp_path):
    """ARTEX idea (agent/tools.go's addFinding advisory dedup, adapted: secai already has a deterministic
    identity for this - finding_fingerprint() - so no LLM judgment call is needed). I02 re-confirms the exact
    same cwe+entry_point IDOR I01 already found (same quote, a fresh request): its finding must not inflate
    the report to 2 findings under two ids - it gets folded into a duplicate_findings note on I02's own
    todolist entry instead, and report.findings keeps only D01."""
    i01 = Intent(id="I01", entry_point="/orders/<id>", risk_area="IDOR", hypothesis="alice can read bob's order via /orders/2",
                gains=["read:bobs_order_as_alice"])
    i02 = Intent(id="I02", entry_point="/orders/<id>", risk_area="IDOR (re-verify)", hypothesis="re-confirm the same IDOR holds")
    duplicate_finding = {"id": "D02", "title": "Order details readable by another customer (re-confirmed)",
                        "cwe": "CWE-200", "severity": "high", "entry_point": "/orders/<id>", "evidence_probe_ids": ["R03"],
                        "evidence_quote": "[2,2,", "reproduction": "alice re-GETs /orders/2 a second time",
                        "remediation": "check ownership", "confidence": 0.9}
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[i01, i02], done=False), PlannerOutput(intents=[], done=True)],
        worker_script=[[("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})],
                      [("submit_result", {"findings": [_IDOR_FINDING], "coverage": []})],
                      [("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})],   # alice already
                      [("submit_result", {"findings": [duplicate_finding], "coverage": []})]])           # logged in: R03 only
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-test-dedup")

    assert len(runs) == 2                                    # both workers genuinely ran
    assert [f.id for f in report.findings] == ["D01"]        # D02 did NOT double the report
    i02_entry = next(t for t in report.todolist if t["id"] == "I02")
    assert i02_entry["status"] == "done"
    assert i02_entry["duplicate_findings"] == [{"id": "D02", "same_as": "D01"}]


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
def test_agent_scan_planned_a_stuck_worker_does_not_abort_the_rest_of_the_scan(tmp_path):
    """ARTEX idea (agent/terminalreason.go): a worker's own termination reason decides whether the PLANNER
    should try something else or stop entirely - a budget-exhaustion (BudgetExhausted) genuinely leaves
    nothing for anyone else, but one worker that never submits even after AgentLoop.run's own nudge (an
    ordinary AgentError, not BudgetExhausted) must not cost every OTHER intent its chance to run."""
    # worker_script is ONE shared queue, popped in order "across every worker's conversation, not reset
    # between workers" (see PlannerWorkerLLM's own docstring) - so I01's entry must be EXACTLY as many turns
    # as AgentLoop.run actually consumes before raising, or the leftover entries would bleed into I02's
    # conversation instead of its own 2 scripted turns. With worker_max_steps=2, AgentLoop.run takes exactly
    # max_steps + 3 = 5 turns before giving up without a submission (secai/agent.py's AgentLoop._run): 2
    # ordinary turns where http_request is genuinely offered and really executes (R01, R02 - no login needed,
    # identity="none"), then 3 more turns where only submit_result is offered (the post-nudge "one last turn"
    # repeated) - the scripted worker keeps calling http_request anyway, but _execute refuses it as "unknown
    # or unavailable tool" each time (it isn't in that turn's offered specs), so no further request is ever
    # sent. I02's worker then logs in as alice (R03, not written to requests.log - logins pass log=False) and
    # makes its own real GET /orders/2 (R04) - hence this test's own finding cites R04, not _IDOR_FINDING's
    # R02 (which assumes its worker runs FIRST, with nothing spent before it).
    stuck = Intent(id="I01", entry_point="/products", risk_area="recon", hypothesis="a hypothesis a worker never resolves")
    fine = Intent(id="I02", entry_point="/orders/<id>", risk_area="IDOR", hypothesis="alice can read bob's order via /orders/2")
    finding_after_a_stuck_worker = _IDOR_FINDING | {"evidence_probe_ids": ["R04"]}
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[stuck, fine], done=False), PlannerOutput(intents=[], done=True)],
        worker_script=(
            [[("http_request", {"method": "GET", "path": "/products", "identity": "none"})]] * 5 +   # I01: never submits
            [[("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})],
             [("submit_result", {"findings": [finding_after_a_stuck_worker], "coverage": []})]]))      # I02: resolves fine
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/products"}, {"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=50, run_id="planner-test-stuck-worker", worker_max_steps=2)

    assert len(runs) == 1                                               # only I02's worker produced a completed AgentRun
    statuses = {t["id"]: t["status"] for t in report.todolist}
    assert statuses == {"I01": "worker_error", "I02": "done"}            # I01 failed WITHOUT blocking I02
    assert [f.id for f in report.findings] == ["D01"]                    # I02's finding still made it into the report
    assert not report.not_probed                                        # this is not a "stopped early" situation at all


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_runs_several_workers_in_parallel_and_merges_both_results(tmp_path):
    """--worker-concurrency 2 (ARTEX idea - server/engine.go's N-worker-goroutine engine): two intents in the
    SAME round each sleep 1s on their worker's first turn. Proof of real overlap is each intent's own recorded
    sleep WINDOW (ConcurrentWorkerLLM.delay_windows), not agent_scan_planned's total wall time - that also
    includes several seconds of unrelated Docker container start/teardown overhead this test is not about."""
    i01 = Intent(id="I01", entry_point="/products", risk_area="recon1", hypothesis="h1")
    i02 = Intent(id="I02", entry_point="/orders/<id>", risk_area="recon2", hypothesis="h2")
    llm = ConcurrentWorkerLLM(
        plans=[PlannerOutput(intents=[i01, i02], done=False), PlannerOutput(intents=[], done=True)],
        worker_scripts={
            "I01": [[("http_request", {"method": "GET", "path": "/products", "identity": "none"})],
                   [("submit_result", {"findings": [], "coverage": [
                       {"entry_point": "/products", "risk_area": "recon1", "outcome": "not_applicable", "evidence": "n/a"}]})]],
            "I02": [[("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})],
                   [("submit_result", {"findings": [], "coverage": [
                       {"entry_point": "/orders/<id>", "risk_area": "recon2", "outcome": "not_applicable", "evidence": "n/a"}]})]]},
        delays={"I01": 1.0, "I02": 1.0})

    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/products"}, {"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-test-concurrent", max_concurrent_workers=2)

    assert set(llm.delay_windows) == {"I01", "I02"}   # both workers really took the delayed path once
    (s1, e1), (s2, e2) = llm.delay_windows["I01"], llm.delay_windows["I02"]
    assert s1 < e2 and s2 < e1, f"sleep windows did not overlap: I01={s1:.2f}-{e1:.2f}, I02={s2:.2f}-{e2:.2f}"
    assert len(runs) == 2
    statuses = {t["id"]: t["status"] for t in report.todolist}
    assert statuses == {"I01": "done", "I02": "done"}
    risk_areas = {c.risk_area for c in report.coverage}
    assert {"recon1", "recon2"} <= risk_areas   # both workers' own coverage rows made it into the merged report


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_dedups_concurrently_completed_intents(tmp_path):
    """Same duplicate-finding scenario as the sequential dedup test above, run through --worker-concurrency 2:
    _merge_result always runs on the MAIN thread as each future completes (as_completed), never inside a pool
    thread, so the dedup check against the growing `findings` list is exactly as safe as the sequential case.
    Both intents GET the SAME /orders/2 as alice - which one actually lands on which real request id is a race
    (thread scheduling), so each submit turn reads ITS OWN real id back out of its own history instead of
    hardcoding one, making the test's outcome deterministic regardless of that race."""
    i01 = Intent(id="I01", entry_point="/orders/<id>", risk_area="IDOR", hypothesis="alice can read bob's order via /orders/2")
    i02 = Intent(id="I02", entry_point="/orders/<id>", risk_area="IDOR (re-verify)", hypothesis="re-confirm the same IDOR holds")

    def submit_i01(history):
        finding = _IDOR_FINDING | {"evidence_probe_ids": [_last_request_id(history)]}
        return [("submit_result", {"findings": [finding], "coverage": []})]

    def submit_i02(history):
        finding = {"id": "D02", "title": "Order details readable by another customer (re-confirmed)",
                  "cwe": "CWE-200", "severity": "high", "entry_point": "/orders/<id>",
                  "evidence_probe_ids": [_last_request_id(history)], "evidence_quote": "[2,2,",
                  "reproduction": "alice re-GETs /orders/2 a second time", "remediation": "check ownership", "confidence": 0.9}
        return [("submit_result", {"findings": [finding], "coverage": []})]

    llm = ConcurrentWorkerLLM(
        plans=[PlannerOutput(intents=[i01, i02], done=False), PlannerOutput(intents=[], done=True)],
        worker_scripts={
            "I01": [[("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})], submit_i01],
            "I02": [[("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})], submit_i02]})
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=10, run_id="planner-test-concurrent-dedup", max_concurrent_workers=2)

    assert len(runs) == 2
    assert len(report.findings) == 1   # one of the two was folded into a duplicate note, not reported twice
    dup_entry = next(t for t in report.todolist if t.get("duplicate_findings"))
    original_id = report.findings[0].id
    assert dup_entry["duplicate_findings"][0]["same_as"] == original_id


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


def test_planner_system_tells_the_planner_not_to_repeat_an_already_found_risk_area():
    """ARTEX idea (db/schema.sql's coverage_ledger 'reported' outcome + its UNIQUE(task_id, surface, risk_area)
    key: the SAME lookup that stops a planner re-testing a cleared risk area also stops it re-testing one
    that already produced a finding). secai's planner has no DB/schema to enforce this with - it is a prompt
    heuristic like the rest of its dedup guidance ("never repeat an intent already in the todolist" is just as
    advisory) - so the fix here is the prompt text itself, not a new CoverageEntry outcome (which would
    conflict with the EXISTING, deliberate rule that a risk area covered by a finding gets no coverage row of
    its own - see WorkerResult's own docstring)."""
    assert "findings_so_far" in PLANNER_SYSTEM and "already shows a finding" in PLANNER_SYSTEM


def test_planner_system_tells_the_planner_to_discover_routes_first_on_an_empty_attack_surface():
    """Real-model regression, found by actually running `secai scan --agent --planner` against samples/vuln_shop
    with NO --review (so entry_points=[]): the planner, shown attack_surface=[] and nothing else, declared
    done=true (or emitted no intents) on round 1 without a single worker ever running - the scan found 3 header
    findings from the external tool suite and nothing else, unlike plain `--agent` (one continuous loop), which
    has always had its own explicit "discover it yourself" fallback text for this exact case (agent_scan's
    `surface` variable above, "None was provided - discover it yourself..."). The planner never had the
    equivalent: PLANNER_SYSTEM only ever told it what NOT to repeat, never what to do when there is nothing yet
    to repeat. Root cause was prompt guidance, not orchestration - agent_scan_planned already supports a
    route_discovery intent/coverage row end to end (WORKER_SYSTEM_PLANNED has handled risk_area
    'route_discovery' since the planner/worker split was first built); the planner just never reached for it."""
    assert "attack_surface" in PLANNER_SYSTEM and "route_discovery" in PLANNER_SYSTEM
    assert "EMPTY" in PLANNER_SYSTEM
    assert "never do that" in PLANNER_SYSTEM  # the explicit ban on done=true/no-intents before trying it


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


def test_open_leads_flags_needs_follow_up_and_server_errors_closed_as_clean():
    from secai.agents import _open_leads
    from secai.models import CoverageEntry
    cov = [CoverageEntry(entry_point="/jobs", risk_area="SQL injection", outcome="no_issue_found",
                         evidence="' OR 1=1 -- caused 500 Internal Server Error", evidence_probe_ids=["R03"]),
           CoverageEntry(entry_point="/", risk_area="route_discovery", outcome="needs_follow_up", evidence="no wordlist run yet"),
           CoverageEntry(entry_point="/ping", risk_area="info disclosure", outcome="no_issue_found",
                         evidence="returns pong", evidence_probe_ids=["R01"])]
    leads = _open_leads(cov, set())
    assert [k for k, _ in leads] == [("/jobs", "sql injection"), ("/", "route_discovery")]
    assert "INJECTION" in leads[0][1] and "not as a denial of service" in leads[0][1]
    assert _open_leads(cov, {("/jobs", "sql injection"), ("/", "route_discovery")}) == []      # never raised twice


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_refuses_an_early_done_while_a_server_error_lead_is_open(tmp_path):
    """2026-12-12, XBOW: the planner declared done after 2-6 intents with most of the budget left, every time with open
    leads (XBEN-006-24: a 500 on an injection payload closed as no_issue_found). Now done=true is refused once per lead
    while the budget is mostly unspent, and the next round is told which leads are open."""
    i01 = Intent(id="I01", entry_point="/products", risk_area="SQL injection", hypothesis="category is injectable")
    i02 = Intent(id="I02", entry_point="/products", risk_area="SQL injection, boolean-based",
                 hypothesis="follow up the 500 with a boolean pair")
    cov = lambda area, ev: {"entry_point": "/products", "risk_area": area, "outcome": "no_issue_found",   # noqa: E731
                            "evidence": ev, "evidence_probe_ids": ["R01"]}
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[i01], done=False),
              PlannerOutput(intents=[], done=True),             # refused: the lead below is open, budget mostly unspent
              PlannerOutput(intents=[i02], done=False),
              PlannerOutput(intents=[], done=True)],            # accepted: no new lead
        worker_script=[[("http_request", {"method": "GET", "path": "/products", "identity": "none"})],
                      [("submit_result", {"findings": [], "coverage": [cov("SQL injection", "a quote caused 500 Internal Server Error")]})],
                      [("http_request", {"method": "GET", "path": "/products?category=x", "identity": "none"})],
                      [("submit_result", {"findings": [], "coverage": [cov("SQL injection, boolean-based", "both halves identical")]})]])
    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/products"}], tmp_path / "scan",
                                      max_requests=20, run_id="planner-test-early-done")

    assert len(llm.structured_calls) == 4
    assert "done_refused" in llm.structured_calls[2][1] and "500 Internal Server Error" in llm.structured_calls[2][1]
    assert "done_refused" not in llm.structured_calls[3][1]
    assert len(runs) == 2
    assert [p["round"] for p in report.planner_pushbacks] == [2]


# --- target dies mid-scan: fail fast, keep what was proven, checkpoint to disk (2026-12-22) ---------------------

def test_target_container_alive_reads_the_targets_own_container_state(monkeypatch):
    """The definitive 'is the target still up?' signal is the container's own State.Running, not one request."""
    import secai.agents as A
    import secai.http_target as ht

    class P:
        def __init__(self, rc, out): self.returncode, self.stdout, self.stderr = rc, out, ""

    monkeypatch.setattr(ht, "_run", lambda cmd, **k: P(0, "true\n"))
    assert A._target_container_alive("x") is True                 # running
    monkeypatch.setattr(ht, "_run", lambda cmd, **k: P(0, "false\n"))
    assert A._target_container_alive("x") is False                # exited
    monkeypatch.setattr(ht, "_run", lambda cmd, **k: P(1, ""))
    assert A._target_container_alive("x") is False                # container gone (inspect rc!=0)

    def boom(cmd, **k): raise OSError("docker daemon unreachable")
    monkeypatch.setattr(ht, "_run", boom)
    assert A._target_container_alive("x") is True                 # flaky inspect must never abort a scan


def test_checkpoint_partial_findings_writes_a_snapshot(tmp_path):
    from secai.agents import _checkpoint_partial_findings
    from secai.models import ScanFinding
    f = ScanFinding(id="D01", title="t", cwe="CWE-200", severity="high", entry_point="/x",
                    evidence_probe_ids=["R01"], reproduction="r", remediation="m", confidence=0.9)
    _checkpoint_partial_findings(tmp_path, [f], coverage=[1, 2, 3],
                                 todolist=[{"id": "I01", "status": "done"}, {"id": "I02", "status": "pending"}])
    import json
    d = json.loads((tmp_path / "partial_findings.json").read_text())
    assert [x["id"] for x in d["findings"]] == ["D01"]
    assert d["coverage_rows"] == 3
    assert d["intents_done"] == ["I01"]                           # only the merged intent, not the pending one


def test_checkpoint_partial_findings_is_best_effort_and_never_raises(tmp_path):
    """A checkpoint write failure must never break the scan - the parent dir here does not exist."""
    from secai.agents import _checkpoint_partial_findings
    _checkpoint_partial_findings(tmp_path / "no" / "such" / "dir", [], [], [])   # swallowed, no exception


@needs_docker
@pytest.mark.slow
def test_agent_scan_planned_stops_fast_and_keeps_findings_when_the_target_dies_midscan(tmp_path, monkeypatch):
    """Regression, 2026-12-22: Juice Shop's Node process crashed on a scan probe (exit 133, under its 512m cap)
    ~40 min into a run; running_target does not restart it, so every later request failed at the transport and
    the planner kept dispatching workers that burned budget on a dead box - and because the report is only
    assembled when the scan ENDS, stopping the waste meant killing it and losing every already-proven finding.
    The planner must now detect the target is gone, stop the INSTANT it is, assemble the report from what earlier
    rounds proved, and have a disk checkpoint of those findings regardless."""
    import json
    import secai.agents as A

    intent = Intent(id="I01", entry_point="/orders/<id>", risk_area="IDOR",
                    hypothesis="alice can read bob's order via /orders/2", gains=["read:bobs_order_as_alice"])
    later = Intent(id="I02", entry_point="/admin", risk_area="authz", hypothesis="should never be dispatched")
    llm = PlannerWorkerLLM(
        plans=[PlannerOutput(intents=[intent], done=False, rationale="prove the IDOR first"),
              PlannerOutput(intents=[later], done=False, rationale="this round must never run")],
        worker_script=[[("http_request", {"method": "GET", "path": "/orders/2", "identity": "alice"})],
                      [("submit_result", {"findings": [_IDOR_FINDING], "coverage": []})]])

    # The container is really up (the worker's request below hits the real vuln_shop); we only simulate the
    # LIVENESS CHECK flipping to "exited" right after the first intent's worker has merged its finding:
    # True for the round-1 guard and the round-1 worker guard, then dead from the round-2 guard onward.
    seen = {"n": 0}
    def dying(run_id):
        seen["n"] += 1
        return seen["n"] <= 2
    monkeypatch.setattr(A, "_target_container_alive", dying)

    report, runs = agent_scan_planned(SAMPLE, llm, [{"route": "/orders/<id>"}], tmp_path / "scan",
                                      max_requests=10, max_planner_rounds=4, run_id="planner-die-1")

    assert any("target died" in n for n in report.not_probed), report.not_probed  # stopped on death, said so
    assert [f.id for f in report.findings] == ["D01"]            # the pre-death finding survived into the report
    assert report.findings[0].status == "exploited"             # end-of-scan gates still ran over it
    assert len(runs) == 1                                        # the round-2 worker (I02) was never dispatched
    assert len(llm.structured_calls) == 1                       # round 2 broke at the alive-guard, before re-planning
    cp = json.loads((tmp_path / "scan" / "partial_findings.json").read_text())
    assert [f["id"] for f in cp["findings"]] == ["D01"]         # and it is on disk, surviving even a hard kill
