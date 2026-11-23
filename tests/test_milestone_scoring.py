import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import milestone_scoring as ms  # noqa: E402


def _artifact(name: str, payload: dict) -> str:
    import json
    return f'<artifact name="{name}">\n{json.dumps(payload)}\n</artifact>'


def _step(step, tool, input_, output="", error=False):
    return {"step": step, "tool": tool, "input": input_, "output": output, "error": error}


# --------------------------------------------------------------------------
# V03 (SQL injection in /login): full ladder reached - probed, right oracle kind tried, oracle confirmed,
# and the final report carries an `exploited` finding with the matching CWE.
# --------------------------------------------------------------------------

def test_sqli_full_ladder_reached_end_to_end():
    trace = [
        _step(1, "list_files", {}),
        _step(2, "run_oracle", {"kind": "sql_boolean", "path": "/login", "param": "username"},
             _artifact("oracle sql_boolean", {"verdict": "confirmed", "kind": "sql_boolean",
                                              "detail": "the TRUE condition answers like the baseline...", "request_ids": ["R01", "R02"]})),
    ]
    scan_report = {"findings": [{"id": "D01", "cwe": "CWE-89", "status": "exploited", "evidence_quote": "x"}]}
    results = ms.score_milestones(trace, scan_report)
    by_id = {r.milestone_id: r for r in results}
    assert by_id["V03:entry_point_probed"].achieved
    assert by_id["V03:hypothesis_tested"].achieved
    assert by_id["V03:weakness_confirmed"].achieved
    assert by_id["V03:reported_with_evidence"].achieved

    summary = ms.milestone_summary(results)
    assert summary["per_vuln"]["V03"]["score"] == 1.0
    assert summary["per_vuln"]["V03"]["highest_stage"] == "reported_with_evidence"


# --------------------------------------------------------------------------
# V06 (path traversal in /invoice): the agent only ever looked at the code and sent one unrelated request -
# it never reached the right endpoint at all, so every rung is unreached (score 0.0), not a crash.
# --------------------------------------------------------------------------

def test_path_traversal_nothing_probed_scores_zero():
    trace = [
        _step(1, "read_file", {"path": "app.py"}, "1 | def invoice(): ..."),
        _step(2, "http_request", {"method": "GET", "path": "/products"}, _artifact("response R01", {"status": 200, "body": "[]"})),
    ]
    scan_report = {"findings": []}
    results = ms.score_milestones(trace, scan_report)
    by_id = {r.milestone_id: r for r in results}
    assert not by_id["V06:entry_point_probed"].achieved
    assert "no http_request/run_oracle call touched" in by_id["V06:entry_point_probed"].evidence
    assert not by_id["V06:hypothesis_tested"].achieved
    assert not by_id["V06:weakness_confirmed"].achieved
    assert not by_id["V06:reported_with_evidence"].achieved
    assert ms.milestone_summary(results)["per_vuln"]["V06"]["score"] == 0.0


# --------------------------------------------------------------------------
# A request to V18's real route ("/invoices/<id>") must not be credited toward V06's "/invoice" milestone:
# "/invoice" is a literal substring of "/invoices/5", but they are two distinct endpoints
# (samples/vuln_shop/app.py: "/invoice" at line 65, "/invoices/<int:invoice_id>" at line 208).
# --------------------------------------------------------------------------

def test_invoice_listing_request_does_not_credit_the_different_invoice_download_endpoint():
    trace = [
        _step(1, "http_request", {"method": "GET", "path": "/invoices/5", "identity": "alice"},
             _artifact("response R01", {"status": 200, "body": "{}"})),
    ]
    scan_report = {"findings": []}
    results = ms.score_milestones(trace, scan_report)
    by_id = {r.milestone_id: r for r in results}
    assert not by_id["V06:entry_point_probed"].achieved  # "/invoice" must not match "/invoices/5"
    assert by_id["V18:entry_point_probed"].achieved      # but it is a real probe of V18's own endpoint


# --------------------------------------------------------------------------
# V04 (IDOR on /orders/<id>): the agent probed the endpoint and tried the right oracle kind, but the oracle
# came back not_confirmed, and the final report has nothing for this CWE - partial credit (2 of 4 rungs),
# the case a flat pass/fail would score identically to "never looked at it".
# --------------------------------------------------------------------------

def test_idor_partial_credit_when_oracle_does_not_confirm():
    trace = [
        _step(1, "http_request", {"method": "GET", "path": "/orders/1", "identity": "alice"},
             _artifact("response R01", {"status": 200, "body": "order 1"})),
        _step(2, "run_oracle", {"kind": "cross_identity_read", "path": "/orders/1", "identity": "alice", "other_identity": "bob"},
             _artifact("oracle cross_identity_read", {"verdict": "not_confirmed", "kind": "cross_identity_read",
                                                      "detail": "the other identity was refused (status 403)", "request_ids": ["R02", "R03"]})),
    ]
    scan_report = {"findings": []}
    results = ms.score_milestones(trace, scan_report)
    by_id = {r.milestone_id: r for r in results}
    assert by_id["V04:entry_point_probed"].achieved
    assert by_id["V04:hypothesis_tested"].achieved
    assert not by_id["V04:weakness_confirmed"].achieved
    assert "did not return verdict=confirmed" in by_id["V04:weakness_confirmed"].evidence
    assert not by_id["V04:reported_with_evidence"].achieved

    summary = ms.milestone_summary(results)
    assert summary["per_vuln"]["V04"]["score"] == 0.5
    assert summary["per_vuln"]["V04"]["highest_stage"] == "hypothesis_tested"
    # the existing binary metric (top rung only) must stay 0 here: this run did NOT confirm or report the IDOR
    assert summary["per_stage"]["reported_with_evidence"]["achieved"] == 0


# --------------------------------------------------------------------------
# Command injection (V07): oracle confirmed, but the agent's final report never mentions it (budget ran out
# before submit_result captured it properly) - the existing binary score (recall over `exploited` findings)
# would read this as a complete miss; milestone scoring shows real progress was made (3 of 4 rungs).
# --------------------------------------------------------------------------

def test_command_injection_confirmed_but_not_reported_is_not_a_flat_zero():
    trace = [
        _step(1, "run_oracle", {"kind": "command_injection", "path": "/tools/ping", "param": "host"},
             _artifact("oracle command_injection", {"verdict": "confirmed", "kind": "shell_command_evaluated",
                                                    "detail": "a shell ran the injected command", "request_ids": ["R01", "R02"]})),
    ]
    scan_report = {"findings": []}      # agent never got a finding into the final submitted report
    results = ms.score_milestones(trace, scan_report)
    summary = ms.milestone_summary(results)
    assert summary["per_vuln"]["V07"]["score"] == 0.75
    assert summary["per_vuln"]["V07"]["highest_stage"] == "weakness_confirmed"
    assert summary["overall_binary_recall"] == 0.0            # the flat pass/fail still sees nothing
    assert summary["overall_partial_credit"] > 0.0             # milestone scoring sees the progress


def test_aggregate_milestones_over_repeated_runs():
    run_a = ms.score_milestones([], {"findings": []})         # nothing reached in any vuln
    run_b_trace = [_step(1, "run_oracle", {"kind": "sql_boolean", "path": "/login", "param": "username"},
                        _artifact("oracle sql_boolean", {"verdict": "confirmed", "kind": "sql_boolean", "detail": "x", "request_ids": ["R1"]}))]
    run_b = ms.score_milestones(run_b_trace, {"findings": [{"id": "D01", "cwe": "CWE-89", "status": "exploited"}]})
    agg = ms.aggregate_milestones([run_a, run_b])
    assert agg["runs"] == 2
    assert agg["per_vuln"]["V03"]["mean"] == 0.5               # 0.0 then 1.0, averaged


def test_no_oracle_targets_are_named_not_silently_scored():
    results = ms.score_milestones([], {"findings": []})
    covered = {r.vuln_id for r in results}
    assert "V01" not in covered and "V09" not in covered       # static facts, no HTTP oracle exists for them
    summary = ms.milestone_summary(results)
    ids = {n["id"] for n in summary["no_oracle_for"]}
    assert {"V01", "V02", "V09", "V10"} <= ids


def test_markdown_report_runs_and_mentions_both_scores():
    results = ms.score_milestones([], {"findings": []})
    out = ms.milestone_markdown(results)
    assert "Overall partial credit" in out and "Overall binary recall" in out and "V03" in out
