"""Confirmed-but-not-reported rescue: an oracle confirmation the model never submitted must still reach the
report (the milestone ladder's XXX. gap, V07/V15 on 2026-12-14)."""

from secai.dynamic_scan import rescue_unreported_oracle_confirmations, _path_only
from secai.models import ScanFinding, ScanReport
from secai.oracles import OracleResult


class FakeHTTP:
    def __init__(self, oracle_results, specs):
        self.oracle_results = oracle_results
        self.specs = specs


def _f(id_, cwe, entry_point, probe_ids, oracle=""):
    return ScanFinding(id=id_, title="t", cwe=cwe, severity="high", entry_point=entry_point,
                       evidence_probe_ids=probe_ids, reproduction="r", remediation="m", confidence=0.9,
                       status="exploited", oracle=oracle)


def test_unreported_confirmation_is_synthesized_into_an_exploited_finding():
    http = FakeHTTP(
        oracle_results=[OracleResult(verdict="confirmed", kind="command_injection", detail="id; ran", requests=["R07"])],
        specs={"R07": {"path": "/tools/ping?host=x"}})
    report = ScanReport(findings=[], secure_entry_points=[], coverage=[])
    added = rescue_unreported_oracle_confirmations(report, http)
    assert added == 1
    f = report.findings[0]
    assert f.cwe == "CWE-78" and f.status == "exploited" and f.oracle == "command_injection"
    assert f.entry_point == "/tools/ping" and f.evidence_probe_ids == ["R07"]


def test_no_synthesis_when_a_finding_already_cites_the_oracles_requests():
    http = FakeHTTP([OracleResult(verdict="confirmed", kind="command_injection", detail="d", requests=["R07"])],
                    {"R07": {"path": "/tools/ping"}})
    report = ScanReport(findings=[_f("D1", "CWE-78", "/tools/ping", ["R07"], oracle="command_injection")],
                        secure_entry_points=[], coverage=[])
    assert rescue_unreported_oracle_confirmations(report, http) == 0


def test_no_synthesis_when_same_cwe_and_endpoint_already_reported_via_quote():
    # a finding reported by quote (different request id) at the same endpoint+cwe is the same weakness - no dup
    http = FakeHTTP([OracleResult(verdict="confirmed", kind="sql_boolean", detail="d", requests=["R09"])],
                    {"R09": {"path": "/login"}})
    report = ScanReport(findings=[_f("D1", "CWE-89", "/login", ["R02"])], secure_entry_points=[], coverage=[])
    assert rescue_unreported_oracle_confirmations(report, http) == 0


def test_not_confirmed_oracle_results_are_ignored():
    http = FakeHTTP([OracleResult(verdict="not_confirmed", kind="command_injection", detail="d", requests=["R07"])],
                    {"R07": {"path": "/x"}})
    report = ScanReport(findings=[], secure_entry_points=[], coverage=[])
    assert rescue_unreported_oracle_confirmations(report, http) == 0


def test_two_distinct_unreported_confirmations_get_distinct_ids():
    http = FakeHTTP(
        [OracleResult(verdict="confirmed", kind="command_injection", detail="d", requests=["R07"]),
         OracleResult(verdict="confirmed", kind="reflection", detail="d", requests=["R12"])],
        {"R07": {"path": "/ping"}, "R12": {"path": "/search"}})
    report = ScanReport(findings=[], secure_entry_points=[], coverage=[])
    assert rescue_unreported_oracle_confirmations(report, http) == 2
    assert len({f.id for f in report.findings}) == 2
    assert {f.cwe for f in report.findings} == {"CWE-78", "CWE-79"}


# ---------------- deterministic data-exposure response-scan (VF09 class) ----------------

import json  # noqa: E402

from secai.dynamic_scan import scan_responses_for_exposed_secrets, _route_template  # noqa: E402


class FakeHTTPBodies:
    def __init__(self, texts, specs):
        self.texts = texts
        self.specs = specs


def _body(obj):
    return json.dumps({"content-type": "application/json"}) + "\n" + json.dumps(obj)


def test_response_scan_flags_an_unmasked_card_and_collapses_a_numeric_route():
    http = FakeHTTPBodies(
        texts={"R01": _body({"id": 2, "cc_num": "4111111111111111"}),
               "R02": _body({"id": 5, "cc_num": "5555555555554444"}),   # same route /get/<id>, a second card
               "R03": _body({"id": 9, "amount": 5})},                   # no card
        specs={"R01": {"path": "/get/2"}, "R02": {"path": "/get/5"}, "R03": {"path": "/orders/1"}})
    report = ScanReport(findings=[], secure_entry_points=[], coverage=[])
    added = scan_responses_for_exposed_secrets(report, http)
    assert added == 1                                   # /get/2 and /get/5 collapse to one /get/<id> finding
    f = report.findings[0]
    assert f.cwe == "CWE-200" and f.status == "exploited" and f.oracle == "sensitive_data_exposure"
    assert f.entry_point == "/get/<id>" and f.evidence_probe_ids == ["R01"]
    assert "4111111111111111" not in f.reproduction and "411111" in f.reproduction   # masked PAN in our output


def test_response_scan_does_not_flag_an_ordinary_number_and_skips_an_already_covered_route():
    http = FakeHTTPBodies(texts={"R01": _body({"id": 2, "order": "100000", "amount": 10})},
                          specs={"R01": {"path": "/orders/2"}})
    assert scan_responses_for_exposed_secrets(ScanReport(findings=[], secure_entry_points=[], coverage=[]), http) == 0

    covered = ScanReport(findings=[_f("D1", "CWE-312", "/get/7", ["R01"], oracle="x")],
                         secure_entry_points=[], coverage=[])
    http2 = FakeHTTPBodies(texts={"R01": _body({"cc_num": "4111111111111111"})}, specs={"R01": {"path": "/get/2"}})
    assert scan_responses_for_exposed_secrets(covered, http2) == 0     # /get/<id> already has a 312 finding


def test_route_template_collapses_only_digit_segments():
    assert _route_template("/get/5") == "/get/<id>"
    assert _route_template("/api/v2/users/42/card") == "/api/v2/users/<id>/card"   # v2 kept, 42 collapsed
    assert _route_template("/search?q=1") == "/search"
