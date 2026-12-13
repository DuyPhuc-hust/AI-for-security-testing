"""secai/finding_fingerprint.py: idea from ARTEX's FindingFingerprint (agent/finding_fingerprint.go, AGPL-3.0),
adapted to secai's structured ScanFinding model rather than ARTEX's own free-text regex extraction - see the
module's own docstring for why."""

from secai.finding_fingerprint import diff_scan_reports, finding_fingerprint
from secai.models import ScanFinding, ScanReport


def _finding(id_, cwe="CWE-639", entry_point="/orders/<id>", title="IDOR", reproduction="r", status="exploited"):
    return ScanFinding(id=id_, title=title, cwe=cwe, severity="high", entry_point=entry_point,
                       evidence_probe_ids=["R01"], reproduction=reproduction, remediation="m", confidence=0.9,
                       status=status)


def test_same_cwe_and_entry_point_fingerprint_the_same_regardless_of_id_or_title():
    a = _finding("D01", title="Order IDOR")
    b = _finding("D07", title="Different wording entirely, same hole")
    assert finding_fingerprint(a) == finding_fingerprint(b) != ""


def test_a_different_cwe_or_entry_point_fingerprints_differently():
    base = finding_fingerprint(_finding("D01"))
    assert finding_fingerprint(_finding("D01", cwe="CWE-89")) != base
    assert finding_fingerprint(_finding("D01", entry_point="/profile/update")) != base


def test_entry_point_normalization_ignores_trailing_slash_case_and_double_slashes():
    a = finding_fingerprint(_finding("D01", entry_point="/Orders/<id>"))
    b = finding_fingerprint(_finding("D01", entry_point="//orders//<id>/"))
    assert a == b != ""


def test_empty_cwe_or_entry_point_yields_no_fingerprint():
    assert finding_fingerprint(_finding("D01", cwe="")) == ""
    assert finding_fingerprint(_finding("D01", entry_point="")) == ""


def test_a_mentioned_parameter_name_narrows_the_fingerprint_further():
    with_param = finding_fingerprint(_finding("D01", reproduction="inject via parameter=category in the query string"))
    without_param = finding_fingerprint(_finding("D01", reproduction="no parameter mentioned here"))
    assert with_param != without_param
    assert with_param != "" and without_param != ""


def test_diff_scan_reports_classifies_new_still_present_resolved_and_not_comparable():
    old = ScanReport(findings=[
        _finding("D01", entry_point="/orders/<id>"),                       # will still be present
        _finding("D02", entry_point="/admin/dashboard", cwe="CWE-290"),    # will be "resolved" (absent from new)
        _finding("D03", status="hypothesis"),                               # never counted either way
    ], secure_entry_points=[])
    new = ScanReport(findings=[
        _finding("E01", entry_point="/orders/<id>"),                       # same fingerprint as old D01
        _finding("E02", entry_point="/profile/update", cwe="CWE-915"),     # genuinely new
        ScanFinding(id="E03", title="no cwe set", cwe="", severity="low", entry_point="/x",
                   evidence_probe_ids=["R01"], reproduction="r", remediation="m", confidence=0.5, status="exploited"),
    ], secure_entry_points=[])
    diff = diff_scan_reports(old, new)
    assert [f.id for f in diff["still_present"]] == ["E01"]
    assert [f.id for f in diff["new"]] == ["E02"]
    assert [f.id for f in diff["resolved"]] == ["D02"]
    assert {f.id for f in diff["not_comparable"]} == {"E03"}       # D03 is a hypothesis: not in the diff at all


def test_diff_scan_reports_with_no_overlap_is_all_new_and_all_resolved():
    old = ScanReport(findings=[_finding("D01")], secure_entry_points=[])
    new = ScanReport(findings=[_finding("E01", entry_point="/different")], secure_entry_points=[])
    diff = diff_scan_reports(old, new)
    assert [f.id for f in diff["new"]] == ["E01"]
    assert [f.id for f in diff["resolved"]] == ["D01"]
    assert diff["still_present"] == []


def test_same_endpoint_different_query_values_fingerprint_the_same():
    # Regression: a planner's workers reported one path-traversal three times with the probe value baked into
    # entry_point ("/?path=/etc/passwd", "/?path=", "/?path=...") - different query VALUES, one weakness. The
    # query string is dropped from the endpoint axis and the param NAME ("path") lifted into its own axis, so
    # all three collapse to one fingerprint instead of inflating the count.
    a = finding_fingerprint(_finding("D01", cwe="CWE-22", entry_point="/?path=/etc/passwd", title="x"))
    b = finding_fingerprint(_finding("D02", cwe="CWE-22", entry_point="/?path=", title="y"))
    c = finding_fingerprint(_finding("D03", cwe="CWE-22", entry_point="/?path=...", title="z"))
    assert a == b == c != ""


def test_same_endpoint_different_param_still_differ():
    # The param NAME remains a distinguishing axis: two different params on the same root endpoint and cwe
    # (reflected XSS on ?v= vs stored XSS on ?comment=) are genuinely different weaknesses and must not merge.
    v = finding_fingerprint(_finding("D01", cwe="CWE-79", entry_point="/?v=1"))
    comment = finding_fingerprint(_finding("D02", cwe="CWE-79", entry_point="/?comment=2"))
    assert v != comment and v != "" and comment != ""


def test_root_endpoint_is_fingerprintable_but_blank_is_not():
    assert finding_fingerprint(_finding("D01", entry_point="/")) != ""
    assert finding_fingerprint(_finding("D01", entry_point="/?path=x")) != ""
    assert finding_fingerprint(_finding("D01", entry_point="   ")) == ""
