"""Deterministic noise exclusions (secai/exclusions.py), adapted from claude-code-security-review."""

from secai import report
from secai.code_scan import ScanResult, scan_code
from secai.exclusions import apply_exclusions, exclusion_reason
from secai.models import Finding
from secai.verify import verify_findings

from pathlib import Path

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "vuln_shop"


def f(message="m", file="app.py", cwe=None, source="llm", rationale="", rule="r"):
    return Finding(id="F1", source=source, rule_id=rule, file=file, line=1, severity="high", message=message, cwe=cwe,
                   rationale=rationale, verdict="true_positive")


def test_default_drops_the_known_noise_classes():
    cases = {
        "Denial of service via a huge upload": "denial of service",
        "Missing rate limiting on the search endpoint": "rate-limiting",
        "Unclosed file handle in export": "resource-management",
        "Regular expression denial of service in slug": "denial of service",      # two rules match; the first wins
        "Regex injection in the search filter": "regex injection",
        "Log injection through the username": "log spoofing",
    }
    for message, expect in cases.items():
        assert expect in exclusion_reason(f(message)), message
    assert "denial of service" in exclusion_reason(f("x", cwe="CWE-400"))           # by CWE even when the text is bland
    assert "documentation" in exclusion_reason(f("SQLi example", file="docs/guide.md"))
    assert "test code" in exclusion_reason(f("SQLi", file="tests/test_orders.py"))
    assert "test code" in exclusion_reason(f("SQLi", file="src/orders.spec.ts"))


def test_real_vulnerabilities_are_not_touched():
    for message, cwe in (("SQL injection in /orders", "CWE-89"), ("Broken access control: IDOR", "CWE-639"),
                         ("Path traversal in invoice download", "CWE-22"), ("Hard-coded credential", "CWE-798")):
        assert exclusion_reason(f(message, cwe=cwe)) is None, message
    assert exclusion_reason(f("authentication bypass", file="app/tests_helper.py")) is None   # not a test path


def test_a_leaked_secret_in_a_test_file_is_still_reported():
    secret = f("Slack token", file="tests/test_client.py", source="gitleaks-rules", cwe="CWE-798")
    assert exclusion_reason(secret) is None


def test_a_leaked_secret_in_a_documentation_file_is_still_reported():
    """Found by review, 2026-11-17: the doc-suffix check ran before the gitleaks carve-out that test-path already
    had, so a real secret pasted into a README/CHANGELOG was silently dropped - contradicting the function's own
    docstring promise that a secret finding is never excluded for its file location."""
    secret = f("AWS access key", file="docs/README.md", source="gitleaks-rules", cwe="CWE-798")
    assert exclusion_reason(secret) is None
    assert "documentation" in exclusion_reason(f("SQLi example", file="docs/guide.md"))   # a non-secret finding is still excluded there


def test_memory_safety_only_matters_in_memory_unsafe_languages():
    assert "memory-safe" in exclusion_reason(f("Buffer overflow in parser", file="parser.py"))
    assert "memory-safe" in exclusion_reason(f("x", file="a.go", cwe="CWE-787"))
    assert exclusion_reason(f("Buffer overflow in parser", file="parser.c")) is None


def test_open_redirect_and_ssrf_need_the_strict_level():
    redirect, ssrf = f("Open redirect in /next", cwe="CWE-601"), f("SSRF in webhook fetch", cwe="CWE-918")
    for finding in (redirect, ssrf):
        assert exclusion_reason(finding, "default") is None       # CWE-601 is scored by the OWASP Benchmark
        assert "strict" in exclusion_reason(finding, "strict")
    assert exclusion_reason(f("Missing rate limiting"), "off") is None


def test_apply_marks_findings_and_they_leave_the_report_with_a_reason():
    a, b = f("Missing rate limiting on the search endpoint"), f("SQL injection", cwe="CWE-89")
    b.id = "F2"
    counts = apply_exclusions([a, b])
    assert counts == {"generic rate-limiting recommendation": 1} and a.excluded_by and not a.reported and b.reported
    md = report.code_markdown(ScanResult("t", [a, b], ["app.py"], exclusions=counts))
    assert "Dropped by deterministic noise rules: 1" in md
    assert "generic rate-limiting recommendation" in md.split("Filtered false positives")[1]


def test_excluded_findings_are_not_sent_to_the_verifier():
    noisy = f("Missing rate limiting")
    noisy.excluded_by = "generic rate-limiting recommendation"

    class Boom:
        def structured(self, *a):
            raise AssertionError("verifier must not be called")

    assert verify_findings([noisy], SAMPLE, Boom())["confirmed"] == 0


def test_sast_only_baseline_is_unchanged_unless_asked(tmp_path):
    (tmp_path / "app.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n")
    plain = scan_code(tmp_path, use_semgrep=False, use_secrets=False)            # no LLM: filter off
    strict = scan_code(tmp_path, use_semgrep=False, use_secrets=False, exclusions="strict")
    assert plain.exclusions == {} and all(x.reported for x in plain.findings)
    assert isinstance(strict.exclusions, dict)
