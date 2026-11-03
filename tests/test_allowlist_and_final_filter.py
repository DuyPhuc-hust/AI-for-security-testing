"""Adopted from gemini-cli-extensions/security (final filter, allowlist) and seclab-taskflows (intended use); see THIRD_PARTY_NOTICES.md."""

from __future__ import annotations

import pytest

from secai.allowlist import AllowlistError, Allowed, apply_allowlist, load_allowlist, settle_verdict
from secai.models import PRComment, PRReview
from secai.verify import FinalFilter, VERIFY_SYSTEM, VerifyVerdict, failed_questions


def _comment(file="app/admin.py", cwe="CWE-306", severity="high", evidence="def purge(): pass"):
    return PRComment(file=file, line=3, severity=severity, cwe=cwe, policy_ids=[], comment="c", suggestion="s", evidence=evidence)


def _review(verdict, *comments):
    return PRReview(summary="s", verdict=verdict, comments=list(comments), fixed_finding_ids=[], remaining_finding_ids=[])


def test_allowlist_entry_needs_a_justification(tmp_path):
    p = tmp_path / "a.yaml"
    p.write_text("- file: app/admin.py\n")
    with pytest.raises(AllowlistError, match="justification"):
        load_allowlist(p)
    p.write_text("- justification: x\n")
    with pytest.raises(AllowlistError, match="file"):
        load_allowlist(p)


def test_accepted_comment_is_listed_with_its_reason_and_the_verdict_follows(tmp_path):
    p = tmp_path / "a.yaml"
    p.write_text("- file: app/*.py\n  cwe: cwe-306\n  evidence_contains: purge\n  justification: internal tool behind the VPN\n")
    r = _review("request_changes", _comment(), _comment(file="app/pay.py", cwe="CWE-89", evidence="cur.execute(q)"))
    assert apply_allowlist(r, load_allowlist(p)) == 1
    assert [c.file for c in r.comments] == ["app/pay.py"]
    assert r.dropped_comments[0].verification_reason == "allowlisted: internal tool behind the VPN"
    settle_verdict(r)
    assert r.verdict == "request_changes"            # the high-severity SQL comment is still open
    only = _review("request_changes", _comment())
    apply_allowlist(only, load_allowlist(p))
    settle_verdict(only)
    assert only.verdict == "approve" and not only.comments


def test_allowlist_does_not_match_another_cwe_or_file():
    e = [Allowed(file="app/admin.py", justification="j", cwe="CWE-306")]
    r = _review("comment", _comment(cwe="CWE-89"), _comment(file="app/other.py"))
    assert apply_allowlist(r, e) == 0 and len(r.comments) == 2


def _verdict(trace=None, **no):
    answers = dict(in_executable_non_test_code=True, exact_lines=True, direct_evidence=True, fixable_here=True, plausible_impact=True) | no
    return VerifyVerdict(verdict="confirmed", reason="r", severity="high", trace=trace or [], final_filter=FinalFilter(**answers))


def test_one_no_in_the_final_filter_names_the_failed_question_and_a_missing_filter_fails():
    assert failed_questions(_verdict()) == []
    assert failed_questions(_verdict(direct_evidence=False, plausible_impact=False)) == ["direct_evidence", "plausible_impact"]
    assert failed_questions(VerifyVerdict(verdict="confirmed", reason="r", severity="high")) == ["the five-question final filter was not answered"]


def test_verifier_downgrades_a_confirm_that_fails_the_filter(tmp_path):
    from secai.models import Finding
    from secai.verify import verify_findings
    (tmp_path / "a.py").write_text("import os\nos.system(x)\n")
    from secai.trace_check import TraceStep
    trace = [TraceStep(kind="entrypoint", file="a.py", line=1, code="import os"), TraceStep(kind="sink", file="a.py", line=2, code="os.system(x)")]

    class LLM:
        def structured(self, system, user, schema):
            return _verdict(trace, direct_evidence=False)

    f = Finding(id="F1", source="s", rule_id="r", file="a.py", line=2, severity="high", message="m", cwe="CWE-78", snippet="os.system(x)",
                verdict="true_positive", rationale="")
    verify_findings([f], tmp_path, LLM())
    assert f.verification == "needs_validation" and "direct_evidence" in f.missing_fact


def test_the_verifier_prompt_carries_the_intended_use_rules():
    assert "admin console" in VERIFY_SYSTEM and "stolen credential" in VERIFY_SYSTEM and "attack scenario" in VERIFY_SYSTEM
