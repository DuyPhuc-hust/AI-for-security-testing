from secai.models import PRComment, PRReview
from secai.pr_verify import refine_review
from secai.verify import FinalFilter, Refutation, VerifyVerdict

FILES = {"app.py": "import os\nname = 'x'\nos.system('ls ' + name)\nquery = 'select ' + name\n"}


ALL_YES = FinalFilter(in_executable_non_test_code=True, exact_lines=True, direct_evidence=True, fixable_here=True, plausible_impact=True)


def _c(line, text, cwe="CWE-78"):
    return PRComment(file="app.py", line=line, severity="high", cwe=cwe, policy_ids=[], comment=text,
                     suggestion="fix", evidence=FILES["app.py"].splitlines()[line - 1])


def _review(verdict="request_changes", *comments):
    return PRReview(summary="s", verdict=verdict, comments=list(comments), fixed_finding_ids=[], remaining_finding_ids=[])


class Judge:
    """Stands in for the verifier: a verdict per comment text keyword."""
    def __init__(self, verdicts):
        self.verdicts, self.calls = verdicts, 0

    def structured(self, system, user, schema):
        self.calls += 1
        for word, v in self.verdicts.items():
            if word in user:
                if v == "confirmed":
                    trace = [{"file": "app.py", "line": 2, "code": "name = 'x'", "kind": "entrypoint"},
                             {"file": "app.py", "line": 3, "code": "os.system('ls ' + name)", "kind": "sink"}]
                    return VerifyVerdict(verdict=v, reason="traced", trace=trace, severity="high", final_filter=ALL_YES)
                return VerifyVerdict(verdict=v, reason=f"because {word}", severity="low", missing_fact="x" if v == "needs_validation" else "",
                                     refutation=Refutation(file="app.py", line=2, quote="name = 'x'") if v == "rejected" else None)
        raise RuntimeError("no verdict configured")


def test_disproved_comments_are_dropped_and_listed():
    r = _review("request_changes", _c(3, "command injection via name"), _c(4, "sql built with concatenation", "CWE-89"))
    counts = refine_review(r, FILES, Judge({"command injection": "confirmed", "sql built": "rejected"}))
    assert [c.line for c in r.comments] == [3] and r.comments[0].verification == "confirmed"
    assert [c.line for c in r.dropped_comments] == [4] and counts["rejected"] == 1 and r.verdict == "request_changes"


def test_a_pr_is_not_blocked_on_comments_that_are_only_plausible():
    r = _review("request_changes", _c(3, "command injection via name"))
    refine_review(r, FILES, Judge({"command injection": "needs_validation"}))
    assert r.verdict == "comment" and r.comments[0].verification == "needs_validation"


def test_everything_disproved_approves():
    r = _review("request_changes", _c(3, "command injection via name"))
    refine_review(r, FILES, Judge({"command injection": "rejected"}))
    assert r.verdict == "approve" and not r.comments and len(r.dropped_comments) == 1


def test_a_confirmation_without_a_real_trace_is_downgraded():
    class Liar(Judge):
        def structured(self, system, user, schema):
            trace = [{"file": "app.py", "line": 2, "code": "not the real line", "kind": "entrypoint"},
                     {"file": "app.py", "line": 3, "code": "os.system('ls ' + name)", "kind": "sink"}]
            return VerifyVerdict(verdict="confirmed", reason="r", trace=trace, severity="high", final_filter=ALL_YES)

    r = _review("request_changes", _c(3, "command injection via name"))
    refine_review(r, FILES, Liar({}))
    assert r.comments[0].verification == "needs_validation" and r.verdict == "comment"


def test_a_verifier_that_cannot_judge_fails_closed():
    class Broken:
        def structured(self, *a, **k):
            from secai.llm import LLMRefusal
            raise LLMRefusal("declined")

    r = _review("request_changes", _c(3, "command injection via name"))
    counts = refine_review(r, FILES, Broken())
    assert counts["unverified"] == 1 and r.comments[0].verification is None
    assert r.verdict == "comment"          # kept for a human, but it cannot block the PR on its own


def test_known_noise_is_dropped_without_a_call():
    judge = Judge({})
    r = _review("comment", _c(3, "denial of service: no rate limit on this endpoint", "CWE-770"))
    counts = refine_review(r, FILES, judge, verify=True)
    assert counts["excluded"] == 1 and judge.calls == 0 and not r.comments


def test_a_serious_finding_is_not_dropped_for_an_unrelated_word_in_its_suggestion():
    c = PRComment(file="app.py", line=4, severity="critical", cwe="CWE-89", policy_ids=[],
                  comment="SQL injection: the query is built by concatenation",
                  suggestion="Use parameters; also see the denial of service notes and the out of bounds checks",
                  evidence="query = 'select ' + name")
    r = _review("request_changes", c)
    refine_review(r, FILES, Judge({"SQL injection": "confirmed"}))
    assert [x.line for x in r.comments] == [4] and r.dropped_comments == [] and r.verdict == "request_changes"


def test_a_finding_of_another_class_is_not_dropped_by_a_keyword_of_the_noise_rules():
    c = PRComment(file="app.py", line=4, severity="critical", cwe="CWE-89", policy_ids=[],
                  comment="SQL injection, and a buffer overflow style out of bounds read is also possible",
                  suggestion="Use parameters", evidence="query = 'select ' + name")
    r = _review("request_changes", c)
    refine_review(r, FILES, Judge({"SQL injection": "confirmed"}))
    assert [x.line for x in r.comments] == [4]


def test_the_verdict_is_not_turned_into_approve_while_a_known_finding_is_still_open():
    c = PRComment(file="app.py", line=3, severity="medium", cwe="CWE-307", policy_ids=[],
                  comment="Login has no brute-force protection", suggestion="Add rate limiting to the login",
                  evidence="os.system('ls ' + name)")
    r = _review("request_changes", c)
    r.remaining_finding_ids = ["F001"]
    refine_review(r, FILES, Judge({"Login has": "rejected"}))                              # the only new comment is disproved
    assert r.comments == [] and r.verdict == "request_changes"                           # F001 is still open
    r2 = _review("request_changes", c.model_copy())
    refine_review(r2, FILES, Judge({"Login has": "rejected"}))
    assert r2.verdict == "approve"                                                       # nothing open: approve as before


def test_a_trace_must_be_where_it_says_and_must_reach_the_reported_line(tmp_path):
    from secai.trace_check import TraceStep, check_trace
    src = "\n".join(["pad = 0"] * 49 + ["name = request.args['n']", "os.system('ls ' + name)"]) + "\n"      # lines 50 and 51
    (tmp_path / "app.py").write_text(src)
    step = lambda kind, line, code: TraceStep(kind=kind, file="app.py", line=line, code=code)       # noqa: E731
    good = [step("entrypoint", 50, "name = request.args['n']"), step("sink", 51, "os.system('ls ' + name)")]
    assert check_trace(good, tmp_path, ("app.py", 51)) == []
    far = [step("entrypoint", 2, "name = request.args['n']"), step("sink", 3, "os.system('ls ' + name)")]
    assert any("is at line" in p for p in check_trace(far, tmp_path))                              # real code, wrong place
    assert any("no step of the trace is at the reported finding" in p for p in check_trace(good, tmp_path, ("app.py", 5)))
    assert any("no step of the trace is at the reported finding" in p for p in check_trace(good, tmp_path, ("other.py", 51)))


def test_a_missing_attempt_limit_on_login_is_not_dropped_as_a_generic_rate_limit_note():
    from secai.exclusions import exclusion_reason
    from secai.models import Finding
    f = lambda msg, cwe=None: Finding(id="X", source="pr-review", rule_id="pr-comment", file="app.py", line=3, severity="medium",  # noqa: E731
                                      message=msg, cwe=cwe, snippet="x", verdict="uncertain")
    assert exclusion_reason(f("The login endpoint has no rate limiting, so passwords can be guessed")) is None
    assert exclusion_reason(f("Missing rate limiting", "CWE-307")) is None
    assert exclusion_reason(f("Add rate limiting to the public search endpoint")) is not None      # the generic note is still dropped


def test_the_verifier_carries_the_precedents_and_the_finder_carries_the_authorisation_checklist():
    from secai.llm import AUTHZ_CHECK, PRECEDENTS
    from secai.pr_review import SYSTEM
    from secai.verify import VERIFY_SYSTEM
    assert PRECEDENTS in VERIFY_SYSTEM and "UUIDs can be assumed" in VERIFY_SYSTEM
    assert AUTHZ_CHECK in SYSTEM and "CWE-639" in SYSTEM and "attempt limit" in SYSTEM
    assert "rate limiting" not in PRECEDENTS.lower() or "need rate limiting" not in PRECEDENTS.lower()     # not the rule that clashes with POL-12
