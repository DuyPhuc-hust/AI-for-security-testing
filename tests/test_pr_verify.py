from secai.models import PRComment, PRReview
from secai.pr_verify import refine_review
from secai.verify import VerifyVerdict

FILES = {"app.py": "import os\nname = 'x'\nos.system('ls ' + name)\nquery = 'select ' + name\n"}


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
                    return VerifyVerdict(verdict=v, reason="traced", trace=trace, severity="high")
                return VerifyVerdict(verdict=v, reason=f"because {word}", severity="low", missing_fact="x" if v == "needs_validation" else "")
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
            return VerifyVerdict(verdict="confirmed", reason="r", trace=trace, severity="high")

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
