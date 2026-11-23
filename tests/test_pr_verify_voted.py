"""Tests for the vote-the-refutation ensemble (secai.pr_verify.refine_review_voted): a second, independent
ensemble shape from `--vote` (which votes N detection passes). Idea: arXiv:2604.19049 ("Refute-or-Promote"),
reimplemented by shape only - not independently verified here. See secai/pr_verify.py for the mechanics."""

import pytest

from secai.models import PRComment, PRReview
from secai.pr_verify import refine_review_voted
from secai.verify import FinalFilter, Refutation, VerifyVerdict

FILES = {"app.py": "import os\nname = 'x'\nos.system('ls ' + name)\nquery = 'select ' + name\n"}

ALL_YES = FinalFilter(in_executable_non_test_code=True, exact_lines=True, direct_evidence=True, fixable_here=True, plausible_impact=True)


def _c(line, text, cwe="CWE-78"):
    return PRComment(file="app.py", line=line, severity="high", cwe=cwe, policy_ids=[], comment=text,
                     suggestion="fix", evidence=FILES["app.py"].splitlines()[line - 1])


def _review(verdict="request_changes", *comments):
    return PRReview(summary="s", verdict=verdict, comments=list(comments), fixed_finding_ids=[], remaining_finding_ids=[])


class ScriptedJudge:
    """Returns a different verdict per call, in order, for every comment matching `word` (one script per keyword).
    Round r (0-indexed) uses script[r % len(script)] if the script is shorter than the number of rounds requested."""

    def __init__(self, scripts: dict[str, list[str]]):
        self.scripts = scripts
        self.calls: dict[str, int] = {w: 0 for w in scripts}

    def structured(self, system, user, schema):
        for word, script in self.scripts.items():
            if word in user:
                v = script[self.calls[word] % len(script)]
                self.calls[word] += 1
                if v == "confirmed":
                    trace = [{"file": "app.py", "line": 2, "code": "name = 'x'", "kind": "entrypoint"},
                             {"file": "app.py", "line": 3, "code": "os.system('ls ' + name)", "kind": "sink"}]
                    return VerifyVerdict(verdict=v, reason="traced", trace=trace, severity="high", final_filter=ALL_YES)
                return VerifyVerdict(verdict=v, reason=f"because {word} ({v})", severity="low",
                                     missing_fact="x" if v == "needs_validation" else "",
                                     refutation=Refutation(file="app.py", line=2, quote="name = 'x'") if v == "rejected" else None)
        raise RuntimeError("no verdict configured")


def test_rounds_must_be_at_least_one():
    r = _review("request_changes", _c(3, "command injection via name"))
    with pytest.raises(ValueError):
        refine_review_voted(r, FILES, ScriptedJudge({}), rounds=0, keep_quorum=1)


def test_quorum_must_fit_within_rounds():
    r = _review("request_changes", _c(3, "command injection via name"))
    with pytest.raises(ValueError):
        refine_review_voted(r, FILES, ScriptedJudge({}), rounds=3, keep_quorum=4)


def test_a_finding_that_survives_2_of_3_rounds_is_kept_at_quorum_2():
    # confirmed, rejected, confirmed -> survives (not refuted) in 2 of 3 rounds
    judge = ScriptedJudge({"command injection": ["confirmed", "rejected", "confirmed"]})
    r = _review("request_changes", _c(3, "command injection via name"))
    counts = refine_review_voted(r, FILES, judge, rounds=3, keep_quorum=2)
    assert [c.line for c in r.comments] == [3]
    assert r.comments[0].verification == "confirmed" and counts["confirmed"] == 1
    assert judge.calls["command injection"] == 3


def test_a_finding_that_survives_only_1_of_3_rounds_is_dropped_at_quorum_2():
    # confirmed, rejected, rejected -> survives only 1 of 3: below quorum 2, dropped
    judge = ScriptedJudge({"command injection": ["confirmed", "rejected", "rejected"]})
    r = _review("request_changes", _c(3, "command injection via name"))
    counts = refine_review_voted(r, FILES, judge, rounds=3, keep_quorum=2)
    assert r.comments == []
    assert [c.line for c in r.dropped_comments] == [3]
    assert counts["rejected"] == 1
    assert r.verdict == "approve"  # nothing survived and nothing was already open


def test_needs_validation_can_still_meet_quorum_without_a_full_confirm_majority():
    # needs_validation, needs_validation, rejected -> survives 2 of 3 (quorum 2), but fewer than quorum are
    # "confirmed" specifically, so the aggregate verdict is needs_validation, not confirmed
    judge = ScriptedJudge({"command injection": ["needs_validation", "needs_validation", "rejected"]})
    r = _review("request_changes", _c(3, "command injection via name"))
    refine_review_voted(r, FILES, judge, rounds=3, keep_quorum=2)
    assert r.comments[0].verification == "needs_validation"
    assert r.verdict == "comment"  # not blocked on a comment that is only plausible


def test_exclusions_still_run_once_with_no_llm_call():
    judge = ScriptedJudge({})
    r = _review("comment", _c(3, "denial of service: no rate limit on this endpoint", "CWE-770"))
    counts = refine_review_voted(r, FILES, judge, rounds=3, keep_quorum=2)
    assert counts["excluded"] == 1 and not r.comments
    assert judge.calls == {}


def test_a_verifier_that_always_refuses_is_fail_closed_unverified():
    class Broken:
        def structured(self, *a, **k):
            from secai.llm import LLMRefusal
            raise LLMRefusal("declined")

    r = _review("request_changes", _c(3, "command injection via name"))
    counts = refine_review_voted(r, FILES, Broken(), rounds=2, keep_quorum=1)
    assert counts["unverified"] == 1 and r.comments[0].verification is None
    assert r.verdict == "comment"  # kept for a human, but cannot block the PR on its own


def test_single_round_single_quorum_keeps_what_a_single_pass_would_keep():
    judge = ScriptedJudge({"command injection": ["confirmed"], "sql built": ["rejected"]})
    r = _review("request_changes", _c(3, "command injection via name"), _c(4, "sql built with concatenation", "CWE-89"))
    counts = refine_review_voted(r, FILES, judge, rounds=1, keep_quorum=1)
    assert [c.line for c in r.comments] == [3] and r.comments[0].verification == "confirmed"
    assert [c.line for c in r.dropped_comments] == [4] and counts["rejected"] == 1
