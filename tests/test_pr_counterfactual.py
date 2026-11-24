from secai.models import PRComment, PRReview
from secai.pr_counterfactual import (MARKER, CounterfactualAnswer, counterfactual_check, decide, drop_unattributed, neutralise,
                                      pick_control)

TEXT = "\n".join(["import os", "", "def a(x):"] + [f"    v{i} = {i}" for i in range(4, 21)] + ["    os.system(x)", "    return 1"])
SINK = len(TEXT.splitlines()) - 1


def _c(line, text="command injection in a()"):
    return PRComment(file="a.py", line=line, severity="high", cwe="CWE-78", policy_ids=[], comment=text, suggestion="s", evidence="e")


def _review(*comments):
    return PRReview(summary="s", verdict="request_changes", comments=list(comments), fixed_finding_ids=[], remaining_finding_ids=[])


class Judge:
    """still_present decided by whether the vulnerable statement survives in the edited file."""
    def __init__(self):
        self.calls = []

    def structured(self, system, user, schema):
        self.calls.append(user)
        return CounterfactualAnswer(still_present="os.system(x)" in user, reason="r")


def test_neutralise_replaces_only_the_named_lines_and_keeps_indentation_and_line_numbers():
    assert neutralise("a\n    b\nc\n", {2}).splitlines() == ["a", f"    {MARKER}", "c"]


def test_pick_control_is_far_from_cited_lines_and_never_structural():
    n = pick_control(TEXT, {SINK})
    assert n is not None and abs(n - SINK) >= 6 and TEXT.splitlines()[n - 1].strip().startswith("v")
    assert pick_control("def f():\n    return 1\n", {2}) is None


def test_decide_table():
    assert decide(True, True) == "not_attributed" and decide(True, None) == "not_attributed"
    assert decide(False, True) == "attributed" and decide(False, None) == "attributed"
    assert decide(False, False) == "unstable"


def test_a_real_line_is_attributed_and_a_wrong_line_is_not():
    files = {"a.py": TEXT}
    real = _review(_c(SINK))
    assert counterfactual_check(real, files, Judge())["attributed"] == 1 and real.comments[0].counterfactual == "attributed"
    wrong = _review(_c(5))                 # os.system survives the removal of line 5
    assert counterfactual_check(wrong, files, Judge())["not_attributed"] == 1


def test_two_calls_per_comment_and_the_model_is_not_told_which_edit_it_got():
    judge = Judge()
    counterfactual_check(_review(_c(SINK)), {"a.py": TEXT}, judge)
    assert len(judge.calls) == 2 and all("control" not in u.lower() and "targeted" not in u.lower() for u in judge.calls)


def test_unchecked_for_a_missing_file_or_a_line_outside_it_and_for_a_refusal():
    from secai.llm import LLMRefusal

    class Refuses:
        def structured(self, *a):
            raise LLMRefusal("no")
    r = _review(_c(1000), PRComment(file="gone.py", line=1, severity="high", policy_ids=[], comment="c", suggestion="s", evidence="e"))
    assert counterfactual_check(r, {"a.py": TEXT}, Judge())["unchecked"] == 2
    assert counterfactual_check(_review(_c(5)), {"a.py": TEXT}, Refuses())["unchecked"] == 1


def test_drop_unattributed_lists_the_comment_and_keeps_unstable_ones():
    a, b, c = _c(1), _c(2), _c(3)
    a.counterfactual, b.counterfactual, c.counterfactual = "not_attributed", "unstable", "attributed"
    r = _review(a, b, c)
    assert drop_unattributed(r) == 1
    assert [x.line for x in r.comments] == [2, 3] and [x.line for x in r.dropped_comments] == [1]
    assert r.dropped_comments[0].verification == "rejected"
