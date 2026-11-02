"""Showing the judge the relevant sections of a long design, while the quote check keeps the whole document."""

from secai import doc_retrieval as dr
from secai.criteria_judge import CriteriaJudgement, CriterionAnswer, judge_policy
from secai.models import DesignReview, Policy

FILLER = "\n\n".join(f"## Component {i}\nComponent {i} renders reports for the finance team and stores them in a shared folder. "
                     "It exports a weekly summary and keeps a colour palette per department." for i in range(700))
KEY = "Passwords are hashed with bcrypt before they are stored in the accounts table."
LONG = FILLER[:60000] + f"\n\n## Authentication\n{KEY}\n\n" + FILLER[60000:]


def test_short_documents_are_sent_whole():
    view, shortened = dr.select_excerpts("small design", "anything", budget=1000)
    assert view == "small design" and not shortened


def test_the_relevant_section_survives_a_tight_budget_and_order_is_kept():
    assert len(LONG) > 100_000
    view, shortened = dr.select_excerpts(LONG, "passwords hashed bcrypt stored accounts", budget=6000)
    assert shortened and len(view) <= 6000 and KEY in view
    first, second = view.index("## Authentication"), view.rfind("## Component")
    assert first >= 0 and second >= 0                       # context sections come along, in document order


def test_sections_are_split_at_headings_and_long_paragraphs():
    parts = dr.split_sections("# A\nfirst\n\n## B\n" + "word. " * 1000 + "\n\ntail")
    assert parts[0].startswith("# A") and all(len(p) <= dr.CHUNK_CHARS + 50 for p in parts) and parts[-1] == "tail"


def test_judge_sees_excerpts_but_quotes_are_checked_on_the_full_document(tmp_path):
    pol = Policy(id="P1", title="Password hashing", requirement="Passwords must be hashed.", applies_to=["design"], severity="high",
                 category="authentication", tags=[], references=[], cwe=[],
                 compliance_criteria="Compliant if hashed.\nNon-compliant if plain text.\nInsufficient evidence if silent.",
                 not_applicable_when="No passwords. If the design does not say, do NOT mark this not applicable; use needs_review.")
    seen = {}

    class Judge:
        def structured(self, system, user, schema):
            seen["user"] = user
            return CriteriaJudgement(answers=[CriterionAnswer(kind="compliant", condition="hashed", answer="yes",
                                                              quote=KEY if KEY in user else "")])
    res = judge_policy(pol, LONG, "d.md", Judge(), budget=6000)
    assert res.status == "pass" and "longer than shown" in seen["user"] and len(seen["user"]) < 12_000

    class Invents:
        def structured(self, system, user, schema):
            return CriteriaJudgement(answers=[CriterionAnswer(kind="compliant", condition="hashed", answer="yes",
                                                              quote="All passwords are hashed with argon2id and a pepper.")])
    assert judge_policy(pol, LONG, "d.md", Invents(), budget=6000).status == "needs_review"   # not in the document at all


# ---- the flaw pass on a design longer than one call can hold ------------------------------------------------------

def _flaw(id, title, severity="high"):
    from secai.models import DesignFlaw
    return DesignFlaw(id=id, title=title, severity=severity, description="d", design_evidence="e", recommendation="r", policy_ids=[])


def test_a_long_design_is_read_in_parts_that_each_fit_and_cover_the_whole_text():
    from secai.design_review import design_windows
    text = "\n\n".join(f"## Part {i}\n" + ("word " * 300) for i in range(40))      # about 60k characters
    parts = design_windows(text, limit=20_000)
    assert len(parts) >= 3 and all(len(p) <= 20_000 + 2 for p in parts)
    assert all(f"## Part {i}" in "\n".join(parts) for i in range(40))
    assert design_windows("short", limit=20_000) == ["short"]


def test_flaws_from_every_part_are_merged_with_unique_ids_and_the_strongest_answer_per_requirement_wins(tmp_path, monkeypatch):
    import secai.design_review as dr
    from secai.models import DesignReview, Policy, PolicyResult
    monkeypatch.setattr(dr, "FLAW_WINDOW_CHARS", 3_000)
    doc = tmp_path / "big.md"
    doc.write_text("\n\n".join(f"## Section {i}\n" + ("text " * 150) for i in range(12)))
    pol = Policy(id="P1", title="t", requirement="r", applies_to=["design"], severity="high", category="c", tags=[],
                 references=[], cwe=[])
    answers = iter([
        DesignReview(summary="one", flaws=[_flaw("D01", "No rate limit", "medium")],
                     checklist=[PolicyResult(policy_id="P1", status="needs_review", evidence=[], remediation="", rationale="")]),
        DesignReview(summary="two", flaws=[_flaw("D01", "no  rate limit", "medium"), _flaw("D02", "Plaintext secrets", "critical")],
                     checklist=[PolicyResult(policy_id="P1", status="fail", evidence=[], remediation="", rationale="x")]),
    ] + [DesignReview(summary="more", flaws=[], checklist=[])] * 20)
    calls = []

    class LLM:
        def structured(self, system, user, schema):
            calls.append(user)
            return next(answers)
    review = dr.review_design(doc, LLM(), [pol])
    assert len(calls) >= 2 and "part 1 of" in calls[0] and "part 2 of" in calls[1]
    assert [f.title for f in review.flaws] == ["Plaintext secrets", "No rate limit"]      # same title, other spacing: once
    assert [f.id for f in review.flaws] == ["D01", "D02"]
    assert review.summary.startswith("[reviewed in")
    # the strongest answer wins when the parts are merged ...
    merged = dr._merge_windows([
        DesignReview(summary="a", flaws=[], checklist=[PolicyResult(policy_id="P1", status="needs_review", evidence=[], remediation="", rationale="")]),
        DesignReview(summary="b", flaws=[], checklist=[PolicyResult(policy_id="P1", status="fail", evidence=[], remediation="", rationale="x")])])
    assert merged.checklist[0].status == "fail"
    # ... but a policy without reviewed criteria never keeps an unchecked verdict: the model's "fail" becomes needs_review
    assert review.checklist[0].status == "needs_review" and "without being checked" in review.checklist[0].rationale


def test_a_short_design_still_costs_one_flaw_call(tmp_path):
    from secai.models import DesignReview
    import secai.design_review as dr
    doc = tmp_path / "small.md"
    doc.write_text("# Shop\nA shop.\n")
    seen = []

    class LLM:
        def structured(self, system, user, schema):
            seen.append(user)
            return DesignReview(summary="s", flaws=[], checklist=[])
    dr.review_design(doc, LLM(), [])
    assert len(seen) == 1 and "part 1 of" not in seen[0]
