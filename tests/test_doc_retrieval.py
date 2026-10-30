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
