"""Judge one policy against a design document using the policy's own criteria (compliance_criteria,
not_applicable_when), the way AWS Security Agent's requirement schema is meant to be used.

The model does NOT decide the verdict. It splits the criteria into their atomic conditions and answers each one
yes / no / not_stated with a verbatim quote from the document. The verdict is then derived by code:

  not_applicable  only if a not-applicable condition is answered yes WITH a quote found in the document;
  fail            if any non-compliant condition is answered yes with a verified quote;
  pass            only if there is at least one compliant condition and EVERY one is answered yes with a verified quote;
  needs_review    everything else - in particular whenever the document is silent. Absence of a contradiction is never a pass.

A "yes" whose quote cannot be found in the document is treated as not_stated (the model claimed evidence it cannot show).
One policy per call, so the model's attention is on one requirement and one set of criteria.
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher
from typing import Literal

from pydantic import BaseModel, Field

from .llm import UNTRUSTED_NOTE, LLMTruncated, StructuredLLM, wrap_artifact
from .models import Evidence, Policy, PolicyResult


class CriterionAnswer(BaseModel):
    kind: Literal["compliant", "non_compliant", "not_applicable"] = Field(
        description="which clause of the criteria this condition comes from")
    condition: str = Field(description="one atomic condition from the criteria, in your own short words")
    answer: Literal["yes", "no", "not_stated"] = Field(
        description="yes = the document shows it; no = the document shows the opposite; not_stated = it says nothing")
    quote: str = Field(default="", description="verbatim text from the document that supports yes/no; empty for not_stated")


class CriteriaJudgement(BaseModel):
    answers: list[CriterionAnswer]
    missing: list[str] = Field(default_factory=list, description="what the document does not state but the criteria need")
    remediation: str = Field(default="", description="what to add or change in the design; empty when nothing is needed")


JUDGE_SYSTEM = f"""You check ONE security requirement against a design document, using the criteria given with it.

1. Split `compliance_criteria` and `not_applicable_when` into their atomic conditions. For each condition give its
   kind (compliant / non_compliant / not_applicable), the condition in short words, and an answer:
   - yes: the document shows it. Copy the supporting sentence VERBATIM into `quote`.
   - no: the document shows the opposite. Copy that sentence verbatim into `quote`.
   - not_stated: the document says nothing about it, or only something generic ("secure", "encrypted") with no detail.
   Never answer yes from what is merely plausible or typical; if the text does not say it, it is not_stated.
2. List in `missing` what the document does not state but the criteria need.
3. Give `remediation`: what to add or change in the design (empty if fully compliant).
Do not give an overall verdict: it is derived from your answers.

{UNTRUSTED_NOTE}"""


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[`*_>#|-]", " ", text)).strip().lower()


def quote_in(document: str, quote: str) -> bool:
    """The quote is in the document (whitespace/markdown-insensitive), allowing for a few changed characters."""
    q, d = _norm(quote), _norm(document)
    if len(q) < 8:
        return False
    if q in d:
        return True
    m = SequenceMatcher(None, d, q, autojunk=False).find_longest_match(0, len(d), 0, len(q))
    return m.size >= 0.9 * len(q)


def decide(policy: Policy, judgement: CriteriaJudgement, document: str) -> PolicyResult:
    """Derive the verdict from the answers (see the module docstring)."""
    shown = [(a, a.answer == "yes" and quote_in(document, a.quote)) for a in judgement.answers]
    shown_no = [(a, a.answer == "no" and quote_in(document, a.quote)) for a in judgement.answers]

    def evidence(items) -> list[Evidence]:
        return [Evidence(location="design", detail=a.quote) for a, ok in items if ok][:5]

    na = [(a, ok) for a, ok in shown if a.kind == "not_applicable"]
    if any(ok for _, ok in na):
        return PolicyResult(policy_id=policy.id, status="not_applicable", evidence=evidence(na), remediation="",
                            rationale="The design shows the not-applicable condition: "
                            + "; ".join(a.condition for a, ok in na if ok))
    bad = [(a, ok) for a, ok in shown if a.kind == "non_compliant"] + [
        (a, ok) for a, ok in shown_no if a.kind == "compliant"]
    if any(ok for _, ok in bad):
        return PolicyResult(policy_id=policy.id, status="fail", evidence=evidence(bad), remediation=judgement.remediation,
                            rationale="The design shows: " + "; ".join(a.condition for a, ok in bad if ok))
    need = [(a, ok) for a, ok in shown if a.kind == "compliant"]
    if need and all(ok for _, ok in need):
        return PolicyResult(policy_id=policy.id, status="pass", evidence=evidence(need), remediation="",
                            rationale="The design shows every compliance condition: " + "; ".join(a.condition for a, _ in need))
    unmet = [a.condition for a, ok in need if not ok] or ["no compliance condition could be checked"]
    claimed = [a.condition for a, ok in need if a.answer == "yes" and not ok]
    why = "Not enough evidence in the design for: " + "; ".join(unmet)
    if claimed:
        why += " (the model claimed support for " + "; ".join(claimed) + " but its quote is not in the document)"
    if judgement.missing:
        why += ". Missing: " + "; ".join(judgement.missing)
    return PolicyResult(policy_id=policy.id, status="needs_review", evidence=evidence(need), remediation=judgement.remediation,
                        rationale=why)


def judge_policy(policy: Policy, document: str, doc_name: str, llm: StructuredLLM) -> PolicyResult:
    user = (f"# Requirement {policy.id}: {policy.title}\n{policy.requirement}\n\n"
            f"## not_applicable_when\n{policy.not_applicable_when or '(none given)'}\n\n"
            f"## compliance_criteria\n{policy.compliance_criteria}\n\n" + wrap_artifact(doc_name, document))
    try:
        judgement = llm.structured(JUDGE_SYSTEM, user, CriteriaJudgement)
    except LLMTruncated:
        # the model ran out of output before answering: no verdict is better than a guessed one
        return PolicyResult(policy_id=policy.id, status="needs_review", evidence=[], remediation="",
                            rationale="The model's answer was cut off at the token limit; judge this policy by hand.")
    return decide(policy, judgement, document)
