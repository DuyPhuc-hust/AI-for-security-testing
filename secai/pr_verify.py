"""Second look at a PR review's comments before they are published: drop known noise, then try to disprove each one.

Both reviewers (the single-call one and the agent loop) produce comments that were never challenged; on clean code
that is where the false alarms came from. Two techniques, both seen in widely used open-source reviewers, are reused
here from module 4 rather than rewritten:

- the exclusion rules (`secai/exclusions.py`, after anthropics/claude-code-security-review's hard exclusions);
- a separate verifier call per comment that tries to DISPROVE it and must back a "confirmed" with a source-to-sink
  trace that holds up against the real file (`secai/verify.py`, `secai/trace_check.py`). qodo-ai/pr-agent's reflection
  pass has the same shape (a second call scores each suggestion and drops the weak ones); here the score is the
  verifier's three-way verdict.

Fail-closed, unlike claude-code-security-review (which keeps a finding when its filter call errors): a comment the
verifier could not judge (refusal, unreadable file) stays in the report but marked unverified, and it cannot on its
own keep the verdict at "request changes".
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from .exclusions import apply_exclusions
from .llm import StructuredLLM
from .models import Finding, PRReview
from .verify import verify_findings


def _as_findings(review: PRReview) -> list[Finding]:
    return [Finding(id=f"C{i}", source="pr-review", rule_id="pr-comment", file=c.file, line=c.line, severity=c.severity,
                    message=c.comment, cwe=c.cwe, snippet=c.evidence, verdict="uncertain", rationale=c.suggestion)
            for i, c in enumerate(review.comments)]


def refine_review(review: PRReview, files: dict[str, str], llm: StructuredLLM, verify: bool = True,
                  exclusions: str | None = "default") -> dict[str, int]:
    """Filter `review` in place. `files` is the new version of each changed file (the text the verifier reads).
    Returns counts: excluded, confirmed, needs_validation, rejected, unverified."""
    findings = _as_findings(review)
    counts = {"excluded": 0, "confirmed": 0, "needs_validation": 0, "rejected": 0, "unverified": 0}
    if exclusions and exclusions != "off":
        apply_exclusions(findings, exclusions)
    if verify:
        with tempfile.TemporaryDirectory(prefix="secai_pr_verify_") as tmp:
            root = Path(tmp)
            for f in findings:
                text = files.get(f.file)
                if text is not None and not f.excluded_by and not (root / f.file).exists():
                    target = (root / f.file).resolve()
                    if target.is_relative_to(root.resolve()):
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_text(text, encoding="utf-8")
            verify_findings(findings, root, llm)

    kept = []
    for c, f in zip(review.comments, findings):
        if f.excluded_by:
            c.verification, c.verification_reason = "rejected", f"excluded: {f.excluded_by}"
            counts["excluded"] += 1
            review.dropped_comments.append(c)
        elif f.verification == "rejected":
            c.verification, c.verification_reason = "rejected", f.verification_reason
            counts["rejected"] += 1
            review.dropped_comments.append(c)
        else:
            c.verification, c.verification_reason = f.verification, f.verification_reason
            if f.verification == "confirmed":
                c.severity = f.severity
                counts["confirmed"] += 1
            elif f.verification == "needs_validation":
                counts["needs_validation"] += 1
            elif verify:
                counts["unverified"] += 1
            kept.append(c)
    review.comments = kept
    review.refinement = counts

    if verify and review.verdict == "request_changes" and not any(c.verification == "confirmed" for c in kept):
        # nothing survived the attempt to disprove it: do not block the PR on comments that are only plausible
        if kept:
            review.verdict = "comment"
        elif not review.remaining_finding_ids:       # not while a known finding is still open in a touched file
            review.verdict = "approve"
    elif not kept and review.verdict != "approve" and not review.remaining_finding_ids:
        review.verdict = "approve"                   # not while a known finding is still open in a touched file
    return counts


def refine_review_voted(review: PRReview, files: dict[str, str], llm: StructuredLLM, rounds: int = 1,
                        keep_quorum: int = 1, exclusions: str | None = "default") -> dict[str, int]:
    """Vote-the-refutation variant of `refine_review` above: idea only, see arXiv:2604.19049 ("Refute-or-Promote") -
    this reimplements the shape of that design, not its text or code, and the citation is not independently
    verified here.

    `refine_review` (like `secai.pr_review.vote_merge`'s `--vote` flag) runs a single refutation pass. This
    function instead keeps DETECTION single-pass (the `review` argument already is one) and votes the
    REFUTATION step: `rounds` independent adversarial verifier calls per finding (the same verifier
    `verify_findings` uses, each call fresh and blind to the others), and a finding is kept only if it is NOT
    refuted (rejected) in at least `keep_quorum` of those `rounds`. This is a different ensemble shape from
    `--vote` (which votes N independent DETECTION passes together) - the two are meant to be compared, not
    merged.

    Additive only: `refine_review` above is completely untouched. `rounds=1, keep_quorum=1` is the same decision
    procedure as `refine_review(verify=True)` (keep unless rejected), but is NOT claimed byte-identical - round 1
    here is still its own independent LLM call, not a cached replay of the original. Call `refine_review`
    directly when the original single-pass behavior is wanted.
    """
    if rounds < 1:
        raise ValueError("rounds must be >= 1")
    if not (1 <= keep_quorum <= rounds):
        raise ValueError("keep_quorum must be between 1 and rounds")

    findings = _as_findings(review)
    counts = {"excluded": 0, "confirmed": 0, "needs_validation": 0, "rejected": 0, "unverified": 0}
    if exclusions and exclusions != "off":
        apply_exclusions(findings, exclusions)

    with tempfile.TemporaryDirectory(prefix="secai_pr_verify_voted_") as tmp:
        root = Path(tmp)
        for f in findings:
            text = files.get(f.file)
            if text is not None and not f.excluded_by and not (root / f.file).exists():
                target = (root / f.file).resolve()
                if target.is_relative_to(root.resolve()):
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(text, encoding="utf-8")

        round_results: list[list[Finding]] = []
        for _ in range(rounds):
            round_findings = [f.model_copy(deep=True) for f in findings]
            for rf in round_findings:
                rf.verification, rf.verification_reason = None, ""
                rf.missing_fact, rf.exploit_path = "", ""
            verify_findings(round_findings, root, llm)
            round_results.append(round_findings)

        for i, f in enumerate(findings):
            if f.excluded_by:
                continue
            verdicts = [r[i].verification for r in round_results]
            survived = sum(1 for v in verdicts if v is not None and v != "rejected")
            confirmed_n = sum(1 for v in verdicts if v == "confirmed")
            if survived >= keep_quorum:
                rep_idx = next((j for j, v in enumerate(verdicts) if v == "confirmed"),
                               next((j for j, v in enumerate(verdicts) if v == "needs_validation"), None))
                rep = round_results[rep_idx][i]
                f.verification = "confirmed" if confirmed_n >= keep_quorum else "needs_validation"
                f.verification_reason = rep.verification_reason
                f.missing_fact = rep.missing_fact
                f.exploit_path = rep.exploit_path
                f.severity = rep.severity
            elif any(v == "rejected" for v in verdicts):
                reasons = [r[i].verification_reason for r in round_results if r[i].verification == "rejected"]
                f.verification = "rejected"
                f.verification_reason = (f"refuted in {rounds - survived}/{rounds} rounds (quorum {keep_quorum}): "
                                         + "; ".join(r for r in reasons[:2] if r))
            # else: every round left it unverified (refusal / unreadable file) - stays unverified, fail-closed

    kept = []
    for c, f in zip(review.comments, findings):
        if f.excluded_by:
            c.verification, c.verification_reason = "rejected", f"excluded: {f.excluded_by}"
            counts["excluded"] += 1
            review.dropped_comments.append(c)
        elif f.verification == "rejected":
            c.verification, c.verification_reason = "rejected", f.verification_reason
            counts["rejected"] += 1
            review.dropped_comments.append(c)
        else:
            c.verification, c.verification_reason = f.verification, f.verification_reason
            if f.verification == "confirmed":
                c.severity = f.severity
                counts["confirmed"] += 1
            elif f.verification == "needs_validation":
                counts["needs_validation"] += 1
            else:
                counts["unverified"] += 1
            kept.append(c)
    review.comments = kept
    review.refinement = counts

    if review.verdict == "request_changes" and not any(c.verification == "confirmed" for c in kept):
        # nothing survived the vote: do not block the PR on comments that are only plausible
        if kept:
            review.verdict = "comment"
        elif not review.remaining_finding_ids:       # not while a known finding is still open in a touched file
            review.verdict = "approve"
    elif not kept and review.verdict != "approve" and not review.remaining_finding_ids:
        review.verdict = "approve"                   # not while a known finding is still open in a touched file
    return counts
