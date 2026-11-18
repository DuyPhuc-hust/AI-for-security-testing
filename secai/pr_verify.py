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
