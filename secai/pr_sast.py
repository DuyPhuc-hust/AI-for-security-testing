"""Static analysis inside a pull-request review (module 4b): rule findings on the lines a change adds become comments.

Why: `secai pr` was LLM-only. On the same 100 benchmark PRs the static rules found 0.54 of the weaknesses, the model
0.31 and the two together 0.70 (docs/chuong4_ket_qua_thuc_nghiem.md 4.4.4) - but that union existed only in the scorer.

Design decisions, all enforced by code:
- The rules read the HEAD version of the changed files from a temporary copy, never the working tree: `head` may not be
  the checked-out ref, and a config file the PR brings along (.semgrepignore, .bandit) must not steer the review. For the
  same reason `# nosec` / `# nosemgrep` comments written by the PR's author are not obeyed.
- Only findings on a line the change adds are reported; what was there before is not this PR's.
- This runs AFTER the model's comments were verified, and no model filters it: the verifier drops what it cannot trace
  from attacker input to a sink, which is exactly the class (weak crypto, cookie flags, constants) the rules are for.
- A rule finding nobody reviewed does not block a merge by itself (see `pr_review.enforce_verdict`): it turns an
  "approve" into a "comment". One the model also reported blocks like any other comment of the model.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from .code_scan import _is_duplicate_place, _norm_cwe, scan_code
from .evidence import split_lines
from .models import SEVERITY_ORDER, Finding, PRComment, PRReview
from .pr_review import Change, enforce_verdict

MAX_SAST_COMMENTS = 30       # rule-only comments listed; the rest are counted in the summary, never dropped silently
_TOOLS = ("semgrep", "bandit")


def sast_findings(change: Change) -> tuple[list[Finding], list[str]]:
    """(findings on lines the change adds, tools that failed to run). No model call."""
    with tempfile.TemporaryDirectory(prefix="secai_pr_sast_") as tmp:
        root = Path(tmp).resolve()
        for name, text in change.files.items():
            target = (root / name).resolve()
            if target.is_relative_to(root):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
        scan = scan_code(root, llm=None, obey_suppressions=False)
    failed = [e for e in scan.tool_errors if e.startswith(_TOOLS)]
    return [f for f in scan.findings if f.reported and f.line in change.added_lines.get(f.file, ())], failed


def add_sast_comments(review: PRReview, change: Change) -> dict[str, int]:
    """Merge the rule findings into `review` in place and settle the verdict. Returns counts: added, agreed (the model had
    already reported the same weakness there), not_listed (over the cap), failed_tools."""
    counts = {"added": 0, "agreed": 0, "not_listed": 0, "failed_tools": 0}
    if not change.files:
        return counts
    findings, failed = sast_findings(change)
    model_comments = list(review.comments)
    fresh: list[PRComment] = []
    for f in findings:
        same = [c for c in model_comments if _is_duplicate_place(c.file, c.line, _norm_cwe(c.cwe), f)]
        if same:
            for c in same:
                c.source = "llm+sast"
            counts["agreed"] += 1
            continue
        lines = split_lines(change.files[f.file])
        text = f.message or f.rule_id
        doubted = next((c for c in review.dropped_comments if _is_duplicate_place(c.file, c.line, _norm_cwe(c.cwe), f)), None)
        if doubted is not None:
            text += f" (The model's own comment here was dropped: {doubted.verification_reason[:200]})"
        fresh.append(PRComment(
            file=f.file, line=f.line, severity=f.severity, cwe=f.cwe, policy_ids=[], comment=text,
            suggestion=f.fix or "Check whether the rule applies here; if it does, fix it before merging.",
            evidence=lines[f.line - 1].strip() if 1 <= f.line <= len(lines) else "", evidence_verified=True,
            source="sast", rule=f"{f.source}: {f.rule_id}"))
    fresh.sort(key=lambda c: (SEVERITY_ORDER[c.severity], c.file, c.line))
    review.comments += fresh[:MAX_SAST_COMMENTS]
    counts["added"], counts["not_listed"] = len(fresh[:MAX_SAST_COMMENTS]), len(fresh[MAX_SAST_COMMENTS:])
    counts["failed_tools"] = len(failed)
    if counts["not_listed"]:
        review.summary += f" ({counts['not_listed']} more static-analysis findings not listed)"
    if failed:
        review.summary += f" (static analysis incomplete: {'; '.join(e[:160] for e in failed)})"
    enforce_verdict(review, change)
    return counts
