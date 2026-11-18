"""Security checklist - policies applied inside design review and code review.

Security policies are written in YAML (see policies/default.yaml). Each policy
is checked against the code base and/or the design document. Static findings
whose CWE matches a policy are passed in as pre-collected evidence, so the LLM
judges compliance from both the raw artefacts and the tool output.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from .code_scan import MAX_FILE_CHARS, iter_source_files
from .llm import UNTRUSTED_NOTE, StructuredLLM, wrap_artifact
from .models import Finding, Policy, PolicyBatch, PolicyResult

SYSTEM = f"""You are a security compliance auditor. Check the supplied artefacts
against each security policy and return exactly one result per policy id.

- fail: you can point to a concrete violation (cite file:line or design section).
- pass: the artefacts clearly satisfy the requirement (cite where).
- needs_review: the artefacts are insufficient to decide; say what is missing.
- not_applicable: the requirement concerns functionality the system does not have.
Static-analysis findings are hints, not verdicts: confirm them against the code.
Remediation must be specific to this system; leave it empty for pass.

{UNTRUSTED_NOTE}"""


def load_policies(path: Path) -> list[Policy]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [Policy(**p) for p in data["policies"]]


MAX_TOTAL_CODE_CHARS = 150_000  # the whole codebase goes into ONE request (unlike code review, which is one call
                                 # per file); unbounded concatenation on a large repo means a request that can
                                 # never succeed (too many tokens for the model or the account's rate limit) and
                                 # retries forever with nothing to show for it - cut it off like a single oversized
                                 # file already is, instead of growing it without limit


def _collect_code(root: Path) -> tuple[str, list[str]]:
    parts, skipped = [], []
    total = 0
    for p in iter_source_files(root):
        rel = str(p.relative_to(root))
        text = p.read_text(encoding="utf-8", errors="replace")
        if len(text) > MAX_FILE_CHARS:
            skipped.append(rel)
            continue
        numbered = "\n".join(f"{i:4d} | {l}" for i, l in enumerate(text.splitlines(), 1))
        artifact = wrap_artifact(rel, numbered)
        # the budget must track what is actually appended (artifact + line-number prefixes), not the raw file
        # text - those add real, non-trivial overhead per line and per file, so counting raw text undercounts
        # the request actually sent and lets it grow past MAX_TOTAL_CODE_CHARS anyway
        if total + len(artifact) > MAX_TOTAL_CODE_CHARS:
            skipped.append(f"{rel} (over the {MAX_TOTAL_CODE_CHARS}-char total budget for the policy checklist)")
            continue
        total += len(artifact)
        parts.append(artifact)
    return "\n\n".join(parts), skipped


def check_policies(
    policies: list[Policy],
    llm: StructuredLLM,
    code_root: Path | None = None,
    design_path: Path | None = None,
    findings: list[Finding] | None = None,
) -> tuple[list[PolicyResult], list[str]]:
    scopes = set()
    sections, skipped = [], []
    if code_root is not None:
        scopes.add("code")
        code, skipped = _collect_code(code_root.resolve())
        sections.append("## Source code\n" + code)
    if design_path is not None:
        scopes.add("design")
        sections.append("## Design document\n" + wrap_artifact(design_path.name, design_path.read_text(encoding="utf-8")))

    applicable = [p for p in policies if scopes & set(p.applies_to)]
    if not applicable:
        return [], skipped

    hints = {}
    for p in applicable:
        related = [f for f in findings or [] if f.cwe and f.cwe in p.cwe and f.reported]
        if related:
            hints[p.id] = [f"{f.file}:{f.line} {f.cwe} {f.message}" for f in related]

    policy_json = json.dumps(
        [{"id": p.id, "title": p.title, "requirement": p.requirement, "applies_to": p.applies_to} for p in applicable],
        indent=2,
    )
    user = (
        f"# Policies\n{policy_json}\n\n"
        f"# Static-analysis hints per policy\n{json.dumps(hints, indent=2) if hints else 'none'}\n\n"
        + "\n\n".join(sections)
    )
    batch: PolicyBatch = llm.structured(SYSTEM, user, PolicyBatch)

    # Keep one result per requested policy, in policy order; flag any the model skipped.
    got = {r.policy_id: r for r in batch.results}
    results = []
    for p in applicable:
        r = got.get(p.id)
        if r is not None and r.status in ("pass", "fail") and not r.evidence:
            # a verdict nobody can check: "pass" or "fail" must point at a place in the artefacts
            r = r.model_copy(update={"status": "needs_review", "rationale": f"The model said {r.status} without citing "
                                     f"any place in the artefacts, so it is not accepted. Its reason: {r.rationale}"})
        results.append(r or PolicyResult(
            policy_id=p.id, status="needs_review", evidence=[], remediation="",
            rationale="The model returned no result for this policy.",
        ))
    return results, skipped
