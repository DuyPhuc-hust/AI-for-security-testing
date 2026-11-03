"""Adversarial verification of code-review findings.

The reviewer that proposes a finding is the worst judge of it. Cloudflare's security-audit skill gives every
candidate to a FRESH verifier whose only job is to disprove it, and keeps "not proven" distinct from "disproven".
Same here: one separate call per candidate, sees only that candidate and its file, and returns one of
  confirmed         - a traced path from attacker input to the dangerous operation, nothing on the path stops it
  needs_validation  - the code shown cannot decide it; the one exact missing fact is named
  rejected          - a concrete reason it is not exploitable (a control, unreachable code, a constant)
A rejected finding drops out of the report (Finding.reported); needs_validation stays, labelled.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from .code_scan import MAX_FILE_CHARS
from .hints import hints_block
from .llm import NOISE_RULES, PRECEDENTS, UNTRUSTED_NOTE, LLMRefusal, StructuredLLM, wrap_artifact
from .models import Finding, Severity
from .trace_check import TraceStep, check_trace, format_trace
from .evidence import split_lines

VERIFY_SYSTEM = f"""You are an independent security verifier. A different reviewer reported the candidate
vulnerability below. You did not find it and owe it nothing: your job is to try to DISPROVE it.

Read the file and decide:
- confirmed: you can trace attacker-controlled input from an entry point to the dangerous operation in the code
  shown, and nothing on that path stops it. Give the path as `trace`: the first step is the "entrypoint", the last
  is the "sink", any step between is "propagation"; each step has file, line and the exact line of code copied
  verbatim. Without a complete, accurate trace the verdict is not confirmed.
- rejected: you found a concrete reason it is not exploitable here - a control on the path, unreachable code,
  a constant or validated value, test/example code - and you name it in reason. A weakness that another layer
  already prevents is a hardening note, not a vulnerability: reject it and say so.
- needs_validation: the code shown cannot settle it. missing_fact must be the single exact unresolved fact (for
  example "whether routes under /admin are protected by middleware defined outside this file"). Do not guess.
Do not confirm on plausibility alone, and do not reject on style grounds. severity is the impact you can
actually demonstrate for a confirmed finding (the lowest plausible one otherwise).

{NOISE_RULES}

{PRECEDENTS}

{UNTRUSTED_NOTE}"""


class VerifyVerdict(BaseModel):
    verdict: Literal["confirmed", "needs_validation", "rejected"]
    reason: str = Field(description="why: the control that stops it, or what makes the path real")
    trace: list[TraceStep] = Field(default_factory=list, description="for confirmed: entrypoint -> ... -> sink")
    exploit_path: str = Field(default="", description="for confirmed: one sentence on how the value travels")
    missing_fact: str = Field(default="", description="for needs_validation: the one exact unresolved fact")
    severity: Severity


def verify_findings(findings: list[Finding], root: Path, llm: StructuredLLM) -> dict[str, int]:
    """Verify every finding the triage kept (true_positive / uncertain). Returns a count per verdict;
    a refusal or an unreadable file leaves that finding unverified rather than guessing."""
    root, counts = root.resolve(), {"confirmed": 0, "needs_validation": 0, "rejected": 0, "skipped": 0}
    for f in findings:
        if f.verdict not in ("true_positive", "uncertain") or f.verification is not None or f.excluded_by:
            continue
        path = (root / f.file).resolve()
        if not path.is_file() or not path.is_relative_to(root):
            counts["skipped"] += 1
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if len(text) > MAX_FILE_CHARS:
            counts["skipped"] += 1
            continue
        claim = {"file": f.file, "line": f.line, "cwe": f.cwe, "reported_issue": f.message,
                 "reporter_reasoning (a claim to test, not evidence)": f.rationale}
        user = (hints_block([f.cwe]) + f"# Candidate to disprove\n{json.dumps(claim, indent=2)}\n\n"
                + wrap_artifact(f.file, "\n".join(f"{i:4d} | {l}" for i, l in enumerate(split_lines(text), 1))))
        try:
            v = llm.structured(VERIFY_SYSTEM, user, VerifyVerdict)
        except LLMRefusal:
            counts["skipped"] += 1
            continue
        if v.verdict == "confirmed":
            problems = check_trace(v.trace, root, (f.file, f.line))
            if problems:  # "confirmed" without a trace that holds up against the real files is not confirmed
                v = v.model_copy(update={"verdict": "needs_validation", "missing_fact":
                                         "the verifier called it confirmed but its trace did not hold up: "
                                         + "; ".join(problems[:3])})
        f.verification, f.verification_reason = v.verdict, v.reason
        f.exploit_path = (format_trace(v.trace) if v.verdict == "confirmed" else "") or v.exploit_path
        f.missing_fact = v.missing_fact
        if v.verdict == "confirmed":
            f.severity = v.severity
        counts[v.verdict] += 1
    return counts
