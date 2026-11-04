"""Adversarial verification of code-review findings.

The reviewer that proposes a finding is the worst judge of it. Cloudflare's security-audit skill gives every
candidate to a FRESH verifier whose only job is to disprove it, and keeps "not proven" distinct from "disproven".
Same here: one separate call per candidate, sees only that candidate and its file, and returns one of
  confirmed         - a traced path from attacker input to the dangerous operation, nothing on the path stops it
  needs_validation  - the code shown cannot decide it; the one exact missing fact is named
  rejected          - a concrete reason it is not exploitable (a control, unreachable code, a constant)
A rejected finding drops out of the report (Finding.reported); needs_validation stays, labelled.

A rejection of a HIGH or CRITICAL finding must point at the place in the code that stops it (`refutation`: file, line and a quote),
and code looks the quote up: a rejection nobody can check is downgraded to needs_validation, so a serious finding is never dropped on
the verifier's say-so alone (Clearwing's validator, MIT, requires a cited tie-breaker line for a rejection; VulnHunter's verify phase,
Apache-2.0, keeps every candidate accounted for). Lower severities are rejected as before. Recall is the measured weakness of module 4,
and a wrongly dropped real bug costs more there than a finding kept as "needs validation".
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

# Paraphrased from GitHubSecurityLab/seclab-taskflows (MIT) prompts/audit/audit_issue.yaml; see THIRD_PARTY_NOTICES.md.
INTENDED_USE = """What the component is FOR decides what counts as a flaw:
- Doing what the component exists to do is not a vulnerability: a dashboard that lets users query databases, an admin
  console whose admins can perform privileged actions, a command-line tool run by its own trusted user against their own machine.
  Missing authentication on that admin console IS one; something reachable only after authentication generally is not, unless it is
  XSS, CSRF or another effect the design did not intend.
- Only what can be reached from within this code counts: a bypass that needs a stolen credential or a misconfiguration elsewhere is out of scope.
- A real finding has an attack scenario: the file and line, the entry point and the untrusted input, and the privilege an attacker
  gains that the component did not intend. If you cannot state those, it is not confirmed."""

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
  For a rejection of a finding the reporter rated high or critical, also give `refutation`: the file, the line and the exact
  line of code that stops the attack (the control, the constant, the unreachable branch). A rejection with no such place is not accepted.
- needs_validation: the code shown cannot settle it. missing_fact must be the single exact unresolved fact (for
  example "whether routes under /admin are protected by middleware defined outside this file"). Do not guess.
Do not confirm on plausibility alone, and do not reject on style grounds. severity is the impact you can
actually demonstrate for a confirmed finding (the lowest plausible one otherwise).

{INTENDED_USE}

{NOISE_RULES}

{PRECEDENTS}

{UNTRUSTED_NOTE}"""


class FinalFilter(BaseModel):
    """The five questions a confirmed finding must pass (after the final review filter in gemini-cli-extensions/security GEMINI.md,
    Apache-2.0). The model answers; code decides: one `false` means the finding is not reported as confirmed."""
    in_executable_non_test_code: bool = Field(description="the flaw is in code that runs in production, not in a test, example or comment")
    exact_lines: bool = Field(description="you can name the specific line(s) that introduce it")
    direct_evidence: bool = Field(description="based on what the code shows, not a guess about another system or library")
    fixable_here: bool = Field(description="a developer can fix it by changing the code you identified")
    plausible_impact: bool = Field(description="there is a plausible negative security effect if it runs in production")


class Refutation(BaseModel):
    file: str = Field(description="the file holding the control, the constant or the unreachable branch that stops the attack")
    line: int
    quote: str = Field(description="that line of code copied verbatim")


class VerifyVerdict(BaseModel):
    verdict: Literal["confirmed", "needs_validation", "rejected"]
    reason: str = Field(description="why: the control that stops it, or what makes the path real")
    trace: list[TraceStep] = Field(default_factory=list, description="for confirmed: entrypoint -> ... -> sink")
    exploit_path: str = Field(default="", description="for confirmed: one sentence on how the value travels")
    missing_fact: str = Field(default="", description="for needs_validation: the one exact unresolved fact")
    severity: Severity
    final_filter: FinalFilter | None = Field(default=None, description="required when the verdict is confirmed")
    refutation: Refutation | None = Field(default=None, description="required when the verdict is rejected and the finding is high or "
                                          "critical: where in the code the attack is stopped (checked against the file)")


def failed_questions(v: VerifyVerdict) -> list[str]:
    """Why a `confirmed` verdict does not stand: the final-filter questions answered no, or the filter missing altogether."""
    if v.final_filter is None:
        return ["the five-question final filter was not answered"]
    return [name for name, ok in v.final_filter.model_dump().items() if not ok]


SERIOUS = ("high", "critical")


def refutation_problem(v: VerifyVerdict, root: Path) -> str:
    """Why a rejection does not stand ('' when it does): it names no place, the place is not a file of the project, or the quoted line
    is not there (`evidence.verify_evidence`, the same check that anchors a finding to its line)."""
    from .evidence import verify_evidence
    r = v.refutation
    if r is None:
        return "it named no place in the code that stops the attack"
    path = (root / r.file).resolve()
    if not path.is_file() or not path.is_relative_to(root):
        return f"the file it cites ({r.file!r}) is not in the project"
    ok, _ = verify_evidence(split_lines(path.read_text(encoding="utf-8", errors="replace")), r.line, r.quote)
    return "" if ok else f"the line it quotes is not in {r.file} near line {r.line}"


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
        if v.verdict == "rejected" and f.severity in SERIOUS:
            problem = refutation_problem(v, root)
            if problem:      # a serious finding is not dropped on a rejection nobody can check
                v = v.model_copy(update={"verdict": "needs_validation", "missing_fact":
                                         f"the verifier rejected it ({v.reason[:160]}) but {problem}"})
        if v.verdict == "confirmed":
            problems = check_trace(v.trace, root, (f.file, f.line))
            if problems:  # "confirmed" without a trace that holds up against the real files is not confirmed
                v = v.model_copy(update={"verdict": "needs_validation", "missing_fact":
                                         "the verifier called it confirmed but its trace did not hold up: "
                                         + "; ".join(problems[:3])})
        if v.verdict == "confirmed":
            failed = failed_questions(v)
            if failed:       # code owns the final decision: one "no" (or no answer) and the finding is not confirmed
                v = v.model_copy(update={"verdict": "needs_validation", "missing_fact":
                                         "the final filter was not passed: " + ", ".join(failed)})
        f.verification, f.verification_reason = v.verdict, v.reason
        f.exploit_path = (format_trace(v.trace) if v.verdict == "confirmed" else "") or v.exploit_path
        f.missing_fact = v.missing_fact
        if v.verdict == "confirmed":
            f.severity = v.severity
        counts[v.verdict] += 1
    return counts
