"""When a model may not drop a tool finding, decided by code from the words of its reason.

Used by the single-shot review (`code_scan.scan_code`) and the agent's per-file re-triage (`agents.retriage_tool_findings`), so the two cannot
differ. A model may call a tool finding a false positive; code refuses the dismissal when the reason is not evidence about the code:
what the code says about itself, an assumption about where it runs, or a hedge.
"""

import re

# A reason that rests on what the code SAYS about itself ("this is an intentionally vulnerable test fixture") is not a reason to drop a
# finding: a comment or docstring is written by whoever wrote the code, and the same sentence would silence any finding in any file
# (measured: the per-file triage demoted the hard-coded Flask secret of vuln_shop in 2 of 3 runs on the strength of its own docstring).
SELF_DESCRIPTION = re.compile(r"\b(?:test|testing)\s+(?:fixture|app|application|code|data|script|file|harness|suite|project|environment)\b|\bin\s+(?:a\s+|the\s+)?tests?\b|\bintentionally\s+(?:vulnerable|insecure)\b|"
                              r"\bnot\s+(?:deployed|used|meant)\s+(?:to|in|for)\s+production\b|\b(?:demo|sample|example|educational|training)\s+"
                              r"(?:app|application|code|project)\b|\bfor\s+(?:testing|demonstration|education)\s+purposes\b|\bdocstring\b", re.I)


# A rejection that says "might", "probably" or "unclear" has not shown the finding is safe. Idea from gadievron/raptor (MIT, `exploitability-validation`
# SKILL "no hedging": a maybe in the reasoning is a claim not yet checked); here it keeps the finding as `uncertain` instead of dropping it,
# because a wrongly dropped real bug costs more than a finding kept for a human (the paper 'Sifting the Noise', arXiv 2601.22952, warns the same).
HEDGE = re.compile(r"\b(?:might|probably|possibly|perhaps|presumably|appears?\s+to|seems?\s+to|unclear|not\s+sure|"
                   r"assum(?:e|es|ed|ing)|wait|re-?read|let'?s\s+(?:re|check|see))\b", re.I)


# A reason that rests on an ASSUMPTION about where the code runs ("only a local sample app", "binds to loopback so it is not exposed", "just a placeholder") is no
# more evidence than the code's own description: the code does not show how it is deployed. Measured on vulpy (a multi-file app not used to tune anything):
# the per-file triage demoted the hard-coded Flask secret key as "a placeholder in a sample/local app context" and, in another run, flask debug=True because it
# "binds only to the loopback interface"; with 28-32 tool findings demoted per run, recall fell from 0.50 (SAST) to 0.38 while the tools had reported no false positive.
CONTEXT_ASSUMPTION = re.compile(r"\b(?:sample|local|development|dev|demo|internal|toy)\s+(?:app|application|context|environment|use|setup|only)\b|"
                                r"\b(?:loopback|localhost|127\.\d+\.\d+\.\d+)\b|\bplaceholder\b|\bnot\s+(?:exposed|remotely\s+\w+|externally\s+\w+|reachable|accessible)\b|"
                                r"\bonly\s+used\s+(?:internally|locally)\b|\bbinds?\s+(?:exclusively\s+|only\s+)?to\b", re.I)


# A predictable generator (random, Math.random) stays predictable however long its output or whatever hashes it afterwards: "2048 bits hashed with
# SHA-256 is unpredictable" is a wrong reason to dismiss a weak-randomness finding (measured on vulpy: `sha256(str(random.getrandbits(2048)))` as an API key,
# dismissed that way in two runs). Dismissing it needs a reason that the value protects nothing, not that it is long or hashed.
_WEAK_RANDOM_CWES = {"CWE-330", "CWE-338", "CWE-331", "CWE-335"}
_LENGTH_OR_HASH = re.compile(r"\b(?:hash(?:ed|es|ing)?|sha-?\d*|md5|digest|\d{3,}[- ]?bits?|high[- ]entropy|entropy|long enough)\b", re.I)


def dismissal_check(rationale: str, cwe: str | None = None) -> str:
    """'' when a false_positive reason may stand; otherwise 'self' (the code's own description), 'context' (an assumption about deployment),
    'hedge' (a maybe) or 'crypto' (a weak generator excused by the length or hashing of its output)."""
    if cwe in _WEAK_RANDOM_CWES and _LENGTH_OR_HASH.search(rationale):
        return "crypto"
    if SELF_DESCRIPTION.search(rationale):
        return "self"
    if CONTEXT_ASSUMPTION.search(rationale):
        return "context"
    if HEDGE.search(rationale):
        return "hedge"
    return ""


_KINDS = {"crypto": "the length or hashing of a predictable generator's output, which does not make it unpredictable", "self": "what the code says about itself", "context": "an assumption about where it runs", "hedge": "a hedge, not evidence"}


def checked_verdict(source: str, verdict: str, rationale: str, cwe: str | None = None) -> tuple[str, str]:
    """(verdict, rationale) to record for a model's verdict on a finding. A model's `false_positive` on a TOOL finding whose reason code refuses
    (see `dismissal_check`) becomes `uncertain`, with the reason kept and the refusal named; every other verdict passes unchanged."""
    if verdict != "false_positive" or source == "llm":
        return verdict, rationale
    why = dismissal_check(rationale, cwe)
    if not why:
        return verdict, rationale
    return "uncertain", f"{rationale} [dismissal not accepted by code: the reason rests on {_KINDS[why]}]"
