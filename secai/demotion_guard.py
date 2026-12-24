"""When a model may not drop a tool finding, decided by code from the words of its reason.

Used by the single-shot review (`code_scan.scan_code`) and the agent's per-file re-triage (`agents.retriage_tool_findings`), so the two cannot
differ. A model may call a tool finding a false positive; code refuses the dismissal when the reason is not evidence about the code:
what the code says about itself, an assumption about where it runs, or a hedge.
"""

import re

# A reason resting on what the code says about itself ("intentionally vulnerable test fixture") is no reason to drop a
# finding: the same sentence would silence any finding in any file.
SELF_DESCRIPTION = re.compile(r"\b(?:test|testing)\s+(?:fixture|app|application|code|data|script|file|harness|suite|project|environment)\b|\bin\s+(?:a\s+|the\s+)?tests?\b|\bintentionally\s+(?:vulnerable|insecure)\b|"
                              r"\bnot\s+(?:deployed|used|meant)\s+(?:to|in|for)\s+production\b|\b(?:demo|sample|example|educational|training)\s+"
                              r"(?:app|application|code|project)\b|\bfor\s+(?:testing|demonstration|education)\s+purposes\b|\bdocstring\b", re.I)


# A "might"/"probably"/"unclear" rejection has not shown the finding is safe -> keep it as `uncertain`, not dropped.
# Idea from gadievron/raptor (MIT, `exploitability-validation` SKILL "no hedging").
HEDGE = re.compile(r"\b(?:might|probably|possibly|perhaps|presumably|appears?\s+to|seems?\s+to|unclear|not\s+sure|"
                   r"assum(?:e|es|ed|ing)|wait|re-?read|let'?s\s+(?:re|check|see))\b", re.I)


# A reason resting on an assumption about where the code runs ("local sample app", "binds to loopback", "placeholder")
# is no evidence: the code does not show how it is deployed.
CONTEXT_ASSUMPTION = re.compile(r"\b(?:sample|local|development|dev|demo|internal|toy)\s+(?:app|application|context|environment|use|setup|only)\b|"
                                r"\b(?:loopback|localhost|127\.\d+\.\d+\.\d+)\b|\bplaceholder\b|\bnot\s+(?:exposed|remotely\s+\w+|externally\s+\w+|reachable|accessible)\b|"
                                r"\bonly\s+used\s+(?:internally|locally)\b|\bbinds?\s+(?:exclusively\s+|only\s+)?to\b", re.I)


# A predictable generator stays predictable however long or hashed its output, so "2048 bits hashed with SHA-256" is no
# reason to dismiss a weak-randomness finding; only "the value protects nothing" is.
_WEAK_RANDOM_CWES = {"CWE-330", "CWE-338", "CWE-331", "CWE-335"}
_LENGTH_OR_HASH = re.compile(r"\b(?:hash(?:ed|es|ing)?|sha-?\d*|md5|digest|\d{3,}[- ]?bits?|high[- ]entropy|entropy|long enough)\b", re.I)


# Which findings a model may dismiss at all. These classes CLAIM INPUT REACHES A SINK (injection, path, deserialisation,
# redirect, request forgery, XXE, prototype pollution): reading the code can refute them, so a reasoned dismissal stands.
# Any other class (weak crypto/random, cookie flags, debug, hard-coded creds, missing controls) is a claim about WHAT THE
# CODE DOES, with no flow to refute -> "this is fine here" is a deployment judgement, and that is what goes wrong.
# A finding with no CWE is not classified and keeps the old rules.
DATAFLOW_CWES = frozenset({"CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-77", "CWE-78", "CWE-79", "CWE-80", "CWE-88", "CWE-89", "CWE-90", "CWE-91", "CWE-94", "CWE-95", "CWE-96", "CWE-98",
                           "CWE-113", "CWE-116", "CWE-117", "CWE-134", "CWE-470", "CWE-502", "CWE-601", "CWE-611", "CWE-643", "CWE-917", "CWE-918", "CWE-943", "CWE-1321"})


def dismissal_check(rationale: str, cwe: str | None = None) -> str:
    """'' when a false_positive reason may stand; otherwise 'class' (the finding is not a data-flow claim, so a model may not dismiss it), 'self' (the code's own description), 'context'
    (an assumption about deployment), 'hedge' (a maybe) or 'crypto' (a weak generator excused by the length or hashing of its output)."""
    if cwe in _WEAK_RANDOM_CWES and _LENGTH_OR_HASH.search(rationale):
        return "crypto"
    if cwe and cwe.upper() not in DATAFLOW_CWES:
        return "class"
    if SELF_DESCRIPTION.search(rationale):
        return "self"
    if CONTEXT_ASSUMPTION.search(rationale):
        return "context"
    if HEDGE.search(rationale):
        return "hedge"
    return ""


_KINDS = {"class": "a finding that is not a claim about data reaching a sink: there is no flow to refute, so only code evidence (not a model's reading) may drop it", "crypto": "the length or hashing of a predictable generator's output, which does not make it unpredictable", "self": "what the code says about itself", "context": "an assumption about where it runs", "hedge": "a hedge, not evidence"}


def checked_verdict(source: str, verdict: str, rationale: str, cwe: str | None = None) -> tuple[str, str]:
    """(verdict, rationale) to record for a model's verdict on a finding. A model's `false_positive` on a TOOL finding whose reason code refuses
    (see `dismissal_check`) becomes `uncertain`, with the reason kept and the refusal named; every other verdict passes unchanged."""
    if verdict != "false_positive" or source == "llm":
        return verdict, rationale
    why = dismissal_check(rationale, cwe)
    if not why:
        return verdict, rationale
    return "uncertain", f"{rationale} [dismissal not accepted by code: the reason rests on {_KINDS[why]}]"
