"""Deterministic exclusion of finding classes that are almost always noise in a security review.

Adapted from the "hard exclusions" and "precedents" in anthropics/claude-code-security-review
(claudecode/findings_filter.py and .claude/commands/security-review.md; MIT, (c) 2025 Anthropic - see
THIRD_PARTY_NOTICES.md). Rewritten here for secai's Finding model; two deliberate differences:

* Their list also drops open-redirect and SSRF findings outright. The OWASP Benchmark that secai is scored on
  includes open redirect (CWE-601), and "SSRF that only controls the path" cannot be told apart from a real one by
  keyword, so those two live in the opt-in `strict` level instead of the default.
* An excluded finding is not deleted: it stays in the report's "filtered" section with the rule that dropped it,
  so a reader can disagree.

Levels: off | default | strict.  `default` applies only when an LLM reviewed the code (see scan_code): the
SAST-only baseline numbers should not move because of a text filter.
"""

from __future__ import annotations

import re

from .models import Finding

LEVELS = ("off", "default", "strict")

_DOC_SUFFIXES = (".md", ".rst", ".txt", ".adoc", ".ipynb")
_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|specs)/|(^|/)(test_[^/]+|[^/]+_test\.\w+|[^/]+\.(test|spec)\.\w+|conftest\.py)$",
                        re.IGNORECASE)
# A finding about logging in, passwords, codes or brute force is never "a generic rate-limiting recommendation": POL-12 of
# the catalog requires an attempt limit on login, and the benchmark counts CWE-307 as a real weakness.
_AUTH_CONTEXT = re.compile(r"\b(log.?in|sign.?in|password|credential|otp|2fa|mfa|brute|authenticat|account lock|lockout)",
                           re.IGNORECASE)
_MEMORY_UNSAFE = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".m", ".mm"}

# (reason, text patterns, CWE ids). Text is matched against title + analysis, case-insensitively.
_RULES: list[tuple[str, list[str], set[str]]] = [
    ("denial of service / resource exhaustion (generic, low signal)",
     [r"\b(denial of service|dos attack|resource exhaustion)\b", r"\b(exhaust|overwhelm|overload).{0,40}(resource|memory|cpu)\b",
      r"\b(infinite|unbounded).{0,20}(loop|recursion)\b"], {"CWE-400", "CWE-770", "CWE-674", "CWE-835"}),
    ("generic rate-limiting recommendation",
     [r"\b(missing|lack of|no)\s+rate\s+limit", r"\brate\s+limiting\s+(missing|required|not implemented)",
      r"\b(implement|add)\s+rate\s+limit", r"\bunlimited\s+(requests|calls|api)"], set()),
    ("resource-management finding (leak, unclosed handle), not a vulnerability",
     [r"\b(resource|memory|file)\s+leak", r"\bunclosed\s+(resource|file|connection)", r"\bpotential\s+memory\s+leak",
      r"\b(database|thread|socket|connection)\s+leak"], {"CWE-401", "CWE-404", "CWE-772"}),
    ("regex injection / ReDoS (not applicable)",
     [r"\b(regex|regular expression)\s+(injection|denial of service|flooding)\b", r"\bredos\b"], {"CWE-1333"}),
    ("log spoofing: writing unsanitised input to a log is not a vulnerability",
     [r"\blog\s+(spoofing|forging)\b", r"\blog injection\b"], {"CWE-117"}),
    ("lack of audit logging is not a vulnerability",
     [r"\b(lack|missing|no)\s+(of\s+)?audit\s+log", r"\binsufficient logging\b"], {"CWE-778"}),
]
_MEMORY_SAFETY = [r"\b(buffer|stack|heap)\s+overflow\b", r"\b(out.?of.?bounds?|oob)\b", r"\buse.?after.?free\b",
                  r"\bdouble.?free\b", r"\bnull.?pointer.?dereference\b", r"\bsegfault\b|\bsegmentation fault\b",
                  r"\bmemory (safety|corruption)\b", r"\binteger (overflow|underflow)\b"]
_MEMORY_CWES = {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787", "CWE-416", "CWE-415", "CWE-476",
                "CWE-190", "CWE-191"}
_STRICT_RULES: list[tuple[str, list[str], set[str]]] = [
    ("open redirect (rarely high impact; strict level)", [r"\b(open|unvalidated)\s+redirect\b"], {"CWE-601"}),
    ("SSRF (strict level: keyword matching cannot tell path-only SSRF from host-controlled SSRF)",
     [r"\bssrf\b", r"server.?side request forgery"], {"CWE-918"}),
]
_COMPILED = {id(r): [re.compile(p, re.IGNORECASE) for p in r[1]] for r in (*_RULES, *_STRICT_RULES)}
_MEMORY_RX = [re.compile(p, re.IGNORECASE) for p in _MEMORY_SAFETY]


def exclusion_reason(f: Finding, level: str = "default") -> str | None:
    """The rule that excludes `f`, or None. Secret findings are never excluded for living in a test file OR a
    documentation file: a credential committed to a test file, a README or a CHANGELOG is still a leaked credential."""
    if level == "off":
        return None
    path = f.file.lower()
    if path.endswith(_DOC_SUFFIXES) and f.source != "gitleaks-rules":
        return "finding in a documentation file"
    if _TEST_PATH.search(f.file) and f.source != "gitleaks-rules":
        return "finding in test code"
    # Keywords are read in the finding's own statement and rule id only. The suggested fix and the analysis mention
    # other things in passing ("also see denial of service notes"), and a critical SQL injection must not vanish because
    # of that. A finding whose CWE is some other class is not dropped by a keyword of this rule either.
    text = f"{f.message} {f.rule_id}".lower()
    cwe = (f.cwe or "").upper()
    for rule in (*_RULES, *(_STRICT_RULES if level == "strict" else ())):
        reason, _patterns, cwes = rule
        if reason.startswith("generic rate-limiting") and (cwe == "CWE-307" or _AUTH_CONTEXT.search(text)):
            continue
        by_keyword = (not cwe or not cwes or cwe in cwes) and any(rx.search(text) for rx in _COMPILED[id(rule)])
        if cwe in cwes or by_keyword:
            return reason
    ext = "." + path.rsplit(".", 1)[-1] if "." in path else ""
    memory_text = (not cwe or cwe in _MEMORY_CWES) and any(rx.search(text) for rx in _MEMORY_RX)
    if ext not in _MEMORY_UNSAFE and (cwe in _MEMORY_CWES or memory_text):
        return "memory-safety finding in a memory-safe language"
    return None


def apply_exclusions(findings: list[Finding], level: str = "default") -> dict[str, int]:
    """Mark excluded findings in place (Finding.excluded_by) and return a count per reason."""
    counts: dict[str, int] = {}
    for f in findings:
        if f.excluded_by:
            continue
        reason = exclusion_reason(f, level)
        if reason:
            f.excluded_by = reason
            counts[reason] = counts.get(reason, 0) + 1
    return counts
