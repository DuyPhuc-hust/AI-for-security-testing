"""Mechanical audit of a policy set (module 1): wording smells, references, near-duplicates, and traceability to a
standard. Everything here is deterministic and free: no LLM, no network.

Wording checks follow the requirement-quality literature (ISO/IEC/IEEE 29148: necessary, unambiguous, singular,
verifiable; Femmer et al.'s requirement smells: vague terms, weak modals, loopholes). Detectors of this kind are
imprecise (Femmer reports ~59% precision), so every wording result is a WARNING to read, not a verdict; the
per-check pass rate is the figure to report, and `needs a human` is the honest limit of what a regex can say.

Traceability: which items of a reference standard (ASVS 5.0 in policies/asvs_5.0.yaml) are covered by at least one
policy. Coverage is matched on a shared CWE id or on an explicit reference to the item's id. ASVS items without any
CWE mapping cannot be matched by CWE and are reported separately as `unmappable by CWE`, not as gaps.
"""

from __future__ import annotations

import re
from collections import defaultdict

from .models import Policy

CATEGORIES = {"authentication", "session", "access-control", "input-validation", "cryptography", "secrets", "files",
              "api", "logging", "configuration", "data-protection", "error-handling", "architecture", "dependencies",
              "business-logic", "ai", "general"}

CHECKS = {
    "singular": "one obligation per requirement (a single must/shall), or each obligation is its own criteria condition",
    "strong_modal": "uses must/shall (not only should/may/can)",
    "no_vague_terms": "no vague terms (appropriate, adequate, sufficient, as needed, if possible...)",
    "verifiable_anchor": "names something checkable (a number, algorithm, header, standard or code token)",
    "length": "at most 70 words",
    "category": "category is one of the known categories",
    "has_reference": "cites a standard or other reference",
    "versioned_reference": "ASVS references say which ASVS version (numbering changed in 5.0)",
    "known_reference": "a versioned ASVS reference exists in the standard file",
    "has_cwe": "lists the CWE ids whose presence indicates a violation",
}

_STRONG = re.compile(r"\b(must|shall|required|forbidden|never|verify that)\b", re.I)
_OBLIGATION = re.compile(r"\b(must|shall)\b", re.I)
_WEAK = re.compile(r"\b(should|may|can|could|might)\b", re.I)
_VAGUE = re.compile(r"\b(appropriate(ly)?|adequate(ly)?|sufficient(ly)?|reasonable|reasonably|proper(ly)?|as needed|"
                    r"as necessary|if possible|where possible|where appropriate|when appropriate|user-friendly|"
                    r"state[- ]of[- ]the[- ]art|best practices?|industry standard)\b", re.I)
_ANCHOR_CASE = re.compile(r"\b[A-Z]{2,}[A-Za-z0-9-]*\b")                          # acronyms: HTTPS, CSRF, TLS1.2
_ANCHOR = re.compile(r"\d|[A-Za-z]+[=_][A-Za-z]+|`|\b(bcrypt|scrypt|argon2|pbkdf2|aes|hmac|sha-?\d+|tls|https|hsts|csrf|"
                     r"samesite|httponly|jwt|oauth|cors|csp|rfc)\b", re.I)
_ASVS_REF = re.compile(r"^ASVS\s+(?:(\d+\.\d+\.\d+)\s+)?(\d+\.\d+\.\d+)$", re.I)   # "ASVS [4.0.3] 2.4.1"
_STOP = set("a an the of to and or in on for with is are be by that this it as at from any all must not shall".split())


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def audit_policy(p: Policy, standard_ids: set[str] | None = None) -> dict[str, str]:
    """{check: detail} for every check this policy FAILS (empty = passes all)."""
    out: dict[str, str] = {}
    text = p.requirement
    n_oblig = len(_OBLIGATION.findall(text))
    if n_oblig > 1 and not p.compliance_criteria:      # criteria list each obligation as its own condition
        out["singular"] = f"{n_oblig} 'must/shall' in one requirement: split it?"
    if not _STRONG.search(text):
        out["strong_modal"] = "no must/shall" + (" (uses " + _WEAK.search(text).group(1) + ")" if _WEAK.search(text) else "")
    vague = sorted({m.group(0).lower() for m in _VAGUE.finditer(text)})
    if vague:
        out["no_vague_terms"] = ", ".join(vague)
    if not (_ANCHOR.search(text) or _ANCHOR_CASE.search(text)):
        out["verifiable_anchor"] = "nothing concrete to check against (no number, algorithm, header or standard named)"
    if len(text.split()) > 70:
        out["length"] = f"{len(text.split())} words"
    if p.category not in CATEGORIES:
        out["category"] = f"unknown category {p.category!r}"
    if not p.references:
        out["has_reference"] = "no references"
    asvs = [r for r in p.references if r.upper().startswith("ASVS")]
    unversioned = [r for r in asvs if (m := _ASVS_REF.match(r.strip())) and not m.group(1)]
    if unversioned:
        out["versioned_reference"] = "; ".join(unversioned) + " (4.0 and 5.0 number the same topic differently)"
    if standard_ids is not None:
        missing = [r for r in asvs if (m := _ASVS_REF.match(r.strip())) and m.group(1) == "5.0.0"
                   and f"ASVS-{m.group(2)}" not in standard_ids]
        if missing:
            out["known_reference"] = "; ".join(missing)
    if not p.cwe:
        out["has_cwe"] = "no CWE ids: findings cannot be matched to this policy by weakness"
    return out


_TERMS = re.compile(r"\b\d+(?:\.\d+)?\b|\b(?:bcrypt|scrypt|argon2(?:id)?|pbkdf2|md5|sha-?\d+|aes|gcm|chacha20|rsa|ecdsa|hmac|tls ?1\.\d|"
                    r"hs\d{3}|rs\d{3}|des|rc4|ecb)\b", re.I)


def ungrounded_terms(criteria: str, sources: list[str]) -> list[str]:
    """Numbers and algorithm names in `criteria` that appear in none of the `sources` texts. An invented threshold is
    the typical failure of LLM-drafted criteria; this is the mechanical guard (a human still reviews)."""
    haystack = " ".join(sources).lower().replace("-", "")
    found = {m.group(0).lower().replace("-", "") for m in _TERMS.finditer(criteria)}
    return sorted(t for t in found if t not in haystack)


def audit_criteria(p: Policy, standard_by_id: dict[str, Policy] | None = None) -> dict[str, str]:
    """Checks on the criteria fields of a policy that has them (a policy without them is not audited here)."""
    out: dict[str, str] = {}
    if not p.compliance_criteria:
        return out
    c = p.compliance_criteria.lower()
    if "compliant if" not in c.replace("non-compliant if", ""):
        out["criteria_compliant_clause"] = "no 'Compliant if ...' clause"
    if "non-compliant if" not in c:
        out["criteria_noncompliant_clause"] = "no 'Non-compliant if ...' clause"
    if "insufficient" not in c:
        out["criteria_insufficient_clause"] = "no 'Insufficient evidence if ...' clause: the judge would guess when the design is silent"
    if not p.not_applicable_when:
        out["criteria_not_applicable"] = "no not_applicable_when text"
    elif "silen" not in p.not_applicable_when.lower() and "do not mark" not in p.not_applicable_when.lower() \
            and "says so" not in p.not_applicable_when.lower() and "states" not in p.not_applicable_when.lower():
        out["criteria_not_applicable"] = "the not-applicable condition does not say the design must show it"
    if standard_by_id is not None:
        sources = [p.requirement, p.title] + [standard_by_id[i].requirement for i in p.criteria_source if i in standard_by_id]
        missing = [i for i in p.criteria_source if i not in standard_by_id]
        if missing:
            out["criteria_source"] = "unknown source id(s): " + ", ".join(missing)
        bad = ungrounded_terms(p.compliance_criteria + " " + p.not_applicable_when, sources)
        if bad:
            out["criteria_grounded"] = "not in the requirement or its sources: " + ", ".join(bad)
    return out


def near_duplicates(policies: list[Policy], threshold: float = 0.6) -> list[dict]:
    """Pairs whose requirement text overlaps heavily (Jaccard of content words). Pairs are a prompt for a human to
    decide whether two policies are one; the threshold is a heuristic, not a verdict."""
    sets = [(p.id, {w for w in _words(p.requirement) if w not in _STOP and len(w) > 2}) for p in policies]
    out = []
    for i, (a, sa) in enumerate(sets):
        for b, sb in sets[i + 1:]:
            if sa and sb:
                j = len(sa & sb) / len(sa | sb)
                if j >= threshold:
                    out.append({"a": a, "b": b, "similarity": round(j, 2)})
    return sorted(out, key=lambda d: -d["similarity"])


def _level(p: Policy) -> int | None:
    return next((int(t[-1]) for t in p.tags if re.fullmatch(r"asvs-l[123]", t)), None)


def _chapter(p: Policy) -> str:
    return next((t for t in p.tags if re.fullmatch(r"v\d+", t)), "?")


def traceability_rows(policies: list[Policy], standard: list[Policy]) -> list[list[str]]:
    """For each standard item, the ids of the policies matching it (any level)."""
    by_cwe: dict[str, set[str]] = defaultdict(set)
    cited: dict[str, set[str]] = defaultdict(set)
    for p in policies:
        for c in p.cwe:
            by_cwe[c].add(p.id)
        for r in p.references:
            if (m := _ASVS_REF.match(r.strip())) and m.group(1) == "5.0.0":
                cited[f"ASVS-{m.group(2)}"].add(p.id)
        for sid in p.criteria_source:          # the items its criteria were written from are explicit traces too
            cited[sid].add(p.id)
    return [sorted(set().union(*(by_cwe.get(c, set()) for c in s.cwe)) | cited.get(s.id, set())) for s in standard]


def traceability(policies: list[Policy], standard: list[Policy], level: int = 1) -> dict:
    """Coverage of the standard's items up to `level` (levels are cumulative) by `policies`."""
    items = [s for s in standard if (_level(s) or 9) <= level]
    by_cwe: dict[str, set[str]] = defaultdict(set)
    cited: dict[str, set[str]] = defaultdict(set)
    for p in policies:
        for c in p.cwe:
            by_cwe[c].add(p.id)
        for r in p.references:
            if (m := _ASVS_REF.match(r.strip())) and m.group(1) == "5.0.0":
                cited[f"ASVS-{m.group(2)}"].add(p.id)
        for sid in p.criteria_source:          # the items its criteria were written from are explicit traces too
            cited[sid].add(p.id)
    rows, per_chapter = [], defaultdict(lambda: {"items": 0, "covered": 0, "gap": 0, "unmappable": 0})
    for s in items:
        by = sorted(set().union(*(by_cwe.get(c, set()) for c in s.cwe)) | cited.get(s.id, set()))
        status = "covered" if by else ("gap" if s.cwe else "unmappable")
        ch = per_chapter[_chapter(s)]
        ch["items"] += 1
        ch[status] += 1
        rows.append({"id": s.id, "chapter": _chapter(s), "status": status, "covered_by": by, "cwe": s.cwe})
    total = {k: sum(c[k] for c in per_chapter.values()) for k in ("items", "covered", "gap", "unmappable")}
    mapped = total["covered"] + total["gap"]
    whole = {pid for r in traceability_rows(policies, standard) for pid in r}   # any level: an L2 match is still a trace
    used = whole
    return {"level": level, "total": total, "coverage_of_mappable": round(total["covered"] / mapped, 2) if mapped else None,
            "chapters": dict(sorted(per_chapter.items(), key=lambda kv: int(kv[0][1:]) if kv[0][1:].isdigit() else 99)),
            "items": rows, "policies_tracing_to_nothing": sorted(p.id for p in policies if p.id not in used)}


def audit(policies: list[Policy], standard: list[Policy] | None = None, level: int = 1) -> dict:
    standard_ids = {s.id for s in standard} if standard else None
    failures = {p.id: audit_policy(p, standard_ids) for p in policies}
    rates = {}
    for check, what in CHECKS.items():
        failed = sum(1 for f in failures.values() if check in f)
        rates[check] = {"description": what, "failed": failed, "passed": len(policies) - failed,
                        "pass_rate": round((len(policies) - failed) / len(policies), 2) if policies else None}
    with_criteria = [p for p in policies if p.compliance_criteria]
    std_by_id = {s.id: s for s in standard} if standard else None
    crit_fail = {p.id: audit_criteria(p, std_by_id) for p in with_criteria}
    for pid, f in crit_fail.items():
        if f:
            failures.setdefault(pid, {}).update(f)
    result = {"policies": len(policies), "criteria": {"with_criteria": len(with_criteria),
                                                      "reviewed": sum(p.criteria_reviewed for p in with_criteria),
                                                      "human_reviewed": sum(p.criteria_reviewed and not p.criteria_reviewer.upper().startswith("AI")
                                                                            for p in with_criteria),
                                                      "failing": sorted(pid for pid, f in crit_fail.items() if f)},
              "checks": rates,
              "issues": {pid: f for pid, f in failures.items() if f},
              "near_duplicates": near_duplicates(policies)}
    if standard:
        result["traceability"] = traceability(policies, standard, level)
    return result


def audit_markdown(result: dict, source: str) -> str:
    out = [f"# Policy audit - {source}", "", f"{result['policies']} policies. Wording checks are heuristics: read the "
           "warnings, do not treat a fail as proof the requirement is bad.", "",
           "## Pass rate per check", "| Check | Passed | Failed | Rate | What it checks |", "|---|---|---|---|---|"]
    out += [f"| {k} | {v['passed']} | {v['failed']} | {v['pass_rate']:.0%} | {v['description']} |"
            for k, v in result["checks"].items() if v["pass_rate"] is not None]
    if result["near_duplicates"]:
        out += ["", "## Near-duplicate pairs", "| A | B | Similarity |", "|---|---|---|"]
        out += [f"| {d['a']} | {d['b']} | {d['similarity']} |" for d in result["near_duplicates"][:30]]
    tr = result.get("traceability")
    if tr:
        t = tr["total"]
        out += ["", f"## Traceability to the standard (levels up to L{tr['level']})",
                f"{t['items']} items: **{t['covered']} covered**, {t['gap']} gaps (have a CWE mapping, no policy matches), "
                f"{t['unmappable']} unmappable by CWE (no CWE in the standard; needs a manual reference). "
                f"Coverage of the mappable items: **{tr['coverage_of_mappable']:.0%}**." if tr["coverage_of_mappable"] is not None
                else f"{t['items']} items, none mappable by CWE.",
                "", "| Chapter | Items | Covered | Gap | Unmappable |", "|---|---|---|---|---|"]
        out += [f"| {ch} | {c['items']} | {c['covered']} | {c['gap']} | {c['unmappable']} |" for ch, c in tr["chapters"].items()]
        if tr["policies_tracing_to_nothing"]:
            out += ["", "Policies that trace to no item of the standard: " + ", ".join(tr["policies_tracing_to_nothing"])]
    if result["issues"]:
        out += ["", "## Per-policy warnings"]
        for pid, issues in result["issues"].items():
            out += [f"- **{pid}**: " + "; ".join(f"{k} ({v})" for k, v in issues.items())]
    return "\n".join(out) + "\n"
