"""Completeness and validity checks on a threat model, by code (no model call, no labels).

* STRIDE per element. Which STRIDE categories apply to which kind of element follows Hernan, Lambert, Ostwald and
  Shostack, "Uncover Security Design Flaws Using The STRIDE Approach", MSDN Magazine, November 2006, Figure 5: data
  flows and data stores T, I, D; processes S, T, R, I, D, E; external entities (interactors) S, R. A cell that applies
  and holds no threat is a prompt to ask the model (or the reader) why, not a finding.
* Structural rules in the spirit of Threagile's built-in risk rules (github.com/Threagile/threagile, MIT; rule ids
  unencrypted-communication CWE-319, unguarded-direct-datastore-access CWE-501, dos-risky-access-across-trust-boundary
  CWE-400, missing-authentication CWE-306, unencrypted-asset CWE-311). They are re-implemented here over secai's own
  smaller schema, in our own words, not copied: each rule says which STRIDE threat a sensible model should have raised
  for a flow or store of that shape.
* Reference ids. A threat's `references` (CWE, CAPEC, MITRE ATLAS technique, ASVS 5.0 ids) are looked up in the id
  tables of third_party/mitre/ids.json (MITRE, see NOTICE.txt there) and policies/asvs_5.0.yaml: an id that does not
  exist was invented. That says nothing about whether an existing id is the right one.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache

from .models import STRIDE_CATEGORIES, ThreatModel
from .paths import DATA_ROOT

# Figure 5 of the 2006 paper
APPLIES = {"process": set(STRIDE_CATEGORIES),
           "datastore": {"Tampering", "Information Disclosure", "Denial of Service"},
           "external": {"Spoofing", "Repudiation"},
           "flow": {"Tampering", "Information Disclosure", "Denial of Service"}}

_DATASTORE = re.compile(r"data.?base|\bdb\b|sql|store|storage|cache|bucket|redis|s3\b|file system|volume|warehouse|index|"
                        r"repository|queue|log", re.I)
_EXTERNAL = re.compile(r"external|third.?party|partner|vendor|saas|provider|payment|identity provider|\bidp\b|sso|"
                       r"user|customer|admin|actor|operator|attacker|client|browser|mobile|person|employee|human", re.I)
_SENSITIVE = re.compile(r"password|credential|secret|token|api.?key|card|payment|pii|personal|ssn|health|medical|session|"
                        r"private key|account", re.I)
_UNTRUSTED_ZONE = re.compile(r"internet|public|external|untrusted|third.?party|client", re.I)


def element_type(kind: str, name: str = "") -> str:
    """`process` unless the component text says it is a data store or an external entity (data store wins for
    "database server"; an actor or third party is external)."""
    if _DATASTORE.search(kind) or (not kind.strip() and _DATASTORE.search(name)):
        return "datastore"
    if _EXTERNAL.search(kind):
        return "external"
    return "process"


def expected_cells(tm: ThreatModel) -> list[tuple[str, str, str]]:
    """(element label, element type, STRIDE category) for every cell that applies: components, and the data flows that
    cross a trust boundary (flows inside one boundary are not required to have a threat, as in the completeness pass)."""
    cells = []
    for c in tm.components:
        kind = element_type(c.kind, c.name)
        cells += [(c.name, kind, cat) for cat in STRIDE_CATEGORIES if cat in APPLIES[kind]]
    for f in tm.data_flows:
        if f.crosses_trust_boundary:
            label = f"{f.source} -> {f.destination}"
            cells += [(label, "flow", cat) for cat in STRIDE_CATEGORIES if cat in APPLIES["flow"]]
    return cells


def _mentions(threat_component: str, element: str) -> bool:
    text = threat_component.lower()
    if " -> " in element:
        src, dst = (p.strip().lower() for p in element.split(" -> ", 1))
        return src in text and dst in text
    return element.lower() in text


def missing_cells(tm: ThreatModel) -> list[tuple[str, str, str]]:
    """The applicable (element, type, category) cells with no threat of that category naming the element and no stated
    reason ("No threat identified for <element> (<category>): ...") in the assumptions."""
    ruled_out = " ".join(a.lower() for a in tm.assumptions if a.lower().startswith("no threat identified for "))
    return [(e, k, cat) for e, k, cat in expected_cells(tm)
            if not any(t.stride == cat and _mentions(t.component, e) for t in tm.threats)
            and f"no threat identified for {e.lower()} ({cat.lower()}):" not in ruled_out]


def _has(tm: ThreatModel, element: str, *categories: str) -> bool:
    return any(t.stride in categories and _mentions(t.component, element) for t in tm.threats)


def _zone(tm: ThreatModel, name: str) -> str:
    return next((c.trust_zone for c in tm.components if c.name.lower() == name.lower()), "")


def structural_checks(tm: ThreatModel) -> list[dict]:
    """Each: rule (Threagile id), cwe, element, expected (STRIDE categories), met (bool), why."""
    kinds = {c.name.lower(): element_type(c.kind, c.name) for c in tm.components}
    out = []
    for f in tm.data_flows:
        label = f"{f.source} -> {f.destination}"
        sensitive = bool(_SENSITIVE.search(f.data))
        if f.encrypted == "no" and (f.crosses_trust_boundary or sensitive):
            out.append({"rule": "unencrypted-communication", "cwe": "CWE-319", "element": label,
                        "expected": ["Information Disclosure", "Tampering"],
                        "met": _has(tm, label, "Information Disclosure", "Tampering"),
                        "why": f"the flow carries {f.data or 'data'} over {f.protocol or 'an unencrypted channel'}"})
        if f.crosses_trust_boundary and kinds.get(f.destination.lower()) == "datastore":
            out.append({"rule": "unguarded-direct-datastore-access", "cwe": "CWE-501", "element": label,
                        "expected": ["Elevation of Privilege", "Tampering", "Information Disclosure"],
                        "met": _has(tm, label, "Elevation of Privilege", "Tampering", "Information Disclosure")
                               or _has(tm, f.destination, "Elevation of Privilege", "Tampering", "Information Disclosure"),
                        "why": "a flow reaches a data store directly across a trust boundary"})
        if f.crosses_trust_boundary and (_UNTRUSTED_ZONE.search(_zone(tm, f.source))
                                         or kinds.get(f.source.lower()) == "external") \
                and kinds.get(f.destination.lower()) == "process":
            out.append({"rule": "dos-risky-access-across-trust-boundary", "cwe": "CWE-400", "element": label,
                        "expected": ["Denial of Service"], "met": _has(tm, label, "Denial of Service")
                        or _has(tm, f.destination, "Denial of Service"),
                        "why": "an untrusted source reaches a process across a trust boundary"})
            out.append({"rule": "missing-authentication", "cwe": "CWE-306", "element": label,
                        "expected": ["Spoofing", "Elevation of Privilege"],
                        "met": _has(tm, label, "Spoofing", "Elevation of Privilege")
                        or _has(tm, f.destination, "Spoofing", "Elevation of Privilege"),
                        "why": "who is calling must be established where an untrusted source reaches a process"})
    for c in tm.components:
        if kinds[c.name.lower()] == "datastore" and any(
                f.destination.lower() == c.name.lower() and _SENSITIVE.search(f.data) for f in tm.data_flows):
            out.append({"rule": "unencrypted-asset", "cwe": "CWE-311", "element": c.name,
                        "expected": ["Information Disclosure"], "met": _has(tm, c.name, "Information Disclosure"),
                        "why": "the store receives credentials or personal/payment data"})
    return out


# --------------------------------------------------------------------------- reference ids

_ID = re.compile(r"\b(CWE-\d+|CAPEC-\d+|AML\.T\d{4}(?:\.\d{3})?|ASVS-\d+\.\d+\.\d+)\b", re.I)


@lru_cache(maxsize=1)
def _tables() -> dict:
    ids = json.loads((DATA_ROOT / "third_party" / "mitre" / "ids.json").read_text(encoding="utf-8"))
    from .policy import load_policies
    asvs = {p.id.upper() for p in load_policies(DATA_ROOT / "policies" / "asvs_5.0.yaml")}
    return {"cwe": set(ids["cwe"]), "capec": set(ids["capec"]), "atlas": set(ids["atlas"]), "asvs": asvs}


def reference_problems(tm: ThreatModel) -> dict:
    """{"checked": n, "unknown": [(threat id, reference)]} for the ids found in the threats' `references`. ASVS ids are
    only in the form of our own policy ids ("ASVS-8.3.1", ASVS 5.0); other spellings of ASVS ids are not looked at."""
    tables, checked, unknown = _tables(), 0, []
    for t in tm.threats:
        for ref in t.references:
            for m in _ID.finditer(ref):
                token = m.group(1).upper()
                checked += 1
                if token.startswith("CWE-"):
                    ok = token[4:] in tables["cwe"]
                elif token.startswith("CAPEC-"):
                    ok = token[6:] in tables["capec"]
                elif token.startswith("AML."):
                    ok = token in tables["atlas"]
                else:
                    ok = token in tables["asvs"]
                if not ok:
                    unknown.append((t.id, m.group(1)))
    return {"checked": checked, "unknown": unknown}


def run_checks(tm: ThreatModel) -> dict:
    """Everything above in one dict (stored on the threat model and shown in the report)."""
    cells = expected_cells(tm)
    miss = missing_cells(tm)
    rules = structural_checks(tm)
    refs = reference_problems(tm)
    return {"stride_cells": {"expected": len(cells), "missing": [list(m) for m in miss]},
            "rules": rules, "references": {"checked": refs["checked"], "unknown": [list(u) for u in refs["unknown"]]}}
