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

# When the model did not say what kind of element a component is (`Component.element_type` unknown), guess from the words of
# its kind, whole words only: a substring test made "login page" a data store ("log") and "Payment service" an external
# entity. Order matters: a strong external marker, then a store, then a process word, then an actor word, else process.
_EXTERNAL_STRONG = re.compile(r"\b(external|third.?party|partner|vendor|saas|identity provider|idp|sso|provider)\b", re.I)
_STORE = re.compile(r"\b(database|db|sql|nosql|datastore|data store|data lake|bucket|redis|s3|file ?system|volume|cache|"
                    r"warehouse|queue|storage|repository|blob store)\b", re.I)
_LOG = re.compile(r"\b(logs?|audit (?:log|trail)s?|log (?:store|server|file)s?|siem)\b", re.I)
_PROCESS = re.compile(r"\b(service|api|server|app|application|panel|page|gateway|function|lambda|worker|backend|frontend|"
                      r"portal|spa|site|controller|handler|job|scheduler|proxy|broker)\b", re.I)
_ACTOR = re.compile(r"\b(user|customer|end.?user|admin(?:istrator)?|operator|employee|person|human|attacker|actor|browser)\b", re.I)
_SENSITIVE = re.compile(r"\b(password|credential|secret|token|api.?key|card|payment|pii|personal|ssn|medical|session|"
                        r"private key|account|health (?:data|record|information))s?\b", re.I)
_UNTRUSTED_ZONE = re.compile(r"(?<!non-)(?<!non )\b(internet|public|external|untrusted|third.?party|client)\b", re.I)


def _guess(text: str) -> str:
    if _EXTERNAL_STRONG.search(text):
        return "external"
    if _STORE.search(text) or _LOG.search(text):
        return "datastore"
    if _PROCESS.search(text):
        return "process"
    if _ACTOR.search(text):
        return "external"
    return "process"


def element_type(kind: str, name: str = "") -> str:
    """The guess from words alone (see above); the model's own `element_type` is preferred by `component_type`."""
    return _guess(kind if kind.strip() else name)


def component_type(c) -> str:
    """process | datastore | external: what the model stated for the component, else a whole-word guess from its kind."""
    return c.element_type if c.element_type != "unknown" else element_type(c.kind, c.name)


def is_log(c) -> bool:
    """A datastore that is a log or audit trail: Repudiation applies to it too (the Microsoft table, Threat Dragon's isALog)."""
    return component_type(c) == "datastore" and (c.is_log or (c.element_type == "unknown" and bool(_LOG.search(c.kind or c.name))))


# --------------------------------------------------------------------------- naming
# A threat names its element in free text. It counts for an element only when the name matches whole, after lower-casing and
# dropping a parenthetical: "Payment API Gateway" is not "API", "Feedback form" is not "DB", and a threat on the flow
# "User -> Web" is not a threat on the component User or on the component Web.

_ARROW = re.compile(r"\s*(?:->|→|=>)\s*")
_LIST = re.compile(r"\s*(?:,|;|/|&|\band\b)\s*", re.I)


def norm_name(text: str) -> str:
    return re.sub(r"[\s_]+", " ", re.sub(r"\([^)]*\)", " ", text.lower())).strip(" .:-")


def _flow_ends(text: str) -> tuple[str, str] | None:
    parts = _ARROW.split(text.strip())
    return (norm_name(parts[0]), norm_name(parts[1])) if len(parts) == 2 else None


def _targets(text: str) -> set[str]:
    """The component names a threat's `component` text refers to: the whole text, or the parts of a list ("Web, API")."""
    if _flow_ends(text):
        return set()
    return {norm_name(text)} | {norm_name(p) for p in _LIST.split(text) if p.strip()}


class Coverage:
    """Which (category, component) and (category, flow) pairs hold a threat: built once, looked up in constant time."""

    def __init__(self, tm: ThreatModel):
        self.comp: dict[str, set[str]] = {}
        self.flow: dict[str, set[tuple[str, str]]] = {}
        for t in tm.threats:
            ends = _flow_ends(t.component)
            if ends:
                self.flow.setdefault(t.stride, set()).add(ends)
            else:
                self.comp.setdefault(t.stride, set()).update(_targets(t.component))

    def has(self, element: str, *categories: str) -> bool:
        ends = _flow_ends(element)
        if ends:
            return any(ends in self.flow.get(cat, ()) for cat in categories)
        return any(norm_name(element) in self.comp.get(cat, ()) for cat in categories)


def covers(threat_component: str, element: str) -> bool:
    """Does a threat whose `component` text is this name count for the element (a component, or "src -> dst")?"""
    ends = _flow_ends(element)
    if ends:
        return _flow_ends(threat_component) == ends
    return norm_name(element) in _targets(threat_component)


def ruled_out_key(element: str, category: str = "") -> str:
    ends = _flow_ends(element)
    name = f"{ends[0]} -> {ends[1]}" if ends else norm_name(element)
    return f"{name}|{category.lower()}"


def is_ruled_out(tm: ThreatModel, element: str, category: str = "") -> bool:
    """The completeness pass gave a reason for this cell (or for the whole element). Only code writes `ruled_out`."""
    return ruled_out_key(element, category) in tm.ruled_out or (bool(category) and ruled_out_key(element) in tm.ruled_out)


def expected_cells(tm: ThreatModel) -> list[tuple[str, str, str]]:
    """(element label, element type, STRIDE category) for every cell that applies: components, and the data flows that
    cross a trust boundary (flows inside one boundary are not required to have a threat, as in the completeness pass)."""
    cells = []
    for c in tm.components:
        kind = component_type(c)
        applies = APPLIES[kind] | ({"Repudiation"} if is_log(c) else set())
        cells += [(c.name, kind, cat) for cat in STRIDE_CATEGORIES if cat in applies]
    for f in tm.data_flows:
        if f.crosses_trust_boundary:
            label = f"{f.source} -> {f.destination}"
            cells += [(label, "flow", cat) for cat in STRIDE_CATEGORIES if cat in APPLIES["flow"]]
    return cells


def missing_cells(tm: ThreatModel) -> list[tuple[str, str, str]]:
    """The applicable (element, type, category) cells with no threat of that category naming the element and no reason
    given by the completeness pass (`ruled_out`)."""
    cov = Coverage(tm)
    return [(e, k, cat) for e, k, cat in expected_cells(tm) if not cov.has(e, cat) and not is_ruled_out(tm, e, cat)]


def structural_checks(tm: ThreatModel) -> list[dict]:
    """Each: rule (Threagile id), cwe, element, expected (STRIDE categories), met (bool), why."""
    kinds = {norm_name(c.name): component_type(c) for c in tm.components}
    zones: dict[str, str] = {}
    for c in tm.components:
        zones.setdefault(norm_name(c.name), c.trust_zone)
    cov = Coverage(tm)
    has = cov.has
    out = []
    for f in tm.data_flows:
        label = f"{f.source} -> {f.destination}"
        src, dst = norm_name(f.source), norm_name(f.destination)
        sensitive = bool(_SENSITIVE.search(f.data))
        if (f.encrypted == "no" and (f.crosses_trust_boundary or sensitive)) or \
                (f.encrypted == "unknown" and f.crosses_trust_boundary and sensitive):
            stated = "over " + (f.protocol or "an unencrypted channel") if f.encrypted == "no" else "and the design does not say if it is encrypted"
            out.append({"rule": "unencrypted-communication", "cwe": "CWE-319", "element": label,
                        "expected": ["Information Disclosure", "Tampering"],
                        "met": has(label, "Information Disclosure", "Tampering"),
                        "why": f"the flow carries {f.data or 'data'} {stated}"})
        if f.crosses_trust_boundary and kinds.get(dst) == "datastore":
            out.append({"rule": "unguarded-direct-datastore-access", "cwe": "CWE-501", "element": label,
                        "expected": ["Elevation of Privilege", "Tampering", "Information Disclosure"],
                        "met": has(label, "Elevation of Privilege", "Tampering", "Information Disclosure")
                               or has(f.destination, "Elevation of Privilege", "Tampering", "Information Disclosure"),
                        "why": "a flow reaches a data store directly across a trust boundary"})
        if f.crosses_trust_boundary and (_UNTRUSTED_ZONE.search(zones.get(src, "")) or kinds.get(src) == "external") \
                and kinds.get(dst) == "process":
            out.append({"rule": "dos-risky-access-across-trust-boundary", "cwe": "CWE-400", "element": label,
                        "expected": ["Denial of Service"], "met": has(label, "Denial of Service")
                        or has(f.destination, "Denial of Service"),
                        "why": "an untrusted source reaches a process across a trust boundary"})
            out.append({"rule": "missing-authentication", "cwe": "CWE-306", "element": label,
                        "expected": ["Spoofing", "Elevation of Privilege"],
                        "met": has(label, "Spoofing", "Elevation of Privilege")
                        or has(f.destination, "Spoofing", "Elevation of Privilege"),
                        "why": "who is calling must be established where an untrusted source reaches a process"})
    receives_secrets = {norm_name(f.destination) for f in tm.data_flows if _SENSITIVE.search(f.data)}
    for c in tm.components:
        if kinds[norm_name(c.name)] == "datastore" and norm_name(c.name) in receives_secrets:
            out.append({"rule": "unencrypted-asset", "cwe": "CWE-311", "element": c.name,
                        "expected": ["Information Disclosure"], "met": has(c.name, "Information Disclosure"),
                        "why": "the store receives credentials or personal/payment data"})
    return out


# --------------------------------------------------------------------------- reference ids

_ID = re.compile(r"\b(CWE-\d+|CAPEC-\d+|AML\.T\d{4}(?:\.\d{3})?|ASVS-\d+\.\d+\.\d+)\b", re.I)


@lru_cache(maxsize=1)
def _tables() -> dict | None:
    """None when the reference data can't be loaded (missing/corrupt file) - found by review, 2026-11-17: this
    used to be unguarded, so one bad data file crashed threat_model() for every caller, not just the ones
    actually asking for reference-id checking."""
    try:
        ids = json.loads((DATA_ROOT / "third_party" / "mitre" / "ids.json").read_text(encoding="utf-8"))
        from .policy import load_policies
        asvs = {p.id.upper() for p in load_policies(DATA_ROOT / "policies" / "asvs_5.0.yaml")}
        return {"cwe": set(ids["cwe"]), "capec": set(ids["capec"]), "atlas": set(ids["atlas"]), "asvs": asvs}
    except (OSError, ValueError, KeyError):
        return None


def reference_problems(tm: ThreatModel) -> dict:
    """{"checked": n, "unknown": [(threat id, reference)]} for the ids found in the threats' `references`. ASVS ids are
    only in the form of our own policy ids ("ASVS-8.3.1", ASVS 5.0); other spellings of ASVS ids are not looked at.
    Nothing is checked (not "everything is unknown") if the reference data itself failed to load."""
    tables = _tables()
    if tables is None:
        return {"checked": 0, "unknown": []}
    checked, unknown = 0, []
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


# --------------------------------------------------------------------------- LLM components
# A component that calls a language model has threats STRIDE alone does not name (prompt injection, excessive agency, ...).
# tachi (Apache-2.0, davidmatousek/tachi, schemas/coverage-checklists.yaml) adds a required category to a component its keywords
# show to be an LLM process, and mycelium (MIT, haabe/mycelium) keeps the OWASP LLM Top 10 tag in a field of its own next to STRIDE;
# both are rewritten here. The check is a prompt to look, not a finding: it lists which of the ten items no threat names.

LLM_ITEMS = tuple(f"LLM{n:02d}" for n in range(1, 11))
_LLM_COMPONENT = re.compile(r"\b(llm|llms|language model|gpt|claude|gemini|llama|mistral|chatbot|inference|generative ai|"
                            r"copilot|ai (?:assistant|agent|model))\b", re.I)


def llm_components(tm: ThreatModel) -> list[str]:
    """Names of the components that, by the words of their name or kind, call a language model."""
    return [c.name for c in tm.components if _LLM_COMPONENT.search(f"{c.name} {c.kind}")]


def llm_check(tm: ThreatModel) -> dict:
    """{"components": [{"element", "covered": [LLMnn], "missing": [LLMnn]}], "invalid": [(threat id, value)]}: per LLM component, which
    OWASP LLM Top 10 items a threat naming it carries, and which none does; a tag that is not LLM01..LLM10 is listed as invalid."""
    invalid = [(t.id, t.owasp_llm) for t in tm.threats if t.owasp_llm.strip() and t.owasp_llm.strip().upper() not in LLM_ITEMS]
    rows = []
    for name in llm_components(tm):
        got = sorted({t.owasp_llm.strip().upper() for t in tm.threats
                      if covers(t.component, name) and t.owasp_llm.strip().upper() in LLM_ITEMS})
        rows.append({"element": name, "covered": got, "missing": [i for i in LLM_ITEMS if i not in got]})
    return {"components": rows, "invalid": [list(x) for x in invalid]}


# OWASP Top 10 for Agentic Applications (ASI01..ASI10). The ids and the pairing of an item with the kind of component it concerns are written
# here from the published list; the pairing idea (an architecture pattern detected by keyword forces specific items, instead of asking all ten of
# every component) is mrwadams/stride-gpt's agentic card (MIT, `core/prompts/threat_model/agentic.md`). No text is copied.
ASI_ITEMS = tuple(f"ASI{n:02d}" for n in range(1, 11))
_AGENT_COMPONENT = re.compile(r"\b(agents?|agentic|orchestrators?|planner|mcp|tool servers?|plugins?|ai (?:assistant|agent)|copilot|autonomous)\b", re.I)
# every agent: goal hijack, identity and privilege, the human who trusts it; a pattern in the name or kind adds what it brings
_ASI_ALWAYS = ("ASI01", "ASI03", "ASI09")
_ASI_PATTERNS = (
    (re.compile(r"\b(memory|vector|embedding|rag|context store|knowledge base)\b", re.I), ("ASI06",)),
    (re.compile(r"\b(mcp|tools?|plugins?|function[- ]calling|api gateway)\b", re.I), ("ASI02", "ASI04")),
    (re.compile(r"\b(code (?:execution|interpreter)|sandbox|interpreter|shell|notebook)\b", re.I), ("ASI05",)),
    (re.compile(r"\b(orchestrators?|multi-?agent|swarm|agents?)\b", re.I), ("ASI07", "ASI08", "ASI10")),
)


def asi_components(tm: ThreatModel) -> list[tuple[str, list[str]]]:
    """[(component name, ASI items that concern it)] for each component that is an agent or part of one (by the words of its name or kind)."""
    out = []
    for c in tm.components:
        text = f"{c.name} {c.kind}"
        if _AGENT_COMPONENT.search(text) or any(rx.search(text) for rx, _ in _ASI_PATTERNS[:3]):
            items = list(_ASI_ALWAYS if _AGENT_COMPONENT.search(text) else ())
            for rx, add in _ASI_PATTERNS:
                if rx.search(text):
                    items += [i for i in add if i not in items]
            out.append((c.name, sorted(items)))
    return out


def asi_check(tm: ThreatModel) -> dict:
    """Like `llm_check` for the agentic list, but a component is asked only about the items its kind brings: {"components": [{"element",
    "relevant", "covered", "missing"}], "invalid": [(threat id, value)]}."""
    invalid = [(t.id, t.owasp_asi) for t in tm.threats if t.owasp_asi.strip() and t.owasp_asi.strip().upper() not in ASI_ITEMS]
    rows = []
    for name, relevant in asi_components(tm):
        got = sorted({t.owasp_asi.strip().upper() for t in tm.threats if covers(t.component, name) and t.owasp_asi.strip().upper() in ASI_ITEMS})
        rows.append({"element": name, "relevant": relevant, "covered": got, "missing": [i for i in relevant if i not in got]})
    return {"components": rows, "invalid": [list(x) for x in invalid]}


def run_checks(tm: ThreatModel) -> dict:
    """Everything above in one dict (stored on the threat model and shown in the report)."""
    cells = expected_cells(tm)
    miss = missing_cells(tm)
    rules = structural_checks(tm)
    refs = reference_problems(tm)
    cov = Coverage(tm)
    ruled = sum(1 for e, _, cat in cells if not cov.has(e, cat) and is_ruled_out(tm, e, cat))
    return {"stride_cells": {"expected": len(cells), "missing": [list(m) for m in miss], "ruled_out": ruled},
            "rules": rules, "references": {"checked": refs["checked"], "unknown": [list(u) for u in refs["unknown"]]},
            "llm": llm_check(tm), "asi": asi_check(tm)}
