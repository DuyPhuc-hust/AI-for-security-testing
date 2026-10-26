"""Threat catalog for module 3, from OWASP pytm's threat library (third_party/pytm/threats.json, MIT,
(c) 2018 Main Project Contributors - see THIRD_PARTY_NOTICES.md): 113 attack patterns (CAPEC-derived) tagged with the
kind of element they target (Server, Process, Datastore, Dataflow, ExternalEntity, Lambda, LLM, Agent).

The catalog file is pytm's, unmodified. We do not execute pytm's `condition` expressions (they query pytm's own
Python model objects, which secai does not have); we use the descriptive fields only. Two uses:

* `catalog_block`: an optional compact list of high-severity catalog threats for the kinds of component in play,
  appended to the threat-model prompt as "consider these" (the prompt still says: report only what the design
  supports).
* `library_gaps`: a deterministic, LLM-free completeness check run AFTER the model - which high-severity catalog
  threats for these components does the generated threat model not appear to address? A gap is a prompt to look,
  not a finding: the catalog is generic and the match is by shared CAPEC/CWE ids or title words.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .models import ThreatModel

CATALOG_FILE = Path(__file__).resolve().parent.parent / "third_party" / "pytm" / "threats.json"
SEVERITY_RANK = {"Very High": 4, "High": 3, "Medium": 2, "Low": 1, "Very Low": 0}

# component text -> pytm target types. Order does not matter; a component can map to several.
_KIND_PATTERNS = [
    ("Server", r"web|api|server|service|backend|gateway|app\b|application|frontend|portal|site|proxy|cdn|microservice"),
    ("Process", r"process|worker|job|daemon|service|backend|batch|handler|processor|queue|broker|consumer"),
    ("Datastore", r"data.?base|\bdb\b|sql|store|storage|cache|bucket|redis|s3|file system|volume|warehouse|index"),
    ("ExternalEntity", r"external|third.?party|partner|vendor|saas|provider|payment|identity provider|idp|sso"),
    ("Actor", r"user|customer|admin|actor|operator|attacker|client|browser|mobile|person|employee"),
    ("Lambda", r"lambda|serverless|function|edge worker|cloud function"),
    ("LLM", r"llm|language model|model|chatbot|assistant|copilot|\bai\b|genai|rag|embedding|prompt"),
    ("Agent", r"agent|tool.?call|mcp|autonomous|orchestrat"),
]
_STOP = {"via", "using", "through", "of", "the", "in", "to", "and", "or", "a", "an", "on", "for", "with", "by", "from",
         "attack", "attacks", "targeting", "based", "leveraging", "exploiting", "abuse", "use", "usage"}


@dataclass
class LibThreat:
    sid: str
    title: str
    targets: list[str]
    details: str
    severity: str
    likelihood: str
    mitigations: str
    capec: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)

    @property
    def rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, 0)


@lru_cache(maxsize=2)
def load_catalog(path: Path = CATALOG_FILE) -> list[LibThreat]:
    out = []
    for t in json.loads(Path(path).read_text(encoding="utf-8")):
        if t.get("DEPRECATED"):
            continue
        refs = t.get("references", "")
        out.append(LibThreat(
            sid=t["SID"], title=t["description"], targets=list(t["target"]), details=t.get("details", ""),
            severity=t.get("severity", "Medium"), likelihood=t.get("Likelihood Of Attack") or "",
            mitigations=t.get("mitigations", ""),
            capec=re.findall(r"capec\.mitre\.org/data/definitions/(\d+)", refs),
            cwe=re.findall(r"cwe\.mitre\.org/data/definitions/(\d+)", refs)))
    return out


def target_types(kind: str, name: str = "") -> set[str]:
    text = f"{kind} {name}".lower()
    types = {t for t, rx in _KIND_PATTERNS if re.search(rx, text)}
    if "ExternalEntity" in types and re.search(r"external|third.?party|partner|vendor|saas", text):
        types -= {"Server", "Process"}       # a provider we call is not a server we operate
    return types


def applicable_types(model: ThreatModel) -> set[str]:
    types: set[str] = set()
    for c in model.components:
        types |= target_types(c.kind, c.name)
    if model.data_flows:
        types.add("Dataflow")
    return types


def _words(text: str) -> set[str]:
    return {w.rstrip("s") for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in _STOP and len(w) > 2}


def _ids(refs: list[str], prefix: str) -> set[str]:
    return {m for r in refs for m in re.findall(rf"{prefix}[- ]?(\d+)", r, re.IGNORECASE)}


def covered_by(lib: LibThreat, model: ThreatModel) -> str | None:
    """Which threat of the generated model appears to address `lib` (by id), or None."""
    title = _words(lib.title)
    for t in model.threats:
        if (set(lib.cwe) & _ids(t.references, "CWE")) or (set(lib.capec) & _ids(t.references, "CAPEC")):
            return t.id
        if title and len(title & _words(f"{t.title} {t.description}")) / len(title) >= 0.6:
            return t.id
    return None


def library_gaps(model: ThreatModel, catalog: list[LibThreat] | None = None, min_rank: int = 3) -> list[dict]:
    """High-severity catalog threats for the component kinds in `model` that no threat of `model` appears to cover,
    worst first. Deterministic and cheap; a gap is a prompt to look, not a finding."""
    catalog = catalog if catalog is not None else load_catalog()
    types = applicable_types(model)
    gaps = [{"sid": lib.sid, "title": lib.title, "severity": lib.severity, "likelihood": lib.likelihood,
             "targets": lib.targets, "mitigation": lib.mitigations[:240], "capec": lib.capec, "cwe": lib.cwe}
            for lib in catalog if lib.rank >= min_rank and types & set(lib.targets) and covered_by(lib, model) is None]
    return sorted(gaps, key=lambda g: (-SEVERITY_RANK[g["severity"]], g["sid"]))


def catalog_block(types: set[str] | None = None, per_type: int = 6) -> str:
    """Prompt text: the most severe catalog threats per element type (`types=None` -> all kinds), one line each."""
    types = types or {"Server", "Process", "Datastore", "Dataflow", "ExternalEntity", "LLM", "Agent"}
    lines = []
    for ty in sorted(types):
        top = sorted((t for t in load_catalog() if ty in t.targets), key=lambda t: (-t.rank, t.sid))[:per_type]
        lines += [f"- [{ty}] {t.title} (capec: {', '.join(t.capec) or '-'})" for t in top]
    return ("# Reference threat catalog (OWASP pytm, generic - consider each, but report a threat ONLY if THIS design "
            "supports it and cite the design text)\n" + "\n".join(lines) + "\n\n") if lines else ""
