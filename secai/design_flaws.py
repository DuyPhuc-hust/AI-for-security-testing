"""The 19 security design flaws (policies/design_flaws.yaml) mapped to catalog policies: which flaws a policy selection
checks, which it only touches, and which no policy checks at all. Also the OSCAL export of the catalog and a preset.

OSCAL (NIST's Open Security Controls Assessment Language) is the machine-readable format that compliance tools exchange:
the catalog is a `catalog` document, a preset is a `profile` that imports it and includes the preset's controls. The
documents follow the OSCAL 1.1.2 JSON layout; checked 2026-10-31 against NIST's oscal_catalog_schema.json and oscal_profile_schema.json (v1.1.2, draft-07; the Unicode letter class in two patterns approximated as Latin letters): 0 errors; compliance-trestle (IBM) imports both files and reports them VALID.
Ids are deterministic (uuid5), so exporting twice gives the same file.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import yaml

from .models import Policy
from .paths import DATA_ROOT

FLAWS = DATA_ROOT / "policies" / "design_flaws.yaml"
OSCAL_VERSION = "1.1.2"
_NS = uuid.UUID("5d0c3a7e-3b1c-4d57-9a43-1f2b8c6e9a10")


def load_flaws(path: Path = FLAWS) -> list[dict]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["flaws"]


def coverage(policies: list[Policy], flaws: list[dict] | None = None) -> dict:
    """For each flaw: `direct` / `partial` = the selected policies that check it, `status` = checked | touched | gap.
    `unmapped` = selected policies that address none of the 19 flaws (they are about other things, e.g. headers)."""
    flaws = load_flaws() if flaws is None else flaws
    have = {p.id for p in policies}
    rows, used = [], set()
    for f in flaws:
        direct, partial = [i for i in f["direct"] if i in have], [i for i in f["partial"] if i in have]
        used.update(direct, partial)
        rows.append({"id": f["id"], "name": f["name"], "direct": direct, "partial": partial,
                     "status": "checked" if direct else "touched" if partial else "gap"})
    n = len(rows)
    return {"flaws": rows, "checked": sum(r["status"] == "checked" for r in rows),
            "touched": sum(r["status"] == "touched" for r in rows), "gaps": sum(r["status"] == "gap" for r in rows),
            "total": n, "unmapped": sorted(have - used)}


def coverage_markdown(cov: dict, label: str = "") -> str:
    md = [f"# Design-flaw coverage{' - ' + label if label else ''}", "",
          f"{cov['checked']} of {cov['total']} design flaws have a policy that checks them directly, {cov['touched']} are only "
          f"touched, {cov['gaps']} have no policy. The mapping is our own and not yet human-reviewed.", "",
          "| Flaw | Name | Status | Direct | Partial |", "|---|---|---|---|---|"]
    md += [f"| {r['id']} | {r['name']} | {r['status']} | {', '.join(r['direct']) or '-'} | {', '.join(r['partial']) or '-'} |"
           for r in cov["flaws"]]
    if cov["unmapped"]:
        md += ["", "Selected policies that address none of the 19 flaws: " + ", ".join(cov["unmapped"]) + "."]
    return "\n".join(md) + "\n"


def _id(*parts: str) -> str:
    return str(uuid.uuid5(_NS, "/".join(parts)))


def _control(p: Policy) -> dict:
    props = [{"name": "severity", "value": p.severity}, {"name": "category", "value": p.category},
             {"name": "applies-to", "value": ",".join(p.applies_to)}]
    props += [{"name": "cwe", "value": c} for c in p.cwe]
    parts = [{"id": f"{p.id}_stmt", "name": "statement", "prose": p.requirement}]
    if p.compliance_criteria:
        parts.append({"id": f"{p.id}_obj", "name": "assessment-objective", "prose": p.compliance_criteria})
    if p.not_applicable_when:
        parts.append({"id": f"{p.id}_na", "name": "guidance", "prose": "Not applicable when: " + p.not_applicable_when})
    ctrl = {"id": p.id, "title": p.title, "props": props, "parts": parts}
    if p.references:
        ctrl["props"] += [{"name": "reference", "value": r} for r in p.references]
    return ctrl


def oscal_catalog(policies: list[Policy], title: str = "secai policy catalog", version: str = "1") -> dict:
    """An OSCAL catalog: one group per category, one control per policy."""
    groups: dict[str, list[dict]] = {}
    for p in policies:
        groups.setdefault(p.category, []).append(_control(p))
    doc = {"uuid": _id("catalog", title),
           "metadata": {"title": title, "last-modified": "2026-01-01T00:00:00Z", "version": version,
                        "oscal-version": OSCAL_VERSION}}
    if groups:                                    # OSCAL requires at least one group when the key is present
        doc["groups"] = [{"id": re.sub(r"[^A-Za-z0-9_.-]+", "-", cat).strip("-") or "general",     # OSCAL ids hold no spaces
                          "title": cat.replace("-", " ").title(), "controls": ctrls}
                         for cat, ctrls in sorted(groups.items())]
    return {"catalog": doc}


def oscal_profile(preset_id: str, selected: list[Policy], catalog_href: str = "catalog.oscal.json",
                  catalog_title: str = "secai policy catalog") -> dict:
    """An OSCAL profile: imports the catalog and keeps only the preset's controls."""
    if not selected:
        raise ValueError("an OSCAL profile needs at least one control; the preset selects none")
    return {"profile": {
        "uuid": _id("profile", preset_id),
        "metadata": {"title": f"secai preset {preset_id}", "last-modified": "2026-01-01T00:00:00Z", "version": "1",
                     "oscal-version": OSCAL_VERSION},
        "imports": [{"href": catalog_href, "include-controls": [{"with-ids": [p.id for p in selected]}]}]}}
