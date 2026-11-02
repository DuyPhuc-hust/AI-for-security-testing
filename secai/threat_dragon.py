"""Export of module 3's threat model as an OWASP Threat Dragon v2 file (`*.tdmodel.json`, openable in Threat Dragon).

Deterministic, no LLM. The layout is a simple grid (Threat Dragon lets the user drag things around); what matters is
that components, data flows and threats survive the trip, and that the file validates against Threat Dragon's own v2
JSON schema (`third_party/threat-dragon/threat-dragon-v2.schema.json`, Apache-2.0, OWASP Threat Dragon).
"""

from __future__ import annotations

import re
import uuid

from .models import ThreatModel
from .threat_checks import component_type, is_log, norm_name, _flow_ends, _targets

VERSION = "2.4.0"
_SEVERITY = {"critical": "High", "high": "High", "medium": "Medium", "low": "Low", "info": "Low"}
_BOX = {"process": (160, 80), "store": (160, 80), "actor": (160, 80)}
_COLS, _GAP_X, _GAP_Y = 3, 120, 120


def _shape(c) -> tuple[str, str]:
    kind = component_type(c)                       # what the model stated, else a whole-word guess (secai.threat_checks)
    return {"datastore": ("store", "tm.Store"), "external": ("actor", "tm.Actor")}.get(kind, ("process", "tm.Process"))


def _id(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "secai-threat-dragon/" + seed))


def _target(text: str, by_name: dict[str, str], by_flow: dict[tuple[str, str], str]) -> str | None:
    """The cell a threat belongs to: the flow it names ("A -> B"), else the component it names whole; none otherwise. A
    substring of a name, or an empty name, is not a match."""
    ends = _flow_ends(text)
    if ends:
        return by_flow.get(ends)
    for name in _targets(text):
        if name and name in by_name:
            return by_name[name]
    return None


def _description(tm: ThreatModel, undrawn: list[str]) -> str:
    """The summary text, with what a diagram has no place for: trust boundaries, assumptions, what stays unaddressed and the
    flows that could not be drawn (their endpoints are not components)."""
    parts = [tm.system_summary]
    for label, items in (("Trust boundaries", tm.trust_boundaries), ("Assumptions", tm.assumptions),
                         ("Still unaddressed", tm.unaddressed), ("Data flows not drawn (an endpoint is not a component)", undrawn)):
        if items:
            parts.append(f"{label}: " + "; ".join(items))
    return "\n\n".join(parts)


def to_threat_dragon(tm: ThreatModel, title: str = "secai threat model") -> dict:
    cells: list[dict] = []
    by_name: dict[str, str] = {}
    for i, c in enumerate(tm.components):
        shape, ttype = _shape(c)
        w, h = _BOX[shape]
        cid = _id(f"component/{i}/{c.name}")                 # the index keeps two components of one name apart
        by_name.setdefault(norm_name(c.name), cid)
        cells.append({
            "id": cid, "shape": shape, "zIndex": i + 1, "visible": True,
            "position": {"x": 60 + (i % _COLS) * (w + _GAP_X), "y": 60 + (i // _COLS) * (h + _GAP_Y)},
            "size": {"width": w, "height": h},
            "attrs": {"body": {"stroke": "#333333", "strokeWidth": 1.5, "strokeDasharray": None}},
            "data": {"type": ttype, "name": c.name, "description": f"{c.kind} ({c.trust_zone})", "hasOpenThreats": False,
                     "outOfScope": False, "privilegeLevel": c.trust_zone, "threats": [],
                     **({"isALog": is_log(c)} if shape == "store" else {})}})
    by_cell = {c["id"]: c for c in cells}

    n = len(cells)
    by_flow: dict[tuple[str, str], str] = {}
    undrawn: list[str] = []
    for j, f in enumerate(tm.data_flows):
        src, dst = by_name.get(norm_name(f.source)), by_name.get(norm_name(f.destination))
        if not src or not dst:
            undrawn.append(f"{f.source} -> {f.destination} ({f.data})")       # cannot be drawn, but is said in the summary
            continue
        n += 1
        fid = _id(f"flow/{j}/{f.source}/{f.destination}")
        by_flow.setdefault((norm_name(f.source), norm_name(f.destination)), fid)
        cells.append({
            "id": fid, "shape": "flow", "zIndex": n, "visible": True,
            "source": {"cell": src}, "target": {"cell": dst}, "vertices": [],
            "attrs": {"line": {"stroke": "#333333", "strokeWidth": 1.5, "strokeDasharray": None,
                               "targetMarker": {"name": "block"}}},
            "labels": [{"attrs": {"text": {"text": f.data}}}],
            "data": {"type": "tm.Flow", "name": f"{f.data} ({f.protocol})"
                                               + (" [encryption not stated]" if f.encrypted == "unknown" else ""), "protocol": f.protocol,
                     "isEncrypted": f.encrypted == "yes", "isPublicNetwork": f.crosses_trust_boundary,
                     "hasOpenThreats": False, "threats": []}})

    by_cell = {c["id"]: c for c in cells}
    number, unplaced = 0, []
    for k, t in enumerate(tm.threats):
        number += 1
        tid = _id(f"threat/{k}/{t.id}")
        threat = {"id": tid, "threatId": tid, "number": number,
                  "title": t.title, "type": t.stride, "modelType": "STRIDE", "status": "Open",
                  "severity": _SEVERITY[t.severity],
                  "description": f"{t.description}\n\nDesign evidence: {t.design_evidence}",
                  "mitigation": t.mitigation, "score": f"{t.severity} severity; {t.likelihood} likelihood / {t.impact} impact"}
        cid = _target(t.component, by_name, by_flow)
        if cid is None:
            unplaced.append(threat)
            continue
        by_cell[cid]["data"]["threats"].append(threat)
        by_cell[cid]["data"]["hasOpenThreats"] = True

    if unplaced:   # threats about a data flow or the system as a whole: kept visible on a note rather than dropped
        n += 1
        cells.append({"id": _id("unplaced"), "shape": "actor", "zIndex": n, "visible": True,
                      "position": {"x": 60, "y": 60 + ((len(tm.components) // _COLS) + 1) * (_BOX["actor"][1] + _GAP_Y)},
                      "size": {"width": 160, "height": 80},
                      "attrs": {"body": {"stroke": "#999999", "strokeWidth": 1.5, "strokeDasharray": "4 2"}},
                      "data": {"type": "tm.Actor", "name": "System-wide threats", "hasOpenThreats": True,
                               "outOfScope": False, "threats": unplaced}})

    return {"version": VERSION,
            "summary": {"title": title, "owner": "secai", "description": _description(tm, undrawn)},
            "detail": {"contributors": [], "diagramTop": 1, "reviewer": "", "threatTop": number,
                       "diagrams": [{"id": 0, "title": "Main data flow diagram", "diagramType": "STRIDE",
                                     "placeholder": "New STRIDE diagram description", "thumbnail": "./public/content/images/thumbnail.stride.jpg",
                                     "version": VERSION, "cells": cells}]}}
