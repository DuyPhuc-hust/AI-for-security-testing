"""Export of module 3's threat model as an OWASP Threat Dragon v2 file (`*.tdmodel.json`, openable in Threat Dragon).

Deterministic, no LLM. The layout is a simple grid (Threat Dragon lets the user drag things around); what matters is
that components, data flows and threats survive the trip, and that the file validates against Threat Dragon's own v2
JSON schema (`third_party/threat-dragon/threat-dragon-v2.schema.json`, Apache-2.0, OWASP Threat Dragon).
"""

from __future__ import annotations

import re
import uuid

from .models import ThreatModel

VERSION = "2.4.0"
_STORE = re.compile(r"database|\bdb\b|store|storage|queue|cache|bucket|\bfile", re.IGNORECASE)
_ACTOR = re.compile(r"user|client|browser|customer|admin|external|third|attacker|mobile|partner", re.IGNORECASE)
_SEVERITY = {"critical": "High", "high": "High", "medium": "Medium", "low": "Low", "info": "Low"}
_BOX = {"process": (160, 80), "store": (160, 80), "actor": (160, 80)}
_COLS, _GAP_X, _GAP_Y = 3, 120, 120


def _shape(kind: str) -> tuple[str, str]:
    if _STORE.search(kind):
        return "store", "tm.Store"
    if _ACTOR.search(kind):
        return "actor", "tm.Actor"
    return "process", "tm.Process"


def _id(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "secai-threat-dragon/" + seed))


def _target(name: str, by_name: dict[str, str]) -> str | None:
    """The cell a threat belongs to: the component it names, else a component whose name it mentions, else none."""
    low = name.strip().lower()
    for n, cid in by_name.items():
        if n.lower() == low:
            return cid
    for n, cid in by_name.items():
        if n.lower() in low or low in n.lower():
            return cid
    return None


def to_threat_dragon(tm: ThreatModel, title: str = "secai threat model") -> dict:
    cells: list[dict] = []
    by_name: dict[str, str] = {}
    for i, c in enumerate(tm.components):
        shape, ttype = _shape(c.kind)
        w, h = _BOX[shape]
        cid = _id(f"component/{c.name}")
        by_name[c.name] = cid
        cells.append({
            "id": cid, "shape": shape, "zIndex": i + 1, "visible": True,
            "position": {"x": 60 + (i % _COLS) * (w + _GAP_X), "y": 60 + (i // _COLS) * (h + _GAP_Y)},
            "size": {"width": w, "height": h},
            "attrs": {"body": {"stroke": "#333333", "strokeWidth": 1.5, "strokeDasharray": None}},
            "data": {"type": ttype, "name": c.name, "description": f"{c.kind} ({c.trust_zone})", "hasOpenThreats": False,
                     "outOfScope": False, "privilegeLevel": c.trust_zone, "threats": []}})
    by_cell = {c["id"]: c for c in cells}

    n = len(cells)
    for j, f in enumerate(tm.data_flows):
        src, dst = by_name.get(f.source), by_name.get(f.destination)
        if not src or not dst:
            continue                      # a flow between names that are not components cannot be drawn
        n += 1
        cells.append({
            "id": _id(f"flow/{j}/{f.source}/{f.destination}"), "shape": "flow", "zIndex": n, "visible": True,
            "source": {"cell": src}, "target": {"cell": dst}, "vertices": [],
            "attrs": {"line": {"stroke": "#333333", "strokeWidth": 1.5, "strokeDasharray": None,
                               "targetMarker": {"name": "block"}}},
            "labels": [{"attrs": {"text": {"text": f.data}}}],
            "data": {"type": "tm.Flow", "name": f"{f.data} ({f.protocol})", "protocol": f.protocol,
                     "isEncrypted": f.encrypted == "yes", "isPublicNetwork": f.crosses_trust_boundary,
                     "hasOpenThreats": False, "threats": []}})

    number, unplaced = 0, []
    for t in tm.threats:
        number += 1
        threat = {"id": _id(f"threat/{t.id}"), "threatId": _id(f"threat/{t.id}"), "number": number,
                  "title": t.title, "type": t.stride, "modelType": "STRIDE", "status": "Open",
                  "severity": _SEVERITY[t.severity],
                  "description": f"{t.description}\n\nDesign evidence: {t.design_evidence}",
                  "mitigation": t.mitigation, "score": f"{t.likelihood} likelihood / {t.impact} impact"}
        cid = _target(t.component, by_name)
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
            "summary": {"title": title, "owner": "secai", "description": tm.system_summary},
            "detail": {"contributors": [], "diagramTop": 1, "reviewer": "", "threatTop": number,
                       "diagrams": [{"id": 0, "title": "Main data flow diagram", "diagramType": "STRIDE",
                                     "placeholder": "New STRIDE diagram description", "thumbnail": "./public/content/images/thumbnail.stride.jpg",
                                     "version": VERSION, "cells": cells}]}}
