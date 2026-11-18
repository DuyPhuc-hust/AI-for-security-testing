"""A draw.io / diagrams.net file read as design text: components, data flows and trust boundaries in words, so the design pipeline can review a
diagram the way it reviews a document.

Idea from mrwadams/stride-gpt (MIT, `core/drawio_parser.py`: a swimlane or other container cell is a trust boundary, an edge is a data flow);
written here from scratch with the standard library only. The file is untrusted input: a document type declaration or an entity is refused
outright (no entity expansion, no external entity), the compressed `<diagram>` body is inflated with a size ceiling, and every label is
reduced to plain text. Anything the diagram does not say stays unsaid: a shape that is not recognised is just a component.
"""

from __future__ import annotations

import base64
import html
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zlib

MAX_INFLATED = 4_000_000
MAX_CELLS = 2000


class DrawioError(ValueError):
    pass


def _plain(value: str) -> str:
    text = re.sub(r"<br\s*/?>|</p>|</div>", " ", value or "", flags=re.I)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", text))).strip()


def _inflate(body: str) -> str:
    try:
        raw = zlib.decompressobj(-15).decompress(base64.b64decode(body.strip()), MAX_INFLATED + 1)
    except Exception as e:                                           # noqa: BLE001 - any malformed body is one error to the caller
        raise DrawioError(f"the diagram body is not a draw.io compressed diagram ({e.__class__.__name__})") from e
    if len(raw) > MAX_INFLATED:
        raise DrawioError("the diagram is over the size limit once decompressed")
    return urllib.parse.unquote(raw.decode("utf-8", errors="replace"))


def _guard(xml: str) -> None:
    if re.search(r"<!(?:DOCTYPE|ENTITY)", xml, re.I):
        raise DrawioError("the file declares a DOCTYPE or an entity, which is refused (entity expansion)")


def _cells(raw: bytes) -> list[ET.Element]:
    text = raw.decode("utf-8", errors="replace")
    _guard(text)
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise DrawioError(f"not a readable draw.io file ({e})") from e
    models = []
    diagrams = [root] if root.tag == "mxGraphModel" else root.findall(".//diagram")
    for d in diagrams:
        if d.tag == "mxGraphModel":
            models.append(d)
        elif d.find("mxGraphModel") is not None:
            models.append(d.find("mxGraphModel"))
        elif (d.text or "").strip():
            inner = _inflate(d.text)
            _guard(inner)
            try:
                models.append(ET.fromstring(inner))
            except ET.ParseError as e:
                raise DrawioError(f"the compressed diagram is not readable ({e})") from e
        break                                                                   # the first page: later pages are other diagrams
    cells = [c for m in models for c in m.iter("mxCell")]
    if len(cells) > MAX_CELLS:
        raise DrawioError(f"{len(cells)} cells is over the limit of {MAX_CELLS}")
    return cells


def _kind(style: str) -> str:
    s = style.lower()
    if re.search(r"cylinder|database|datastore|\bdb\b", s):
        return "data store"
    if re.search(r"umlactor|actor|cloud|\bperson\b|\buser\b", s):
        return "external actor"
    return "component"


def drawio_text(raw: bytes, name: str = "diagram") -> tuple[str, list[str]]:
    """(text, notes). Raises DrawioError for a file that is refused or unreadable."""
    cells = _cells(raw)
    by_id = {c.get("id"): c for c in cells if c.get("id")}                            # a cell without an id cannot be a parent (see zone())
    label = lambda c: _plain(c.get("value", ""))                                     # noqa: E731
    boundaries = {i: c for i, c in by_id.items() if c.get("vertex") == "1" and label(c)
                  and re.search(r"swimlane|container=1|group;|dashed=1;.*fillColor=none|rounded=1;.*dashed=1", c.get("style", ""), re.I)}
    edge_label = {c.get("parent"): label(c) for c in cells if c.get("vertex") == "1" and "edgelabel" in c.get("style", "").lower() and label(c)}
    nodes = {i: c for i, c in by_id.items() if c.get("vertex") == "1" and label(c) and i not in boundaries and "edgelabel" not in c.get("style", "").lower()}
    notes = []

    def zone(cell) -> str:
        p, seen = cell.get("parent"), set()
        while p in by_id and p not in seen:                                           # `seen`: a parent cycle in an untrusted file must end, not loop (found on a real file)
            if p in boundaries:
                return label(boundaries[p])
            seen.add(p)
            p = by_id[p].get("parent")
        return ""
    out = [f"# Architecture diagram ({name}, read from draw.io)", ""]
    if boundaries:
        out += ["## Trust boundaries (containers and swimlanes)"]
        for i, b in boundaries.items():
            inside = [label(n) for n in nodes.values() if zone(n) == label(b)]
            out += [f"- {label(b)}" + (f" contains: {', '.join(inside)}" if inside else " (empty)")]
        out += [""]
    out += ["## Components"]
    out += [f"- {label(n)} ({_kind(n.get('style', ''))}" + (f", inside {zone(n)}" if zone(n) else "") + ")" for n in nodes.values()]
    flows = []
    for c in cells:
        if c.get("edge") == "1":
            s, t = by_id.get(c.get("source")), by_id.get(c.get("target"))
            if s is None or t is None or not label(s) or not label(t):
                notes.append("an arrow with a loose end (no component at one side) was left out")
                continue
            crosses = zone(s) != zone(t)
            flows.append(f"- {label(s)} -> {label(t)}" + (f": {edge_label.get(c.get('id')) or label(c)}" if (edge_label.get(c.get("id")) or label(c)) else "")
                         + (" (crosses a trust boundary)" if crosses and (zone(s) or zone(t)) else ""))
    out += ["", "## Data flows"] + (flows or ["- (no arrows between components were found)"])
    if not nodes:
        raise DrawioError("no labelled shapes were found in the diagram")
    return "\n".join(out) + "\n", sorted(set(notes))
