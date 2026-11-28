"""Dual-graph audit trail for a module 5b scan: an asset graph (what exists - the attack-surface map's entry
points, plus seeded identities) and an exploration graph (what was tried, with what result, and why), linked by
anchors. Idea from ARTEX (BaaRai/ARTEX, AGPL-3.0, the actively maintained community continuation of Autumn-27's
original - a shallow clone's README/docs/RSI.md and a few files were read for orientation, no line of its Go
code is reproduced here; see THIRD_PARTY_NOTICES.md and docs/related_work.md §24): a shared asset graph answers
"what exists", a per-task exploration graph answers "what was tried, with what result, why", and anchors tie
exploration nodes to the assets they touched - which also gives a coverage view (an asset with zero anchors was
never looked at by anything, whatever the report's prose claims).

ARTEX's graph is built LIVE, node by node, by the agent's own tool calls (`add_intent`, `record_fact`...). This
one is not: it is reconstructed, deterministically, by CODE, AFTER a scan finishes, from records that are
already independently verified - `http.oracle_results` (secai.oracles: code decided these, not the model),
`report.coverage` and `report.findings` (already passed `scan_gate`/`keep_cited`: every request id they cite is
real). The model never asserts a graph edge here; it only earns one, by producing a coverage row, an oracle
call, or a finding that code can already see is backed by real requests. This is an adaptation, not a literal
port: it trades ARTEX's live, inspectable-mid-run graph (and the parallelism/dedup it enables across concurrent
workers) for a smaller, simpler, zero-trust one that fits a single bounded `agent_scan` run - the same "code
decides, not the model" discipline the oracles and gates already apply, pointed at a new kind of output.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .agent import TargetHTTP
    from .models import ScanReport


def _mentioned(route: str, text: str) -> bool:
    """Same word-boundary match `dynamic_scan.enforce_entry_point_coverage` uses, duplicated here (not
    imported) to avoid a report/dynamic_scan/exploration_graph import cycle: `/user` must not count as
    mentioned by text that only contains the unrelated, longer route `/users`."""
    start = text.find(route)
    while start != -1:
        end = start + len(route)
        if end >= len(text) or not (text[end].isalnum() or text[end] == "_"):
            return True
        start = text.find(route, start + 1)
    return False


def _label(text: str) -> str:
    return re.sub(r"[^\w .,/:+-]", "", text)[:60] or "?"


@dataclass
class AssetNode:
    id: str
    kind: str                    # "entry_point" | "identity"
    label: str


@dataclass
class ExplorationNode:
    id: str
    kind: str                    # "intent" (checked, nothing confirmed) | "fact" (an oracle confirmed something) | "finding" (reported)
    label: str
    requests: list[str] = field(default_factory=list)
    derived_from: list[str] = field(default_factory=list)      # earlier exploration node ids this one built on


@dataclass
class Graph:
    assets: dict[str, AssetNode] = field(default_factory=dict)
    nodes: dict[str, ExplorationNode] = field(default_factory=dict)
    anchors: list[tuple[str, str]] = field(default_factory=list)    # (exploration node id, asset id)

    def add_asset(self, asset: AssetNode) -> None:
        self.assets.setdefault(asset.id, asset)

    def add_node(self, node: ExplorationNode) -> None:
        self.nodes[node.id] = node

    def anchor(self, node_id: str, asset_id: str) -> None:
        if asset_id in self.assets and (node_id, asset_id) not in self.anchors:
            self.anchors.append((node_id, asset_id))

    def asset_coverage(self) -> dict[str, list[str]]:
        """asset id -> exploration node ids anchored to it. An asset present with an empty list was declared
        (it is a real route/identity from the attack-surface map) but nothing code could verify ever touched it."""
        out: dict[str, list[str]] = {a: [] for a in self.assets}
        for node_id, asset_id in self.anchors:
            out.setdefault(asset_id, []).append(node_id)
        return out

    def untested_assets(self) -> list[str]:
        return [a for a, nodes in self.asset_coverage().items() if not nodes]

    def to_dict(self) -> dict:
        return {
            "assets": [{"id": a.id, "kind": a.kind, "label": a.label} for a in self.assets.values()],
            "nodes": [{"id": n.id, "kind": n.kind, "label": n.label, "requests": n.requests, "derived_from": n.derived_from}
                     for n in self.nodes.values()],
            "anchors": [{"node": n, "asset": a} for n, a in self.anchors],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Graph":
        """The inverse of `to_dict`, for `report.py` to re-render a graph that was already built and stored on
        a `ScanReport` (e.g. loaded back from a saved report) without re-running `build_from_scan`."""
        g = cls()
        for a in d.get("assets") or []:
            g.add_asset(AssetNode(id=a["id"], kind=a["kind"], label=a["label"]))
        for n in d.get("nodes") or []:
            g.add_node(ExplorationNode(id=n["id"], kind=n["kind"], label=n["label"],
                                       requests=list(n.get("requests") or []), derived_from=list(n.get("derived_from") or [])))
        for anchor in d.get("anchors") or []:
            g.anchor(anchor["node"], anchor["asset"])
        return g

    def to_mermaid(self) -> str:
        """Two subgraphs (exploration / asset), dotted cross-links for anchors, solid arrows for `derived_from`
        lineage inside the exploration graph - the same visual shape ARTEX's own README diagram uses for the
        idea, redrawn here from this graph's own data, not copied from any file."""
        if not self.nodes and not self.assets:
            return "flowchart LR\n  empty[\"(nothing recorded)\"]"
        mid = {nid: f"n{i}" for i, nid in enumerate(self.nodes)}
        mid |= {aid: f"a{i}" for i, aid in enumerate(self.assets)}
        lines = ["flowchart LR", '  subgraph EG["Exploration graph"]']
        for n in self.nodes.values():
            shape = {"finding": "(({}))", "fact": "[{}]", "intent": "[/{}/]"}.get(n.kind, "[{}]")
            lines.append(f'    {mid[n.id]}{shape.format(_label(f"{n.kind}: {n.label}"))}')
        lines.append("  end")
        lines.append('  subgraph AG["Asset graph"]')
        for a in self.assets.values():
            lines.append(f'    {mid[a.id]}["{_label(a.label)}"]')
        lines.append("  end")
        for n in self.nodes.values():
            for parent in n.derived_from:
                if parent in mid:
                    lines.append(f"  {mid[parent]} --> {mid[n.id]}")
        for node_id, asset_id in self.anchors:
            lines.append(f"  {mid[node_id]} -. anchor .-> {mid[asset_id]}")
        return "\n".join(lines)


def build_from_scan(report: "ScanReport", http: "TargetHTTP", entry_points: list[dict]) -> Graph:
    """Deterministic, code-constructed - see module docstring. Nothing here trusts a model's own account of
    what it did; every node comes from a record `scan_gate`/`keep_cited` (findings), `secai.oracles` (oracle
    calls) or the coverage-ledger discipline (coverage rows) already made the agent earn."""
    g = Graph()
    for ep in entry_points or []:
        route = str(ep.get("route") or "").strip()
        if route:
            g.add_asset(AssetNode(id=f"asset:route:{route}", kind="entry_point", label=route))
    for name in (getattr(http, "seed", {}) or {}).get("users", {}):
        g.add_asset(AssetNode(id=f"asset:identity:{name}", kind="identity", label=name))

    def anchor_by_route(node_id: str, text: str) -> None:
        for a in g.assets.values():
            if a.kind == "entry_point" and _mentioned(a.label, text):
                g.anchor(node_id, a.id)

    request_to_node: dict[str, str] = {}      # request id -> the first exploration node that used it

    for i, r in enumerate(getattr(http, "oracle_results", []) or [], start=1):
        node_id = f"O{i:02d}"
        kind = "fact" if r.verdict == "confirmed" else "intent"
        g.add_node(ExplorationNode(id=node_id, kind=kind, label=f"{r.kind}: {r.detail}", requests=list(r.requests)))
        for rid in r.requests:
            request_to_node.setdefault(rid, node_id)
        anchor_by_route(node_id, r.detail)

    for i, c in enumerate(report.coverage, start=1):
        node_id = f"C{i:02d}"
        g.add_node(ExplorationNode(id=node_id, kind="intent", label=f"{c.risk_area} @ {c.entry_point}: {c.outcome}",
                                   requests=list(c.evidence_probe_ids)))
        for rid in c.evidence_probe_ids:
            request_to_node.setdefault(rid, node_id)
        anchor_by_route(node_id, c.entry_point)

    for i, f in enumerate(report.findings, start=1):
        node_id = f"F{i:02d}"
        # lineage: an explicit chained_from link, plus whichever oracle call(s) the finding's own evidence cites -
        # de-duplicated, order preserved, never inventing a parent `request_to_node` does not already know about.
        derived = list(dict.fromkeys(
            [request_to_node[rid] for rid in (*f.chained_from, *f.evidence_probe_ids) if rid in request_to_node]))
        g.add_node(ExplorationNode(id=node_id, kind="finding", label=f"{f.title} ({f.cwe})",
                                   requests=list(f.evidence_probe_ids), derived_from=derived))
        anchor_by_route(node_id, f.entry_point)
    return g
