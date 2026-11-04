"""What changed between two threat models of the same system (two runs, or two versions of the design): threats that are new, gone or changed in
severity, and components and data flows that were added or removed. No model call. For CI: the exit status can follow a new threat at or above a
severity, so a design change that opens a serious threat is seen when it is made.

Idea from emmanuelgjr/llm-threat-modeling-agents (MIT, `utils/diff.py`: two runs keyed by (scenario, threat) into new, resolved and
severity-changed); written here. Threats are matched by component and STRIDE category, then by how alike their titles are, because a model
words the same threat differently on every run: an unmatched threat is reported as new or gone, never silently paired with an unrelated one.
"""

from __future__ import annotations

import difflib
import re

from .models import SEVERITY_ORDER, Threat, ThreatModel
from .threat_checks import norm_name

SIMILAR_TITLE = 0.55


def _title(t: Threat) -> str:
    return re.sub(r"[^a-z0-9 ]", " ", t.title.lower())


def _match(old: list[Threat], new: list[Threat]) -> tuple[list[tuple[Threat, Threat]], list[Threat], list[Threat]]:
    pairs, free_old = [], list(old)
    unmatched_new = []
    for n in new:
        best, best_score = None, 0.0
        for o in free_old:
            if norm_name(o.component) != norm_name(n.component) or o.stride != n.stride:
                continue
            score = difflib.SequenceMatcher(None, _title(o), _title(n)).ratio()
            if score > best_score:
                best, best_score = o, score
        if best is not None and best_score >= SIMILAR_TITLE:
            pairs.append((best, n))
            free_old.remove(best)
        else:
            unmatched_new.append(n)
    return pairs, free_old, unmatched_new


def diff_threat_models(old: ThreatModel, new: ThreatModel) -> dict:
    pairs, gone, added = _match(old.threats, new.threats)
    changed = [(o, n) for o, n in pairs if (o.severity, o.likelihood, o.impact) != (n.severity, n.likelihood, n.impact)]
    oc, nc = {norm_name(c.name): c.name for c in old.components}, {norm_name(c.name): c.name for c in new.components}
    flow = lambda m: {(norm_name(f.source), norm_name(f.destination)): f"{f.source} -> {f.destination}" for f in m.data_flows}   # noqa: E731
    of, nf = flow(old), flow(new)
    return {"new_threats": added, "gone_threats": gone, "changed": changed,
            "components_added": [nc[k] for k in nc if k not in oc], "components_removed": [oc[k] for k in oc if k not in nc],
            "flows_added": [nf[k] for k in nf if k not in of], "flows_removed": [of[k] for k in of if k not in nf],
            "unchanged": len(pairs) - len(changed)}


def new_at_or_above(diff: dict, severity: str) -> list[Threat]:
    """The new threats (and threats whose severity rose to it) at `severity` or worse."""
    limit = SEVERITY_ORDER[severity]
    rose = [n for o, n in diff["changed"] if SEVERITY_ORDER[n.severity] < SEVERITY_ORDER[o.severity]]
    return [t for t in [*diff["new_threats"], *rose] if SEVERITY_ORDER[t.severity] <= limit]


def diff_markdown(diff: dict, old_name: str = "old", new_name: str = "new") -> str:
    out = [f"# Threat model changes: {old_name} -> {new_name}", "",
           f"- {len(diff['new_threats'])} new, {len(diff['gone_threats'])} gone, {len(diff['changed'])} changed in rating, {diff['unchanged']} unchanged",
           "- Threats are paired by component, STRIDE category and title; a threat reworded beyond that shows as one gone and one new."]
    t = lambda x: f"{x.id} [{x.severity}] {x.stride} on {x.component}: {x.title}"                                       # noqa: E731
    for head, items in (("New threats", [t(x) for x in sorted(diff["new_threats"], key=lambda x: SEVERITY_ORDER[x.severity])]),
                        ("Gone threats", [t(x) for x in diff["gone_threats"]]),
                        ("Changed rating", [f"{n.id} {n.title}: {o.severity}/{o.likelihood}/{o.impact} -> {n.severity}/{n.likelihood}/{n.impact}"
                                            for o, n in diff["changed"]]),
                        ("Components added", diff["components_added"]), ("Components removed", diff["components_removed"]),
                        ("Data flows added", diff["flows_added"]), ("Data flows removed", diff["flows_removed"])):
        if items:
            out += ["", f"## {head}"] + [f"- {i}" for i in items]
    return "\n".join(out) + "\n"
