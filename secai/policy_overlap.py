"""Which requirements of different standards are about the same control? No model.

secai now carries several catalogues (its own templates, OWASP ASVS, NIST SP 800-53, the Microsoft cloud security benchmark, the OpenSSF OSPS baseline, NIST SSDF). A project that
selects from more than one is asked the same question several times: MCSB NS-1, NIST AC-4 and an ASVS network item are one control written three ways. The catalogues already
cite each other (MCSB lists NIST SP 800-53 r4 ids, SSDF lists ASVS 4.0 and NIST SP 800-53 ids, OSPS lists SSDF, OpenCRE and CSF ids, ASVS lists CWE ids), so two requirements that share a
standard-level key are linked; the groups are the connected clusters of such links. A shared key is evidence of overlap, not proof of equivalence: a NIST control can be broader than
the requirement that cites it, so the report lists clusters for a person to merge or ignore, and nothing is dropped or merged by code.
"""

from __future__ import annotations

import re
from collections import defaultdict

from .models import Policy

_PREFIX = re.compile(r"^(NIST SP 800-53(?: r4| Rev 5(?:\.\d+)*)?|NIST SP 800-218|NIST SP 800-161|NIST SP 800-160|NIST SSDF|NIST CSF|OpenCRE|OWASP ASVS 4\.0|ASVS 5\.0\.0|ASVS 4\.0\.3|OWASP SAMM|SLSA) (.+)$")
_FAMILY = {"NIST SP 800-53 r4": "nist800-53", "NIST SP 800-53": "nist800-53", "NIST SP 800-53 Rev 5": "nist800-53", "NIST SP 800-53 Rev 5.2.0": "nist800-53"}


def source_of(policy_id: str) -> str:
    """The catalogue a policy comes from, by its id prefix (a policy file of the user's own gets its own prefix)."""
    return re.match(r"[A-Za-z]+", policy_id).group(0).upper() if re.match(r"[A-Za-z]+", policy_id) else "?"


def _norm_nist(ctl: str) -> str:
    m = re.match(r"([A-Z]{2})-0*(\d+)(?:\((\d+)\))?", ctl.strip())
    return f"{m.group(1)}-{int(m.group(2))}" if m else ctl.strip()          # enhancement ids fold into their base control: AC-4(21) -> AC-4


def keys(p: Policy) -> set[str]:
    """Standard-level keys a policy cites: NIST SP 800-53 base controls (all revisions), CWE ids, OpenCRE and CSF ids, ASVS ids (per version)."""
    out = {f"cwe:{c.upper()}" for c in p.cwe}
    for ref in p.references:
        m = _PREFIX.match(ref.strip())
        if not m:
            continue
        std, rest = m.group(1), m.group(2)
        family = "nist800-53" if std.startswith("NIST SP 800-53") else std.lower().replace(" ", "-")
        for part in re.split(r",\s*", rest):
            part = part.strip()
            if not part:
                continue
            out.add(f"{family}:{_norm_nist(part) if family == 'nist800-53' else part}")
    return out


def overlap(policies: list[Policy], min_sources: int = 2) -> dict:
    """{"clusters": [{"keys", "policies", "sources"}], "linked": n, "total": n, "unique_controls": n}: connected clusters of policies that share a key and come from at
    least `min_sources` different catalogues. `unique_controls` = clusters + policies in no such cluster, an upper bound on how many distinct controls a user is asked about."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    by_key: dict[str, list[str]] = defaultdict(list)
    for p in policies:
        for k in keys(p):
            by_key[k].append(p.id)
    for ids in by_key.values():
        for other in ids[1:]:
            parent[find(other)] = find(ids[0])
    groups: dict[str, set[str]] = defaultdict(set)
    for p in policies:
        groups[find(p.id)].add(p.id)
    by_id = {p.id: p for p in policies}
    clusters = []
    for ids in groups.values():
        srcs = {source_of(i) for i in ids}
        if len(ids) >= 2 and len(srcs) >= min_sources:
            shared = sorted(k for k, v in by_key.items() if len(set(v) & ids) >= 2 and len({source_of(i) for i in set(v) & ids}) >= 2)
            clusters.append({"policies": sorted(ids), "sources": sorted(srcs), "keys": shared[:8], "titles": {i: by_id[i].title[:70] for i in sorted(ids)}})
    clusters.sort(key=lambda c: (-len(c["sources"]), -len(c["policies"]), c["policies"][0]))
    linked = sum(len(c["policies"]) for c in clusters)
    pairs: dict[tuple[str, str], set[str]] = defaultdict(set)         # (A, B) -> policies of A that share a key with a policy of B
    for ids in by_key.values():
        for a in ids:
            for b in ids:
                if source_of(a) != source_of(b):
                    pairs[(source_of(a), source_of(b))].add(a)
    sizes = defaultdict(int)
    for p in policies:
        sizes[source_of(p.id)] += 1
    matrix = [{"from": a, "to": b, "policies": len(v), "of": sizes[a]} for (a, b), v in sorted(pairs.items(), key=lambda kv: -len(kv[1]))]
    return {"clusters": clusters, "linked": linked, "total": len(policies), "unique_controls": len(policies) - linked + len(clusters), "pairs": matrix}


def overlap_markdown(result: dict, source: str, limit: int = 40) -> str:
    out = [f"# Overlap between catalogues - {source}", "",
           f"- {result['total']} requirements, {result['linked']} of them linked to a requirement of another catalogue by a shared standard-level key, in {len(result['clusters'])} clusters",
           f"- At most **{result['unique_controls']}** distinct controls if each cluster is one control (an upper bound: a shared key is evidence of overlap, not proof)",
           "- Nothing is merged or dropped by code; a person decides which of a cluster to keep.", "",
           "## How many requirements of one catalogue have a counterpart in another", "| From | To | Requirements with a counterpart |", "|---|---|---|"]
    out += [f"| {r['from']} | {r['to']} | {r['policies']} of {r['of']} |" for r in result.get("pairs", [])[:30]]
    out += ["", "## Clusters (connected by shared keys; a cluster can chain several controls together)", "| Catalogues | Policies | Shared keys |", "|---|---|---|"]
    for c in result["clusters"][:limit]:
        out.append(f"| {', '.join(c['sources'])} | {', '.join(c['policies'])[:120]} | {', '.join(c['keys'])[:120]} |")
    if len(result["clusters"]) > limit:
        out.append(f"| ... | {len(result['clusters']) - limit} more clusters | |")
    return "\n".join(out) + "\n"
