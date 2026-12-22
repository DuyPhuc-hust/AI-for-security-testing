"""Report writers: Markdown (humans), JSON (tooling), SARIF (CI / GitHub code scanning)."""

from __future__ import annotations

from collections import Counter

import json
import re
from pathlib import Path

from .code_scan import ScanResult
from .threat_checks import covers
from ._http_client import read_log as _read_request_log
from .models import (SEVERITY_ORDER, DesignReview, Finding, NotTestable, Policy, PolicyResult, PRReview,
                     SecurityTestResult, ThreatModel)

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub code scanning's own `security-severity` rule property (a 0-10 CVSS-like score, read by its UI to rank/filter
# alerts; `level` alone collapses critical/high and low/info into the same two buckets). Values are GitHub's own
# documented convention, read from openai/codex-security (Apache-2.0) `plugins/codex-security/references/
# sarif-adapter.md`, which states them cleanly; `info` has no positive score and gets no property at all, matching
# that doc's "a rule with no positive score omits the field".
_SARIF_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}


def _md(text: str | None) -> str:
    """Free text from a model (which read an untrusted design) as one safe line of markdown: line breaks become spaces, so a
    name or title cannot start a heading or a link on its own line; HTML and link brackets are escaped; a leading marker
    (`#`, `>`, `-`, a list number) cannot turn the line into a block."""
    t = re.sub(r"\s*[\r\n\x0b\x0c\x85\u2028\u2029]+\s*", " ", text or "").strip()
    # Inside a balanced `code span` markdown shows the characters literally (no HTML, no links), so they are left alone there: escaping them printed `$this-&gt;getRealPath()` in the web view,
    # whose renderer escapes once more. Everything outside a code span is escaped as before.
    escape = lambda x: x.replace("<", "&lt;").replace(">", "&gt;").replace("[", "\\[").replace("]", "\\]")      # noqa: E731
    t = "".join(part if part.startswith("`") and part.endswith("`") and len(part) > 1 else escape(part) for part in re.split(r"(`[^`]+`)", t))
    return "\\" + t if re.match(r"(?:[#>|*+-]|\d+[.)])", t) else t


def _cell(text: str | None) -> str:
    return _md(text).replace("|", "\\|")


def _clip(text: str | None, limit: int) -> str:
    """Shorten for display at a word boundary, with an ellipsis. A hard `[:n]` cut a finding's message in the middle of a word ("... not a proved fl") and, applied after escaping,
    could leave a dangling backslash; clip the raw text first, then escape it."""
    t = str(text or "")
    if len(t) <= limit:
        return t
    cut = t[:limit]
    space = cut.rfind(" ")
    if space > limit * 0.6:
        cut = cut[:space]
    return cut.rstrip(" ,;:-(") + "…"


def checklist_markdown(policies: list[Policy], results: list[PolicyResult]) -> list[str]:
    if not results:
        return []
    by_id = {p.id: p for p in policies}
    counts = {s: sum(1 for r in results if r.status == s) for s in ("fail", "pass", "needs_review", "not_applicable")}
    out = ["", "## Security checklist (OWASP ASVS)", "",
           " · ".join(f"**{k}:** {v}" for k, v in counts.items()), "",
           "| Policy | Title | Severity | Status | Evidence / rationale |", "|---|---|---|---|---|"]
    for r in results:
        p = by_id[r.policy_id]
        ev = "; ".join(f"`{e.location}` {e.detail}" for e in r.evidence) or r.rationale
        out.append(f"| {p.id} | {_cell(p.title)} | {p.severity} | **{r.status}** | {_cell(_clip(ev, 200))} |")
    fails = [r for r in results if r.status == "fail" and r.remediation]
    if fails:
        out += ["", "**Remediation for failed policies:**"]
        out += [f"- **{_md(r.policy_id)}**: {_md(r.remediation)}" for r in fails]
    return out


# --------------------------------------------------------------------------
# Modules 2 and 3 - design review and threat model
# --------------------------------------------------------------------------

def design_markdown(dr: DesignReview, source: str, policies: list[Policy]) -> str:
    out = [f"# Design review - {_md(source)}", "", _md(dr.summary), "",
           "## Design flaws", "| ID | Severity | Title | Violates |", "|---|---|---|---|"]
    out += [f"| {_cell(f.id)} | {f.severity} | {_cell(f.title)} | {_cell(', '.join(f.policy_ids)) or '-'} |" for f in dr.flaws]
    out += checklist_markdown(policies, dr.checklist)
    if dr.completeness:
        gaps = [r["what"] for r in dr.completeness if not r["shown"]]
        out += ["", "## Design completeness (OpenSSF Security Baseline, family SA; checked by code, no model)",
                "Which basics the document shows. A row marked *not shown* means no sentence uses the words that answer it; it does not say the design is wrong. A review "
                "of a document that omits these can only answer 'insufficient evidence' for the requirements that depend on them." + (
                    f" **Not shown: {', '.join(gaps)}.**" if gaps else " All four are shown."), "",
                "| Question | Shown | First sentence that answers it |", "|---|---|---|"]
        out += [f"| {_cell(r['what'])} | {'yes' if r['shown'] else '**no**'} | {_cell(_clip(r['evidence'], 200)) or '-'} |" for r in dr.completeness]
    out += ["", "## Flaw details"]
    for f in dr.flaws:
        out += ["", f"### {_md(f.id)} - {_md(f.title)}", f"**Severity:** {f.severity}", "", _md(f.description), "",
                f"> Design evidence: {_md(f.design_evidence)}" + (" ⚠ quoted text not found in the design"
                                                              if f.evidence_verified is False else ""),
                "", f"**Recommendation:** {_md(f.recommendation)}"]
    return "\n".join(out) + "\n"


_LEVEL = {"low": 1, "medium": 2, "high": 3}
_STRIDE_LETTER = {"Spoofing": "S", "Tampering": "T", "Repudiation": "R", "Information Disclosure": "I",
                  "Denial of Service": "D", "Elevation of Privilege": "E"}


def risk_score(t) -> int:
    """Likelihood x impact on a 1-9 scale, computed here so it is consistent and reproducible."""
    return _LEVEL[t.likelihood] * _LEVEL[t.impact]


def _label(text: str) -> str:
    return re.sub(r"[^\w .,/:+-]", "", text)[:60] or "?"


def dfd_mermaid(tm: ThreatModel) -> str:
    """Data-flow diagram built from the structured threat model (no model call, so it cannot drift from it).
    Dashed arrows are flows that are not known to be encrypted."""
    ids = {c.name: f"n{i}" for i, c in enumerate(tm.components)}
    zones: dict[str, list] = {}
    for c in tm.components:
        zones.setdefault(c.trust_zone, []).append(c)
    lines = ["flowchart LR"]
    for zi, (zone, comps) in enumerate(zones.items()):
        lines.append(f'  subgraph z{zi}["{_label(zone)}"]')
        lines += [f'    {ids[c.name]}["{_label(c.name)}"]' for c in comps]
        lines.append("  end")
    for flow in tm.data_flows:
        for name in (flow.source, flow.destination):
            if name not in ids:  # a flow endpoint the model did not list as a component
                ids[name] = f"n{len(ids)}"
                lines.append(f'  {ids[name]}["{_label(name)}"]')
        arrow = "-->" if flow.encrypted == "yes" else "-.->"
        lines.append(f'  {ids[flow.source]} {arrow}|"{_label(flow.data)} ({_label(flow.protocol)})"| {ids[flow.destination]}')
    return "\n".join(lines)


def stride_coverage(tm: ThreatModel) -> list[str]:
    """Components x STRIDE categories: where the model found no threat at all (a prompt to look harder)."""
    rows = ["| Component | S | T | R | I | D | E | Threats |", "|---|---|---|---|---|---|---|---|"]
    for c in tm.components:
        mine = [t for t in tm.threats if covers(t.component, c.name)]
        cells = [str(sum(1 for t in mine if _STRIDE_LETTER[t.stride] == letter) or "·") for letter in "STRIDE"]
        rows.append(f"| {_cell(c.name)} | " + " | ".join(cells) + f" | {len(mine) or '**none**'} |")
    return rows


def checks_markdown(tm: ThreatModel) -> list[str]:
    """Completeness and validity checks computed by secai.threat_checks (no model call)."""
    c = tm.checks
    if not c:
        return []
    cells, rules, refs = c["stride_cells"], c["rules"], c["references"]
    ruled = cells.get("ruled_out", 0)
    out = [f"- STRIDE per element (Microsoft SDL, 2006): {cells['expected'] - len(cells['missing']) - ruled}/{cells['expected']} "
           "applicable (element, category) cells have a threat"
           + (f", {ruled} more were explained away by the completeness pass." if ruled else ".")]
    if cells["missing"]:
        out += ["  - without a threat: " + "; ".join(f"{_md(e)} ({k}) - {cat}" for e, k, cat in cells["missing"][:30])
                + (f"; ... {len(cells['missing']) - 30} more" if len(cells["missing"]) > 30 else "")]
    if rules:
        open_rules = [r for r in rules if not r["met"]]
        out += [f"- Structural rules (Threagile-style): {len(rules) - len(open_rules)}/{len(rules)} met."]
        out += [f"  - {r['rule']} ({r['cwe']}) on {_md(r['element'])}: expected a {' or '.join(r['expected'])} threat; {_md(r['why'])}"
                for r in open_rules]
    if refs["checked"]:
        out += [f"- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: "
                f"{refs['checked'] - len(refs['unknown'])}/{refs['checked']}."]
        if refs["unknown"]:
            out += ["  - not found (invented?): " + ", ".join(f"{r} ({tid})" for tid, r in refs["unknown"])]
    llm = c.get("llm") or {}
    for row in llm.get("components", []):
        out += [f"- OWASP Top 10 for LLM Applications, component {_md(row['element'])}: {len(row['covered'])}/10 items have a threat"
                + (f" ({', '.join(row['covered'])})" if row["covered"] else "") + "."]
        if row["missing"]:
            out += ["  - no threat names: " + ", ".join(row["missing"]) + " (a prompt to ask whether each applies here, not a finding)"]
    asi = c.get("asi") or {}
    for row in asi.get("components", []):
        out += [f"- OWASP Top 10 for Agentic Applications, component {_md(row['element'])}: {len(row['covered'])}/{len(row['relevant'])} relevant items have a threat"
                + (f" ({', '.join(row['covered'])})" if row["covered"] else "") + "."]
        if row["missing"]:
            out += ["  - no threat names: " + ", ".join(row["missing"]) + " (a prompt to ask whether each applies here, not a finding)"]
    if asi.get("invalid"):
        out += ["- `owasp_asi` is not ASI01..ASI10 on: " + ", ".join(f"{tid} ({_md(v)})" for tid, v in asi["invalid"])]
    if llm.get("invalid"):
        out += ["- `owasp_llm` is not LLM01..LLM10 on: " + ", ".join(f"{tid} ({_md(v)})" for tid, v in llm["invalid"])]
    return out


def threats_markdown(tm: ThreatModel, source: str, gaps: list[dict] | None = None) -> str:
    out = [f"# Threat model (STRIDE) - {_md(source)}", "", "## System summary", _md(tm.system_summary), "",
           "## Components", "| Component | Kind | Trust zone |", "|---|---|---|"]
    out += [f"| {_cell(c.name)} | {_cell(c.kind)} | {_cell(c.trust_zone)} |" for c in tm.components]
    if tm.data_flows:
        out += ["", "## Data flows", "| From | To | Data | Protocol | Crosses boundary | Encrypted |", "|---|---|---|---|---|---|"]
        out += [f"| {_cell(f.source)} | {_cell(f.destination)} | {_cell(f.data)} | {_cell(f.protocol)} | "
                f"{'yes' if f.crosses_trust_boundary else 'no'} | {f.encrypted} |" for f in tm.data_flows]
        out += ["", "```mermaid", dfd_mermaid(tm), "```"]
    if tm.trust_boundaries:
        out += ["", "**Trust boundaries:** " + "; ".join(_md(b) for b in tm.trust_boundaries)]
    out += ["", "## Assumptions"] + [f"- {_md(a)}" for a in tm.assumptions]
    if tm.input_notes or tm.checks:
        out += ["", "## Checks by code"] + [f"- {_md(n)}" for n in tm.input_notes] + checks_markdown(tm)
    if tm.components:
        out += ["", "## STRIDE coverage", "Threats found per component and category (· = none). "
                "A row with no threats is not proof of safety: ask whether the analysis missed it."] + stride_coverage(tm)
    if tm.unaddressed:
        out += ["", "**Still unaddressed after the completeness pass:** " + "; ".join(_md(u) for u in tm.unaddressed)]
    out += ["", "## Threats", "| ID | Risk (1-9) | Severity | STRIDE | Component | Title |", "|---|---|---|---|---|---|"]
    out += [f"| {t.id} | {risk_score(t)} | {t.severity} | {t.stride} | {_cell(t.component)} | {_cell(t.title)} |"
            for t in tm.threats]
    for t in tm.threats:
        out += ["", f"### {_md(t.id)} - {_md(t.title)}",
                f"**STRIDE:** {t.stride}" + (f" · **Actor:** {t.actor}" if t.actor else "") + f" · **Likelihood:** {t.likelihood} · **Impact:** {t.impact} · **Severity:** {t.severity}",
                "", _md(t.description), "", f"> Design evidence: {_md(t.design_evidence)}"
                + (" ⚠ not found in the design" if t.evidence_verified is False else ""), "",
                f"**Mitigation:** {_md(t.mitigation)}", "",
                f"**References:** {', '.join(_md(r) for r in t.references) or '-'}"]
    if gaps is not None:
        out += ["", "## Catalog gaps (OWASP pytm threat library)",
                f"{len(gaps)} high-severity catalog threats for these kinds of component do not appear to be addressed by "
                "the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is "
                "a prompt to ask whether the design is exposed, not a finding."]
        if gaps:
            out += ["", "| Catalog id | Threat | Severity | Targets | CAPEC |", "|---|---|---|---|---|"]
            out += [f"| {g['sid']} | {_cell(g['title'])} | {g['severity']} | {', '.join(g['targets'])} | "
                    f"{', '.join(g['capec']) or '-'} |" for g in gaps[:25]]
            if len(gaps) > 25:
                out.append(f"\n*{len(gaps) - 25} more in the JSON report.*")
    return "\n".join(out) + "\n"


def requirements_markdown(policies: list[Policy], problems: list[str]) -> str:
    out = ["# Security requirements", "", f"{len(policies)} requirements", "",
           "| ID | Title | Applies to | Severity | References |", "|---|---|---|---|---|"]
    out += [f"| {_cell(p.id)} | {_cell(p.title)} | {', '.join(p.applies_to)} | {p.severity} | {_cell(', '.join(p.references))} |"
            for p in policies]
    if problems:
        out += ["", "**Problems:**"] + [f"- {_md(x)}" for x in problems]
    return "\n".join(out) + "\n"


def _pr_text(text: str) -> str:
    """Text the model wrote goes into a PR comment that also carries an HTML comment (the review state). An unclosed
    `<!--` in it would hide everything up to the state marker's `-->`, so a finding could vanish from what GitHub shows."""
    return (text or "").replace("<!--", "&lt;!--").replace("-->", "--&gt;")


def pr_markdown(review: PRReview, change, known_by_id: dict) -> str:
    from .pr_review import comment_on_diff
    badge = {"approve": "APPROVE", "comment": "COMMENT", "request_changes": "REQUEST CHANGES"}[review.verdict]
    out = [f"# Security review of {change.base}...{change.head}", "", f"**Verdict: {badge}**", "", _pr_text(review.summary)]
    if getattr(change, "tier", None):
        out += ["", f"_Risk tier: **{change.tier}** - review depth scaled to the size and sensitivity of this change._"]
    if review.fixed_finding_ids:
        out += ["", "**Fixed by this change:** " + ", ".join(
            f"{i} ({known_by_id[i].message[:60]})" if i in known_by_id else i for i in review.fixed_finding_ids)]
    if review.remaining_finding_ids:
        out += ["", "**Still open in touched files:** " + ", ".join(review.remaining_finding_ids)]
    if getattr(change, "large", None):
        out += ["", "**Reviewed from the changed hunks only (file too large to send whole):** " + ", ".join(sorted(change.large))]
    if change.skipped:
        out += ["", "**Not reviewed:** " + ", ".join(change.skipped)]
    if getattr(change, "not_reviewed", None):
        out += ["", "**Changed files outside the reviewed types or folders (not read by the reviewer):** "
                + ", ".join(change.not_reviewed[:30]) + (f" and {len(change.not_reviewed) - 30} more" if len(change.not_reviewed) > 30 else "")]
    if review.refinement:
        r = review.refinement
        out += ["", "_Second look at each comment: " + f"{r.get('confirmed', 0)} confirmed, "
                f"{r.get('needs_validation', 0)} need validation, {r.get('unverified', 0)} not verified, "
                f"{r.get('rejected', 0) + r.get('excluded', 0)} dropped ({r.get('rejected', 0)} disproved, "
                f"{r.get('excluded', 0)} known noise)._"]
    out += ["", f"## Comments ({len(review.comments)})"]
    for c in sorted(review.comments, key=lambda c: (SEVERITY_ORDER[c.severity], c.file, c.line)):
        where = (f"`{c.file}:{c.line}`" + ("" if comment_on_diff(change, c.file, c.line) else " *(not on a changed line)*")
                 + (" *(quoted code not found)*" if c.evidence_verified is False else "")
                 + {"sast": " *(static rule, not reviewed by the model)*", "llm+sast": " *(also found by a static rule)*"}.get(c.source, ""))
        meta = " · ".join(x for x in (c.severity, c.cwe or "", ", ".join(c.policy_ids), c.rule) if x)
        out += ["", f"### {where} — {meta}", _pr_text(c.comment), "", f"**Suggestion:** {_pr_text(c.suggestion)}"]
        if c.verification and review.refinement:
            out += ["", {"confirmed": "**Verified:** a separate check traced it end to end. ",
                         "needs_validation": "**Needs validation:** "}.get(c.verification, "") + _pr_text(c.verification_reason[:300])]
        if c.counterfactual in ("not_attributed", "unstable"):
            out += ["", {"not_attributed": "**Counterfactual check:** the weakness is still there with the cited line removed, so this comment may be "
                                           "about something else.",
                         "unstable": "**Counterfactual check:** inconclusive (the answer also changed when an unrelated line was removed)."}[c.counterfactual]]
    if review.dropped_comments:
        out += ["", f"<details><summary>{len(review.dropped_comments)} comment(s) dropped after a second look</summary>", ""]
        out += [f"- `{c.file}:{c.line}` {_clip(c.comment, 120)} — {_clip(c.verification_reason, 160)}" for c in review.dropped_comments]
        out += ["", "</details>"]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------
# Module 4 - code review
# --------------------------------------------------------------------------

def _active(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.reported]


def _issues_by_kind(active: list[Finding]) -> list[str]:
    """The Issues section, one block per KIND of issue: what it is said once, then every place it was found. A scan that finds the same kind of weakness in forty places used to print forty rows
    that differed only in the file; a reader had to compare them to see that. Kinds are ordered by their worst severity, then by how many places they have. An issue a model wrote
    (source `llm`) is its own kind: no two of them are the same weakness just because they share a tool."""
    groups: dict[str, list[Finding]] = {}
    for f in active:
        groups.setdefault(f"llm:{f.id}" if f.source == "llm" else f.rule_id, []).append(f)
    ordered = sorted(groups.values(), key=lambda g: (min(SEVERITY_ORDER[f.severity] for f in g), -len(g)))
    out = ["", "## Issues", f"{len(active)} finding(s) in {len(ordered)} kind(s) of issue, most serious first. Each kind is described once; the places where it was found are listed under it."]
    if any(f.source == "pattern" for f in active):
        out.append("A finding from a `pattern` rule is a lead: one line matched a risky shape; the flow of data to it was not proved. The note after a call says why it was ranked as it was.")
    for g in ordered:
        same = len({f.message for f in g}) == 1
        sev = Counter(f.severity for f in g)
        spread = ", ".join(f"{n} {name}" for name, n in sorted(sev.items(), key=lambda kv: SEVERITY_ORDER[kv[0]]))
        from .polyglot import LEAD_SUFFIX
        title = _md(_clip(g[0].message.removesuffix(LEAD_SUFFIX), 170)) if same else f"`{_md(g[0].rule_id)}`"       # the introduction says once that pattern findings are leads
        cwes = ", ".join(sorted({f.cwe for f in g if f.cwe})) or "no CWE"
        out += ["", f"### {title}", f"{len(g)} place(s): {spread} · {cwes} · found by {_md(g[0].source)}", "",
                "| ID | Severity | Location | Detail |", "|---|---|---|---|"]
        for f in sorted(g, key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line)):
            text = f.detail or ("" if same else f.message)
            mark = ((" ⚠ quoted code not found in file" if f.evidence_verified is False else "") + (" ◐ needs validation" if f.verification == "needs_validation" else "")
                    + (" ✔ verified" if f.verification == "confirmed" else ""))
            out.append(f"| {f.id} | {f.severity} | `{f.file}:{f.line}` | {_cell(_clip(text, 300)) or '-'}{mark} |")
    return out


def code_markdown(scan: ScanResult, policies: list[Policy] | None = None) -> str:
    fs = sorted(scan.findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
    triaged = any(f.verdict for f in fs)
    fp = [f for f in fs if not f.reported]
    out = [f"# Source code review - {scan.target}", "",
           f"- Files reviewed: {len(scan.files_scanned)}",
           f"- Raw tool findings: {sum(1 for f in fs if f.source != 'llm')}",
           f"- Reported issues (after triage): {len(_active(fs))}"]
    nested = Counter(f.package for f in _active(fs) if f.package)
    if nested:
        own = sum(1 for f in _active(fs) if not f.package)
        top = ", ".join(f"`{p}` {n}" for p, n in nested.most_common(5))
        out.append(f"- Where they are: {own} in the project's own files, {sum(nested.values())} in {len(nested)} nested packages that declare their own manifest (most: {top}). "
                   "A label only: a flaw in a bundled package is still a flaw.")
    if triaged:
        out += [f"- False positives filtered by LLM: {len(fp)}",
                f"- Issues found only by LLM: {sum(1 for f in fs if f.source == 'llm')}"]
        if any(f.filter_keep is not None for f in fs):
            out.append(f"- Dropped by the second sceptical pass: {sum(1 for f in fs if f.filter_keep is False)}")
        if scan.exclusions:
            out.append(f"- Dropped by deterministic noise rules: {sum(scan.exclusions.values())} "
                       f"({'; '.join(f'{n}× {r}' for r, n in scan.exclusions.items())})")
        if scan.verification:
            v = scan.verification
            out.append(f"- Adversarial verification: {v['confirmed']} confirmed, {v['needs_validation']} need "
                       f"validation, {v['rejected']} rejected" + (f", {v['skipped']} not verified" if v["skipped"] else ""))
        llm_only = [f for f in fs if f.source == "llm"]
        if llm_only:
            out.append(f"- LLM-only issues whose quoted code was found in the file: "
                       f"{sum(1 for f in llm_only if f.evidence_verified)}/{len(llm_only)}")
    for label, items in (("Skipped files (too large for LLM review)", scan.skipped_files),
                         ("Files the model declined to analyse (tool findings left un-triaged)", scan.refused_files),
                         ("Tool errors", scan.tool_errors)):
        if items:
            out += ["", f"**{label}:**"] + [f"- {i}" for i in items]

    if scan.entry_points:
        out += ["", "## Attack surface", "| Entry point | Handler | Auth | Trust | Inputs | Sinks |", "|---|---|---|---|---|---|"]
        for ep in scan.entry_points:
            auth = f"**{ep['auth']}**" if ep["auth"] == "none" else ep["auth"]
            out.append(f"| `{' '.join(ep['methods'])} {_cell(ep['route'])}` | `{ep['file']}:{ep['line']}` {_cell(ep['handler'])} "
                       f"| {auth} | {ep.get('trust_level', '-')} | {_cell(', '.join(ep['inputs'])) or '-'}{' **(' + _cell(ep['note']) + ')**' if ep.get('note') else ''} "
                       f"| {_cell(', '.join(ep['sinks'])) or '-'} |")

    if scan.const_flow and scan.const_flow.get("refuted"):
        out += ["", f"_Code proved a constant argument on every path for {scan.const_flow['refuted']} of {scan.const_flow['checked']} injection-type "
                    "finding(s) and excluded them (listed with their reason among the false positives)._"]
    if scan.const_flow and scan.const_flow.get("inert_refuted"):
        out += ["", f"_{scan.const_flow['inert_refuted']} module-import finding(s) were excluded because the flagged line is only an import statement._"]
    if scan.retriage and scan.retriage.get("hedged"):
        out += ["", f"_{scan.retriage['hedged']} finding(s) the per-file triage wanted to demote were kept as uncertain because its reason was hedged._"]
    if scan.retriage and scan.retriage.get("demoted"):
        out += ["", f"_The per-file triage demoted {scan.retriage['demoted']} tool finding(s) the agent had kept "
                    f"({scan.retriage['files']} file(s) re-triaged)._"]
    if scan.sink_coverage and scan.sink_coverage.get("sinks"):
        sc = scan.sink_coverage
        d = sc["by_disposition"]
        out += ["", "## Sink accounting (agent review)",
                f"Code listed {sc['sinks']} dangerous calls; the agent accounted for {sc['accounted']}: {d['tainted']} tainted, "
                f"{d['constant']} constant, {d['unreachable']} unreachable, {d['safe']} safe."]
        if d.get("missing_control"):
            ac = sc.get("absent_controls") or {"findings": [], "refuted": []}
            out += [f"- {d['missing_control']} site(s) called a missing control: {len(ac['findings'])} became a finding"
                    + (f"; **refuted by code (the control exists):** {', '.join(ac['refuted'])}" if ac["refuted"] else "")]
        if sc["unaccounted"]:
            out += ["- **Not accounted for (the agent gave no disposition):** " + ", ".join(sc["unaccounted"])]
        if sc["tainted_without_finding"]:
            out += ["- **Called tainted but no finding within 3 lines:** " + ", ".join(sc["tainted_without_finding"])]
        for v in sc.get("variant_leads", []):
            out += [f"- **Variant lead (look again):** {v['site']}: {_md(v['why'])} - like {v['like']}"]
    if scan.ledger:
        from .ledger import Unit, ledger_markdown
        out += ledger_markdown([Unit(**u) for u in scan.ledger])
    if scan.threat_coverage:
        tc = scan.threat_coverage
        out += ["", "## Threat coverage (design threat model -> code)",
                f"{sum(1 for r in tc if r['status'] == 'confirmed_in_code')} realised in code, "
                f"{sum(1 for r in tc if r['status'] == 'mitigated')} mitigated, "
                f"{sum(1 for r in tc if r['status'] == 'not_found_in_code')} not tied to any code "
                "(a gap to look at - the design names the threat but the review found no code for or against it, "
                "which is not proof of safety).", "",
                "| Threat | STRIDE | Severity | Status | Where / evidence |", "|---|---|---|---|---|"]
        out += [f"| {r['threat_id']} {_cell(_clip(r['title'], 70))} | {r['stride']} | {r['severity']} | **{r['status']}** | "
                f"{_cell(_clip('; '.join(r['evidence']), 200)) or '-'} |" for r in tc]
    out += _issues_by_kind(_active(fs))
    out += checklist_markdown(policies or [], scan.checklist)
    out += ["", "## Issue details"]
    for f in _active(fs):
        out += ["", f"### {f.id} - {_md(_clip((f.detail + ': ' if f.detail else '') + f.message, 110))}",
                f"`{f.file}:{f.line}` · {f.severity} · {f.cwe or 'no CWE'} · rule `{f.rule_id}`"]
        if f.snippet:
            out += ["```", f.snippet, "```"]
        if f.rationale:
            out += [f"**Analysis** ({f.verdict}, confidence {f.confidence if f.confidence is not None else '-'}): {f.rationale}"]
        if f.filter_keep is not None:
            out += [f"**Second pass:** kept, confidence {f.filter_confidence if f.filter_confidence is not None else '-'} — {f.filter_reason}"]
        if f.verification == "confirmed":
            out += [f"**Verified (independent verifier tried to disprove it):** {f.verification_reason}"
                    + (f" Path: {f.exploit_path}" if f.exploit_path else "")]
        elif f.verification == "needs_validation":
            out += [f"**Needs validation (not proven, not disproven):** {f.missing_fact or f.verification_reason}"]
        if f.fix:
            out += ["", f"**Fix:** {f.fix}"]
    if fp:
        out += ["", "## Filtered false positives", "| ID | Location | Rule | Why |", "|---|---|---|---|"]
        out += [f"| {f.id} | `{f.file}:{f.line}` | {_cell(f.rule_id)} | "
                f"{_cell(f.excluded_by if f.excluded_by else f.verification_reason if f.verification == 'rejected' else f.filter_reason if f.filter_keep is False else f.rationale)} |" for f in fp]
    return "\n".join(out) + "\n"


def code_sarif(scan: ScanResult) -> dict:
    results, rules, rule_severity = [], {}, {}
    for f in _active(scan.findings):
        rules.setdefault(f.rule_id, {"id": f.rule_id, "shortDescription": {"text": f.message[:200]},
                                     "properties": {"tags": [f.cwe] if f.cwe else []}})
        if SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[rule_severity.get(f.rule_id, "info")]:   # SEVERITY_ORDER: lower number = more severe
            rule_severity[f.rule_id] = f.severity          # security-severity is per RULE: the highest among its results
        results.append({
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": (f.detail + ": " if f.detail else "") + f.message + (f"\n\nFix: {f.fix}" if f.fix else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                "region": {"startLine": max(1, f.line)}}}],
            "properties": {"source": f.source, "verdict": f.verdict, "confidence": f.confidence,
                           "verification": f.verification},
        })
    for rule_id, sev in rule_severity.items():
        if sev in _SARIF_SECURITY_SEVERITY:
            rules[rule_id]["properties"]["security-severity"] = _SARIF_SECURITY_SEVERITY[sev]
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "secai", "rules": list(rules.values())}}, "results": results}]}


# --------------------------------------------------------------------------
# Module 5 - findings: security testing
# --------------------------------------------------------------------------

_STATUS_LABEL = {"vulnerable": "VULNERABLE (test failed)", "secure": "secure (test passed)",
                 "error": "error (test broken)", "rejected": "rejected (unsafe/invalid code)"}


def tests_markdown(results: list[SecurityTestResult], not_testable: list[NotTestable], tests_dir: Path,
                   outcomes: dict[str, str] | None = None) -> str:
    counts = {s: sum(1 for r in results if r.status == s) for s in _STATUS_LABEL}
    with_fixed = any(r.fixed_status for r in results)
    out = ["# Security test report", "",
           "Each generated test asserts the secure behaviour: a **failing** test means the weakness "
           "was reproduced against the running application.", "",
           f"- Tests generated: {len(results)}",
           *[f"- {_STATUS_LABEL[s]}: {n}" for s, n in counts.items()]]
    if with_fixed:
        out.append(f"- Valid tests (fail on original, pass on fixed build): {sum(1 for r in results if r.valid)}")
    out += [f"- Test code: `{tests_dir}/test_security.py`", "",
            "| Test | Targets | CWE | Result" + (" | On fixed build" if with_fixed else "") + " |",
            "|---|---|---|---" + ("|---" if with_fixed else "") + "|"]
    for r in results:
        row = f"| `{r.name}` | {', '.join(r.targets)} | {r.cwe} | {_STATUS_LABEL[r.status]}"
        out.append(row + (f" | {r.fixed_status or '-'}" if with_fixed else "") + " |")
    if outcomes:
        label = {"reproduced": "REPRODUCED", "not_reproduced": "not reproduced", "test_unreliable": "test unreliable",
                 "test_error": "test error", "not_testable": "not testable at runtime", "no_test": "no test generated"}
        out += ["", "## What the tests established about each reported finding",
                f"{sum(1 for v in outcomes.values() if v == 'reproduced')} of {len(outcomes)} findings reproduced "
                "against the running application. 'Not reproduced' means the test passed: either the finding is a "
                "false positive or the test missed it - check before dismissing.", "",
                "| Finding | Outcome |", "|---|---|"]
        out += [f"| {i} | {label[v]} |" for i, v in outcomes.items()]
    details = [r for r in results if r.detail and r.status != "secure"]
    if details:
        out += ["", "## Details"]
        out += [f"- `{r.name}` — {_cell(_clip(r.detail, 300))}" for r in details]
    if not_testable:
        out += ["", "## Not testable at runtime", "| Target | Reason |", "|---|---|"]
        out += [f"| {n.target} | {_cell(n.reason)} |" for n in not_testable]
    log = _read_request_log(Path(tests_dir) / "requests.log")
    if log:
        statuses = {}
        for entry in log:
            key = f"{entry['method']} -> {entry.get('status', 'error')}"
            statuses[key] = statuses.get(key, 0) + 1
        out += ["", "## HTTP requests sent (full reproducible log)",
               f"{len(log)} requests sent to the isolated target. Breakdown:"]
        out += [f"- {k}: {n}" for k, n in sorted(statuses.items())]
        out += ["", f"Full log: `{tests_dir}/requests.log` (one JSON line per request: method, url, status, timing)."]
        shown = log[:30]
        out += ["", "| # | Method | URL | Status |", "|---|---|---|---|"]
        out += [f"| {e['n']} | {e['method']} | {_cell(e['url'])} | {e.get('status', e.get('error', '?'))} |" for e in shown]
        if len(log) > len(shown):
            out.append(f"\n*{len(log) - len(shown)} more requests in the full log file.*")
    return "\n".join(out) + "\n"


def write(out_dir: Path, name: str, markdown: str, data, sarif: dict | None = None) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = [out_dir / f"{name}.md", out_dir / f"{name}.json"]
    paths[0].write_text(markdown, encoding="utf-8")
    paths[1].write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    if sarif is not None:
        paths.append(out_dir / f"{name}.sarif")
        paths[-1].write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return paths


# --------------------------------------------------------------------------
# Module 5b - dynamic security scan (data-only probes, judged from real responses)
# --------------------------------------------------------------------------

def _finding_table(findings: list) -> list[str]:
    return ["| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |", "|---|---|---|---|---|---|---|---|"] + \
           [f"| {f.id}{' (reproduced)' if f.reproduced else ''}{' (' + f.oracle + ')' if f.oracle else ''} | {f.severity} | {f.cwe} | `{f.entry_point}` | "
            f"{_cell(f.title)} | {_cell(f.scale) or '-'} | {f.confidence:.2f} | {f.poe_level} |" for f in findings]


def _finding_detail(f) -> list[str]:
    out = [f"### {f.id} - {f.title}", f"`{f.entry_point}` · {f.severity} · {f.cwe} · confidence {f.confidence:.2f} · "
          f"PoE {f.poe_level}/4 · evidence: {', '.join(f.evidence_probe_ids)}"]
    if f.scale:
        out.append(f"**Scale:** {f.scale}")
    out += ["", f"**Reproduction:** {f.reproduction}", "", f"**Remediation:** {f.remediation}"]
    if f.evidence_quote:
        out += ["", f"**Quoted evidence:** `{f.evidence_quote[:200]}`" + ("" if f.quote_verified else " *(not found in the recorded response)*")]
    if f.poe_rationale:
        out += ["", f"**Proof-of-exploitation rationale:** {f.poe_rationale}"]
    if f.poe_note:
        out += ["", f"**PoE note:** {f.poe_note}"]
    if f.counterevidence:
        out += ["", f"**Counterevidence considered:** {f.counterevidence}"]
    return out


def scan_markdown(report, tests_dir: Path) -> str:
    """Confirmed findings (`status == exploited`: a quote verified in a real response, or an oracle that confirmed it) are the report -
    a pentest deliverable states what was proven, not what was guessed. A lead the model raised but could not confirm with a real
    request is never deleted (XBOW/Shannon: don't drop a claim for lack of proof, mark it), but it is kept out of "Findings" and shown
    separately, clearly labelled as unproven, so the headline count is never inflated by a guess."""
    all_findings = sorted(report.findings, key=lambda f: SEVERITY_ORDER[f.severity])
    findings = [f for f in all_findings if f.status == "exploited"]
    leads = [f for f in all_findings if f.status != "exploited"]
    out = ["# Dynamic security scan report", "",
          "Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox "
          "(not AI-authored code); findings below are judged from the REAL responses, with evidence.", "",
          f"- Confirmed findings: {len(findings)}",
          f"- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): {len(leads)}",
          f"- Entry points probed with no finding: {len(report.secure_entry_points)}"]
    if report.not_probed:
        out.append(f"- Entry points not probed: {len(report.not_probed)}")
    if report.replay:
        out.append(f"- Re-sent by the tool: {report.replay.get('reproduced', 0)} reproduced, {report.replay.get('not_reproduced', 0)} not reproduced "
                   f"(moved to unconfirmed leads), {report.replay.get('not_replayable', 0)} not re-sendable (a request that writes is never sent twice)")
    if report.specificity:
        out.append(f"- Quote specificity check: {report.specificity.get('specific', 0)} specific, {report.specificity.get('non_discriminating', 0)} "
                   f"non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), "
                   f"{report.specificity.get('not_checked', 0)} not compared (too few other responses)")
    out += ["", "## Findings", "Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself."]
    out += _finding_table(findings) if findings else ["", "(none - see Unconfirmed leads below if the model raised any)"]
    for f in findings:
        out += [""] + _finding_detail(f)
    if leads:
        out += ["", "## Unconfirmed leads", "Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.",
               ""] + _finding_table(leads)
        for f in leads:
            out += [""] + _finding_detail(f)
    static = getattr(report, "static_findings", None) or []
    if static:
        out += ["", "## Static layer (source config / crypto / auth policy)",
               "Facts of the target's own source or deployment config that no HTTP oracle can confirm from a response "
               "(secai/static_smells.py, deterministic - no model). Kept separate from the dynamically proven findings "
               "above; the black-box agent never reads this source.", "",
               "| ID | CWE | File:line | Weakness |", "|---|---|---|---|"]
        out += [f"| {s['id']} | {s['cwe']} | `{s['file']}:{s['line']}` | {_cell(s['title'])} |" for s in static]
    if report.secure_entry_points:
        out += ["", "## Probed, no finding", ", ".join(f"`{e}`" for e in report.secure_entry_points)]
    if report.not_probed:
        out += ["", "## Not probed"] + [f"- {e}" for e in report.not_probed]
    if report.coverage:
        out += ["", "## Coverage - what was checked and how it closed",
               "The negative space behind \"no finding\": which risk was actually tested at each entry "
               "point, and why it didn't become a finding.", "",
               "| Entry point | Risk area | Outcome | Evidence |", "|---|---|---|---|"]
        out += [f"| `{c.entry_point}` | {_cell(c.risk_area)} | {c.outcome} | {_cell(c.evidence) or '-'} |"
                for c in report.coverage]
    if report.todolist:
        out += ["", "## Todolist (planner mode)",
               "Every intent the planner ever dispatched, in order, with its resolution - the durable plan "
               "across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).", "",
               "| ID | Entry point | Risk area | Hypothesis | Status |", "|---|---|---|---|---|"]
        out += [f"| {t['id']} | `{t['entry_point']}` | {_cell(t['risk_area'])} | {_cell(t['hypothesis'])} | {t['status']} |"
                for t in report.todolist]
    if report.capabilities:
        out += ["", "## Capability ledger (planner mode)",
               "What access the scan holds on the target, or has proven unreachable - a `held, verified=True` "
               "row is registered only once the oracle layer confirmed the finding that earned it, never on "
               "the planner's or worker's own account (ARTEX idea, its agent/capability.go - see "
               "THIRD_PARTY_NOTICES.md).", "",
               "| ID | Status | Verb | Object | Verified | Note |", "|---|---|---|---|---|---|"]
        out += [f"| {c['id']} | {c['status']} | {_cell(c['verb'])} | {_cell(c['object'])} | {c['verified']} | "
                f"{_cell(c.get('close_reason') or c['evidence'])} |" for c in report.capabilities]
    if report.retest:
        out += ["", "## Retested against the fixed build",
               "Each confirmed finding's own cited requests, replayed in order against a FRESH, separate "
               "instance of the supplied --fixed build (secai/retester.py) - never the original target.", "",
               f"- still_reproducible: {report.retest.get('still_reproducible', 0)}",
               f"- fixed: {report.retest.get('fixed', 0)}",
               f"- cannot_confirm: {report.retest.get('cannot_confirm', 0)}",
               f"- not_retested (a lead, not a confirmed finding): {report.retest.get('not_retested', 0)}", "",
               "| ID | Title | fixed_status | Note |", "|---|---|---|---|"]
        out += [f"| {f.id} | {_cell(f.title)} | {f.fixed_status or '-'} | {_cell(f.fixed_note) or '-'} |"
                for f in findings if f.fixed_status is not None]
    if report.graph:
        from .exploration_graph import Graph
        g = Graph.from_dict(report.graph)
        out += ["", "## Exploration graph (agent mode only)",
               "Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, "
               "coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's "
               "asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.", "",
               "```mermaid", g.to_mermaid(), "```"]
        untested = g.untested_assets()
        if untested:
            labels = ", ".join(f"`{g.assets[a].label}`" for a in untested)
            out += ["", f"**Declared but never anchored by anything code could verify:** {labels}"]
    out += ["", f"Full request log: `{tests_dir}/requests.log` (one JSON line per request)."]
    return "\n".join(out) + "\n"


def scan_diff_markdown(diff: dict, old_name: str, new_name: str) -> str:
    """Renders `secai.finding_fingerprint.diff_scan_reports`'s output (`secai scan-diff OLD.json NEW.json`) -
    idea: ARTEX's deterministic finding fingerprint, comparing two independent scan runs instead of ARTEX's own
    cross-task dedup (secai/finding_fingerprint.py's own docstring has the full attribution)."""
    out = [f"# Scan diff: {old_name} -> {new_name}", "",
          f"- New: {len(diff['new'])}", f"- Still present: {len(diff['still_present'])}",
          f"- Resolved: {len(diff['resolved'])}",
          f"- Not comparable (missing cwe/entry_point - excluded from the counts above): {len(diff['not_comparable'])}"]
    for label, key in (("New", "new"), ("Still present", "still_present"), ("Resolved", "resolved")):
        out += ["", f"## {label}"]
        out += _finding_table(diff[key]) if diff[key] else ["(none)"]
    if diff["not_comparable"]:
        out += ["", "## Not comparable (no cwe or entry_point to fingerprint)"] + _finding_table(diff["not_comparable"])
    return "\n".join(out) + "\n"
