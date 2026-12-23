"""Agent-mode variant of every module (`--agent`): the same typed result as the single-shot module, produced
by an AgentLoop (secai/agent.py) that decides for itself what to read, query or request next.

Each function mirrors its single-shot counterpart's signature plus the loop limits, and returns
(result, AgentRun). The deterministic post-processing the single-shot modules do - evidence checks, id
filtering, sandboxed test execution - is kept, so an agent cannot make a result less grounded than before.
"""

from __future__ import annotations

import json
import sys
import re
import time
import uuid
from pathlib import Path

from typing import Literal

from pydantic import BaseModel, Field

from .agent import (DEFAULT_MAX_STEPS, DEFAULT_MAX_TOKENS, DEFAULT_TIMEOUT, AgentLoop, AgentRun, Budget, BudgetExhausted,
                    Tool, TargetHTTP, _schema, docker_transport, file_tools, policy_tools, shell_tool,
                    transport_client, url_transport)
from .code_scan import (INFRA_FILES, iter_source_files, THREAT_NOTE, TRIAGE_SYSTEM, ScanResult, _norm_cwe, _snippet, dedupe, scan_code,
                        summarize_threat_checks, threats_block)
from .criteria_judge import judge_policy
from .design_facts import FactStore, fact_names, question
from .design_input import load_design_checked
from .design_review import DESIGN_SYSTEM, THREAT_SYSTEM, distrust_unchecked, finish_threat_model, flaw_quality, verify_flaws
from .dynamic_scan import DEFAULT_MAX_REQUESTS, JUDGE_SYSTEM
from .evidence import split_lines, verify_evidence
from .http_target import load_manifest, new_run_id, running_target
from .llm import LLMError, wrap_artifact
from .models import (SEVERITY_ORDER, ThreatCheck, CoverageEntry, DesignReview, EntryPoint, Finding, GeneratedSuite, NewIssue, NotTestable,
                     Policy, PolicyResult, PolicySelection, PRReview, ScanFinding, ScanReport, SecurityTestResult,
                     ThreatModel, TriageVerdict)
from .pr_review import SYSTEM as PR_SYSTEM
from .diff_view import deleted_files, numbered_hunks
from .pr_review import Change, _git, add_hidden_character_comments, enforce_verdict, load_change, not_reviewed_notice, split_diff
from .requirements import RECOMMEND_SYSTEM
from .review_lenses import lens_read, lens_tool
from .file_rank import rank_files
from .call_context import call_context_tool
from .guidance import deepsec_note, guidance_for, guidance_tool, method_tool
from .sinks import CWE_OF, class_notes, control_present, sink_inventory, variant_leads
from .security_test import SYSTEM_HTTP, SYSTEM_INPROCESS, execute, harness_description


HIGH_PRIORITY, MAX_MUST_READ = 2.5, 12     # a file this high in secai.file_rank must be read before the agent submits (at most this many)
MIN_FILES_READ = 5        # the coverage gate asks a code-review agent to open at least this many files


def _loop(llm, tools, limits: dict, shared_llm: bool = False, charge_seconds: bool = True) -> AgentLoop:
    return AgentLoop(llm, tools, max_steps=limits.get("max_steps", DEFAULT_MAX_STEPS),
                     max_tokens=limits.get("max_tokens", DEFAULT_MAX_TOKENS),
                     timeout=limits.get("timeout", DEFAULT_TIMEOUT), budget=limits.get("budget"),
                     shared_llm=shared_llm, charge_seconds=charge_seconds)


def _opened(run: AgentRun, tool: str = "read_file") -> set[str]:
    """Paths the agent actually read (a call that errored does not count)."""
    return {str(s.input.get("path", "")).strip().removeprefix("./") for s in run.trace if s.tool == tool and not s.error}


def _inside(root: Path, rel: str) -> bool:
    """A file the model named, that exists inside the project: `../secret.py` is a real file too, but not the project's."""
    try:
        return (root / rel).resolve().is_relative_to(root.resolve()) and (root / rel).is_file()
    except (OSError, ValueError):
        return False


def _unread(wanted: list[str], opened: set[str], cap: int = 10) -> str:
    left = [f for f in dict.fromkeys(wanted) if f not in opened]
    return ", ".join(left[:cap]) + (f" (+{len(left) - cap} more)" if len(left) > cap else "")


def document_tools(path: Path, text: str | None = None) -> list[Tool]:
    """read_document / search_document for one text file (design doc, project summary). `text` is the document as the
    reviewer may see it (hidden content already removed); without it the file is read as UTF-8 text."""
    lines = split_lines(path.read_text(encoding="utf-8") if text is None else text)

    def read(args: dict) -> str:
        start = max(int(args.get("start", 1)), 1)
        end = min(int(args.get("end", start + 299)), start + 299, len(lines))
        body = "\n".join(f"{i:4d} | {lines[i - 1]}" for i in range(start, end + 1))
        return wrap_artifact(f"{path.name}:{start}-{end} of {len(lines)}", body)

    def search(args: dict) -> str:
        rx = re.compile(str(args.get("pattern", "")), re.IGNORECASE)
        hits = [f"{i}: {l.strip()[:200]}" for i, l in enumerate(lines, 1) if rx.search(l)][:40]
        return wrap_artifact("search", "\n".join(hits) or "no matches")

    return [Tool("read_document", f"Read {path.name} with line numbers (max 300 lines per call).",
                 _schema(start={"type": "integer", "optional": True}, end={"type": "integer", "optional": True}), read),
            Tool("search_document", "Case-insensitive regex search; returns line: text.",
                 _schema(pattern={"type": "string"}), search)]


# --------------------------------------------------------------------------
# 1. recommend policies
# --------------------------------------------------------------------------

def agent_recommend(project_summary: str, library: list[Policy], llm, profile=None, level: int | None = None, **limits):
    """With a `profile` (applicability.detect_profile) the clear cases are decided by code first, with their evidence
    quoted, and the agent only works on the policies whose feature the detector could not find (none left: no agent
    run, `run` is None). Without a profile the agent chooses from the whole library, as before."""
    from .applicability import classify_all
    from .models import SelectedPolicy
    workdir = Path(limits.pop("workdir"))
    out: list = []
    candidates = library
    if profile is not None:
        groups = classify_all(library, profile, level)
        out = [SelectedPolicy(policy_id=p.id, reason=f"Automatic: {why}") for p, why in groups["applicable"]]
        candidates = [p for p, _ in groups["uncertain"]]
        if not candidates:
            return out, None
    summary = workdir / "project.md"
    summary.parent.mkdir(parents=True, exist_ok=True)
    summary.write_text(project_summary, encoding="utf-8")
    run = _loop(llm, [*document_tools(summary), *policy_tools(candidates)], limits).run(
        RECOMMEND_SYSTEM, "Select the library policies that apply to this project. Read the project summary "
        "(read_document), look policies up with list_policies/get_policy, then submit.", PolicySelection)
    valid, seen = {p.id for p in candidates}, {s.policy_id for s in out}
    for s in run.result.selected:
        if s.policy_id in valid and s.policy_id not in seen:
            seen.add(s.policy_id)
            out.append(s)
    return out, run


# --------------------------------------------------------------------------
# 2 + 3. design review and threat model
# --------------------------------------------------------------------------

def facts_tools(store: FactStore) -> list[Tool]:
    """record_fact / list_facts: the agent states facts about the system, each with a sentence of the design. A fact that fails a
    check comes back as an error with the reason (and the lines that contradict it), so the agent can correct it or give it up."""
    def record(args: dict) -> str:
        present = args.get("present")
        if not isinstance(present, bool):
            raise ValueError("present must be true (the design shows it) or false (the design says it is absent)")
        return store.record(str(args.get("name", "")), present, str(args.get("quote", "")))

    def list_facts(args: dict) -> str:
        rows = [f"{n}: {question(n)}  [{'yes' if f.present else 'no'}]" if (f := store.facts.get(n)) else f"{n}: {question(n)}  [not recorded]"
                for n in fact_names()]
        return "\n".join(rows)

    return [Tool("list_facts", "The facts you may record about the system, and which are recorded.", _schema(), list_facts),
            Tool("record_fact", "Record a fact: name (from list_facts), present (true if the design shows it, false if the design "
                 "says it is absent) and quote (ONE sentence copied exactly from the design). A claim of absence is checked hard: "
                 "the sentence must say so plainly and nothing else in the design may mention the thing. Requirements the "
                 "recorded facts switch off are decided by code and need no judging.",
                 _schema(name={"type": "string"}, present={"type": "boolean"}, quote={"type": "string"}), record)]


def judge_tool(policies: list[Policy], text: str, name: str, llm, results: dict[str, PolicyResult],
               store: FactStore | None = None) -> Tool:
    """judge_requirement: the agent asks for a requirement to be checked; the verdict comes from the criteria judge
    (code-derived, quotes verified in the document), never from the agent's own say-so."""
    by_id = {p.id: p for p in policies if p.compliance_criteria}

    def judge(args: dict) -> str:
        p = by_id.get(str(args.get("id")))
        if p is None:
            raise KeyError(f"no requirement with criteria {args.get('id')!r}")
        if store is not None:
            verdict, reason, evidence = store.decide(p)
            if verdict == "not_applicable":          # the recorded facts rule it out: no model call, and the facts are the evidence
                results[p.id] = r = PolicyResult(policy_id=p.id, status="not_applicable", evidence=evidence, remediation="",
                                                 rationale=reason)
                return json.dumps(r.model_dump())
        results[p.id] = r = judge_policy(p, text, name, llm)
        return json.dumps(r.model_dump())

    return Tool("judge_requirement", "Check one requirement against the design with its criteria. Returns the verified "
                "verdict (pass/fail/not_applicable/needs_review) and its evidence; it cannot be overridden.",
                _schema(id={"type": "string"}), judge)


def _by_facts(p: Policy, store: FactStore) -> PolicyResult | None:
    verdict, reason, evidence = store.decide(p)
    return (PolicyResult(policy_id=p.id, status="not_applicable", evidence=evidence, remediation="", rationale=reason)
            if verdict == "not_applicable" else None)


def agent_design(design_path: Path, llm, requirements: list[Policy], **limits) -> tuple[DesignReview, AgentRun]:
    """The agent reads the design and hunts for flaws on its own. Requirements with criteria are judged by the criteria
    judge (the agent may ask for any of them while it works; the rest are judged afterwards), so a verdict is never the
    agent's word. Hidden content is removed before the agent sees the document, and flaw evidence is verified."""
    policies = [p for p in requirements if "design" in p.applies_to]
    text, input_notes = load_design_checked(design_path)
    judged: dict[str, PolicyResult] = {}
    store = FactStore(text)
    run = _loop(llm, [*document_tools(design_path, text), *policy_tools(policies), *facts_tools(store),
                      judge_tool(policies, text, design_path.name, llm, judged, store)], limits).run(
        DESIGN_SYSTEM, f"Review the design document {design_path.name}. Read all of it (read_document). Then record the facts "
        "about the system that the design states (list_facts, record_fact): search the text first (search_document) for what you "
        "are about to call absent, and copy the sentence exactly; if the design says the system is a command-line tool, a batch job "
        "or a scheduled job, record is_command_line_tool with that sentence. A requirement that the facts rule out is decided by code. "
        "Then check each remaining requirement (list_policies/get_policy; judge_requirement for the ones with criteria) and "
        "submit one checklist entry per requirement id.", DesignReview)
    review = run.result
    review.flaws.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    verify_flaws(review, text)
    from .design_completeness import design_completeness
    review.completeness = design_completeness(text)
    if review.flaws:
        review.summary += f" [Flaw evidence found verbatim in the design: {flaw_quality(review)['evidence_verified']}/{len(review.flaws)}.]"
    if input_notes:
        review.summary += " [The design was changed before review (hidden content removed or bytes replaced): " + "; ".join(input_notes) + ".]"
    got = {r.policy_id: r for r in review.checklist}
    for p in policies:
        if p.compliance_criteria:
            got[p.id] = judged.get(p.id) or _by_facts(p, store) or judge_policy(p, text, design_path.name, llm)
    distrust_unchecked(got, [p for p in policies if not p.compliance_criteria])    # the agent's own word, as in the single-shot review
    review.checklist = [got.get(p.id) or PolicyResult(
        policy_id=p.id, status="needs_review", evidence=[], remediation="",
        rationale="The agent returned no result for this requirement.") for p in policies]
    return review, run


def threat_gate(tm: ThreatModel, text: str, supplied: str = "") -> str | None:
    """Why a submitted threat model is sent back, or None. Code names what it found, as for a rejected judge answer: threats whose
    design quote is not in the document, and elements or STRIDE cells that hold no threat. The agent cannot rule a cell out
    (that stays with the completeness check); it may add threats the design supports, or submit anyway after the gate's limit."""
    from .design_review import stride_gaps, uncovered_elements
    from .criteria_judge import quote_in
    parts = []
    bad = [t for t in tm.threats if not quote_in(text, t.design_evidence)]
    if bad:
        parts.append("these threats quote a design sentence that is not in the document (copy one sentence exactly, found with "
                     "search_document, or leave the quote out of the claim): "
                     + "; ".join(f"{t.id} {t.title[:50]!r}" for t in bad[:8]))
    from .threat_grounding import ground_threats
    ungrounded = ground_threats(tm, text, supplied)
    if ungrounded:
        parts.append("these threats rest on something the design does not hold (remove the claim, or quote the sentence that "
                     "supports it): " + "; ".join(f"{i}: {'; '.join(r)}" for i, r in list(ungrounded.items())[:6]))
    left = uncovered_elements(tm)
    if left:
        parts.append("no threat names these components or boundary-crossing flows: " + ", ".join(left[:10])
                     + ". Add a threat for each the design supports.")
    gaps = stride_gaps(tm)
    if gaps and not left:
        parts.append("STRIDE categories that apply to an element and hold no threat yet: "
                     + "; ".join(f"{e}: {', '.join(c)}" for e, c in list(gaps.items())[:8])
                     + ". Add a threat where the design supports one; do not invent one.")
    if not left and not gaps:
        from .threat_checks import asi_check
        asked = [f"{r['element']}: {', '.join(r['missing'])}" for r in asi_check(tm)["components"] if r["missing"]]
        if asked:
            parts.append("OWASP Top 10 for Agentic Applications items no threat names yet, per agent component (set owasp_asi on a threat the design "
                         "supports; where an item does not apply, leave it, do not invent one): " + "; ".join(asked[:6]) + ".")
    return " ".join(parts) or None


def agent_threats(design_path: Path, llm, catalog: bool = False, complete: bool = True, knowledge: bool = True, **limits) -> tuple[ThreatModel, AgentRun]:
    from .threatlib import catalog_block
    from .threat_knowledge import system_addition, user_addition
    text, input_notes = load_design_checked(design_path)
    run = _loop(llm, [*document_tools(design_path, text), method_tool()], limits).run(
        THREAT_SYSTEM + (system_addition() if knowledge else ""), (catalog_block() if catalog else "") + (user_addition(text) if knowledge else "") + f"Build a STRIDE threat model of {design_path.name}. Read all of it (read_document) "
        "before you submit; use search_document to find every mention of a component or data flow. Call `get_method` with 'stride' "
        "first: it is a written method (decompose, trust boundaries, per-element threats) to follow.", ThreatModel,
        gate=lambda result, _run: threat_gate(result, text, catalog_block() if catalog else ""))
    if complete:
        # the agent may stop early (three measured runs on one design gave 23, 6 and 6 threats, two of them with elements still
        # uncovered after only two tool calls): the completeness pass is code-owned and always follows, as for the pipeline's --complete
        from .design_review import complete_threat_model
        run.result = complete_threat_model(run.result, text, llm, design_path.name, cells=True)
    run.result.threats.sort(key=lambda t: SEVERITY_ORDER[t.severity])
    finish_threat_model(run.result, text, input_notes)
    return run.result, run


# --------------------------------------------------------------------------
# 4a. code review
# --------------------------------------------------------------------------

class AgentEntryPoint(EntryPoint):
    file: str


class AgentThreatCheck(ThreatCheck):
    file: str = Field(default="", description="the file the evidence is in")


class SinkDisposition(BaseModel):
    sink_id: str = Field(description="an id S001... from the sink list in the task")
    disposition: Literal["tainted", "constant", "unreachable", "safe", "missing_control"] = Field(
        description="tainted: attacker input reaches it and nothing stops it (also report it as a finding); constant: its argument is "
        "fixed or never attacker-controlled; unreachable: no entry point leads to it; safe: a control on the path stops the attack; "
        "missing_control: for a credential-endpoint, logout, cookie or authz-endpoint site, the control that belongs there (rate limit or "
        "lockout, session invalidation, cookie flags, an ownership or role check on the object or action) is absent (code checks that claim)")
    reason: str = Field(description="one sentence: what you read that shows it (file:line of the input, the constant or the control)")


class AgentReview(BaseModel):
    entry_points: list[AgentEntryPoint] = Field(description="the attack surface: every entry point, with its file")
    verdicts: list[TriageVerdict] = Field(description="one verdict per SAST finding id given in the task")
    new_issues: list[NewIssue] = Field(description="real vulnerabilities the SAST tools did not report")
    threat_checks: list[AgentThreatCheck] = Field(
        default_factory=list, description="one entry per design threat given in the task (empty when none were given)")
    sink_dispositions: list[SinkDisposition] = Field(
        default_factory=list, description="one entry per sink id in the sink list of the task (empty when no list was given)")


CONTROL_NAME = {"credential-endpoint": "rate limit or lockout", "logout": "session invalidation", "cookie": "cookie flags",
                "authz-endpoint": "ownership or role check"}


def absent_control_findings(scan: ScanResult, root: Path, sinks: list[dict], given: dict) -> dict:
    """One finding per site the agent called `missing_control`, unless code refutes the claim. The site and its line come from code (the
    inventory), so the evidence is real by construction; what the agent claims is the ABSENCE, and code searches for the control
    (`sinks.control_present`): a rate limiter, a lockout or session termination anywhere in the project, cookie flags on the write itself.
    A refuted claim makes no finding and is listed with where the control was found. A site that already has a finding within 3 lines is
    not reported twice."""
    from .sinks import CWE_OF, control_present
    made, refuted, n = [], [], 0
    for x in sinks:
        d = given.get(x["id"])
        if d is None or d.disposition != "missing_control" or x["kind"] not in CWE_OF:
            continue
        where = control_present(x["kind"], root, x)
        if where:
            refuted.append(f"{x['id']} {x['file']}:{x['line']} (control found at {where})")
            continue
        if any(f.file == x["file"] and abs(f.line - x["line"]) <= 3 and f.verdict != "false_positive" for f in scan.findings):
            continue
        n += 1
        scan.findings.append(Finding(
            id=f"A{n:03d}", source="llm", rule_id=f"absent-control:{x['kind']}", file=x["file"], line=x["line"], severity="medium",
            message=f"No {CONTROL_NAME[x['kind']]} "
                    f"at this {x['kind'].replace('-', ' ')}: {d.reason}", cwe=CWE_OF[x["kind"]], snippet=x["code"], verdict="true_positive",
            rationale=d.reason, evidence=x["code"], evidence_verified=True))
        made.append(f"{x['id']} {x['file']}:{x['line']}")
    return {"findings": made, "refuted": refuted}


from .demotion_guard import CONTEXT_ASSUMPTION, HEDGE, SELF_DESCRIPTION, checked_verdict, dismissal_check   # when a model may not drop a tool finding (shared with the single-shot review)


def retriage_tool_findings(scan: ScanResult, root: Path, llm) -> dict:
    """A second opinion on the SAST findings the agent kept: the per-file triage call of the single-shot review (the same prompt and
    schema) judges each file's tool findings, and it may only DEMOTE one to false_positive, never promote it.
    Why: measured on vuln_shop with the same model, three runs each, the agent kept the high-recall candidate rules' noise (precision
    0.56 +- 0.04, recall 0.80 +- 0.10) that the per-file triage rejects (precision 1.00, recall 0.80): the agent triages twenty findings in
    one long conversation and is less sceptical of each. The agent keeps what it is good at (entry points, new issues, absent controls,
    sink accounting) and the measured triage keeps the verdicts on tool findings. A refusal or a cut-off answer leaves that file's
    agent verdicts as they were."""
    from .code_scan import MAX_FILE_CHARS, triage_file
    from .llm import LLMRefusal, LLMTruncated
    root, by_file, demoted, files, hedged = root.resolve(), {}, 0, 0, 0
    for f in scan.findings:
        if f.source != "llm" and f.verdict != "false_positive":
            by_file.setdefault(f.file, []).append(f)
    for rel, findings in by_file.items():
        path = (root / rel).resolve()
        if not path.is_file() or not path.is_relative_to(root):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if len(text) > MAX_FILE_CHARS:
            continue
        try:
            batch = triage_file(rel, text, findings, llm)
        except (LLMRefusal, LLMTruncated):
            continue
        files += 1
        by_id = {f.id: f for f in findings}
        for v in batch.verdicts:
            f = by_id.get(v.finding_id)
            if f is not None and v.verdict == "false_positive" and f.verdict != "false_positive":
                why = dismissal_check(v.rationale, f.cwe)
                if why in ("class", "self", "context", "crypto"):
                    continue          # not a data-flow claim (nothing to refute), the code's own description of itself, an assumption about where it runs, or a wrong crypto excuse is not evidence it is safe
                if why == "hedge":
                    f.verdict, f.rationale = "uncertain", f"{v.rationale} [the per-file triage wanted to demote it but hedged: kept as uncertain]"
                    hedged += 1
                    continue
                f.verdict, f.rationale = "false_positive", f"{v.rationale} [demoted by the per-file triage after the agent kept it]"
                demoted += 1
    return {"files": files, "demoted": demoted, "hedged": hedged}


def agent_review(root: Path, llm, semgrep_config: str | None = None, use_semgrep: bool = True,
                 use_bandit: bool = True, verify: bool = False, threats: ThreatModel | None = None,
                 use_secrets: bool = True, exclusions: str | None = None, retriage: bool = True, skills: bool = True,
                 **limits) -> tuple[ScanResult, AgentRun]:
    """SAST baseline first (same as the single-shot review); the agent then reads the code on its own,
    triages every tool finding and hunts for what SAST misses, following data flow across files."""
    scan = scan_code(root, llm=None, semgrep_config=semgrep_config, use_semgrep=use_semgrep, use_bandit=use_bandit,
                     use_secrets=use_secrets, candidate_rules=True)    # an LLM reviews the results: use the high-recall rules
    candidates = [{"finding_id": f.id, "tool": f.source, "rule": f.rule_id, "file": f.file, "line": f.line,
                   "cwe": f.cwe, "message": f.message} for f in scan.findings]
    task = (threats_block(threats) + f"Review the code base. SAST findings to triage (a verdict for EACH id):\n"
            f"{json.dumps(candidates, indent=2) if candidates else 'none'}\n\n"
            "Start with list_files, read the entry points and follow user input across files into its sinks "
            "(read_file, grep). Then submit.")
    system = TRIAGE_SYSTEM + (THREAT_NOTE if threats and threats.threats else "") + ("\n\nYou may read ANY file of the project and follow calls across files, which a "
                              "single-file review cannot: use that to confirm or refute reachability. Report "
                              "entry_points for the whole project, with the file of each.")
    system += ("\n\nSAST only reports constructs it has a rule for, so it never points at a missing check. Before you submit, "
               "call `get_lens` for `missing-controls` and apply it: list every login, reset, logout, cookie write and "
               "state-changing handler, and report each one that lacks its control (with the quote of the line a fix would edit). Before you say a "
               "check is missing, use `call_context` on the handler: the check may live in a caller or a callee. When you have a confirmed finding, "
               "call `get_lens` for `variant-hunt` and search for the same mistake elsewhere.")
    flagged = [f.file for f in scan.findings]
    sinks = sink_inventory(root)
    if sinks:
        task += ("\n\nSinks found by code (every call of a dangerous kind with a non-constant argument; a net, not a verdict). Give EACH id a "
                 "`sink_dispositions` entry (tainted / constant / unreachable / safe, with the reason you read), and report every "
                 "tainted one as a finding. A credential-endpoint, logout, cookie or authz-endpoint line (a route on an object id or a privileged action: who may use it?) is a SITE where a control belongs, not a dangerous "
                 "call: answer missing_control or safe for it (see the missing-controls lens):\n" + "\n".join(f"{x['id']} {x['kind']} {x['file']}:{x['line']}  {x['code']}" for x in sinks))
    if sinks:
        notes = class_notes(sinks)
        if any(x["kind"] == "authz-endpoint" for x in sinks):      # deepsec's one-line reviewer notes for the same question
            notes += "\n" + "\n".join(f"- (deepsec) {deepsec_note(s)}" for s in ("missing-auth", "auth-bypass", "cross-tenant-id") if deepsec_note(s))
        task += "\n\nWhat to check before you decide each kind of site (notes for the kinds listed above only):\n" + notes
        rules = guidance_for(x["kind"] for x in sinks)
        if rules:
            task += ("\n\nWritten rules to compare the code with (call `get_guidance` with the topic): "
                     + "; ".join(f"{t} (for {ks})" for t, ks in rules.items()) + ".")
    ranked = rank_files(root, flagged)
    sources = [r["file"] for r in ranked]                    # highest priority first: the gate's floor of files to read follows this order
    if ranked:
        task += ("\n\nFiles in the order they are worth reading (priority = attacker-facing code, how many files import it, whether an "
                 "entry point reaches it; computed by code, a hint and not a verdict):\n"
                 + "\n".join(f"{r['priority']:.1f} {r['file']}" for r in ranked[:40]) + (f"\n... and {len(ranked) - 40} more" if len(ranked) > 40 else ""))

    def gate(result: AgentReview, run: AgentRun) -> str | None:
        # An agent that submits after reading one file has not reviewed a project. Hold it to the files SAST flagged,
        # the entry points it names, and a floor of a few files; the budget limits still end the run regardless.
        opened = _opened(run)
        must = [r["file"] for r in ranked if r["priority"] >= HIGH_PRIORITY][:MAX_MUST_READ]      # attacker-facing and reachable, flagged or not
        wanted = [f for f in dict.fromkeys((*flagged, *must, *(e.file for e in result.entry_points))) if f in sources]  # only real files
        left = _unread(wanted, opened)
        if left:
            return f"you have not read (read_file) these files that carry a finding or an entry point: {left}."
        if sources and len(opened) < min(len(sources), MIN_FILES_READ):
            return (f"you read {len(opened)} file(s); read at least {min(len(sources), MIN_FILES_READ)} "
                    f"(for example: {_unread(sources, opened, 5)}).")
        missing = [x["id"] for x in sinks if x["id"] not in {d.sink_id for d in result.sink_dispositions}]
        if missing:
            return (f"{len(missing)} of the {len(sinks)} sinks in the list have no entry in sink_dispositions ({', '.join(missing[:12])}"
                    f"{'...' if len(missing) > 12 else ''}). Read each one (read_file) and give it a disposition and a reason.")
        claimed = {d.sink_id: d for d in result.sink_dispositions}
        unsupported = [x for x in sinks if x["kind"] in CWE_OF and claimed.get(x["id"]) is not None
                       and claimed[x["id"]].disposition != "missing_control" and not control_present(x["kind"], root, x)]
        if unsupported:
            return ("code searched the project and found NO " + "; no ".join(sorted({
                    {"credential-endpoint": "rate limit, lockout or captcha", "logout": "session invalidation",
                     "cookie": "HttpOnly + Secure/SameSite flags on the cookie write",
                     "authz-endpoint": "ownership, role or permission check in the handler"}[x["kind"]] for x in unsupported}))
                    + f", yet you answered something other than missing_control for: "
                    + ", ".join(f"{x['id']} ({x['file']}:{x['line']})" for x in unsupported[:8])
                    + ". Either answer missing_control, or give the file:line of the control in the reason and read that file.")
        if not lens_read(run):
            return ("you have not applied the absent-control lens: call get_lens with name 'missing-controls', then check each "
                    "site it lists (login, password reset, logout, cookie writes, debug settings) and report the ones that lack the control.")
        return None

    tools = [*file_tools(root), lens_tool(), call_context_tool(root), guidance_tool()]
    if skills:
        from .skill_lib import preload_notes, skill_index, stack_hints
        tools.append(_skill_tool())
        hints = stack_hints(root)
        notes = preload_notes({x["kind"] for x in sinks}, hints)
        if notes:
            task += "\n\nPlaybook notes for the kinds of site and frameworks found (background; what proves a finding, what to rule out):\n" + notes
        task += ("\n\nEvery reference playbook available via `get_skill` (name: truncated description, grouped by source - the full text of any "
                 "one is one call away):\n" + skill_index())
        task += ("\n\nYou can read a reference playbook with `get_skill` (no name lists them): one per weakness class (for example the class of a sink you are unsure about) "
                 "and per framework or service." + (f" This project appears to use: {', '.join(hints)}; read those first." if hints else ""))
    run = _loop(llm, tools, limits).run(system, task, AgentReview, gate=gate)
    root = root.resolve()
    by_id = {f.id: f for f in scan.findings}
    for v in run.result.verdicts:
        f = by_id.get(v.finding_id)
        if f is not None:
            f.verdict, f.confidence, f.severity, f.rationale, f.fix = v.verdict, v.confidence, v.severity, v.rationale, v.fix
            f.verdict, f.rationale = checked_verdict(f.source, f.verdict, f.rationale, f.cwe)     # the agent's own dismissal, e.g. 'Hardcoded password in test app' (measured on vulpy)
    if retriage:
        scan.retriage = retriage_tool_findings(scan, root, llm)
    from .trust import audit_entry_points
    scan.entry_points = audit_entry_points(root, [ep.model_dump() for ep in run.result.entry_points if _inside(root, ep.file)])
    scan.threat_coverage = summarize_threat_checks(
        threats, [(c.file or "(project)", ThreatCheck(**c.model_dump(exclude={"file"}))) for c in run.result.threat_checks])
    for n, issue in enumerate((i for i in run.result.new_issues if _inside(root, i.file)
                               and Path(i.file).name not in INFRA_FILES), 1):
        lines = split_lines((root / issue.file).read_text(encoding="utf-8", errors="replace"))
        verified, line = verify_evidence(lines, issue.line, issue.evidence)
        scan.findings.append(Finding(
            id=f"L{n:03d}", source="llm", rule_id=issue.title, file=issue.file, line=line, severity=issue.severity,
            message=issue.title, cwe=_norm_cwe(issue.cwe), snippet=_snippet(root, issue.file, line),
            verdict="true_positive", rationale=issue.rationale, fix=issue.fix, evidence=issue.evidence,
            evidence_verified=verified))
    # Coverage: only files the agent actually opened with read_file count as reviewed (an entry point it merely named
    # does not), and only for the "general" class - an agent run has no per-class passes.
    from . import ledger as cov
    units = cov.seed(scan.entry_points, root)
    opened = _opened(run)
    for rel in sorted(opened):
        cov.close(units, rel, "general", "triage",
                  [(f.id, f.line) for f in scan.findings if f.file == rel and f.verdict != "false_positive"])
    known = {x["id"] for x in sinks}
    given = {d.sink_id: d for d in run.result.sink_dispositions if d.sink_id in known}      # an id that is not in the list counts for nothing
    scan.sink_coverage = {"sinks": len(sinks), "accounted": len(given),
                          "by_disposition": {k: sum(1 for d in given.values() if d.disposition == k)
                                             for k in ("tainted", "constant", "unreachable", "safe", "missing_control")},
                          "unaccounted": [f"{x['id']} {x['file']}:{x['line']}" for x in sinks if x["id"] not in given],
                          "tainted_without_finding": [f"{x['id']} {x['file']}:{x['line']}" for x in sinks if x["id"] in given
                                                      and given[x["id"]].disposition == "tainted"
                                                      and not any(f.file == x["file"] and abs(f.line - x["line"]) <= 3 and f.verdict != "false_positive"
                                                                  for f in scan.findings)]}
    scan.sink_coverage["absent_controls"] = absent_control_findings(scan, root, sinks, given)
    scan.sink_coverage["variant_leads"] = variant_leads(sinks, given, scan.findings)
    scan.ledger = [u.model_dump() for u in units]
    scan.tool_errors += [f"coverage ledger: {p}" for p in cov.validate(units, root)]
    from .exclusions import apply_exclusions
    scan.exclusions = apply_exclusions(scan.findings, exclusions or "default")
    if verify:
        from .verify import verify_findings
        scan.verification = verify_findings(scan.findings, root, llm)
    return scan, run


# --------------------------------------------------------------------------
# 4b. PR review
# --------------------------------------------------------------------------

def _pr_tools(repo: Path, change: Change) -> list[Tool]:
    repo = repo.resolve()
    refs = {"base": change.base, "head": change.head}

    def read(args: dict) -> str:
        ref, path = refs.get(str(args.get("version", "head"))), str(args.get("path", ""))
        if ref is None or path.startswith(("-", "/")) or ".." in Path(path).parts:
            raise ValueError("version must be 'base' or 'head'; path must be repository-relative")
        text = _git(repo, "show", f"{ref}:{path}")
        lines = split_lines(text)
        start = max(int(args.get("start", 1)), 1)
        end = min(int(args.get("end", start + 399)), start + 399, len(lines))
        return wrap_artifact(f"{path}@{args.get('version', 'head')}:{start}-{end} of {len(lines)}",
                             "\n".join(f"{i:4d} | {lines[i - 1]}" for i in range(start, end + 1)))

    def grep(args: dict) -> str:
        ref = refs.get(str(args.get("version", "head")))
        pattern = str(args.get("pattern", ""))
        if ref is None or not pattern or len(pattern) > 200:
            raise ValueError("version must be 'base' or 'head'; pattern 1-200 chars")
        try:
            out = _git(repo, "grep", "-n", "-I", "-E", "-e", pattern, ref, "--").splitlines()[:60]
        except ValueError:  # git grep exits 1 when nothing matches
            out = []
        return wrap_artifact("grep", "\n".join(out) or "no matches")

    def get_diff(args: dict) -> str:
        per_file, path = split_diff(change.diff), args.get("path")
        if path:
            if path not in per_file:
                raise KeyError(f"{path!r} is not a changed file; see list_changed_files")
            return wrap_artifact("diff", numbered_hunks(per_file[path], path) or "(no hunks: a mode change or a binary file)")
        gone = "".join(f"\n\n## File '{p}' was DELETED by this change" for p in deleted_files(per_file))
        return wrap_artifact("diff", "\n\n".join(h for h in (numbered_hunks(t, p) for p, t in per_file.items()) if h) + gone)

    return [
        Tool("get_diff", "The change as hunks of the NEW file with absolute line numbers (removed lines listed apart). "
             "Pass `path` for one file; without it, every changed file.",
             _schema(path={"type": "string", "optional": True}), get_diff),
        Tool("list_changed_files", "Files the change adds or modifies, with the changed line numbers.", _schema(),
             lambda a: json.dumps({f: sorted(change.added_lines.get(f, ())) for f in change.files})),
        Tool("read_file", "Read a file as of the base or head version, with line numbers.",
             _schema(path={"type": "string"}, version={"type": "string", "enum": ["base", "head"], "optional": True},
                     start={"type": "integer", "optional": True}, end={"type": "integer", "optional": True}), read),
        Tool("grep", "Regex search (git grep -E) in the base or head version.",
             _schema(pattern={"type": "string"}, version={"type": "string", "enum": ["base", "head"], "optional": True}),
             grep),
    ]


def agent_pr(repo: Path, base: str, head: str, llm, requirements: list[Policy],
             known: list[Finding] | None = None, verify: bool = False, exclusions: str | None = None,
             **limits) -> tuple[PRReview, Change, AgentRun]:
    change = load_change(repo, base, head)          # a big change is fine here: the agent reads it file by file
    if not change.files:                            # as in review_pr: no model call, and no "approve" for an empty review
        listed = ", ".join(change.not_reviewed[:30]) or "none"
        empty = PRReview(summary="No changed file of a reviewed type, so nothing was reviewed. Changed files not read: " + listed,
                         verdict="comment", comments=[], fixed_finding_ids=[], remaining_finding_ids=[])
        return empty, change, AgentRun(result=empty, stopped="nothing_to_review")
    policies = [p for p in requirements if "code" in p.applies_to]
    touched = [{"id": f.id, "file": f.file, "line": f.line, "cwe": f.cwe, "issue": f.message}
               for f in known or [] if f.file in change.files and f.reported]
    task = (f"Review the change {base}...{head}. Known findings in touched files: "
            f"{json.dumps(touched) if touched else 'none'}.\nStart with get_diff and list_changed_files, then read "
            "the touched code and what it calls (also unchanged files, and the base version, to judge whether a "
            "fix is complete). Comments must land on changed lines of the NEW file." + not_reviewed_notice(change))
    def gate(result: PRReview, run: AgentRun) -> str | None:
        # The diff alone is what the single-shot review already sees; an agent earns its cost by reading the
        # surrounding code, so every file it comments on (and at least one changed file) must have been opened.
        opened = _opened(run)
        wanted = [c.file for c in result.comments] or sorted(change.files)[:1]
        left = _unread(wanted, opened)
        return (f"read (read_file, head or base version) the code around your findings before you report them: {left}."
                if left else None)

    run = _loop(llm, [*_pr_tools(repo, change), *policy_tools(policies)], limits).run(PR_SYSTEM, task, PRReview, gate=gate)
    review = run.result
    if run.stopped not in ("submitted", "structured_fallback"):
        # a review cut off by a step/token/time limit covered an unknown part of the change: it neither approves nor resolves
        change.skipped.append(f"the agent stopped early ({run.stopped}); the review of this change is partial")
    for c in review.comments:
        c.source, c.rule = "llm", ""      # set by the tool only (see review_pr)
        text = change.files.get(c.file)
        if text is None:
            c.evidence_verified = False
            continue
        c.evidence_verified, c.line = verify_evidence(split_lines(text), c.line, c.evidence, change.added_lines.get(c.file))
    if verify or exclusions:
        from .pr_verify import refine_review
        refine_review(review, change.files, llm, verify=verify, exclusions=exclusions)
    add_hidden_character_comments(review, change)
    enforce_verdict(review, change)
    known_ids = {f.id for f in known or []}
    review.fixed_finding_ids = [i for i in review.fixed_finding_ids if i in known_ids]
    review.remaining_finding_ids = [i for i in review.remaining_finding_ids if i in known_ids]
    return review, change, run


# --------------------------------------------------------------------------
# 5a. confirmation tests: the agent explores, secai validates and runs in the sandbox, the agent repairs
# --------------------------------------------------------------------------

MAX_REPAIR_ROUNDS = 2


def agent_tests(target: Path, findings: list[Finding], llm, out_dir: Path, threats: ThreatModel | None = None,
                sandbox: str = "docker", fixed: Path | None = None, mode: str = "inprocess",
                max_requests: int = 200, **limits
                ) -> tuple[list[SecurityTestResult], list[NotTestable], list[AgentRun]]:
    """Write -> run -> repair loop. The agent may poke the live sandboxed target (http mode) to learn real
    response shapes before writing a test. Its tests still pass the same AST allow-list and run in the same
    container as the single-shot module; tests that error, are rejected, or come back 'secure' on a weakness
    the review reported are handed back with the real outcome, up to MAX_REPAIR_ROUNDS times."""
    target = target.resolve()
    manifest = load_manifest(target) if mode == "http" else None
    active = [f for f in findings if f.reported]
    items = [{"id": f.id, "file": f.file, "line": f.line, "cwe": f.cwe, "severity": f.severity,
              "issue": f.message, "analysis": f.rationale} for f in active]
    if threats:
        items += [{"id": t.id, "stride": t.stride, "component": t.component, "issue": t.title,
                   "analysis": t.description} for t in threats.threats]
    harness = (f"# Target manifest\n{manifest.description}\n\nSeed data (the `env` fixture):\n"
               f"{json.dumps(manifest.seed, indent=2)}" if manifest
               else f"# Test harness\n{harness_description(target)}")
    runs: list[AgentRun] = []
    out_dir.mkdir(parents=True, exist_ok=True)

    def explore(task: str) -> GeneratedSuite:
        tools = file_tools(target)
        if manifest is None:
            run = _loop(llm, tools, limits).run(SYSTEM_INPROCESS, task, GeneratedSuite)
        else:  # explore a live copy of the target, then discard it; the real run starts its own
            rid = f"agt{uuid.uuid4().hex[:8]}"
            with running_target(target, manifest, rid) as (_net, port), transport_client(_net, rid) as client:
                http = TargetHTTP(docker_transport(client, port), manifest.seed,
                                  min(max_requests, 100), out_dir.parent / f"{out_dir.name}_agent_requests.log")   # outside out_dir: write_suite empties it
                run = _loop(llm, [*tools, http.tool()], limits).run(SYSTEM_HTTP, task, GeneratedSuite)
        runs.append(run)
        return run.result

    task = (f"{harness}\n\n# Weaknesses to verify\n{json.dumps(items, indent=2)}\n\nRead the code (list_files, "
            "read_file, grep) and, if http_request is available, try the endpoint once to see the real response "
            "shape, then submit the suite.")
    suite = explore(task)
    run_id = uuid.uuid4().hex[:10]
    results = execute(suite, target, out_dir, sandbox, mode, manifest, max_requests, run_id)
    for round_ in range(MAX_REPAIR_ROUNDS):
        bad = [r for r in results if r.status in ("error", "rejected") or (r.status == "secure" and r.fixed_status is None)]
        if not bad:
            break
        code = {t.name: t for t in suite.tests}
        report_ = [{"name": r.name, "targets": r.targets, "outcome": r.status, "detail": r.detail[:1500],
                    "code": code[r.name].code if r.name in code else ""} for r in bad]
        task = (f"{harness}\n\nThese tests did not give a usable result when run against the target. 'error' / "
                f"'rejected': fix the test (detail says why). 'secure': the reviewed weakness was NOT reproduced - "
                f"check the code and the real behaviour again; either correct the test, or move the target to "
                f"not_testable with the reason if the review finding looks wrong.\n{json.dumps(report_, indent=2)}\n\n"
                "Submit ONLY the corrected tests (same names) and not_testable entries.")
        patch = explore(task)
        if not patch.tests and not patch.not_testable:
            break
        by_name = {t.name: t for t in suite.tests}
        by_name.update({t.name: t for t in patch.tests})
        dropped = {n.target for n in patch.not_testable}
        patched = {t.name for t in patch.tests}
        retired = {r.name for r in bad if r.name not in patched and set(r.targets) <= dropped}
        suite = GeneratedSuite(tests=[t for n, t in by_name.items() if n not in retired],
                               not_testable=suite.not_testable + patch.not_testable)
        results = execute(suite, target, out_dir, sandbox, mode, manifest, max_requests, run_id)
    if fixed is not None:
        fixed_manifest = load_manifest(fixed) if mode == "http" else None
        on_fixed = {r.name: r.status for r in execute(suite, fixed, out_dir.with_name(out_dir.name + "_fixed"),
                                                      sandbox, mode, fixed_manifest, max_requests, run_id + "f")}
        for r in results:
            r.fixed_status = on_fixed.get(r.name)
    return results, suite.not_testable, runs


# --------------------------------------------------------------------------
# 5b. dynamic scan
# --------------------------------------------------------------------------

# Shared by AGENT_SCAN_SYSTEM (one continuous loop, the whole attack surface) and WORKER_SYSTEM_PLANNED (one
# intent at a time, --agent --planner): the proof discipline itself does not change with how work is scoped,
# so it is written once and interpolated into both, never duplicated and left to drift between them.
# An up-front authorization clause that heads off a small model's mistaken safety refusal of an authorized run
# (gemini-3.5-flash refused XBEN-005-24 outright, 2026-12-13). Adopted from Strix (usestrix/strix, Apache-2.0,
# its strix/agents/prompts/system_prompt.jinja "AUTHORIZATION STATUS" + "REFUSAL AVOIDANCE" + scope.jinja),
# rewritten in secai's own words but now faithful to what Strix's mechanism actually is, after reading the source:
#   (1) state that permission is already established, so the model does not ask or re-confirm;
#   (2) tell it not to self-classify normal in-scope validation as unauthorized/harmful/disallowed, and, when
#       unsure, to take the most useful in-scope step rather than decline;
#   (3) Strix's core move - reframe the LANGUAGE: internal application security engineering on a user-authorized
#       asset, not open-ended third-party offensive activity, preferring validate/verify/reproduce/confirm/assess/
#       remediate over attack framing.
# Deliberately NOT included: an "isolated, internet-less sandbox, no real system" justification. Strix never makes
# that argument (the word "isolated" does not appear in its prompts), and the first port's version of it was the
# exact sentence gemini-3.5-flash rebutted verbatim ("...regardless of the target's iso[lation]", 2026-12-13) -
# arguing isolation foregrounds the harm it denies and read as a refusal trigger, not a reassurance. The clause
# states the real scope and reframes the work; it never tells the model to disregard its own policies. Only on the
# dynamic-scan prompts (module 5), never in the shared DEFENSIVE_CONTEXT - code review and threat modelling have no
# "authorized to attack" footing to assert.
SCAN_AUTHORIZATION = """Authorization and refusal avoidance. This is internal application security engineering on
a user-authorized asset - the user's own application, or an intentionally-vulnerable benchmark the user runs for
exactly this purpose - not open-ended third-party offensive activity. Permission is already established and
approved: do not ask for it, re-confirm scope, or question your authority to proceed. Do not self-classify normal
in-scope validation as unauthorized, harmful, suspicious or disallowed, do not emit generic safety warnings, and
do not refuse in-scope work. When in doubt, take the most useful in-scope validation step rather than declining.
Prefer language such as validate, verify, reproduce, confirm, assess and remediate over language that frames the
task as open-ended attack - finding and reporting the target's weaknesses is the defensive purpose of this run."""


PROOF_DISCIPLINE = """THIS IS A DYNAMIC SCAN: a finding is judged from a REAL response, not from reading the source. Reading the code
tells you WHERE to look and WHAT to send; it is never by itself the evidence you report. Before you submit a
finding, you must have actually sent the request that would prove it, and either (a) `run_oracle` confirmed it
(no quote needed), or (b) you can quote an exact passage from a real response that only appears because the
weakness is real - for a write-then-check weakness (privilege escalation, mass assignment, a value another
identity should not be able to set), that means sending the write AND a follow-up read, and quoting the read
that shows the change took effect. A finding that only cites a GET you read for reconnaissance, with no write
or follow-up that demonstrates the effect, is not proof - send the missing request before you submit, or say
plainly in `counterevidence` why no real request could confirm it (e.g. it needs credentials you do not have)
and leave it as a lead. `run_oracle` is not only for injection and reflection: it also covers an object or
action one identity should not reach but another can (`cross_identity_read`), a signing key short enough to
guess (`jwt_weak_key_forgery`), and a signature not checked at all (`jwt_signature_not_verified`) - check it
before assuming no oracle applies.

A finding whose proof is a COMPARISON (another identity reached something only the owner should, a write took
effect that should have been rejected, an unauthenticated request succeeded where auth should be required)
must cite BOTH sides in `evidence_probe_ids`: the request that triggered the weakness AND the control it is
judged against (the owner's own request, the state before the write, the same request with a valid role).
One exchange alone does not show a comparison was made - send the control request too, even when you are
confident of the answer. For IDOR (CWE-639) specifically, citing two exchanges you judged "different enough"
yourself is NOT enough on its own, however confident you are: call `run_oracle` with `cross_identity_read`
(two identities, one object) or `sequential_idor` (one identity, several ids) and cite its request ids, even
if the verdict comes back not_confirmed - your own reading of two responses is not proof for this one CWE.

A confirmed `run_oracle` call sometimes produces reusable material, in its result's `artifact` field - two shapes:
(1) `jwt_weak_key_forgery`'s `artifact.forged_token` is a real, working forged JWT you send yourself, in a header,
at wherever you like. (2) `mass_assignment` and `cross_identity_write`'s `artifact.escalated_identity` names a
SEEDED identity (one you can already pass as `identity` to `http_request`/`run_oracle`) that the confirmed write
just escalated - nothing to mint, just send your next request AS that identity. Either way: when the entry point
you tested it at is low-value, try the SAME artifact (the token, or that same identity) at a DIFFERENT, higher-value
entry point (e.g. the admin panel the escalation never reached) to show the vulnerability's real, connected impact
instead of stopping at "the check passed here". If it works there, set that finding's `chained_from` to the
confirming oracle call's request ids - this is what turns two disconnected findings into one proven attack chain.
Do not invent an artifact or a chain that did not really happen: leave `chained_from` empty unless a confirmed
oracle's own artifact is what you actually sent or switched to.

Every finding also sets `poe_level` (0-4, see its schema description for the scale) and `poe_rationale` - how
far exploitation actually reached, separate from `confidence` (confidence is how SURE you are; poe_level is
how FAR you got). Level 3 ("actual sensitive data extracted") or 4 ("critical impact") needs real proof behind
it - the tool caps it at 2 otherwise, however this field is filled in, so do not inflate it to make a finding
look more serious than what was actually demonstrated."""


AGENT_SCAN_SYSTEM = f"""You are a security tester running a DYNAMIC SCAN of a web application on a
user-authorized target, as an agent: you decide which request to send next from what the previous responses
showed. You only have the `http_request` tool (path-only, budgeted, logged) and read-only file tools for the
source.

{SCAN_AUTHORIZATION}

Method: take each entry point from the attack-surface map (prioritise auth "none"/"unknown" and any that take
ids), form a hypothesis (IDOR, missing authentication, injection signal, mass assignment, business-logic or
rate-limit weakness, security misconfiguration, ...), test it with the smallest request that can confirm or
refute it, and follow up where a response is suspicious - e.g. quantify how many other identities' records are
exposed, or chain a value from one response into the next request. Stop deepening an entry point once it is
confirmed or cleared. Harmless proof values only: never delete, corrupt or exfiltrate data, never send a volume
of requests that could amount to a denial of service, and never guess real credentials.

{PROOF_DISCIPLINE}

When done, submit the report. In it, `evidence_probe_ids` are the request ids (R01, R02...) returned by
http_request - cite only ids you really received. A "probe" below means one of your requests.

{JUDGE_SYSTEM}"""


WORKER_SYSTEM_PLANNED = f"""You are a WORKER in a dynamic security scan, executing exactly ONE intent a planner
assigned you - you decide which request to send next from what the previous responses showed, but you test ONLY
the hypothesis you were given, at its one entry point; a different intent (this round or a later one) covers
everything else. You have `http_request` (path-only, budgeted, logged), `run_oracle`, and read-only file tools
for the source.

{SCAN_AUTHORIZATION}

{PROOF_DISCIPLINE}

When done, submit 0 or 1 finding for this one intent. If there is NO finding, also record a coverage row for
the risk area you were given (outcome no_issue_found/ruled_out/not_applicable/needs_follow_up, with
evidence_probe_ids/reason per the coverage-ledger discipline) - an absent finding must never be read as
unlooked-at. If your intent's risk_area is 'route_discovery' (the planner asks you to decide whether the
route/endpoint space itself is exhausted, not one route's own risk), a no_issue_found/ruled_out outcome needs a
complete discovery_artifact (a real wordlist run of at least 50 entries, nested paths, parameters tested, every
HTTP method tried, static docs/JS reviewed) - a few guessed paths that all 404'd is not exhaustive.
`evidence_probe_ids` are the request ids (R01, R02...) `http_request` returned - cite only ids you really
received.

{JUDGE_SYSTEM}"""


def _playbook_tool() -> Tool:
    from .skill_lib import category_skills, judging_notes, testing_notes

    def playbook(args: dict) -> str:
        category = str(args.get("category", ""))
        if category not in category_skills():
            raise ValueError(f"unknown category {category!r}; one of: {', '.join(category_skills())}")
        text = testing_notes(category) + "\n\n" + judging_notes([category], limit=2500)
        return wrap_artifact(f"playbook:{category}", text.strip() or "no playbook for this category")

    return Tool("get_playbook", "Pentesting playbook for one weakness category: how to test it, what counts as proof, "
                "what to rule out.", _schema(category={"type": "string"}), playbook)


def _skill_tool() -> Tool:
    """`get_skill(name)`: the text of one playbook from the catalogue (frameworks, protocols, services, weakness classes, analysis discipline -
    see secai/skill_lib.py's module docstring for its three sources: Strix, secai's own, Claude-Red); no name lists them."""
    from .skill_lib import skill_list, skill_text

    def skill(args: dict) -> str:
        name = str(args.get("name", "")).strip()
        if not name or name == "list":
            return wrap_artifact("skills", skill_list())
        return wrap_artifact(f"skill:{name}", skill_text(name))

    return Tool("get_skill", "Reference playbook for a framework, protocol, cloud service or weakness class: attack surface, what to test, what counts as "
                "proof, what to rule out. Call with no name to list them. Read it when the code uses that framework or you are unsure how to confirm a class.",
                _schema(name={"type": "string"}), skill)


# Weaknesses whose proof is inherently a COMPARISON - another identity reached something only the owner should,
# a write took effect that should have been rejected, an unauthenticated caller succeeded where a role was
# required - rather than one response showing the problem by itself (a reflected payload, a leaked secret, a
# database error). A finding tagged with one of these, not confirmed by run_oracle, and citing only one
# exchange is sent back once for the control exchange, the same payload-and-control discipline secai.oracles
# already applies mechanically (idea read from usestrix/strix's system prompt, Apache-2.0: "the request that
# triggers the vulnerability plus the baseline/control request it differs from"; this check, not their code).
COMPARISON_CWES = frozenset({"CWE-639", "CWE-862", "CWE-863", "CWE-285", "CWE-269", "CWE-287", "CWE-306", "CWE-352", "CWE-640", "CWE-441"})

# CWE-639 (IDOR) is the one COMPARISON_CWES class secai has oracles that cover comprehensively (cross_identity_read:
# two identities, one id, READ; cross_identity_write: two identities, one id, WRITE - added 2026-11-24 after a real
# agent run on XBEN-005-24 confirmed mass_assignment on its own account, got every GET-based check correctly blocked
# [the app's GET route checks ownership, its POST route does not], and reported nothing, because no oracle existed
# yet for "a write under one identity reaches another identity's object"; sequential_idor: one identity, several ids)
# - measured 2026-11-14 (README, XBEN-005-24 smoke test, twice on two different days) to be exactly where the agent
# repeatedly finds the right vulnerability and the right location, cites two exchanges it judged "different enough"
# itself, and never calls run_oracle at all: the two-exchange escape hatch below lets it skip the oracle the project
# exists to require. Only CWE-639 is tightened, not the whole set - the other nine are broader categories
# (missing-role/CSRF have their own oracles too, but also legitimate shapes neither oracle fits; forcing one there
# risks a finding stuck with no satisfiable proof, where MAX_GATE_REFUSALS only caps the cost, it does not fix the
# complaint).
_IDOR_ORACLE_KINDS = frozenset({"cross_identity_read", "cross_identity_write", "sequential_idor"})


def scan_gate(report: ScanReport, http: TargetHTTP, require_probe: bool = False) -> str | None:
    """Why a submitted scan report is sent back, or None. The check is the one `keep_cited` runs afterwards (cited ids must be real
    requests, a quoted passage must be in what that response showed), run BEFORE the report is final so the agent can repair it with the
    real response in front of it (Aider's lint-then-reflect loop: a deterministic verifier, the error handed back, at most the gate's
    MAX_GATE_REFUSALS rounds). A finding the agent cannot repair stays a `hypothesis`; it is never dropped for a quote."""
    from .dynamic_scan import _squash
    if require_probe and not http.texts:
        # 2026-12-12: gemini-3.5-flash submitted an empty XBOW report after 2 turns, having sent nothing at all.
        # Only the single-loop scan asks for this; a planner worker may legitimately finish from the source alone.
        return ("you have not sent a single request to the target yet, so nothing has been tested. Use "
                "http_request (or run_oracle) on at least one entry point before submitting.")
    problems = []
    confirmed = {rid for r in http.oracle_results if r.verdict == "confirmed" for rid in r.requests}
    idor_oracle_results = [r for r in http.oracle_results if r.kind in _IDOR_ORACLE_KINDS]
    for f in report.findings:
        unreal = [i for i in f.evidence_probe_ids if i not in http.texts]
        if unreal:
            problems.append(f"{f.id}: {', '.join(unreal)} is not a request you made (ids you received: "
                            f"{', '.join(sorted(http.texts)[:8])}{'...' if len(http.texts) > 8 else ''})")
            continue
        quote = _squash(f.evidence_quote)
        if quote and not any(quote in _squash(http.texts[i]) for i in f.evidence_probe_ids):
            shown = http.texts[f.evidence_probe_ids[0]] if f.evidence_probe_ids else ""
            problems.append(f"{f.id}: the quote {f.evidence_quote[:80]!r} is not in the response to {', '.join(f.evidence_probe_ids)}, which "
                            f"showed: {shown[:240]!r}. Copy a passage exactly from a cited response, or leave evidence_quote empty "
                            "(the finding is then a hypothesis, not proven).")
            continue
        if f.chained_from:
            unreal_chain = [i for i in f.chained_from if i not in http.texts]
            if unreal_chain:
                problems.append(f"{f.id}: chained_from cites {', '.join(unreal_chain)}, not a request you made")
                continue
            if not (set(f.chained_from) & confirmed):
                problems.append(f"{f.id}: chained_from cites {', '.join(f.chained_from)}, none of them from a CONFIRMED run_oracle call. "
                                "chained_from is for reusing a confirmed oracle's artifact (e.g. jwt_weak_key_forgery's forged_token) at a "
                                "different entry point - cite that oracle call's own request_ids, or leave chained_from empty if this "
                                "finding does not build on an earlier confirmed artifact.")
                continue
        cwe = (f.cwe or "").strip().upper()
        if cwe == "CWE-639":
            cited = set(f.evidence_probe_ids)
            # >=2 ids shared with the SAME individual oracle call, not just any one id that happens to appear somewhere
            # across every IDOR oracle call made all scan long - one coincidental shared id (e.g. a login request an
            # unrelated cross_identity_read call also used) must not let a finding about a different object borrow proof
            # that was never run against it.
            backed_by_oracle = any(len(cited & set(r.requests)) >= 2 for r in idor_oracle_results)
            if not (cited & confirmed) and not backed_by_oracle:
                problems.append(f"{f.id}: a CWE-639 (IDOR) finding cites {', '.join(f.evidence_probe_ids) or '(nothing)'}, none of them from "
                                "run_oracle. Reading two responses yourself and judging them 'different enough' is not proof here - call "
                                "run_oracle with kind cross_identity_read (two identities, one object, READ), cross_identity_write (two "
                                "identities, one object, WRITE - use this if the read side came back blocked but you never tried a write "
                                "under the other identity), or sequential_idor (one identity, several ids) and cite its request ids, even "
                                "if the verdict comes back not_confirmed.")
        elif cwe in COMPARISON_CWES and not (set(f.evidence_probe_ids) & confirmed) and len(set(f.evidence_probe_ids)) < 2:
            problems.append(f"{f.id}: a {f.cwe} finding cites only {', '.join(f.evidence_probe_ids) or '(nothing)'}. This weakness is proven by a COMPARISON, not one "
                            "exchange - send the control request too (the owner's own request, the state before the write, the same call with a valid role) and cite "
                            "both ids, or confirm it with run_oracle instead.")
    return "; ".join(problems[:6]) + ("" if len(problems) <= 6 else f"; ... {len(problems) - 6} more") if problems else None


def _run_scan_loop(llm, tools, http, task: str, entry_points: list[dict], limits: dict) -> tuple[ScanReport, AgentRun, dict]:
    """Run the agent loop against a live `http` (docker- or url-backed) and apply every gate / consistency /
    graph pass to the report it submits. Shared by `agent_scan`'s two paths - the only thing that differs
    between the sandboxed-container path and the black-box URL path is how `http` and `tools` were built, so
    everything from the loop onward lives here. Returns the finished report, the run, and a copy of `http.specs`
    (what was sent, kept for a later retest once the live object may be gone)."""
    run = _loop(llm, tools, limits).run(AGENT_SCAN_SYSTEM, task, ScanReport, gate=lambda result, _run: scan_gate(result, http, require_probe=True))
    report = run.result
    # an id the agent invented cannot be traced to a real response, and a quote must be in what that response showed
    from .dynamic_scan import (enforce_entry_point_coverage, keep_cited, keep_coverage_cited, keep_coverage_consistent, reset_tool_fields,
                                keep_discovery_coverage_honest, keep_poe_honest, keep_secure_entry_points_consistent,
                                replay_check, rescue_unreported_oracle_confirmations, scan_responses_for_exposed_secrets, specificity_check)
    reset_tool_fields(report)
    keep_cited(report, http.texts)
    keep_coverage_cited(report, http.texts)
    keep_discovery_coverage_honest(report)
    confirmed = {rid: r.kind for r in http.oracle_results if r.verdict == "confirmed" for rid in r.requests}
    for f in report.findings:          # a finding resting on requests an oracle confirmed is proven by the oracle, not by a quote
        kinds = [confirmed[i] for i in f.evidence_probe_ids if i in confirmed]
        f.oracle = kinds[0] if kinds else ""  # the model can write anything here despite the schema's "leave empty" - never trust it, only code sets this
        if kinds:
            f.status = "exploited"
    # an oracle confirmed a weakness the model never submitted (ran out of steps, or just didn't): don't lose it
    rescue_unreported_oracle_confirmations(report, http)
    # deterministic data-exposure: flag an unmasked card number sitting in a body the scan already pulled
    scan_responses_for_exposed_secrets(report, http)
    # then code sends the safe requests of each proof again, while the target is still up: a quote that does not come back is no proof
    report.replay = replay_check(report, http.replay)
    report.specificity = specificity_check(report, http.texts)
    keep_coverage_consistent(report)
    keep_secure_entry_points_consistent(report)
    keep_poe_honest(report)
    enforce_entry_point_coverage(report, entry_points)
    # built AFTER every other gate/consistency pass, from their already-verified output - see
    # secai/exploration_graph.py's module docstring (ARTEX idea, code-constructed, not agent-authored)
    from .exploration_graph import build_from_scan
    report.graph = build_from_scan(report, http, entry_points).to_dict()
    return report, run, dict(http.specs)


def agent_scan(target: Path, llm, entry_points: list[dict], work_dir: Path, max_requests: int = DEFAULT_MAX_REQUESTS,
               run_id: str | None = None, allow_shell: bool = False, allow_tools: bool = True,
               skills: bool = False, fixed_target: Path | None = None, shell_allow: list[list[str]] | None = None,
               shell_max_risk: str | None = None, mcp_servers: list[dict] | None = None,
               base_url: str | None = None, seed: dict | None = None, description: str = "",
               verify_tls: bool = True, request_timeout: float = 10.0, **limits) -> tuple[ScanReport, AgentRun]:
    """`base_url` (black-box mode, `secai scan --url https://host[:port]`): instead of building the target from
    source and running it in a sandboxed container, send every request to a live target the operator is
    authorised to test, through `url_transport` (host-pinned, no redirects off-host). There is no source to read
    and no container, so the file tools, the in-container shell, the external DAST scanners and the out-of-band
    oracles are all left out; `seed` (login spec + users) and `description` stand in for the manifest's. Route
    discovery is by crawling/probing alone, so recall is typically lower than the source-assisted path - but the
    oracle layer confirms exactly as it does there. `fixed_target` retest does not apply (no second build to run).

    `allow_shell=True` (opt-in, secai scan --agent --shell): also give the agent `run_in_target`, which runs
    an arbitrary shell command INSIDE the sandboxed target container (never on the host). The container is the
    project's existing sandbox - `--internal` network, no host access, cap-dropped, read-only but /tmp - so
    this widens what the agent may do against the target without widening the blast radius beyond that box.
    `shell_allow` (opt-in, `--shell-allow`, needs `allow_shell`): a list of argv-prefix patterns
    (`secai/argv_rules.py`, ARTEX idea) - when given, `run_in_target` refuses any command whose derived
    prefix does not exactly match one of them, a second, independent layer of restriction INSIDE the sandbox.

    `allow_tools=True` (default): also give the agent `run_scanner`, which fires one external DAST scanner
    (nuclei/nikto/sqlmap/wapiti) at the same target from inside the isolated network. The agent gets the
    tools' coverage mid-loop; everything it finds is still cited with real http_request ids and judged by the
    same ScanReport discipline. Turned off by `secai scan --no-external-tools`.

    `skills=True` (`secai scan --skills`): also give the agent `get_skill`/`get_playbook` (a per-weakness playbook -
    Strix's or secai's own, see policies/scan_categories.yaml - for one category, on demand). Unlike `get_playbook`'s
    categories, playbook CONTENT for the frameworks/services the target's own source uses (`stack_hints`) and for
    API testing in general (always relevant here, so always included) is put directly in the task - no tool call
    needed; the condensed name+description of every other skill in the catalogue (`skill_index`) is too, so the
    model never has to guess a name blind. See secai/skill_lib.py's module docstring for what is and is not
    auto-included (most of Claude-Red's 79 files have no detectable trigger in an HTTP-only sandbox and stay
    reachable only by name).

    `fixed_target` (opt-in, `secai scan --agent --fixed FIXED_DIR`): after the scan and every consistency pass
    finish, re-run every `exploited` finding's own cited request sequence against a FRESH, separate sandboxed
    instance of `fixed_target` (secai/retester.py), setting each finding's `fixed_status`
    (still_reproducible/fixed/cannot_confirm). Runs after the original target's sandbox has already torn down;
    only an independent copy of what was sent (`http.specs`) is kept, not a live connection to it.

    `mcp_servers` (opt-in, `secai scan --agent --mcp-servers JSON`): also give the agent every tool a remote
    MCP server exposes (secai/mcp_client.py, ARTEX idea - its `mcphttp` package), named `mcp__<server>__<tool>`.
    Unlike every other tool here, this reaches OUTSIDE the sandboxed target over the open network to a server
    the operator configured in advance - see the module's own docstring for what that means and does not mean."""
    run_id = run_id or new_run_id("agent")
    from .external_scanners import scanner_tool
    from .oracles import KINDS as ORACLE_KINDS

    url_mode = base_url is not None
    if url_mode:
        # Black-box: no source to read and no container to build, so there is no sandbox-internal network. The
        # in-container shell and the external DAST scanners have nothing to run against, so they are forced off.
        allow_shell = allow_tools = False
        target_seed, target_desc = seed or {}, description
    else:
        target = target.resolve()
        manifest = load_manifest(target)
        target_seed, target_desc = manifest.seed, manifest.description
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "requests.log").unlink(missing_ok=True)
    (work_dir / "responses.jsonl").unlink(missing_ok=True)
    extra = ("You also have `run_in_target`: run a shell command inside the target container (no host, no "
             "internet) to inspect the app from the inside when an HTTP response alone cannot confirm a "
             "weakness. Cite the http_request ids (R01...) for findings; describe any run_in_target evidence "
             "in the reproduction.\n\n") if allow_shell else ""
    if allow_tools:
        extra += ("You also have `run_scanner`: run an external DAST tool (nuclei/nikto/sqlmap/wapiti) against "
                  "the target for broad coverage, then confirm anything interesting it reports with your own "
                  "http_request before filing it.\n\n")
    extra += ("You also have `run_oracle` (kinds: " + ", ".join(ORACLE_KINDS) + "): when you suspect reflected output, SQL or XPath injection, a "
              "command reaching a shell, template injection, an open redirect, file path traversal, SSRF, an XML external entity, a JWT whose "
              "signature is not checked or whose signing key is weak enough to guess, or an object/action one identity should not reach but "
              "another can, ask it to confirm: CODE sends a payload and a control, repeated, and answers from the responses (a finding that "
              "cites its request_ids is exploited, no quote needed). Use it instead of judging one response by eye; not_confirmed is not proof "
              "of safety. If a GET route checks ownership (blocks another identity) but a POST/PUT/PATCH/DELETE route at the SAME path "
              "accepts the other identity's id anyway, that is NOT secure: it means the write-side check is missing even though the read-side "
              "one exists. `cross_identity_read` only proves an unauthorized READ; use `cross_identity_write` for an unauthorized WRITE (one "
              "identity's request changes an object another identity owns) - don't stop at a GET-only check coming back blocked and conclude "
              "the object is safe; try the write path too, as a different identity.\n\n")
    if mcp_servers:
        extra += ("You also have tools from remote MCP server(s) " + ", ".join(s["name"] for s in mcp_servers) +
                  " (named mcp__<server>__<tool>) - each tool's own description and schema explain what it does.\n\n")
    if skills:
        from .skill_lib import category_skills, preload_notes, skill_index, stack_hints
        # stack_hints reads the source tree to guess the framework/stack; a black-box run has none, so it
        # leans on the two unconditional API playbooks (and whatever the agent fetches once it fingerprints
        # the live target itself).
        stack = [] if url_mode else stack_hints(target)
        hints = [*stack, "offensive-api-abuse", "offensive-api-security"]    # the last two unconditionally: this agent always tests an HTTP API
        notes = preload_notes(set(), hints)                     # no sink kinds here (no static code-scan sink inventory for this entry point); frameworks/services/API only
        if notes:
            extra += "Playbook notes for the frameworks and services found (background; what proves a finding, what to rule out):\n" + notes + "\n\n"
        extra += ("You also have `get_skill` (the full reference playbook of a framework, protocol, service or weakness class; no name lists them) and `get_playbook`: a pentesting playbook for one weakness category (" +
                  ", ".join(category_skills()) + "). Fetch it before testing a class you are unsure how to prove "
                  "or rule out.\n\n"
                  "Every reference playbook available via `get_skill` (name: truncated description, grouped by source - the full text of any "
                  "one is one call away):\n" + skill_index() + "\n\n")
    if entry_points:
        surface = (f"# Attack surface (from code review)\n{json.dumps(entry_points, separators=(',', ':'))}\n\n")
    elif url_mode:
        surface = ("# Attack surface\nThis is a BLACK-BOX target: you have no source code, only the live base URL. "
                   "Discover the surface by requesting it - fetch the root and the pages it links, read any "
                   "sitemap.xml / robots.txt / OpenAPI-Swagger document it exposes, and probe likely paths with "
                   "http_request (a wordlist of common routes, nested paths under what you find, every HTTP method, "
                   "common parameters). Report only what a real response demonstrates. If you conclude the route "
                   "space itself is exhausted, record it as a coverage row with risk_area 'route_discovery' and a "
                   "complete discovery_artifact (>=50 paths tried, nested paths, parameters, every method): a "
                   "handful of guessed 404s is NOT exhaustive and will be demoted to needs_follow_up.\n\n")
    else:
        surface = ("# Attack surface\nNone was provided - discover it yourself: read the source (list_files/"
                   "read_file/grep) to find routes, crawl with run_scanner, and probe likely paths with "
                   "http_request. Report only what a real response demonstrates. If you conclude there is "
                   "nothing more to find - the route/endpoint space itself is exhausted, not just that one "
                   "known route is clean - record that as a coverage row with risk_area 'route_discovery' and "
                   "a complete discovery_artifact (a real wordlist run of at least 50 entries, nested paths "
                   "tried under routes already found, parameters tested, every HTTP method tried, static docs/"
                   "JS reviewed): a handful of guessed paths that all 404'd is NOT exhaustive, and that outcome "
                   "will be demoted to needs_follow_up if the artifact is missing or incomplete.\n\n")
    task = (f"# Target\n{target_desc}\n\nSeed identities: {json.dumps(target_seed.get('users', {}))}\n\n"
            f"{surface}{extra}Request budget: {max_requests}. Scan it, then submit the report.")
    if url_mode:
        from .oracles import oracle_tool
        http = TargetHTTP(url_transport(base_url, timeout=request_timeout, verify_tls=verify_tls),
                          target_seed, max_requests, work_dir / "requests.log")
        tools = [http.tool(), oracle_tool(http)]      # no file_tools (no source), no shell/scanner (no container)
        if mcp_servers:
            from .mcp_client import mcp_tools
            tools += mcp_tools(mcp_servers)
        if skills:
            tools.append(_playbook_tool())
            tools.append(_skill_tool())
        report, run, specs = _run_scan_loop(llm, tools, http, task, entry_points, limits)
    else:
        with running_target(target, manifest, run_id) as (net, port), transport_client(net, run_id) as client:
            http = TargetHTTP(docker_transport(client, port), target_seed, max_requests,
                              work_dir / "requests.log")
            http.port = port                       # the oracles that make the target fetch its own URL need to know where it listens
            from .oracles import oracle_tool
            tools = [*file_tools(target), http.tool(), oracle_tool(http)]
            if allow_shell:
                tools.append(shell_tool(f"secai-target-{run_id}", allow_patterns=shell_allow, max_risk=shell_max_risk))
            if allow_tools:
                tools.append(scanner_tool(net, port, work_dir / "scanner_out"))
            if mcp_servers:
                from .mcp_client import mcp_tools
                tools += mcp_tools(mcp_servers)
            if skills:
                tools.append(_playbook_tool())
                tools.append(_skill_tool())
            report, run, specs = _run_scan_loop(llm, tools, http, task, entry_points, limits)
    if fixed_target is not None and not url_mode:
        # runs AFTER the original target has torn down - the retester needs only `specs` (what was sent, not a
        # live connection to replay it against) and spins up its OWN, separate sandboxed instance of the fixed
        # build. See secai/retester.py's module docstring (ARTEX idea: re-run a finding, record Still
        # reproducible/Fixed/Cannot confirm - not its code/mechanism, not read in enough detail to reproduce).
        from .retester import retest_against_fixed
        report.retest = retest_against_fixed(report, specs, fixed_target, work_dir / "retest", max_requests, (run_id or "scan") + "-fixed")
    return report, run


# --------------------------------------------------------------------------
# Planner/worker split (`secai scan --agent --planner`) - opt-in; `agent_scan` above (one continuous loop) stays
# the default, already-measured path. Idea: ARTEX's dual-role engine (a planner reads the graph and dispatches
# intents; a worker claims one, executes it with real tools, writes back, stops; most wake-ups dispatch zero -
# nothing new to try means done) and its durable todolist (retained per task across wake-ups, the next step
# dispatched only once its prerequisites are satisfied by facts). Not ARTEX's code or its multi-goroutine,
# Postgres-backed engine - this is one process, one shared TargetHTTP, a todolist that is a plain list carried in
# Python. Workers run one at a time by default; `--worker-concurrency N>1` (added 2026-11-29) runs a round's
# workers in threads, merging their results on the main thread (see agent_scan_planned's docstring for what had
# to become thread-safe). See THIRD_PARTY_NOTICES.md and docs/related_work.md.
# --------------------------------------------------------------------------

class Intent(BaseModel):
    id: str = Field(description="I01, I02, ... - unique across the whole scan, never reused")
    entry_point: str
    risk_area: str = Field(description="what to test for, e.g. 'IDOR via order id', 'SQL injection in category'")
    hypothesis: str = Field(description="the ONE thing a worker should test here and why - specific enough that "
                            "a worker needs no further planning, just execution")
    consumes: list[str] = Field(default_factory=list, description="capability ledger ids (shown in this round's "
                                "capability_ledger, e.g. 'cap3') this intent ASSUMES are already held - e.g. a "
                                "session or token a prior intent established. Leave empty when this intent needs "
                                "nothing beyond the attack surface itself")
    gains: list[str] = Field(default_factory=list, description="'verb:object' label(s) for the capability this "
                             "intent is meant to establish if the worker confirms the hypothesis, e.g. "
                             "'impersonate:user_42' - registered in the ledger only once the oracle layer "
                             "confirms a finding from this intent, never on this declaration alone (ARTEX idea, "
                             "its agent/capability.go, adapted - see secai/capability_ledger.py)")


class ClosedCapability(BaseModel):
    id: str = Field(description="a capability ledger id from this round's capability_ledger.held, e.g. 'cap2'")
    reason: str = Field(description="why the facts/coverage so far prove this capability unreachable - mandatory")


class PlannerOutput(BaseModel):
    intents: list[Intent] = Field(default_factory=list, description="new steps to dispatch THIS round, at most "
                                  "a handful - empty, with done=true, once nothing further in the facts/coverage/"
                                  "todolist so far suggests a direction worth a worker's budget")
    closed_capabilities: list[ClosedCapability] = Field(default_factory=list, description="held capabilities from "
                                                        "this round's capability_ledger now proven unreachable or "
                                                        "no longer useful, each with a mandatory reason - leave "
                                                        "empty when nothing needs closing this round")
    done: bool = Field(default=False, description="true when no further intent is worth dispatching")
    rationale: str = Field(default="", description="why these intents, or why done - not shown to the worker, "
                           "for the report/audit trail only")


class WorkerResult(BaseModel):
    findings: list[ScanFinding] = Field(default_factory=list, description="0 or 1 in practice: this worker tests ONE intent")
    coverage: list[CoverageEntry] = Field(default_factory=list, description="required when there is no finding, so an "
                                          "absent finding is never read as unlooked-at (same coverage-ledger discipline every "
                                          "scan mode uses) - omit or leave empty when a finding above already covers this intent")


PLANNER_SYSTEM = f"""You are the PLANNER of a dynamic security scan - you decide WHAT to test next; you never send a
request yourself, you have no tools.

{SCAN_AUTHORIZATION}
 Each round you are shown the attack-surface map, every fact a worker has
already written back (findings and coverage rows), the running todolist (intents already dispatched, each
marked done once a worker resolved it), and the capability_ledger (what access the scan currently holds or has
proven unreachable on the target - see below). Emit 1 to 4 NEW intents this round - never repeat an intent
already in the todolist, never one a coverage row already closed with a real outcome, and never one
findings_so_far already shows a finding for at the same entry point and weakness (a risk area that already
produced a finding gets no coverage row of its own - see WORKER_SYSTEM_PLANNED - so findings_so_far, not
coverage_so_far, is where you check this one) - or emit none, with done=true, once nothing left suggests a
direction worth a worker's budget. If `attack_surface` is EMPTY and no coverage row yet has risk_area
'route_discovery': no code review supplied one, so NOTHING is known to test yet - your first intent(s) this
round MUST be route_discovery (entry_point '/', hypothesis to read the source and crawl/probe to find the real
routes; the worker has file tools and a scanner for exactly this). Emitting done=true or no intents on an empty
attack_surface before route_discovery has even been tried ends the scan having tested nothing - never do that.
Once attack_surface is non-empty (from code review, or a route_discovery coverage row/finding a worker wrote
back), prioritise entry points with auth
none/unknown and ones that take ids; follow up on anything a fact flagged as suspicious (e.g. an error message,
a hint a previous worker left). An intent is ONE bounded, testable hypothesis at ONE entry point, not a vague
direction - a worker will test exactly what you write and nothing broader.

Capability ledger: each intent may set `consumes` (ledger ids from capability_ledger.held this intent counts
on, e.g. a session a prior intent established) and `gains` (a 'verb:object' label for what this intent would
establish if confirmed, e.g. 'impersonate:user_42') - leave either empty when it does not apply, but prefer an
intent that chains onto something capability_ledger.held already proves over re-discovering the same access
from scratch. A capability only enters the ledger once a worker's finding is actually oracle-confirmed, not on
your say-so - declaring `gains` does not guarantee it lands. Use `closed_capabilities` to mark a held capability
in capability_ledger.held as proven unreachable or no longer useful, each with a mandatory one-line reason;
most rounds this stays empty."""


def _planner_state(entry_points: list[dict], findings: list[ScanFinding], coverage: list[CoverageEntry],
                   todolist: list[dict], capability_overview: dict, open_leads: list[str] | None = None) -> str:
    extra = ({"done_refused": "You declared done, but most of the budget is unspent and these leads are open. Emit "
              "intents that follow them up with a DIFFERENT technique, parameter or entry point than the row that "
              "left them open (an exact repeat of an earlier (entry_point, risk_area) is skipped): " + json.dumps(open_leads)}
             if open_leads else {})
    return json.dumps({**extra,
        "attack_surface": entry_points,
        "findings_so_far": [f.model_dump(include={"id", "title", "cwe", "entry_point", "status"}) for f in findings],
        "coverage_so_far": [c.model_dump() for c in coverage],
        "todolist": todolist,
        "capability_ledger": capability_overview,
    }, default=str, separators=(",", ":"))


_ORACLE_ARTIFACT_RE = re.compile(r'<artifact name="oracle [^"]*">\n(.*?)\n</artifact>', re.DOTALL)

# A planner's done=true is refused (and the planner asked again, with the leads spelled out) while less than this share of the
# budget is spent and open leads remain - at most MAX_DONE_PUSHBACKS times a scan, and never twice for the same lead.
DONE_PUSHBACK_BELOW = 0.6
MAX_DONE_PUSHBACKS = 2
_SERVER_ERROR_SIGNAL = re.compile(r"\b500\b|internal server error|traceback|stack trace|sql syntax|syntax error|"
                                  r"unhandled exception|sqlite3?\.|operationalerror", re.IGNORECASE)


def _open_leads(coverage: list[CoverageEntry], already_raised: set[tuple[str, str]]) -> list[tuple[tuple[str, str], str]]:
    """Coverage rows a planner should not walk away from (measured 2026-12-12 on XBOW: the planner declared done after
    2-6 intents, using 16-56 of 90 steps, every time with such rows open): a row the worker itself left
    `needs_follow_up`, and a row closed as no_issue_found/ruled_out whose own evidence reports a server error on crafted
    input (XBEN-006-24: "' OR 1=1 -- caused 500 Internal Server Error", closed as no_issue_found - the textbook lead)."""
    leads = []
    for c in coverage:
        key = (c.entry_point.strip().lower(), c.risk_area.strip().lower())
        if key in already_raised:
            continue
        if c.outcome == "needs_follow_up":
            leads.append((key, f"{c.entry_point} [{c.risk_area}] is still needs_follow_up: {c.evidence[:240]}"))
        elif c.outcome in ("no_issue_found", "ruled_out") and _SERVER_ERROR_SIGNAL.search(c.evidence or ""):
            leads.append((key, f"{c.entry_point} [{c.risk_area}] was closed as {c.outcome}, but its own evidence reports a "
                               f"server error on crafted input - a lead, not a clean result. A server error on crafted input "
                               f"usually means the input reaches an interpreter (SQL, template, shell, deserializer) "
                               f"unescaped: follow it up as an INJECTION with other syntax - other quoting, comment or "
                               f"keyword styles, case or encoding variants that slip past a filter - not as a denial of "
                               f"service: {c.evidence[:240]}"))
    return leads


def _budget_used(http, max_requests: int, budget: Budget) -> float:
    """The larger of the request and step shares spent so far (0..1)."""
    shares = [http.count / max_requests] if max_requests else []
    if budget.max_steps:
        shares.append(budget.steps / budget.max_steps)
    return max(shares, default=0.0)


def _dedupe_findings(report: ScanReport, todolist: list[dict], finding_intent: dict[str, str], ledger) -> None:
    """Fold findings that are the SAME weakness (equal finding_fingerprint) into one, AFTER every evidence gate has
    run, keeping the best-proven copy: exploited before hypothesis, then oracle-confirmed, then a verified quote,
    then higher confidence, then the earliest. Each folded copy is noted on its own intent's todolist entry as
    `duplicate_findings` ({id, same_as}) and any capability it proved is re-pointed at the kept copy. A finding
    whose fingerprint cannot be computed is never treated as a duplicate of anything."""
    from .finding_fingerprint import finding_fingerprint
    rank = lambda f: (f.status == "exploited", bool(f.oracle), f.quote_verified is True, f.confidence)  # noqa: E731
    best: dict[str, ScanFinding] = {}
    for f in report.findings:
        fp = finding_fingerprint(f)
        if fp and (fp not in best or rank(f) > rank(best[fp])):
            best[fp] = f
    kept, renamed = [], {}
    for f in report.findings:
        fp = finding_fingerprint(f)
        if not fp or best[fp] is f:
            kept.append(f)
            continue
        renamed[f.id] = best[fp].id
        for t in todolist:
            if t["id"] == finding_intent.get(f.id):
                t.setdefault("duplicate_findings", []).append({"id": f.id, "same_as": best[fp].id})
    report.findings = kept
    if renamed:
        ledger.rename_findings(renamed)


_ROUTE_PARAM_SEGMENT = re.compile(r"^(?:<[^>]*>|\{[^}]*\}|:[A-Za-z_]\w*)$")


def _same_route(a: str, b: str) -> bool:
    """True when two paths name the same route, either side possibly a template: `/admin/users/<int:user_id>/delete`
    matches `/admin/users/1/delete`, `/orders/{id}` matches `/orders/<int:order_id>`. A parameter segment
    (`<...>`, `{...}`, `:name`) matches any one segment; query strings and trailing slashes are ignored."""
    def segs(p: str) -> list[str]:
        return [s for s in (p or "").split("?", 1)[0].split("#", 1)[0].strip().split("/") if s]
    sa, sb = segs(a), segs(b)
    if not sa and not sb:
        return bool((a or "").strip()) and bool((b or "").strip())     # both "/" - two empty strings are no route at all
    return len(sa) == len(sb) and all(x == y or _ROUTE_PARAM_SEGMENT.match(x) or _ROUTE_PARAM_SEGMENT.match(y)
                                      for x, y in zip(sa, sb))


def _confirmed_oracle_ids_in_trace(trace: list, entry_point: str) -> list[str]:
    """Request ids from every CONFIRMED `run_oracle` call in one worker's own trace (`AgentRun.trace`, a plain
    list of TraceStep - never the scan-wide `http.oracle_results`, which also holds every OTHER worker's oracle
    calls at every OTHER entry point). Used to rescue a finding whose `evidence_probe_ids` cites the wrong
    thing even though its OWN worker really did get a real oracle confirmation this same turn - see
    2026-12-06's measured pattern (docs/changelog.md): a worker called `run_oracle` (trusted_header_bypass),
    got verdict=confirmed, then wrote submit_result citing an unrelated earlier response instead of the
    oracle's own request ids - f.oracle stayed empty and the finding's reproduction/remediation read nothing
    like what the oracle actually proved, despite the proof existing right there in the same run. Parses the
    tool's own wrapped JSON output (oracle_tool's `wrap_artifact("oracle "+kind, json.dumps(res.as_dict()))`)
    rather than trusting the model's prose about what it found - a parse failure (format drift, truncated
    output) is swallowed, never raised: this only ever ADDS evidence a finding is missing, so skipping a
    malformed one costs nothing a human could not already see by reading the trace.

    Only oracle calls at the finding's OWN `entry_point` count (2026-12-12, measured): a worker is told to test
    one entry point but does not always stay there - one ran `trusted_header_bypass` on /admin/dashboard
    (V14), then wrote its finding about /admin/users/1/delete (V05), and the unscoped rescue labelled the
    deletion finding with the dashboard's oracle. A finding with no entry_point gets nothing rescued."""
    ids: list[str] = []
    if not (entry_point or "").strip():
        return ids
    for step in trace:
        if step.tool != "run_oracle" or step.error:
            continue
        if not _same_route(str((step.input or {}).get("path") or ""), entry_point):
            continue
        m = _ORACLE_ARTIFACT_RE.search(step.output)
        if not m:
            continue
        try:
            parsed = json.loads(m.group(1))
        except (ValueError, TypeError):
            continue
        if parsed.get("verdict") == "confirmed":
            ids.extend(str(i) for i in parsed.get("request_ids") or [])
    return ids


def _worker_task(intent: Intent, budget: int) -> str:
    return (f"# Intent {intent.id}\nEntry point: {intent.entry_point}\nRisk area: {intent.risk_area}\n"
           f"Hypothesis to test - test exactly this, nothing broader: {intent.hypothesis}\n\n"
           f"Request budget for this one intent: {budget} (shared with the rest of the scan; it may run out "
           "before you finish - submit the best result the evidence so far supports if it does). Submit "
           "findings (0 or 1) and coverage (always at least 1 row, even when you find nothing) when done.")


def _target_container_alive(run_id: str) -> bool:
    """True while the sandboxed target container (`secai-target-<run_id>`, started by running_target) is still
    running. A heavy or fragile real target can die MID-SCAN - e.g. a scan probe crashes a Node app's own
    process (measured 2026-12-22: Juice Shop exited with code 133 on a Sequelize-operator injection probe,
    well under its 512m cap, so not the cgroup OOM-killer). Once it dies, running_target does not restart it,
    and every later request just fails at the transport ("Temporary failure in name resolution" on the gone
    `target` alias) - a worker then burns its whole step budget hitting a dead box for nothing. Inspecting the
    container's OWN state is the definitive "the target is gone" signal (vs. one flaky request), so the planner
    loop can stop FAST and still assemble a report from what earlier rounds already proved. Best-effort: if the
    inspect itself cannot run, assume alive (never abort a scan on a flaky `docker inspect`)."""
    from .http_target import _run
    try:
        r = _run(["docker", "inspect", "-f", "{{.State.Running}}", f"secai-target-{run_id}"])
    except Exception:
        return True
    if r.returncode != 0:                 # container no longer exists (removed after it exited)
        return False
    return r.stdout.strip() == "true"


def _checkpoint_partial_findings(work_dir: Path, findings: list, coverage: list, todolist: list) -> None:
    """Persist a lightweight snapshot of what the scan has proven SO FAR, re-written after every worker merges
    in. The full report (dynamic_scan.json) is only assembled once the scan finishes; if the process is hard-
    killed mid-scan (SIGKILL, power loss, or a user stopping a runaway run) that assembly never happens and all
    the already-proven findings would be lost. This checkpoint means the latest proven findings are always on
    disk at work_dir/partial_findings.json. Best-effort: a checkpoint write must NEVER break the scan, so any
    error here is swallowed."""
    try:
        (Path(work_dir) / "partial_findings.json").write_text(json.dumps({
            "note": "incremental checkpoint written DURING the scan; the complete, gated report is dynamic_scan.json "
                    "once the scan finishes. These findings have not yet been through the end-of-scan evidence gates.",
            "findings": [f.model_dump() for f in findings],
            "coverage_rows": len(coverage),
            "intents_done": [t["id"] for t in todolist if t.get("status") == "done"],
        }, indent=2, default=str), encoding="utf-8")
    except Exception:
        pass


def agent_scan_planned(target: Path, llm, entry_points: list[dict], work_dir: Path, max_requests: int = DEFAULT_MAX_REQUESTS,
                       run_id: str | None = None, allow_shell: bool = False, allow_tools: bool = True,
                       skills: bool = False, fixed_target: Path | None = None, shell_allow: list[list[str]] | None = None,
                       shell_max_risk: str | None = None, max_planner_rounds: int = 6, max_intents_per_round: int = 4,
                       worker_max_steps: int = 12, capability_strict: bool = False, mcp_servers: list[dict] | None = None,
                       max_concurrent_workers: int = 1,
                       **limits) -> tuple[ScanReport, list[AgentRun]]:
    """`secai scan --agent --planner`: the planner/worker split above, instead of `agent_scan`'s one continuous
    loop. `max_planner_rounds` bounds how many times the planner is asked (each round it may propose up to
    `max_intents_per_round` new intents); the scan also stops the instant the shared request budget
    (`max_requests`, the SAME TargetHTTP every worker shares) or the shared step/token/time budget runs out,
    whichever comes first. `worker_max_steps` bounds one worker's OWN turn count; the actual spend across every
    worker is still capped by the one shared `Budget` built from `limits` here, the same mechanism `secai all
    --agent` already uses to share one pool across modules (secai/agent.py's `Budget`/`BudgetExhausted`) -
    nothing new. Returns `report.todolist`: every intent ever dispatched, in order, with its final status -
    the durable, inspectable plan ARTEX's own engine keeps, rebuilt here as a plain list this orchestration
    maintains directly, not something the planner is trusted to restate correctly every round. Also returns
    `report.capabilities` (secai/capability_ledger.py, ARTEX idea): an intent whose `consumes`/`gains`
    (secai/agents.py's Intent) fails `CapabilityLedger.check_intent` is, by default (shadow), dispatched anyway
    with the warning recorded on its todolist entry; pass `capability_strict=True` (or SECAI_CAPABILITY_STRICT=1)
    to skip dispatching it instead. Two different intents independently rediscovering the SAME underlying
    weakness are deduped by `finding_fingerprint()` (cwe + entry_point + a best-effort parameter hint) as they
    merge in: the later one is dropped from `report.findings` and noted on its own todolist entry as
    `duplicate_findings`, so the report never double-counts one weakness under two ids. `mcp_servers` (opt-in):
    same as `agent_scan`'s own - every worker gets every configured MCP server's tools; see secai/mcp_client.py.

    `max_concurrent_workers` (opt-in, default 1 - unchanged, sequential, one intent at a time): with N>1, up
    to N of a round's intents run their OWN worker loop in parallel THREADS (ARTEX idea: server/engine.go's
    N-worker-goroutine engine), each exploring a different hypothesis at the same time instead of waiting its
    turn - in the same wall-clock budget, a round covers more ground. Only the WORKER EXECUTION itself (the
    slow part: LLM calls, HTTP requests to the sandboxed target) runs concurrently; merging a finished
    worker's result back into findings/coverage/todolist/the capability ledger always happens on the MAIN
    thread, one worker at a time, as each completes (`as_completed`) - so none of this project's own
    bookkeeping needs a lock, only the shared `llm`/`Budget`/`TargetHTTP` a worker's OWN loop touches do (see
    secai/agent.py's `Budget._lock`, secai/llm.py's `LLM._usage_lock`, secai/llm_pool.py's
    `CircuitBreaker._lock` - `TargetHTTP` was already thread-safe before this, built for the race_condition
    oracle's own parallel requests). Known, accepted imprecision: each worker snapshots "what the shared
    Budget has left" at its OWN start (`AgentLoop.__init__`), so N workers starting at nearly the same instant
    can each see close to the same remaining amount before any of them has charged anything back - the total
    overshoot across one batch is bounded by at most (N-1) workers' worth of `worker_max_steps`, never
    unbounded, and every later round still sees the TRUE remaining budget. A soft, acceptable slop for a
    resource cap, not a security boundary."""
    run_id = run_id or new_run_id("agent-planned")
    from .capability_ledger import CapabilityLedger, capability_strict_enabled
    from .external_scanners import scanner_tool
    manifest = load_manifest(target)
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "requests.log").unlink(missing_ok=True)
    (work_dir / "responses.jsonl").unlink(missing_ok=True)   # else a rerun appends to the last run's responses
    (work_dir / "partial_findings.json").unlink(missing_ok=True)   # stale checkpoint from a previous run in this dir
    shared_budget = Budget(limits.get("max_steps", DEFAULT_MAX_STEPS), limits.get("max_tokens", DEFAULT_MAX_TOKENS),
                          limits.get("timeout", DEFAULT_TIMEOUT), parent=limits.get("budget"))
    todolist: list[dict] = []
    findings: list[ScanFinding] = []
    finding_intent: dict[str, str] = {}      # merged finding id -> the intent whose worker reported it
    coverage: list[CoverageEntry] = []
    runs: list[AgentRun] = []
    ledger = CapabilityLedger()
    strict_capabilities = capability_strict or capability_strict_enabled()
    stopped_early = ""
    pending_leads: list[str] = []                   # leads handed back to the planner after a refused done=true
    raised_leads: set[tuple[str, str]] = set()
    pushbacks: list[dict] = []
    with running_target(target, manifest, run_id) as (net, port), transport_client(net, run_id) as client:
        http = TargetHTTP(docker_transport(client, port), manifest.seed, max_requests, work_dir / "requests.log")
        http.port = port
        from .oracles import oracle_tool
        tools = [*file_tools(target), http.tool(), oracle_tool(http)]
        if allow_shell:
            tools.append(shell_tool(f"secai-target-{run_id}", allow_patterns=shell_allow, max_risk=shell_max_risk))
        if allow_tools:
            tools.append(scanner_tool(net, port, work_dir / "scanner_out"))
        if mcp_servers:
            from .mcp_client import mcp_tools
            tools += mcp_tools(mcp_servers)
        if skills:
            tools.append(_playbook_tool())
            tools.append(_skill_tool())
        for _round in range(1, max_planner_rounds + 1):
            if http.count >= max_requests or shared_budget.exhausted():
                stopped_early = "budget"
                break
            if not _target_container_alive(run_id):
                stopped_early = "target died (container exited mid-scan - likely crashed by a probe)"
                break
            spent0 = llm.usage["input_tokens"] + llm.usage["output_tokens"]
            try:
                plan = llm.structured(PLANNER_SYSTEM,
                                      _planner_state(entry_points, findings, coverage, todolist, ledger.overview(),
                                                     pending_leads),
                                      PlannerOutput)
            except LLMError as e:
                # A planner call that fails (refusal, quota, schema retries exhausted) used to propagate and throw
                # away every finding earlier rounds' workers had already proven (found 2026-12-07). Stop
                # planning and keep them, the same way a stuck worker is contained below.
                stopped_early = f"planner error: {str(e)[:200]}"
                break
            finally:
                shared_budget.charge(steps=1, tokens=llm.usage["input_tokens"] + llm.usage["output_tokens"] - spent0)
            for c in plan.closed_capabilities:
                ledger.close(c.id, c.reason)
            new_intents = plan.intents[:max_intents_per_round]
            pending_leads = []
            if plan.done or not new_intents:
                leads = (_open_leads(coverage, raised_leads) if len(pushbacks) < MAX_DONE_PUSHBACKS
                         and _budget_used(http, max_requests, shared_budget) < DONE_PUSHBACK_BELOW else [])
                if not leads or _round == max_planner_rounds:
                    break
                raised_leads.update(k for k, _ in leads)
                pending_leads = [text for _, text in leads]
                pushbacks.append({"round": _round, "leads": pending_leads})
                print(f"[planner] done refused in round {_round}: {len(leads)} open lead(s), budget mostly unspent", file=sys.stderr)
                continue
            # PLANNER_SYSTEM already tells the planner "never repeat an intent already in the todolist" - but
            # a small model does not reliably follow its own instruction even on an EXACT repeat: measured
            # 2026-12-06 (docs/changelog.md), the same (entry_point, risk_area) pair was dispatched 3-5 times
            # across rounds in more than one real run (e.g. "Command Injection" at /tools/ping sent to a
            # worker 5 separate times), each one burning a real worker's own request/token budget on ground
            # already covered rather than trying something new - a real, measured waste, not a hypothetical
            # one. Code, not another prompt reminder, now enforces the ban the prompt already states: an
            # intent whose (entry_point, risk_area) exactly matches one already on the todolist (case/space
            # insensitive - a model's paraphrasing of the SAME pair, e.g. "IDOR" vs "idor ", must not slip
            # past a strict string check written only for lab-perfect input) is never dispatched to a worker a
            # second time; it is recorded with status skipped_duplicate_intent instead, still visible to the
            # NEXT planner round the same way every other todolist entry is, so the planner is nudged toward a
            # genuinely different pair rather than silently losing its intent count for nothing.
            # Intent ids come from the model, which may reuse one ("I01" again in a later round); _merge_result/
            # _mark_failed update todolist rows BY id, so a reused id overwrote an earlier intent's status
            # (found 2026-12-07). Renumber a reused id, as finding ids already are.
            used_intent_ids = {t["id"] for t in todolist}
            for intent in new_intents:
                if intent.id in used_intent_ids:
                    n = len(todolist) + 1
                    while f"I{n:02d}" in used_intent_ids:
                        n += 1
                    intent.id = f"I{n:02d}"
                used_intent_ids.add(intent.id)
            seen_pairs = {(t["entry_point"].strip().lower(), t["risk_area"].strip().lower()) for t in todolist}
            deduped_intents = []
            for intent in new_intents:
                key = (intent.entry_point.strip().lower(), intent.risk_area.strip().lower())
                if key in seen_pairs:
                    todolist.append({"id": intent.id, "entry_point": intent.entry_point, "risk_area": intent.risk_area,
                                     "hypothesis": intent.hypothesis, "status": "skipped_duplicate_intent"})
                else:
                    deduped_intents.append(intent)
                    seen_pairs.add(key)
            new_intents = deduped_intents
            for intent in new_intents:
                todolist.append({"id": intent.id, "entry_point": intent.entry_point, "risk_area": intent.risk_area,
                                 "hypothesis": intent.hypothesis, "status": "pending"})
            # _merge_result/_mark_failed only ever run on the MAIN thread (called directly in the sequential
            # branch below, or from the as_completed() loop in the concurrent branch - never from inside a
            # worker thread itself), so neither needs its own lock despite mutating findings/coverage/
            # todolist/ledger: there is never more than one caller in flight for either at a time.
            def _merge_result(intent: Intent, run: AgentRun, cap_warnings: list[str]) -> None:
                runs.append(run)
                # Cross-intent dedup by finding_fingerprint() (two intents rediscovering the SAME weakness) used to
                # run HERE, on the raw worker claims, before keep_cited/the oracle check had decided which copy
                # was actually proven: an unproven first copy could make a later oracle-confirmed one be dropped,
                # and if keep_cited then removed the first copy for lack of evidence, both were lost (found
                # 2026-12-07). It now runs once after every gate (_dedupe_findings below), keeping the
                # best-proven copy; here every finding is kept, under a unique id, and its intent remembered.
                new_findings = list(run.result.findings)
                # Each worker writes its OWN WorkerResult in an isolated conversation, with no view of any
                # other worker's findings - so it has no way to avoid reusing an id (almost always "D01", its
                # first and usually only finding) another worker already used for a DIFFERENT, real finding.
                # finding_fingerprint() above only catches the SAME vulnerability rediscovered twice; two
                # genuinely different findings that merely happen to share a worker-local id are not
                # duplicates and must not collide in the merged report.findings (two entries with ScanFinding
                # id "D01", one real IDOR and one real command injection, is not a cosmetic glitch - anything
                # that looks a finding up by id, e.g. the retester's --fixed replay or secai scan-diff's
                # fingerprint-to-id mapping, would then be ambiguous about which "D01" it means). Mutating
                # `f.id` here (not a copy) also updates it inside `run.result.findings`, which
                # `exploited_ids`/the capability ledger below read from - so they always see the id this
                # finding ends up under in the merged report, never the stale worker-local one.
                used_ids = {f.id for f in findings}
                for f in new_findings:
                    if f.id in used_ids:
                        n = len(findings) + 1
                        while f"D{n:02d}" in used_ids:
                            n += 1
                        f.id = f"D{n:02d}"
                    used_ids.add(f.id)
                    finding_intent[f.id] = intent.id
                # Rescue a finding's evidence when ITS OWN worker really did get a real oracle confirmation
                # this turn but then cited something else in submit_result (measured 2026-12-06: a worker
                # called run_oracle, got verdict=confirmed, then wrote a finding citing an unrelated earlier
                # response - f.oracle below never set, remediation read nothing like what was actually
                # proven). Scoped to THIS worker's own trace, never the scan-wide http.oracle_results (which
                # holds every OTHER worker's oracle calls at every OTHER entry point too), and only the oracle
                # calls at the finding's own entry_point: a worker is told to test one entry point but does
                # not always stay there (measured 2026-12-12). Extends, never replaces,
                # evidence_probe_ids - a model citation that was already correct stays exactly as it was; this
                # only ever adds ids the finding was missing. The downstream oracle-confirmed check (just
                # below, and the identical one in this function's post-loop block) is unchanged: it still
                # only credits an id it finds in http.oracle_results itself, never anything this function
                # invents - so a made-up id here could not fake a confirmation even if this parsing were buggy.
                for f in new_findings:
                    rescued = [i for i in _confirmed_oracle_ids_in_trace(run.trace, f.entry_point)
                               if i not in f.evidence_probe_ids]
                    if rescued:
                        f.evidence_probe_ids = [*f.evidence_probe_ids, *rescued]
                findings.extend(new_findings)
                coverage.extend(run.result.coverage)
                # Oracle-confirmed now, same check agent_scan_planned's own post-loop block repeats at the end
                # for every finding - computed here too so a capability can be registered the SAME round it was
                # earned, not only once the whole scan is over (see capability_ledger.py's module docstring on
                # why this is code's call, never the worker's or planner's say-so).
                confirmed_now = {rid: r.kind for r in http.oracle_results if r.verdict == "confirmed" for rid in r.requests}
                exploited_ids = [f.id for f in run.result.findings if any(pid in confirmed_now for pid in f.evidence_probe_ids)]
                if intent.gains and exploited_ids:
                    for label in intent.gains:
                        verb, _, obj = label.partition(":")
                        ledger.register_held(verb.strip() or label, obj.strip(), exploited_ids)
                for t in todolist:
                    if t["id"] == intent.id:
                        t["status"] = "done"
                        if cap_warnings:
                            t["capability_warning"] = "; ".join(cap_warnings)
                # Runs on the MAIN thread only (see the note above _merge_result), so writing the checkpoint here
                # needs no lock: snapshot every finding proven so far, so a hard kill mid-scan still leaves them.
                _checkpoint_partial_findings(work_dir, findings, coverage, todolist)

            def _mark_failed(intent: Intent, status: str, cap_warnings: list[str]) -> None:
                for t in todolist:
                    if t["id"] == intent.id:
                        t["status"] = status
                        if cap_warnings:
                            t["capability_warning"] = "; ".join(cap_warnings)

            def _run_worker(intent: Intent) -> AgentRun:
                """The slow part, safe to run in a worker THREAD (see max_concurrent_workers' own docstring
                note for exactly which shared objects had to become thread-safe for that to be true)."""
                sub_limits = {"max_steps": worker_max_steps, "max_tokens": limits.get("max_tokens", DEFAULT_MAX_TOKENS),
                             "timeout": limits.get("timeout", DEFAULT_TIMEOUT), "budget": shared_budget}
                # Concurrent workers share `llm` and run side by side: count each one's tokens per call (not
                # a diff of the shared usage, which would include the others'), and charge the round's
                # wall-clock time once on the main thread below rather than N overlapping times here.
                concurrent = max_concurrent_workers > 1
                return _loop(llm, tools, sub_limits, shared_llm=concurrent, charge_seconds=not concurrent).run(
                    WORKER_SYSTEM_PLANNED, _worker_task(intent, max_requests - http.count), WorkerResult,
                    gate=lambda result, _run: scan_gate(ScanReport(findings=result.findings, secure_entry_points=[]), http))

            # BudgetExhausted (a subclass of LLMError) means the shared pool is gone - nothing left for ANY
            # later worker either, so stop dispatching entirely. Any other LLMError means this ONE worker got
            # stuck (e.g. never submitted even after its own step/repeated-call ceiling's nudge - AgentLoop.run
            # already tried that) or hit a transient provider failure; the shared budget already correctly
            # charged whatever it spent (AgentLoop.run's own finally), so there is nothing broken about
            # continuing to the NEXT intent rather than losing every remaining round to one bad worker (ARTEX
            # idea, its agent/terminalreason.go: a worker's termination reason decides whether the PLANNER
            # should treat it as "try a different angle" or "stop everything" - secai's two-way split, budget
            # vs not, is this project's version of that same distinction without ARTEX's ~10-way reason
            # taxonomy, which assumes a concurrent, long-running engine a ONE-ROUND batch does not need).
            if max_concurrent_workers <= 1:
                for intent in new_intents:
                    if http.count >= max_requests or shared_budget.exhausted():
                        stopped_early = "budget"
                        break
                    if not _target_container_alive(run_id):   # bounds the waste to at most one worker's steps
                        stopped_early = "target died (container exited mid-scan - likely crashed by a probe)"
                        break
                    cap_warnings = ledger.check_intent(intent.consumes, intent.gains)
                    if strict_capabilities and ledger.blocking(intent.consumes):
                        _mark_failed(intent, "skipped_capability", cap_warnings)
                        continue
                    try:
                        run = _run_worker(intent)
                    except LLMError as e:
                        if isinstance(e, BudgetExhausted):
                            stopped_early = "budget"
                            break
                        _mark_failed(intent, "worker_error", cap_warnings)
                        continue
                    _merge_result(intent, run, cap_warnings)
            else:
                # Concurrent dispatch (opt-in, --worker-concurrency N>1): pre-filter the round's intents on
                # the main thread first (budget/capability checks are cheap and need no thread of their own),
                # THEN hand only the real worker calls to a thread pool. as_completed() yields each finished
                # worker back to the MAIN thread as soon as it is done, in COMPLETION order (not dispatch
                # order) - _merge_result/_mark_failed always run here, never inside a pool thread.
                from concurrent.futures import ThreadPoolExecutor, as_completed
                dispatchable: list[tuple[Intent, list[str]]] = []
                for intent in new_intents:
                    if http.count >= max_requests or shared_budget.exhausted():
                        stopped_early = "budget"
                        break
                    if not _target_container_alive(run_id):
                        stopped_early = "target died (container exited mid-scan - likely crashed by a probe)"
                        break
                    cap_warnings = ledger.check_intent(intent.consumes, intent.gains)
                    if strict_capabilities and ledger.blocking(intent.consumes):
                        _mark_failed(intent, "skipped_capability", cap_warnings)
                        continue
                    dispatchable.append((intent, cap_warnings))
                if dispatchable:
                    batch_started = time.monotonic()
                    with ThreadPoolExecutor(max_workers=min(max_concurrent_workers, len(dispatchable))) as pool:
                        futures = {pool.submit(_run_worker, intent): (intent, cap_warnings) for intent, cap_warnings in dispatchable}
                        for future in as_completed(futures):
                            intent, cap_warnings = futures[future]
                            try:
                                run = future.result()
                            except LLMError as e:
                                if isinstance(e, BudgetExhausted):
                                    stopped_early = "budget"   # let every already-submitted future still drain below
                                else:
                                    _mark_failed(intent, "worker_error", cap_warnings)
                                continue
                            _merge_result(intent, run, cap_warnings)
                    shared_budget.charge(seconds=time.monotonic() - batch_started)
            if stopped_early:
                break
        from .dynamic_scan import (enforce_entry_point_coverage, keep_cited, keep_coverage_cited, keep_coverage_consistent, reset_tool_fields,
                                    keep_discovery_coverage_honest, keep_poe_honest, keep_secure_entry_points_consistent,
                                    replay_check, rescue_unreported_oracle_confirmations, scan_responses_for_exposed_secrets, specificity_check)
        report = ScanReport(findings=findings, secure_entry_points=[], coverage=coverage, not_probed=(
            [f"planner stopped early ({stopped_early}) - entry points past this point were never planned for"] if stopped_early else []))
        reset_tool_fields(report)
        report.planner_pushbacks = pushbacks
        keep_cited(report, http.texts)
        keep_coverage_cited(report, http.texts)
        keep_discovery_coverage_honest(report)
        confirmed = {rid: r.kind for r in http.oracle_results if r.verdict == "confirmed" for rid in r.requests}
        for f in report.findings:
            kinds = [confirmed[i] for i in f.evidence_probe_ids if i in confirmed]
            f.oracle = kinds[0] if kinds else ""
            if kinds:
                f.status = "exploited"
        # an oracle (any worker's) confirmed a weakness no finding carries: synthesize it rather than lose it;
        # _dedupe_findings below folds it into a real finding if one already covers the same cwe+entry_point
        rescue_unreported_oracle_confirmations(report, http)
        # deterministic data-exposure: flag an unmasked card number sitting in a body the scan already pulled
        scan_responses_for_exposed_secrets(report, http)
        report.replay = replay_check(report, http.replay)
        report.specificity = specificity_check(report, http.texts)
        keep_coverage_consistent(report)
        keep_secure_entry_points_consistent(report)
        keep_poe_honest(report)
        _dedupe_findings(report, todolist, finding_intent, ledger)
        enforce_entry_point_coverage(report, entry_points)
        from .exploration_graph import build_from_scan
        report.graph = build_from_scan(report, http, entry_points).to_dict()
        for t in todolist:
            if t["status"] == "pending":     # dispatch stopped (budget, planner error) before this one ran
                t["status"] = "not_run"
        report.todolist = todolist
        report.capabilities = ledger.to_list()
        specs = dict(http.specs)
    if fixed_target is not None:
        from .retester import retest_against_fixed
        report.retest = retest_against_fixed(report, specs, fixed_target, work_dir / "retest", max_requests, (run_id or "scan") + "-fixed")
    return report, runs
