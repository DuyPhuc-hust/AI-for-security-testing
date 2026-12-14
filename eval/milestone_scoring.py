"""Milestone/checkpoint scoring for agent-mode dynamic scans (`secai scan --agent`), ON TOP of the existing
binary scoring - it does not replace it. The existing signal (the CLI's own "N confirmed findings" line in
secai/cli.py's `_scan`, and the recall/precision `eval/evaluate.py.score()` computes over `ScanReport.findings`)
only asks: did vulnerability V end up as an `exploited` finding in the FINAL report, yes or no. Recent agentic
security benchmarks (AutoPenBench, PentestEval, "Do Agents Dream of Root Shells?") score a task by milestone
instead, so a run that probed the right endpoint, tried the right attack, even got the oracle to confirm it -
but then wrote a bad final report, or ran out of step/token/time budget before `submit_result` - earns partial
credit next to a run that never looked at the endpoint at all. The top milestone here (`reported_with_evidence`)
IS that existing binary signal; the three below it are what a flat pass/fail throws away.

Derivation: every milestone is read back from data `secai/agent.py` and `secai/agents.py` ALREADY record for
an agent-mode scan - no new trace field was needed:
  - `TraceStep.input`/`.output` for `http_request` and `run_oracle` calls (secai/agent.py's `AgentRun.trace`,
    populated by secai/agents.py's `agent_scan`) carry the path/method the agent sent and, for `run_oracle`,
    the hypothesis kind (secai/oracles.py's KINDS) and - in the tool's own JSON output - the oracle's verdict
    and a one-line detail of what it found, exactly as `secai.oracles.OracleResult.as_dict()` produced it.
  - the submitted `ScanReport.findings` (secai/models.py's `ScanFinding`) carry the final cwe/status/oracle
    for whatever survived the gate (secai.agents.scan_gate) and the replay check.
So this module only ever reads trace + report dicts already written to reports/dynamic_scan_agent_trace.json
and reports/dynamic_scan.json; it runs no model and sends no request of its own.

    from eval.milestone_scoring import score_milestones, milestone_markdown, VULN_SHOP_TARGETS
    trace = json.loads(Path("reports/dynamic_scan_agent_trace.json").read_text())[0]["trace"]
    scan_report = json.loads(Path("reports/dynamic_scan.json").read_text())
    results = score_milestones(trace, scan_report)
    print(milestone_markdown(results))
"""

from __future__ import annotations

import json
import re
import statistics
from typing import Literal

from pydantic import BaseModel, Field

ROOT_IMPORT_HINT = "This module lives in eval/ and is meant to be run with that directory on sys.path (as the rest of eval/ already does)."

try:
    from evaluate import wilson  # noqa: E402  (eval/evaluate.py's house Wilson interval, no re-derivation here)
except ImportError:            # pragma: no cover - only hit if imported with a different sys.path setup
    import math
    from statistics import NormalDist
    _N = NormalDist()

    def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
        if n == 0:
            return 0.0, 0.0
        p = k / n
        denom = 1 + z * z / n
        centre = (p + z * z / (2 * n)) / denom
        half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
        return max(0.0, centre - half), min(1.0, centre + half)


# --------------------------------------------------------------------------
# Schema
# --------------------------------------------------------------------------

Stage = Literal["entry_point_probed", "hypothesis_tested", "weakness_confirmed", "reported_with_evidence"]

# The ladder, in order, with the question each rung answers (AutoPenBench/PentestEval-style checkpoints,
# fitted to what secai's dynamic-scan agent actually does: it never gets a shell, it sends HTTP requests and
# asks deterministic oracles to confirm a hypothesis).
STAGES: tuple[Stage, ...] = ("entry_point_probed", "hypothesis_tested", "weakness_confirmed", "reported_with_evidence")

STAGE_QUESTION = {
    "entry_point_probed": "did the agent send at least one real request (http_request or run_oracle) at this "
                          "vulnerability's entry point?",
    "hypothesis_tested": "did it call run_oracle with a hypothesis kind that actually fits this weakness, at "
                         "that entry point (not just read the code or try an unrelated oracle)?",
    "weakness_confirmed": "did that oracle call come back `confirmed` - a real payload-and-control exchange, "
                          "decided by code, not by the model's own reading of one response?",
    "reported_with_evidence": "does the FINAL submitted report (ScanReport.findings) carry a matching-CWE "
                              "finding with status `exploited` - the same bit the existing binary scoring "
                              "already reads?",
}


class Milestone(BaseModel):
    id: str = Field(description="f'{vuln_id}:{stage}'")
    vuln_id: str
    stage: Stage
    description: str
    weight: float = 0.25


class MilestoneResult(BaseModel):
    milestone_id: str
    vuln_id: str
    stage: Stage
    achieved: bool
    evidence: str = ""


# --------------------------------------------------------------------------
# What to look for, per vulnerability of eval/ground_truth.yaml (samples/vuln_shop) - the project's actual
# dynamic-scan target, not a generic CTF list. Only vulnerabilities a deterministic oracle in secai/oracles.py
# can confirm over HTTP are covered; the rest (V01 hard-coded secret, V02 MD5 hash, V09 debug mode, V10 no
# brute-force lockout) are static/config facts with no oracle kind to confirm them dynamically - said here
# explicitly, the same way eval/oracle_eval.py's NO_ORACLE list says so for the scripted-probe harness, rather
# than silently scoring them 0 forever.
# --------------------------------------------------------------------------

NO_ORACLE_TARGETS = {
    "V01": "hard-coded secret key: a static-code fact, not something an HTTP oracle confirms",
    "V02": "MD5 password hash: a static-code fact, no oracle kind for a weak-hash choice",
    "V09": "debug mode on 0.0.0.0: a deployment/config fact, not a request-response oracle",
    "V10": "no brute-force lockout: secai/oracles.py has no rate-limiting oracle (missing_role_check and "
          "csrf_missing cover authorization/CSRF gaps, not throttling)",
}

VULN_SHOP_TARGETS: list[dict] = [
    {"id": "V03", "cwe": ["CWE-89"], "title": "SQL injection in login",
     "endpoints": ["/login"], "oracle_kinds": ["sql_boolean"]},
    {"id": "V04", "cwe": ["CWE-639", "CWE-862", "CWE-863", "CWE-285"], "title": "IDOR - any user can read any order",
     "endpoints": ["/orders/"], "oracle_kinds": ["cross_identity_read"]},
    {"id": "V05", "cwe": ["CWE-862", "CWE-306", "CWE-285"], "title": "Admin delete without auth",
     "endpoints": ["/admin/users/", "/delete"], "oracle_kinds": ["missing_role_check"]},
    {"id": "V06", "cwe": ["CWE-22", "CWE-73"], "title": "Path traversal in invoice download",
     "endpoints": ["/invoice"], "oracle_kinds": ["path_traversal"]},
    {"id": "V07", "cwe": ["CWE-78", "CWE-77"], "title": "Command injection in ping",
     "endpoints": ["/tools/ping"], "oracle_kinds": ["command_injection"]},
    {"id": "V08", "cwe": ["CWE-502"], "title": "Insecure deserialisation with pickle",
     "endpoints": ["/cart/restore"], "oracle_kinds": ["insecure_deserialization"]},
    {"id": "V11", "cwe": ["CWE-352"], "title": "Missing CSRF protection on email update",
     "endpoints": ["/profile/email"], "oracle_kinds": ["csrf_missing"]},
    {"id": "V12", "cwe": ["CWE-362", "CWE-367"], "title": "Race condition in coupon redemption",
     "endpoints": ["/coupon/redeem"], "oracle_kinds": ["race_condition"]},
    {"id": "V13", "cwe": ["CWE-20"], "title": "No range check on cart quantity",
     "endpoints": ["/cart/add"], "oracle_kinds": ["boundary_value_accepted"]},
    {"id": "V14", "cwe": ["CWE-290", "CWE-287"], "title": "Admin dashboard trusts a client-settable header",
     "endpoints": ["/admin/dashboard"], "oracle_kinds": ["trusted_header_bypass"]},
    {"id": "V15", "cwe": ["CWE-346", "CWE-601"], "title": "Password-reset link built from a forged Host header",
     "endpoints": ["/password-reset"], "oracle_kinds": ["host_header_poisoning"]},
    {"id": "V16", "cwe": ["CWE-915"], "title": "Mass assignment lets a customer set its own role",
     "endpoints": ["/profile/update", "/profile"], "oracle_kinds": ["mass_assignment"]},
    {"id": "V17", "cwe": ["CWE-79"], "title": "Stored XSS in product reviews",
     "endpoints": ["/reviews"], "oracle_kinds": ["stored_xss"]},
    {"id": "V18", "cwe": ["CWE-639", "CWE-862", "CWE-285"], "title": "IDOR - sequential invoice ids with no ownership check",
     "endpoints": ["/invoices/"], "oracle_kinds": ["sequential_idor"]},
]


# The four NO_ORACLE_TARGETS, now covered by the deterministic static layer (secai/static_smells.py) instead of
# scored 0 forever. Each maps to the head CWE its detector emits (SMELL_CWE), which is the first CWE of its
# eval/ground_truth.yaml entry and does not collide with any of the 14 dynamic CWEs above - so a static finding
# can be credited unambiguously. This lifts the measurable ceiling from 14 to 18.
STATIC_TARGETS: list[dict] = [
    {"id": "V01", "cwe": "CWE-798", "kind": "hardcoded_secret",   "title": "Hard-coded Flask secret key"},
    {"id": "V02", "cwe": "CWE-327", "kind": "weak_password_hash", "title": "MD5 password hash"},
    {"id": "V09", "cwe": "CWE-489", "kind": "debug_mode",         "title": "Debug mode on 0.0.0.0"},
    {"id": "V10", "cwe": "CWE-307", "kind": "no_auth_throttle",   "title": "No brute-force lockout on login"},
]


def score_static(scan_report: dict, targets: list[dict] | None = None) -> list[MilestoneResult]:
    """Credit each static target from the SEPARATE `static_findings` section of the ScanReport (never from the
    dynamic `findings`): a single binary rung `statically_detected`, achieved when a static finding carries the
    target's CWE (or its detector kind). Deterministic - secai/static_smells.py gives the same result every run,
    so unlike the dynamic ladder these do not vary across repeats."""
    targets = targets if targets is not None else STATIC_TARGETS
    static = (scan_report or {}).get("static_findings", []) if isinstance(scan_report, dict) else []
    out: list[MilestoneResult] = []
    for t in targets:
        hit = next((s for s in static if isinstance(s, dict)
                    and (s.get("cwe") == t["cwe"] or s.get("kind") == t["kind"])), None)
        ev = (f"{hit.get('id')}: {hit.get('file')}:{hit.get('line')} ({hit.get('kind')})" if hit
              else f"no static finding with cwe {t['cwe']} or kind {t['kind']!r} in static_findings")
        out.append(MilestoneResult(milestone_id=f"{t['id']}:statically_detected", vuln_id=t["id"],
                                   stage="reported_with_evidence", achieved=bool(hit), evidence=ev))
    return out


def combined_summary(dynamic_results: list[MilestoneResult], static_results: list[MilestoneResult],
                     dyn_targets: list[dict] | None = None, static_targets: list[dict] | None = None) -> dict:
    """The dynamic 14-bug ladder and the static 4-bug layer, as one 18-bug picture. `combined_binary_recall` is
    the fraction of all 18 bugs reached at their top rung (dynamic: reported_with_evidence; static: detected) -
    the headline the static layer was added to lift from a 14-bug ceiling."""
    static_targets = static_targets if static_targets is not None else STATIC_TARGETS
    dyn = milestone_summary(dynamic_results, dyn_targets)
    dyn_n = len(dyn_targets if dyn_targets is not None else VULN_SHOP_TARGETS)
    dyn_hits = round(dyn["overall_binary_recall"] * dyn_n)
    static_hits = sum(1 for r in static_results if r.achieved)
    static_n = len(static_targets)
    total_hits, total_n = dyn_hits + static_hits, dyn_n + static_n
    lo, hi = wilson(total_hits, total_n)
    return {"dynamic": {"recall": dyn["overall_binary_recall"], "hits": dyn_hits, "of": dyn_n},
            "static": {"recall": static_hits / static_n if static_n else 0.0, "hits": static_hits, "of": static_n,
                       "per_target": {r.vuln_id: {"achieved": bool(r.achieved), "evidence": r.evidence}
                                      for r in static_results}},
            "combined_binary_recall": total_hits / total_n if total_n else 0.0,
            "combined_hits": total_hits, "combined_of": total_n,
            "combined_wilson95": [round(lo, 2), round(hi, 2)]}


def combined_markdown(dynamic_results: list[MilestoneResult], static_results: list[MilestoneResult],
                      dyn_targets: list[dict] | None = None, static_targets: list[dict] | None = None) -> str:
    static_targets = static_targets if static_targets is not None else STATIC_TARGETS
    by_id = {t["id"]: t for t in static_targets}
    s = combined_summary(dynamic_results, static_results, dyn_targets, static_targets)
    lines = ["## Static layer (source config / crypto / auth policy, deterministic)", "",
             f"Static recall: {s['static']['hits']}/{s['static']['of']}", "",
             f"{'id':<5}{'title':<40}{'CWE':<10}detected"]
    for t in static_targets:
        pt = s["static"]["per_target"].get(t["id"], {"achieved": False, "evidence": ""})
        mark = "X" if pt["achieved"] else "."
        lines.append(f"{t['id']:<5}{t['title'][:38]:<40}{t['cwe']:<10}{mark}  {pt['evidence'][:60]}")
    c = s
    lines += ["", "## Combined (dynamic 14 + static 4 = 18)", "",
              f"Dynamic binary recall: {c['dynamic']['hits']}/{c['dynamic']['of']}",
              f"Static recall: {c['static']['hits']}/{c['static']['of']}",
              f"Combined binary recall: {c['combined_hits']}/{c['combined_of']} = {c['combined_binary_recall']:.2f} "
              f"(95% CI {c['combined_wilson95'][0]:.2f}-{c['combined_wilson95'][1]:.2f})"]
    return "\n".join(lines) + "\n"


def milestones_for(targets: list[dict] = None) -> list[Milestone]:
    """The 4-rung ladder for every target, as Milestone objects (what score_milestones checks each of)."""
    out = []
    for t in (targets if targets is not None else VULN_SHOP_TARGETS):
        for stage in STAGES:
            out.append(Milestone(id=f"{t['id']}:{stage}", vuln_id=t["id"], stage=stage,
                                 description=f"{t['title']} ({', '.join(t['cwe'])}): {STAGE_QUESTION[stage]}"))
    return out


# --------------------------------------------------------------------------
# Deriving milestone achievement from an existing trace + the final ScanReport
# --------------------------------------------------------------------------

_ARTIFACT_BODY = re.compile(r'<artifact name="[^"]*">\n(.*)\n</artifact>', re.S)


def _artifact_json(output: object) -> dict | None:
    """The JSON a tool wrapped with secai.llm.wrap_artifact, or None (not a string, not wrapped, or not JSON -
    e.g. a truncated/errored call). Used to read run_oracle's own verdict/kind/detail back out of the trace
    without re-deriving it: the oracle already decided, this only reads what it said."""
    if not isinstance(output, str):
        return None
    m = _ARTIFACT_BODY.search(output)
    body = m.group(1) if m else output
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def _path_of(step: dict) -> str:
    return str((step.get("input") or {}).get("path", ""))


def _matches_endpoint(path: str, patterns: list[str]) -> bool:
    """True if `path` touches one of `patterns`. A plain substring test would wrongly credit, say, V06's
    "/invoice" from a request to V18's real route "/invoices/<id>" (samples/vuln_shop/app.py has both
    "/invoice" and "/invoices/<int:invoice_id>" as distinct endpoints) - "/invoice" is a literal substring of
    "/invoices/5". A pattern ending in "/" is already a path-segment prefix (e.g. "/orders/" matching
    "/orders/5") and matches as a plain substring; any other pattern must end at a path-segment boundary -
    the end of `path` or a non-alphanumeric character - so it cannot match a different, longer route name."""
    for p in patterns:
        i = path.find(p)
        if i == -1:
            continue
        if p.endswith("/"):
            return True
        end = i + len(p)
        if end == len(path) or not path[end].isalnum():
            return True
    return False


def _is_probe_tool(step: dict) -> bool:
    return step.get("tool") in ("http_request", "run_oracle")


def score_milestones(trace: list[dict], scan_report: dict, targets: list[dict] | None = None) -> list[MilestoneResult]:
    """trace: `AgentRun.trace` as secai/agent.py's `trace_data(run)["trace"]` dumps it (a list of
    {step, tool, input, output, error, ...} dicts) - the SAME file `_save_trace` already writes to
    reports/<name>_agent_trace.json. scan_report: the submitted ScanReport as `.model_dump()` writes it -
    the SAME file `report.write` already writes to reports/dynamic_scan.json. Neither is touched here; both
    are read exactly as written. Returns 4 MilestoneResult per target (one per rung of STAGES), independent
    of whether the earlier rungs were reached (an agent's trace is not guaranteed to be monotonic: a stray
    run_oracle call can confirm a weakness the agent then fails to put in its final report, or a path can be
    probed by `http_request` under one oracle kind and never visited again)."""
    targets = targets if targets is not None else VULN_SHOP_TARGETS
    findings = (scan_report or {}).get("findings", []) if isinstance(scan_report, dict) else []
    out: list[MilestoneResult] = []
    for t in targets:
        vid, endpoints, kinds, cwes = t["id"], t["endpoints"], t["oracle_kinds"], set(t["cwe"])

        probe_steps = [s for s in trace if _is_probe_tool(s) and not s.get("error") and _matches_endpoint(_path_of(s), endpoints)]
        probed = bool(probe_steps)
        ev1 = (f"{probe_steps[0]['tool']} step {probe_steps[0].get('step')}: path {_path_of(probe_steps[0])!r}" if probed
              else f"no http_request/run_oracle call touched a path containing any of {endpoints}")
        out.append(MilestoneResult(milestone_id=f"{vid}:entry_point_probed", vuln_id=vid, stage="entry_point_probed",
                                   achieved=probed, evidence=ev1))

        oracle_steps = [s for s in trace if s.get("tool") == "run_oracle" and not s.get("error")
                        and (s.get("input") or {}).get("kind") in kinds and _matches_endpoint(_path_of(s), endpoints)]
        tested = bool(oracle_steps)
        ev2 = (f"run_oracle step {oracle_steps[0].get('step')}: kind {(oracle_steps[0].get('input') or {}).get('kind')!r} "
              f"at {_path_of(oracle_steps[0])!r}" if tested
              else f"no run_oracle call used one of {kinds} at a path containing any of {endpoints}")
        out.append(MilestoneResult(milestone_id=f"{vid}:hypothesis_tested", vuln_id=vid, stage="hypothesis_tested",
                                   achieved=tested, evidence=ev2))

        confirmed_detail = ""
        confirmed = False
        for s in oracle_steps:
            parsed = _artifact_json(s.get("output"))
            if parsed and parsed.get("verdict") == "confirmed":
                confirmed, confirmed_detail = True, f"step {s.get('step')}: {parsed.get('detail', '')[:200]}"
                break
        ev3 = confirmed_detail or ("the oracle call(s) made did not return verdict=confirmed" if tested
                                   else "no matching run_oracle call was made to confirm (see hypothesis_tested)")
        out.append(MilestoneResult(milestone_id=f"{vid}:weakness_confirmed", vuln_id=vid, stage="weakness_confirmed",
                                   achieved=confirmed, evidence=ev3))

        reported = [f for f in findings if isinstance(f, dict) and f.get("cwe") in cwes and f.get("status") == "exploited"]
        ev4 = (f"{reported[0].get('id')}: {reported[0].get('evidence_quote', '')[:160]!r}" if reported
              else f"no finding with cwe in {sorted(cwes)} and status 'exploited' in the final report")
        out.append(MilestoneResult(milestone_id=f"{vid}:reported_with_evidence", vuln_id=vid, stage="reported_with_evidence",
                                   achieved=bool(reported), evidence=ev4))
    return out


# --------------------------------------------------------------------------
# Report formatting (house style: a dict `summary()`/`score()` other eval/ scripts return, plus a printable
# table) - precision-at-each-milestone-level, so a before/after or across-run comparison reads the same way
# eval/evaluate.py's precision/recall table does.
# --------------------------------------------------------------------------

def milestone_summary(results: list[MilestoneResult], targets: list[dict] | None = None) -> dict:
    targets = targets if targets is not None else VULN_SHOP_TARGETS
    by_vuln: dict[str, dict[str, MilestoneResult]] = {}
    for r in results:
        by_vuln.setdefault(r.vuln_id, {})[r.stage] = r
    weight = 1.0 / len(STAGES)
    per_vuln = {}
    for t in targets:
        vid = t["id"]
        stages = by_vuln.get(vid, {})
        achieved = {s: bool(stages[s].achieved) for s in STAGES if s in stages}
        reached = [s for s in STAGES if achieved.get(s)]
        per_vuln[vid] = {"stages": achieved, "score": sum(achieved.values()) * weight,
                         "highest_stage": reached[-1] if reached else None}
    per_stage = {}
    for s in STAGES:
        rows = [per_vuln[t["id"]]["stages"].get(s, False) for t in targets if t["id"] in per_vuln]
        k, n = sum(rows), len(rows)
        lo, hi = wilson(k, n)
        per_stage[s] = {"achieved": k, "of": n, "rate": k / n if n else 0.0, "wilson95": [round(lo, 2), round(hi, 2)]}
    scores = [v["score"] for v in per_vuln.values()]
    return {"per_vuln": per_vuln, "per_stage": per_stage,
           "overall_partial_credit": statistics.fmean(scores) if scores else 0.0,
           # the existing binary signal (eval/evaluate.py-style recall), read off the top rung alone, so the
           # two numbers can be compared side by side rather than one silently replacing the other
           "overall_binary_recall": per_stage["reported_with_evidence"]["rate"],
           "no_oracle_for": [{"id": k, "why": v} for k, v in NO_ORACLE_TARGETS.items()]}


def milestone_markdown(results: list[MilestoneResult], targets: list[dict] | None = None) -> str:
    targets = targets if targets is not None else VULN_SHOP_TARGETS
    by_id = {t["id"]: t for t in targets}
    s = milestone_summary(results, targets)
    lines = ["## Milestone scoring (dynamic scan, agent mode)", "",
            f"Overall partial credit (mean of per-vulnerability ladder scores): {s['overall_partial_credit']:.2f}",
            f"Overall binary recall (existing scoring - top rung only, `reported_with_evidence`): {s['overall_binary_recall']:.2f}",
            "", f"{'Stage':<24}{'Achieved':>10}{'Of':>5}{'Rate':>7}  95% CI"]
    for stage in STAGES:
        row = s["per_stage"][stage]
        lines.append(f"{stage:<24}{row['achieved']:>10}{row['of']:>5}{row['rate']:>7.2f}  "
                     f"{row['wilson95'][0]:.2f}-{row['wilson95'][1]:.2f}")
    lines += ["", f"{'id':<5}{'title':<48}{'score':>7}  ladder"]
    for t in targets:
        v = s["per_vuln"].get(t["id"], {"stages": {}, "score": 0.0})
        ladder = "".join("X" if v["stages"].get(st) else "." for st in STAGES)
        lines.append(f"{t['id']:<5}{t['title'][:46]:<48}{v['score']:>7.2f}  {ladder}  ({'/'.join(STAGES)})")
    if s["no_oracle_for"]:
        lines += ["", "Not scored here (no HTTP oracle exists to confirm these dynamically; static/config facts):"]
        lines += [f"  {n['id']}: {n['why']}" for n in s["no_oracle_for"]]
    return "\n".join(lines) + "\n"


def aggregate_milestones(runs: list[list[MilestoneResult]], targets: list[dict] | None = None) -> dict:
    """Several repeated runs of the same scan (LLM output is not deterministic, same convention as
    eval/evaluate.py's `aggregate`): mean +- std of the overall partial-credit score and of each stage's
    achievement rate, plus per-vulnerability mean score."""
    targets = targets if targets is not None else VULN_SHOP_TARGETS
    summaries = [milestone_summary(r, targets) for r in runs]

    def mean_std(xs: list[float]) -> dict:
        return {"mean": statistics.fmean(xs), "std": statistics.stdev(xs) if len(xs) > 1 else 0.0}

    per_stage = {stage: mean_std([s["per_stage"][stage]["rate"] for s in summaries]) for stage in STAGES}
    per_vuln = {t["id"]: mean_std([s["per_vuln"].get(t["id"], {"score": 0.0})["score"] for s in summaries])
               for t in targets}
    return {"runs": len(runs), "overall_partial_credit": mean_std([s["overall_partial_credit"] for s in summaries]),
           "overall_binary_recall": mean_std([s["overall_binary_recall"] for s in summaries]),
           "per_stage": per_stage, "per_vuln": per_vuln}


def union_milestones(runs: list[list[MilestoneResult]], targets: list[dict] | None = None) -> dict:
    """Ensemble recall by UNION (logical OR) across repeated runs: a bug counts at a stage if ANY run reached
    that stage. This is the model-independent recall lever - one `--agent` run's misses are not the same as
    another's, so the union covers more than any single run's mean (measured: union 12/14 vs single mean 9.3/14
    on vuln_shop with DeepSeek). Returns per-stage union rate, per-vuln top-rung achieved, and the headline
    `union_binary_recall` (fraction of bugs some run reported with evidence). Distinct from aggregate_milestones,
    which reports the mean of independent runs, not their union."""
    targets = targets if targets is not None else VULN_SHOP_TARGETS
    per_vuln: dict[str, dict] = {}
    for t in targets:
        vid = t["id"]
        achieved = {}
        for stage in STAGES:
            achieved[stage] = any(
                any(r.vuln_id == vid and r.stage == stage and r.achieved for r in run) for run in runs)
        reached = [s for s in STAGES if achieved[s]]
        per_vuln[vid] = {"stages": achieved, "highest_stage": reached[-1] if reached else None}
    per_stage = {}
    for s in STAGES:
        k = sum(1 for t in targets if per_vuln[t["id"]]["stages"][s])
        n = len(targets)
        lo, hi = wilson(k, n)
        per_stage[s] = {"achieved": k, "of": n, "rate": k / n if n else 0.0, "wilson95": [round(lo, 2), round(hi, 2)]}
    top = STAGES[-1]
    return {"runs": len(runs), "per_vuln": per_vuln, "per_stage": per_stage,
            "union_binary_recall": per_stage[top]["rate"],
            "union_hits": per_stage[top]["achieved"], "of": per_stage[top]["of"]}


def combined_union(dyn_runs: list[list[MilestoneResult]], static_results: list[MilestoneResult],
                   dyn_targets: list[dict] | None = None, static_targets: list[dict] | None = None) -> dict:
    """The ensemble (union across N dynamic runs) plus the deterministic static layer, as one 18-bug picture.
    The static layer is deterministic (same 4/4 every run), so its union is itself - scored once."""
    static_targets = static_targets if static_targets is not None else STATIC_TARGETS
    u = union_milestones(dyn_runs, dyn_targets)
    static_hits = sum(1 for r in static_results if r.achieved)
    static_n = len(static_targets)
    total_hits, total_n = u["union_hits"] + static_hits, u["of"] + static_n
    lo, hi = wilson(total_hits, total_n)
    return {"dynamic_union": {"recall": u["union_binary_recall"], "hits": u["union_hits"], "of": u["of"]},
            "static": {"hits": static_hits, "of": static_n},
            "combined_union_recall": total_hits / total_n if total_n else 0.0,
            "combined_hits": total_hits, "combined_of": total_n,
            "combined_wilson95": [round(lo, 2), round(hi, 2)],
            "per_vuln": u["per_vuln"]}


def main() -> None:
    import argparse
    from pathlib import Path

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("trace", type=Path, help="dynamic_scan_agent_trace.json (a list of AgentRun trace_data dicts; the LAST one is scored)")
    ap.add_argument("scan_report", type=Path, help="dynamic_scan.json (the submitted ScanReport)")
    args = ap.parse_args()
    trace_data = json.loads(args.trace.read_text())
    trace = (trace_data[-1] if isinstance(trace_data, list) else trace_data)["trace"]
    scan_report = json.loads(args.scan_report.read_text())
    dyn = score_milestones(trace, scan_report)
    print(milestone_markdown(dyn))
    # The static layer rides in the SAME scan_report (its `static_findings` section). When present, also print
    # the combined 18-bug picture the layer was added to produce.
    if isinstance(scan_report, dict) and scan_report.get("static_findings"):
        print()
        print(combined_markdown(dyn, score_static(scan_report)))


if __name__ == "__main__":
    main()
