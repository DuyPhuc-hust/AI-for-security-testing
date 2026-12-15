"""Module 5b - dynamic security scan: discovers and reports vulnerabilities across the WHOLE
attack surface (module 4's entry-point map), not only findings already flagged elsewhere.

Architecture, and why it stays safe:
1. PLAN (LLM): given the attack-surface map and the manifest's seed identities, propose a bounded list of
   PROBES - plain data (method, path, query/body/headers, which identity to act as). The model never writes
   or runs code here.
2. RUN (deterministic, no LLM): secai itself sends exactly those requests, inside the same isolated,
   internet-less Docker network used by HTTP-mode testing (secai/http_target.py), through the same
   request-budgeted, logged client (secai/_http_client.py). Nothing the model "decides" at this point; it
   already committed to the probe list in step 1.
3. JUDGE (LLM): a second pass reads only the REAL responses (status, headers, a body snippet) and reports
   findings with evidence, a reproduction, remediation and a confidence score - or marks an entry point
   secure.

This is vulnerability discovery and reporting, not exploitation: probes are capped in number, must be
non-destructive (no deletes, no state corruption, no real data exfiltration), and the model is never given
a way to run arbitrary code or open its own network connections - see validate_test's AST allow-list for the
(separate) confirmation-test path; this path has no AI-authored code at all.
"""

from __future__ import annotations

import json
import re
from typing import Callable
from pathlib import Path

import yaml

from . import skill_lib
from .paths import DATA_ROOT
from ._http_client import read_log as _read_request_log
from ._scenario_runner import MAX_REPEAT, MAX_STEPS, validate_scenario
from .http_target import TargetManifest, load_manifest, new_run_id, running_target
from .llm import UNTRUSTED_NOTE, LLMRefusal, StructuredLLM, wrap_artifact
from .models import CoverageEntry, NotTestable, Probe, ProbePlan, ProbeRun, ScanFinding, ScanReport, Scenario, ScenarioPlan
from .security_test import RUNNER_IMAGE, RUN_TIMEOUT, HTTP_CLIENT_MODULE, _ensure_image, _run_in_container, minimal_env

DEFAULT_MAX_PROBES_PER_ENTRY = 5
DEFAULT_MAX_TOTAL_PROBES = 120
DEFAULT_MAX_REQUESTS = 800  # each probe may cost 2 requests (login + probe)
DEFAULT_MAX_SCENARIOS = 8

SCENARIO_RUNNER_MODULE = Path(__file__).resolve().parent / "_scenario_runner.py"

PLAN_SYSTEM = f"""You are a security tester planning a DYNAMIC SCAN of a web application running in the
user's own isolated test sandbox (no internet access, no real users, no real data). You propose PROBES -
plain HTTP request specifications - that will be sent exactly as you write them; you do not write or run
any code.

Cover the whole attack surface, with at most {{max_per_entry}} probes per entry point (prioritise entry
points with auth "none" or "unknown", and any that take user-controlled ids in the path/query):
- Broken access control: call the entry point as identity "none" or as a non-privileged identity when its
  auth level suggests it should be blocked; call it with a path/query id belonging to a DIFFERENT identity's
  own resource (IDOR) when one is available in the seed data. When more than one other identity's id is
  available (within the per-entry probe cap), test a SMALL number of them (not just one) so the scan can
  report how many records are exposed, not only that one is.
- Injection signals observable in the HTTP response only: a single quote or path-traversal-looking value in
  an input, checking for a reflected value, a database/stack error message, or an unexpected success. Use
  harmless probe values - never attempt to actually delete, corrupt or exfiltrate data.
- Brute-force / rate-limiting: for a login or other credential-checking entry point, propose a SMALL series
  (3-5, within the per-entry cap) of probes with a deliberately wrong credential, to see whether a later
  attempt in the series is throttled (429/423) rather than given the same answer as the first. Do not use
  this to guess a real credential - the password value itself does not matter, only whether throttling ever
  kicks in.
- Only probe entry points and identities given below; invent nothing. expected_if_secure states, in your own
  words, what a secure response to THIS probe looks like (e.g. "403 or 404", "input rejected with 400",
  "attempt 5 of a wrong-password series returns 429").

{UNTRUSTED_NOTE}"""

FOLLOWUP_SYSTEM = f"""You are a security tester doing a DEEPER round of a dynamic scan. You are given
earlier probes and their REAL results, for entry points that showed a finding or an inconclusive signal
(clearly secure entry points are not repeated). Propose up to {{max_per_entry}} FURTHER probes per entry
point, as plain HTTP request data, to confirm or add evidence. For an access-control finding, PREFER
probing a few MORE ids/identities than already covered, to quantify scale (how many other users' records are
exposed) rather than only re-confirming the same one; for other findings, try a different identity, target
id, method, or boundary value than already used. If the evidence so far already fully confirms or clears
every listed entry point, return an empty probe list rather than repeating it - the scan stops deepening an
entry point as soon as you report nothing further to try there.

Rules: same as before - only propose data, never code; only target entry points and identities given below;
harmless, non-destructive probes only.

{UNTRUSTED_NOTE}"""

JUDGE_SYSTEM = f"""You are a senior application security analyst reviewing the REAL results of a dynamic
scan against the user's own authorized application. For each entry point, decide from the
request/response evidence alone whether a probe demonstrates a real weakness.

- Report a finding only when the evidence contradicts what a secure app would do (e.g. a request that
  should have been rejected returned another user's data, or an error message leaked internals). A
  reasonable-looking secure response (403/404/400, no leak) is NOT a finding, even if the probe's rationale
  expected one.
- evidence_probe_ids must reference probe ids actually given to you. When several probes tested different
  ids/identities against the same weakness, cite ALL of them as evidence and fill `scale` with the count,
  e.g. "3 of 3 other customers' orders were readable" - leave `scale` empty if only one id was tested.
- A finding whose proof is a COMPARISON - another identity reached something only the owner should, a write
  took effect that should have been rejected, an unauthenticated request succeeded where auth should be
  required - must cite BOTH sides: the probe that triggered the weakness AND the control it is being judged
  against (the owner's own request, the state before the write, the same request with a valid role). One
  exchange alone does not show a comparison was made. A finding whose proof is self-contained in a single
  response (a reflected payload, a database error, a secret in a leaked file) does not need a second id - use
  judgement about which kind this is, and say in `reproduction` what the control showed if one exists.
- reproduction must be concrete enough for a developer to redo it by hand (method, path, identity, what to
  expect). When a scenario's send steps touch more than one distinct path, reproduction must walk through
  the full chain in order (what was obtained at each earlier step and how it was used at the next) so the
  real end-to-end impact is clear, not just the final request.
- List entry points that were probed and showed nothing wrong in secure_entry_points.
- Do not speculate beyond the evidence; a probe that errored or timed out is inconclusive, not a finding.
- Prefer a small number of high-confidence findings over many low-confidence ones: a probe that merely looks
  unusual, without a clear contradiction of secure behaviour, belongs in secure_entry_points or not_probed,
  not in findings with a low confidence score.
- Before filing any finding, actively look for the strongest reason it might NOT be real or NOT be as severe
  as it looks (a check the response shows the app performing, a role/ownership requirement, a narrower scope
  than first assumed). Record what you checked in `counterevidence` - even "no auth check, no ownership
  check, and no rate limit were present on this path" counts, stated specifically, not just "none". Finding a
  real constraint narrows `severity`/`scale`, it does not delete the finding; finding nothing despite looking
  is also worth recording, not an empty field.
- Put in `evidence_quote` a short passage copied EXACTLY from a cited probe's response body or headers (or a
  scenario step) that shows the problem. It is compared with what the target really returned; a paraphrase
  or an invented line is shown as not found.
- Calibrate `severity` against what evidence actually proves, not the worst case you can imagine chaining
  from it: critical/high need a demonstrated, realistic path to broad impact (another identity's data at
  scale, full auth bypass, privileged action with no check) with no unauthenticated/role precondition left
  unproven; a finding whose high-impact version is blocked by a real constraint you confirmed (admin-only
  reachability, a narrow precondition) goes to medium, not high, with the constraint named in
  `counterevidence`. Missing headers, verbose errors, or open redirect alone are low/info unless the evidence
  shows them enabling something worse.
- Set `poe_level` (0-4, see its schema description) and `poe_rationale`: how far exploitation actually reached,
  separate from `confidence` (confidence is how SURE you are; poe_level is how FAR you got). Level 3 or 4
  needs real proof behind it - the tool caps it at 2 otherwise, however this field is filled in.
- One root cause at one entry point is one finding, however many probes or rounds demonstrated it: fold every
  matching probe id into that finding's `evidence_probe_ids`/`scale` instead of filing near-duplicate entries
  for the same weakness found again in a later round or by a different identity.
- Fill `coverage`: for every distinct (entry_point, risk area) you actually examined in the evidence, add one
  entry recording what it was and how it closed - `outcome` one of no_issue_found (checked, nothing wrong),
  ruled_out (looked risky but a specific control defeats it), not_applicable (the risk doesn't apply here),
  needs_follow_up (evidence inconclusive, worth another look). A risk area already covered by a finding does
  not need its own coverage entry. For ruled_out/not_applicable/needs_follow_up, `evidence` must name the
  specific control observed, why it doesn't apply, or what's missing - never leave it empty for those.
  no_issue_found and ruled_out both claim a real request was sent and came back clean or blocked: use them
  ONLY for a risk area where the evidence shows a probe actually ran against it, and put that probe's id(s) in
  `evidence_probe_ids` - the same kind of id a finding cites. An entry point or risk area that was never
  reached - no budget left, a round ended first, you read it in the attack-surface map but never sent
  anything - is needs_follow_up, however confident the code looked from reading it; missing a probe is not
  the same evidence as a probe that came back clean, and this report must not say it is. Reading the source
  and reasoning that a risk doesn't apply is not a substitute for `evidence_probe_ids` either: a coverage
  entry with no real probe id behind it is recorded as needs_follow_up, however the code reads, because
  nothing downstream can tell "a request confirmed this" apart from "I inferred this" once it is only prose.
  This is the negative space a report needs to be trustworthy: not just "nothing found", but what was
  actually checked and why it didn't become a finding.

{UNTRUSTED_NOTE}"""

PROBE_RUNNER = '''"""Runs probes.json against SECAI_BASE_URL and writes probe_results.json. Plain data in, plain
data out - no test code, nothing the model wrote is executed here."""
import json
import os
import sys

TESTS = os.environ.get("SECAI_TESTS_DIR", "/tests")
OUT = os.environ.get("SECAI_OUT_DIR", "/tmp")
sys.path.insert(0, TESTS)
from _secai_http_client import BudgetedClient

probes = json.load(open(os.path.join(TESTS, "probes.json")))
seed = json.load(open(os.path.join(TESTS, "seed.json")))
client = BudgetedClient(os.environ["SECAI_BASE_URL"], int(os.environ.get("SECAI_MAX_REQUESTS", "400")),
                        os.path.join(OUT, "requests.log"))
login = seed.get("login", {})
users = seed.get("users", {})
results = []

for p in probes:
    entry = {"probe_id": p["id"]}
    try:
        client._session.cookies.clear()   # one probe, one identity: the cookies of the previous probe must not carry over
        identity = p.get("identity", "none")
        if identity != "none" and identity in users:
            lm = getattr(client, login.get("method", "POST").lower())
            lr = lm(login.get("path", "/login"), **({"json": users[identity]} if not login.get("form", True)
                                                    else {"data": users[identity]}))
            if lr.status_code >= 400:   # not logged in: the probe would run unauthenticated under an identity label
                raise RuntimeError(f"login as {identity} failed with status {lr.status_code}")
        kwargs = {}
        if p.get("headers"):
            kwargs["headers"] = p["headers"]
        if p.get("query"):
            kwargs["params"] = p["query"]
        if p.get("body") is not None:
            # a probe aimed at the manifest's own login endpoint must use the SAME encoding the app expects
            # for it (declared in seed["login"]); a generic probe body is sent as JSON by default.
            as_form = p["path"] == login.get("path") and login.get("form", True)
            kwargs["data" if as_form else "json"] = p["body"]
        r = getattr(client, p["method"].lower())(p["path"], **kwargs)
        entry |= {"status": r.status_code, "headers": dict(r.headers), "body_snippet": r.text[:800]}
    except Exception as e:
        entry |= {"status": None, "error": str(e)[:300]}
    results.append(entry)

with open(os.path.join(OUT, "probe_results.json"), "w") as fh:
    json.dump(results, fh)
'''


def _cap_probes(probes: list[Probe], max_per_entry: int, max_total: int) -> list[Probe]:
    per_entry: dict[str, int] = {}
    kept = []
    for p in probes:
        if len(kept) >= max_total:
            break
        if per_entry.get(p.entry_point, 0) >= max_per_entry:
            continue
        per_entry[p.entry_point] = per_entry.get(p.entry_point, 0) + 1
        kept.append(p)
    # Probe ids are the model's, and every specialised call (`--specialize`, one per category) starts its own P01...:
    # run_probes and the evidence texts key by id, so two probes sharing one got each other's response and a quote
    # was checked against the wrong request (found 2026-12-07). Re-id a repeat; a unique id stays as the model wrote it.
    seen: set[str] = set()
    for i, p in enumerate(kept):
        if p.id in seen:
            n = i + 1
            while f"P{n:02d}" in seen or any(q.id == f"P{n:02d}" for q in kept):
                n += 1
            kept[i] = p = p.model_copy(update={"id": f"P{n:02d}"})
        seen.add(p.id)
    return kept


def _plan_probes_raw(entry_points: list[dict], manifest: TargetManifest, llm: StructuredLLM,
                     max_per_entry: int, category_hint: str = "") -> list[Probe]:
    surface = [{"route": e["route"], "methods": e["methods"], "auth": e["auth"], "inputs": e["inputs"],
               "sinks": e["sinks"]} for e in entry_points]
    identities = sorted((manifest.seed or {}).get("users", {}))
    user = (f"# Attack surface ({len(surface)} entry points)\n{json.dumps(surface, indent=2)}\n\n"
            f"# Available identities\n{json.dumps(identities)}\n\n"
            + wrap_artifact("application description", manifest.description))
    system = PLAN_SYSTEM.format(max_per_entry=max_per_entry)
    if category_hint:
        system += f"\n\nFOCUS: for this pass, concentrate on {category_hint}; skip other categories entirely " \
                 "so another specialised pass can cover them."
    try:
        plan = llm.structured(system, user, ProbePlan)
    except LLMRefusal:
        return []
    return plan.probes


def plan_probes(entry_points: list[dict], manifest: TargetManifest, llm: StructuredLLM,
                max_per_entry: int = DEFAULT_MAX_PROBES_PER_ENTRY,
                max_total: int = DEFAULT_MAX_TOTAL_PROBES, category_hint: str = "") -> ProbePlan:
    raw = _plan_probes_raw(entry_points, manifest, llm, max_per_entry, category_hint)
    return ProbePlan(probes=_cap_probes(raw, max_per_entry, max_total))


# Specialised planning passes, inspired by the idea of per-vulnerability-class expertise seen in Strix's
# skills/vulnerabilities/*.md (read for this project, not copied: own wording below) and in its delegation
# pattern of several focused workers over one generalist. Each pass is still just a second PLAN_SYSTEM call
# that proposes DATA (Probe objects) - no tool execution, no code, no agent that decides its own next step;
# it is prompt specialisation, not an execution capability.
SCAN_CATEGORIES_FILE = DATA_ROOT / "policies" / "scan_categories.yaml"


def load_category_hints(path: Path = SCAN_CATEGORIES_FILE) -> dict[str, str]:
    """The library of vulnerability-category hints for specialized planning (plan_probes_multi), as a data
    file (see policies/scan_categories.yaml) rather than a list fixed in source - add, edit or remove a
    category there without touching this module, the same way the policy catalog works."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {c["name"]: " ".join(c["hint"].split()) for c in data["categories"]}


CATEGORY_HINTS = load_category_hints()


def plan_probes_multi(entry_points: list[dict], manifest: TargetManifest, llm: StructuredLLM,
                      max_per_entry: int = DEFAULT_MAX_PROBES_PER_ENTRY,
                      max_total: int = DEFAULT_MAX_TOTAL_PROBES,
                      categories: tuple[str, ...] = tuple(CATEGORY_HINTS), skills: bool = False) -> ProbePlan:
    """One specialised planning call per category instead of one generalist call; results are merged and
    re-capped together, so the combined output still respects max_per_entry/max_total exactly as a single
    call would - specialisation only changes prompt focus and call count, never the safety bounds."""
    pooled: list[Probe] = []
    for category in categories:
        hint = CATEGORY_HINTS[category]
        if skills and (notes := skill_lib.testing_notes(category)):
            hint = f"{hint}\n\n{notes}"
        pooled.extend(_plan_probes_raw(entry_points, manifest, llm, max_per_entry, hint))
    return ProbePlan(probes=_cap_probes(pooled, max_per_entry, max_total))


def run_probes(probes: list[Probe], target: Path, manifest: TargetManifest, seed: dict, work_dir: Path,
              sandbox: str = "docker", max_requests: int = DEFAULT_MAX_REQUESTS,
              run_id: str | None = None) -> list[ProbeRun]:
    """Execute probes deterministically inside the isolated network; returns one ProbeRun per probe
    (in the order requested, matched by id - never by position, since execution can skip entries on error).
    `work_dir` is the caller's own scratch directory (e.g. reports/.../dynamic_scan), never inside `target`."""
    run_id = run_id or new_run_id("run")
    if not probes:
        return []
    work = Path(work_dir).resolve()
    if work.exists():
        import shutil
        shutil.rmtree(work)
    work.mkdir(parents=True)
    (work / "probes.json").write_text(json.dumps([p.model_dump() for p in probes]), encoding="utf-8")
    (work / "seed.json").write_text(json.dumps(seed or {}), encoding="utf-8")
    (work / "run_probes.py").write_text(PROBE_RUNNER, encoding="utf-8")
    (work / "_secai_http_client.py").write_text(HTTP_CLIENT_MODULE.read_text(encoding="utf-8"), encoding="utf-8")
    (work / "requests.log").unlink(missing_ok=True)

    if sandbox == "docker":
        _ensure_image()
        with running_target(target, manifest, run_id) as (net, port):
            create_cmd = ["docker", "create", "--network", net, "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges", "--memory", "512m", "--cpus", "1",
                         "--pids-limit", "256", "--user", "65534:65534", "-e", f"SECAI_BASE_URL=http://target:{port}",
                         "-e", f"SECAI_MAX_REQUESTS={max_requests}", "-e", "PYTHONDONTWRITEBYTECODE=1",
                         "-w", "/tests", RUNNER_IMAGE, "python", "/tests/run_probes.py"]
            _run_in_container(create_cmd, work, None, work / "_unused_junit.xml",
                             extra_copy_back=("probe_results.json",))
    else:  # local, for environments without Docker - still goes through the same budgeted/logged client
        import os
        import subprocess
        import sys
        with running_target(target, manifest, run_id) as (_net, port):
            env = minimal_env() | {"SECAI_BASE_URL": f"http://127.0.0.1:{port}", "SECAI_MAX_REQUESTS": str(max_requests),
                                   "SECAI_TESTS_DIR": str(work), "SECAI_OUT_DIR": str(work)}
            subprocess.run([sys.executable, "run_probes.py"], cwd=work, env=env, timeout=RUN_TIMEOUT)

    out = json.loads((work / "probe_results.json").read_text()) if (work / "probe_results.json").exists() else []
    by_id = {r["probe_id"]: r for r in out}
    runs = []
    for p in probes:
        r = by_id.get(p.id, {})
        runs.append(ProbeRun(probe=p, status=r.get("status"), headers=r.get("headers", {}),
                             body_snippet=r.get("body_snippet", ""), error=r.get("error")))
    return runs


def plan_followup(entry_points: list[dict], manifest: TargetManifest, prior_runs: list[ProbeRun],
                  interim: ScanReport, llm: StructuredLLM, max_per_entry: int, max_total: int,
                  round_num: int = 2) -> ProbePlan:
    """A bounded, deeper round: only re-examines entry points prior rounds found suspicious or inconclusive -
    never expands to entry points already judged clearly secure, and never exceeds the given caps."""
    cleared = set(interim.secure_entry_points)
    interesting = {r.probe.entry_point for r in prior_runs
                  if r.probe.entry_point not in cleared and r.error is None} | {f.entry_point for f in interim.findings}
    if not interesting or max_total <= 0:
        return ProbePlan(probes=[])
    surface = [e for e in entry_points if e["route"] in interesting]
    evidence = [{"probe_id": r.probe.id, "entry_point": r.probe.entry_point, "method": r.probe.method,
                "path": r.probe.path, "identity": r.probe.identity, "actual_status": r.status,
                "actual_body_snippet": r.body_snippet[:300]} for r in prior_runs
               if r.probe.entry_point in interesting]
    identities = sorted((manifest.seed or {}).get("users", {}))
    user = (f"# Entry points needing a deeper look\n{json.dumps(surface, indent=2)}\n\n"
            f"# Evidence so far for them\n{json.dumps(evidence, indent=2)}\n\n"
            f"# Available identities\n{json.dumps(identities)}")
    try:
        plan = llm.structured(FOLLOWUP_SYSTEM.format(max_per_entry=max_per_entry), user, ProbePlan)
    except LLMRefusal:
        return ProbePlan(probes=[])
    per_entry: dict[str, int] = {}
    kept = []
    for i, p in enumerate(plan.probes):
        if len(kept) >= max_total or p.entry_point not in interesting:
            continue
        if per_entry.get(p.entry_point, 0) >= max_per_entry:
            continue
        per_entry[p.entry_point] = per_entry.get(p.entry_point, 0) + 1
        kept.append(p.model_copy(update={"id": f"R{round_num}-{i:02d}"}))  # re-id: never trust the model's id
    return ProbePlan(probes=kept)


def _merge_round_log(main_dir: Path, extra_dir: Path) -> None:
    """Appends a follow-up round's request log onto the main one, so the report cites a single, complete log."""
    extra = _read_request_log(extra_dir / "requests.log")
    if not extra:
        return
    main_log = Path(main_dir) / "requests.log"
    main_log.parent.mkdir(parents=True, exist_ok=True)  # round 1 may have had zero probes and never created this
    start = len(_read_request_log(main_log))
    with open(main_log, "a", encoding="utf-8") as fh:
        for i, entry in enumerate(extra, start=start + 1):
            fh.write(json.dumps(entry | {"n": i}) + "\n")


# --------------------------------------------------------------------------
# Multi-step scenarios: for cases a single-shot Probe cannot express - chaining a value
# extracted from one response into a later request (e.g. a dynamically created id, a CSRF
# token), or a bounded repeat series (e.g. brute-force). Still no AI-authored code: `send`,
# `extract`, `assert` and `repeat` are the only operations, interpreted deterministically by
# secai/_scenario_runner.py - see that module's docstring. The model only ever proposes DATA.
# --------------------------------------------------------------------------

SCENARIO_PLAN_SYSTEM = """You are a security tester planning a FEW multi-step test scenarios where a
single request cannot show the weakness - because a later request needs a value from an earlier
response (an id the app just created, a token embedded in a page), or because the weakness only shows
up as a bounded repeated series (e.g. several login attempts to check for throttling). Everything you
write is DATA - step specifications - executed by a fixed interpreter; you never write or run code.

Use a scenario ONLY when a single request genuinely cannot show the weakness; most weaknesses are better
tested as plain probes (use the single-request probe planner for those instead).

A scenario's steps are NOT limited to one route: when a value exposed at one entry point (a leaked id,
token, password-reset code, elevated cookie) would let you demonstrate IMPACT at a DIFFERENT entry point,
chain them in one scenario - e.g. extract a value from entry point A's response, then send it to entry
point B and assert the response shows the access that should have been denied. This is how a scenario
shows the full, concrete impact of a weakness (what an attacker could actually reach) rather than just its
existence, while staying entirely within the given entry points and real request/response evidence - never
proof by narration. Set `entry_point` to describe the chain, e.g. "/login -> /admin/users/<id>".

Each scenario is a list of steps, in order, at most {max_steps} steps total (a `repeat` step's inner
steps count `repeat_count` times each towards this limit):
- send: {{"op": "send", "id", "method", "path", "identity", "headers", "query", "body"}} - path/body may
  reference a value extracted earlier as "{{var}}". identity logs in first, as in single-step probes.
- extract: {{"op": "extract", "id", "extract": {{"as", "from_step", "type", "arg"}}}} - from_step MUST be
  an earlier step's id. type is one of status, header, json_path, regex, text_contains; arg is the header
  name / dot-path / regex (first capture group) / substring to look for.
- assert: {{"op": "assert", "id", "assert": {{"op", "target", "value", "from_step"}}}} - target is either
  an extracted variable name or "<step_id>.status"/"<step_id>.body"; op is one of status_in,
  status_not_in, contains, not_contains, equals_value, not_equals_value, matches_regex, equals_step,
  differs_from_step (from_step required for the last two), greater_than, less_than. This is a soft
  signal passed on as evidence - it does not by itself end the scenario.
- repeat: {{"op": "repeat", "id", "repeat_steps": [ids of earlier `send` steps], "repeat_count": <=
  {max_repeat}, "repeat_var": "name usable as {{name}} in those steps' path/body"}}. A step listed in
  repeat_steps runs ONLY via the repeat, not again on its own.

Only reference entry points and identities given below; invent nothing. expected_if_secure states what a
secure app does across the whole scenario.

{untrusted}"""

SCENARIO_RUNNER_DRIVER = '''"""Runs scenarios.json deterministically via _secai_scenario_runner.run_scenario. Plain
data in, plain data out - the imported module is secai's own code, never anything the model wrote."""
import json
import os
import sys

TESTS = os.environ.get("SECAI_TESTS_DIR", "/tests")
OUT = os.environ.get("SECAI_OUT_DIR", "/tmp")
sys.path.insert(0, TESTS)
from _secai_http_client import BudgetedClient
from _secai_scenario_runner import run_scenario

scenarios = json.load(open(os.path.join(TESTS, "scenarios.json")))
seed = json.load(open(os.path.join(TESTS, "seed.json")))
base_url = os.environ["SECAI_BASE_URL"]
total_budget = int(os.environ.get("SECAI_MAX_REQUESTS", "400"))
log_path = os.path.join(OUT, "requests.log")
results = []

login_spec = seed.get("login", {})
users = seed.get("users", {})

for sc in scenarios:
    used = sum(1 for _ in open(log_path)) if os.path.exists(log_path) else 0
    client = BudgetedClient(base_url, max(1, total_budget - used), log_path)
    logged_in = set()
    sessions = {}

    def client_for(identity, client=client, sessions=sessions):
        # one cookie session per identity ("none" too, so an anonymous step carries nobody's cookies),
        # all drawing on this scenario's one request budget and log
        if identity not in sessions:
            sessions[identity] = client.sibling()
        return sessions[identity]

    def login(identity, client_for=client_for, logged_in=logged_in):
        if identity in logged_in or identity not in users:
            return
        lm = getattr(client_for(identity), login_spec.get("method", "POST").lower())
        lr = lm(login_spec.get("path", "/login"), **({"json": users[identity]} if not login_spec.get("form", True)
                                                     else {"data": users[identity]}))
        if lr.status_code >= 400:
            raise RuntimeError(f"login as {identity} failed with status {lr.status_code}")
        logged_in.add(identity)

    results.append(run_scenario(sc, client, login=login, client_for=client_for))

with open(os.path.join(OUT, "scenario_results.json"), "w") as fh:
    json.dump(results, fh)
'''


def plan_scenarios(entry_points: list[dict], manifest: TargetManifest, llm: StructuredLLM,
                   max_scenarios: int = DEFAULT_MAX_SCENARIOS) -> tuple[ScenarioPlan, list[NotTestable]]:
    surface = [{"route": e["route"], "methods": e["methods"], "auth": e["auth"], "inputs": e["inputs"],
               "sinks": e["sinks"]} for e in entry_points]
    identities = sorted((manifest.seed or {}).get("users", {}))
    user = (f"# Attack surface ({len(surface)} entry points)\n{json.dumps(surface, indent=2)}\n\n"
            f"# Available identities\n{json.dumps(identities)}\n\n"
            + wrap_artifact("application description", manifest.description))
    system = SCENARIO_PLAN_SYSTEM.format(max_steps=MAX_STEPS, max_repeat=MAX_REPEAT, untrusted=UNTRUSTED_NOTE)
    try:
        plan = llm.structured(system, user, ScenarioPlan)
    except LLMRefusal:
        return ScenarioPlan(scenarios=[]), []
    accepted, skipped = [], []
    for sc in plan.scenarios[: max_scenarios * 2]:  # tolerate some rejects without starving the cap
        if len(accepted) >= max_scenarios:
            break
        reason = validate_scenario(sc.model_dump(by_alias=True))
        if reason is None:
            accepted.append(sc)
        else:
            skipped.append(NotTestable(target=sc.id, reason=reason))
    return ScenarioPlan(scenarios=accepted), skipped


def run_scenarios(scenarios: list[Scenario], target: Path, manifest: TargetManifest, work_dir: Path,
                  sandbox: str = "docker", max_requests: int = DEFAULT_MAX_REQUESTS,
                  run_id: str | None = None) -> list[dict]:
    run_id = run_id or new_run_id("run")
    if not scenarios:
        return []
    work = Path(work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    (work / "scenarios.json").write_text(json.dumps([s.model_dump(by_alias=True) for s in scenarios]), encoding="utf-8")
    (work / "seed.json").write_text(json.dumps(manifest.seed or {}), encoding="utf-8")
    (work / "run_scenarios.py").write_text(SCENARIO_RUNNER_DRIVER, encoding="utf-8")
    (work / "_secai_http_client.py").write_text(HTTP_CLIENT_MODULE.read_text(encoding="utf-8"), encoding="utf-8")
    (work / "_secai_scenario_runner.py").write_text(SCENARIO_RUNNER_MODULE.read_text(encoding="utf-8"), encoding="utf-8")
    (work / "requests.log").unlink(missing_ok=True)
    (work / "scenario_results.json").unlink(missing_ok=True)       # a crashed runner must not leave an older run's results to be read as new

    if sandbox == "docker":
        _ensure_image()
        with running_target(target, manifest, run_id) as (net, port):
            create_cmd = ["docker", "create", "--network", net, "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges", "--memory", "512m", "--cpus", "1",
                         "--pids-limit", "256", "--user", "65534:65534", "-e", f"SECAI_BASE_URL=http://target:{port}",
                         "-e", f"SECAI_MAX_REQUESTS={max_requests}", "-e", "PYTHONDONTWRITEBYTECODE=1",
                         "-w", "/tests", RUNNER_IMAGE, "python", "/tests/run_scenarios.py"]
            _run_in_container(create_cmd, work, None, work / "_unused_junit.xml",
                             extra_copy_back=("scenario_results.json",))
    else:
        import os
        import subprocess
        import sys
        with running_target(target, manifest, run_id) as (_net, port):
            env = minimal_env() | {"SECAI_BASE_URL": f"http://127.0.0.1:{port}", "SECAI_MAX_REQUESTS": str(max_requests),
                                   "SECAI_TESTS_DIR": str(work), "SECAI_OUT_DIR": str(work)}
            subprocess.run([sys.executable, "run_scenarios.py"], cwd=work, env=env, timeout=RUN_TIMEOUT)

    results_path = work / "scenario_results.json"
    return json.loads(results_path.read_text()) if results_path.exists() else []


def _evidence_texts(runs: list[ProbeRun], scenario_runs: list[dict]) -> dict[str, str]:
    """What the target really returned for each citable id: body and headers of a probe, the whole recorded step of a scenario."""
    texts = {r.probe.id: r.body_snippet + "\n" + json.dumps(r.headers) for r in runs if r.status is not None and not r.error}
    for sr in scenario_runs:
        for s in sr["steps"]:
            if s["op"] == "send" and not s.get("error"):
                texts[f"{sr['scenario']['id']}.{s['step_id']}"] = json.dumps(s)
    return texts


def _squash(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def reset_tool_fields(report: ScanReport) -> None:
    """Clear every field the schema marks "Set by the tool" before the tool sets them. The model can fill them in its
    own output, and a check that does not apply to a finding (replay skips oracle findings, the baseline has no replay
    at all) used to leave the model's value standing - e.g. a hypothesis printed as "(reproduced)" (found 2026-12-07)."""
    for f in report.findings:
        f.oracle, f.reproduced, f.quote_specific, f.poe_note = "", None, None, ""
        f.fixed_status, f.fixed_note = None, ""
    report.replay, report.specificity, report.graph, report.retest = {}, {}, {}, {}
    report.todolist, report.capabilities, report.planner_pushbacks = [], [], []


def keep_traceable(report: ScanReport, runs: list[ProbeRun], scenario_runs: list[dict]) -> None:
    """Drop what the model cites that never happened: an id it invented, or a probe or step that got no response (status None or an
    error) is no evidence, and a finding left with no evidence is removed. A quote the model gives as evidence is marked verified only
    if it appears in what a cited probe or step really returned (idea from PentestGPT's exact-receipt rule and Strix's check that
    cited request ids exist); an unverified quote does not remove the finding but is shown as unverified."""
    texts = _evidence_texts(runs, scenario_runs)
    reset_tool_fields(report)
    keep_cited(report, texts)
    keep_coverage_cited(report, texts)
    # The agent path has run this since 2026-11-24; the baseline did not, so a baseline finding quoting boilerplate
    # (`<!DOCTYPE html>`) found in every response still came out `exploited` (found 2026-12-07).
    report.specificity = specificity_check(report, texts)
    keep_discovery_coverage_honest(report)
    keep_coverage_consistent(report)
    keep_secure_entry_points_consistent(report)
    keep_poe_honest(report)


def keep_cited(report: ScanReport, texts: dict[str, str]) -> None:
    """`keep_traceable` for any source of evidence: `texts` maps each citable id to what the target really returned for it
    (the agent path records this per request). Invented ids are dropped, and a quote is verified against the cited texts."""
    for f in report.findings:
        f.evidence_probe_ids = [i for i in f.evidence_probe_ids if i in texts]
        f.chained_from = [i for i in f.chained_from if i in texts]       # same discipline: an invented chain link is no link at all
        quote = _squash(f.evidence_quote)
        f.quote_verified = (any(quote in _squash(texts[i]) for i in f.evidence_probe_ids) if quote else None)
        # XBOW ("can't be proven, doesn't ship") and Shannon ("No exploit, no report") keep a claim apart from a proof; here the proof is
        # mechanical: the finding quoted a passage and that passage is in a response the target really gave. The model cannot set it.
        f.status = "exploited" if f.quote_verified else "hypothesis"
    report.findings = [f for f in report.findings if f.evidence_probe_ids]


def keep_coverage_cited(report: ScanReport, texts: dict[str, str]) -> None:
    """The same discipline `keep_cited` applies to findings, for Coverage: `no_issue_found`/`ruled_out` claim a real probe ran and
    came back clean, so an invented id or no id at all is no more acceptable here than for a finding. Demotes such an entry to
    `needs_follow_up`, in both `outcome` and `evidence`, instead of dropping it - the entry_point still needs to be on record
    (enforce_entry_point_coverage depends on that), just honestly labelled as not actually checked. `not_applicable` and
    `needs_follow_up` need no probe behind them and are left alone."""
    for c in report.coverage:
        if c.outcome in ("no_issue_found", "ruled_out"):
            c.evidence_probe_ids = [i for i in c.evidence_probe_ids if i in texts]
            if not c.evidence_probe_ids:
                reason = f"demoted from {c.outcome}: no real probe id backs this claim"
                c.evidence = f"{reason} (was: {c.evidence})" if c.evidence else reason
                c.outcome = "needs_follow_up"


MIN_DISCOVERY_WORDLIST_ENTRIES = 50

# Ported from ARTEX's isRouteDiscoveryRiskArea (agent/discovery_gate.go) - a risk_area name about the
# route/endpoint SPACE itself, not one known route's own vulnerability risk.
_ROUTE_DISCOVERY_RISK_AREAS = frozenset({"route_discovery", "api_routes", "routes", "endpoints", "surface_discovery",
                                        "route_enumeration", "endpoint_enumeration"})
_ROUTE_DISCOVERY_SUBSTRINGS = ("route_discovery", "endpoint_discovery", "surface_discovery")


def is_route_discovery_risk_area(risk_area: str) -> bool:
    r = (risk_area or "").strip().lower()
    return r in _ROUTE_DISCOVERY_RISK_AREAS or any(s in r for s in _ROUTE_DISCOVERY_SUBSTRINGS)


def keep_discovery_coverage_honest(report: ScanReport) -> None:
    """A coverage row claiming the route/endpoint SPACE ITSELF is exhausted (`no_issue_found`/`ruled_out` for a
    risk_area about discovery, not about one known route's own vulnerability) needs a complete
    `discovery_artifact` behind it - real evidence the whole space was explored, not a few guessed paths that
    all 404'd. Demotes to `needs_follow_up`, same style as `keep_coverage_cited`, naming exactly which of the 5
    checks is missing. Most relevant in agent self-discovery mode (no `--review` map given: the agent is asked
    to find the attack surface itself, and nothing else holds it accountable for "I looked everywhere" the way
    `enforce_entry_point_coverage` holds it accountable for a route a GIVEN map already named). Idea: ARTEX's
    discovery_gate.go (AGPL-3.0) - its cross-host claim matching is not ported, since one scan has one target."""
    for c in report.coverage:
        if c.outcome not in ("no_issue_found", "ruled_out") or not is_route_discovery_risk_area(c.risk_area):
            continue
        missing = (c.discovery_artifact.missing_checks(MIN_DISCOVERY_WORDLIST_ENTRIES) if c.discovery_artifact
                  else ["a discovery_artifact at all"])
        if missing:
            reason = (f"demoted from {c.outcome}: the route/endpoint space cannot be declared exhausted without a "
                      f"complete discovery_artifact - missing: {'; '.join(missing)}")
            c.evidence = f"{reason} (was: {c.evidence})" if c.evidence else reason
            c.outcome = "needs_follow_up"


def keep_coverage_consistent(report: ScanReport) -> None:
    """`keep_coverage_cited` only checks that a `no_issue_found`/`ruled_out` row's probe ids are real - it does not check that the
    *outcome* agrees with what those ids actually show. A row can legitimately cite real, already-confirmed evidence while still
    claiming `no_issue_found`/`ruled_out`, if that same entry point has an `exploited` finding resting on (some of) the very same
    probe ids: the row and the finding cannot both be right about the same requests. Demotes such a row to `needs_follow_up`, same
    style as `keep_coverage_cited`'s demotion, instead of trusting the model's own label over a finding the tool already confirmed.
    Call after findings have their final `status` (after oracle confirmation and replay, in agent mode)."""
    for c in report.coverage:
        if c.outcome not in ("no_issue_found", "ruled_out") or not c.evidence_probe_ids:
            continue
        clash = next((f for f in report.findings if f.status == "exploited" and f.entry_point == c.entry_point
                      and set(f.evidence_probe_ids) & set(c.evidence_probe_ids)), None)
        if clash is not None:
            reason = f"demoted from {c.outcome}: contradicts confirmed finding {clash.id}, which cites the same evidence"
            c.evidence = f"{reason} (was: {c.evidence})" if c.evidence else reason
            c.outcome = "needs_follow_up"


def keep_secure_entry_points_consistent(report: ScanReport) -> None:
    """`secure_entry_points` is the same kind of claim as a coverage row's `no_issue_found`/`ruled_out` - "this entry
    point was looked at and is clean" - but it is a bare route string with no evidence_probe_ids of its own, so
    `keep_coverage_consistent` cannot see it. The same contradiction is possible here: a route can sit in
    `secure_entry_points` while an `exploited` finding exists at that exact route. Drops the route from
    `secure_entry_points` (nothing to demote it to - there is no evidence field on a bare string) and adds a coverage
    row recording why, so the gap stays visible instead of a route being silently called both clean and exploited.
    Call wherever `keep_coverage_consistent` is called, right after it."""
    exploited = {f.entry_point for f in report.findings if f.status == "exploited"}
    clashing = [ep for ep in report.secure_entry_points if ep in exploited]
    if not clashing:
        return
    report.secure_entry_points = [ep for ep in report.secure_entry_points if ep not in exploited]
    for ep in clashing:
        report.coverage.append(CoverageEntry(
            entry_point=ep, risk_area="overall", outcome="needs_follow_up",
            evidence=f"demoted from secure_entry_points: a confirmed, exploited finding exists at this entry point"))


_POE_CAP_WITHOUT_CONFIRMATION = 2   # "structural manipulation shown" - the ceiling for a claim with no independent proof behind it


def keep_poe_honest(report: ScanReport) -> None:
    """A model can declare any `poe_level` (0-4) with no more backing than its own `poe_rationale` text - the
    same self-attestation risk `oracle` had before `f.oracle = kinds[0] if kinds else ""` started overwriting
    it from real confirmation (agents.py). `status` already carries the one fact this project independently
    verifies either way a finding was produced (oracle confirmation in agent mode, `quote_verified` in the
    deterministic probe path - dynamic_scan.py's own `status = "exploited" if f.quote_verified else "hypothesis"`):
    a finding not independently `exploited` cannot claim to have reached level 3 ("actual sensitive data
    extracted") or 4 ("critical impact") on the model's say-so alone, so this caps it at 2 and records why in
    `poe_note`. Idea: ARTEX's PoE scale (`agent/finding_workflow.go`'s findingVerificationGuidance, AGPL-3.0) -
    adapted to secai's own already-existing proof signal (`status`) rather than porting a separate server-side
    verification workflow this project has no equivalent of. Call wherever `keep_coverage_consistent` is
    called - after a finding's final `status` is known, in every scan mode."""
    for f in report.findings:
        f.poe_level = max(0, min(4, f.poe_level))   # a model can send anything; never trust an out-of-range value either
        if f.status != "exploited" and f.poe_level > _POE_CAP_WITHOUT_CONFIRMATION:
            f.poe_note = (f"capped from {f.poe_level}: status is {f.status!r}, not independently confirmed "
                          "exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account")
            f.poe_level = _POE_CAP_WITHOUT_CONFIRMATION


def _mentioned(route: str, text: str) -> bool:
    """True if `route` occurs in `text` as a path component, not merely as a prefix of a longer, unrelated route
    ("/user" must not count as mentioned by "/users: skipped, out of budget" just because it is a substring of it)."""
    start = text.find(route)
    while start != -1:
        end = start + len(route)
        if end >= len(text) or not (text[end].isalnum() or text[end] == "_"):
            return True
        start = text.find(route, start + 1)
    return False


def enforce_entry_point_coverage(report: ScanReport, entry_points: list[dict]) -> ScanReport:
    """A route from the attack-surface map that appears NOWHERE in the report - not a finding, not a lead, not in
    secure_entry_points/not_probed, not even a coverage row naming it - was silently dropped rather than admitted
    as untested. That is worse than mislabelling a risk area `no_issue_found`/`ruled_out` with no real probe behind
    it (the mistake `needs_follow_up` in JUDGE_SYSTEM already guards against): here nothing downstream can even
    tell "cleared" apart from "never looked at", because the route is not mentioned at all. Every such route gets
    a `needs_follow_up` coverage row added for it, in exactly those words, so the gap is visible in the report
    instead of invisible. A route that appears only as part of a scenario chain (e.g. "/orders/<id> -> /admin/
    users/<id>/delete") still counts as mentioned - this is a safety net for total omission, not a stricter
    grading of what the model already wrote down. Runs after the report is otherwise final, in both the
    single-shot and --agent paths, so a model that forgets a route cannot make it disappear."""
    mentions = [f.entry_point for f in report.findings] + report.secure_entry_points + report.not_probed + [c.entry_point for c in report.coverage]
    for ep in entry_points:
        route = str(ep.get("route") or "").strip()
        if route and not any(_mentioned(route, m) for m in mentions):
            risk = ", ".join(ep.get("sinks") or []) or "overall"
            report.coverage.append(CoverageEntry(
                entry_point=route, risk_area=risk, outcome="needs_follow_up",
                evidence="this entry point is in the attack-surface map but appears nowhere else in the report: "
                         "no finding, lead, clean probe, or coverage row ever named it"))
    return report


REPLAYS = 2


SPECIFICITY_MIN_OTHERS = 2       # fewer uncited responses than this carrying the quote: too little to say it is boilerplate
SPECIFICITY_MAX_SHARE = 0.5      # a quote in at least this share of the uncited responses does not tell the cited ones apart


def _path_only(entry_point: str) -> str:
    """The path of an entry_point, query string and fragment dropped, for comparing 'same endpoint'."""
    return (entry_point or "").split("#", 1)[0].split("?", 1)[0].rstrip("/") or "/"


def rescue_unreported_oracle_confirmations(report: ScanReport, http) -> int:
    """A weakness an oracle CONFIRMED but that the model never turned into a finding - it ran out of steps, or
    simply did not call submit_result for it - is real proof thrown away: the milestone ladder's
    'confirmed-but-not-reported' gap (`XXX.`), seen on V07/V15 with a capable model on 2026-12-14. For each
    confirmed OracleResult whose request ids NO existing exploited finding cites, and whose (entry_point, cwe) no
    existing finding already covers, synthesize an `exploited` finding anchored on the oracle itself - the
    trustworthy proof, more so than a model's quote, which is why secai already upgrades quote findings to
    'exploited' when an oracle backs them. The synthesized finding carries `oracle=<kind>`, so replay_check and
    specificity_check (which skip oracle-backed findings - the oracle ran its own control) leave it untouched.
    Call AFTER keep_cited and the oracle-upgrade loop, BEFORE the coverage/secure-entry-point consistency passes
    so they fold it in. Returns the number added."""
    from .oracles import KIND_CWE
    confirmed = [r for r in getattr(http, "oracle_results", []) if r.verdict == "confirmed" and r.requests]
    if not confirmed:
        return 0
    cited = {rid for f in report.findings for rid in (f.evidence_probe_ids or [])}
    covered = {(_path_only(f.entry_point), f.cwe) for f in report.findings if f.status == "exploited" and f.cwe}
    existing_ids = {f.id for f in report.findings}
    added = 0
    for r in confirmed:
        cwe = KIND_CWE.get(r.kind, "")
        if not cwe or any(rid in cited for rid in r.requests):
            continue
        path = next((http.specs[rid]["path"] for rid in r.requests
                     if rid in getattr(http, "specs", {}) and http.specs[rid].get("path")), "")
        ep = _path_only(path)
        if (ep, cwe) in covered:
            continue
        n = added + 1
        fid = f"O{n:02d}"
        while fid in existing_ids:
            n += 1
            fid = f"O{n:02d}"
        existing_ids.add(fid)
        report.findings.append(ScanFinding(
            id=fid, title=f"{r.kind.replace('_', ' ')} confirmed by oracle at {ep}",
            cwe=cwe, severity="high", entry_point=ep, evidence_probe_ids=list(r.requests), evidence_quote="",
            reproduction=(r.detail or f"The {r.kind} oracle confirmed this from requests {', '.join(r.requests)}.")[:500],
            remediation="", confidence=1.0, status="exploited", oracle=r.kind))
        covered.add((ep, cwe))
        added += 1
    return added


def _route_template(entry_point: str) -> str:
    """A path with each all-digit segment collapsed to <id>, so /get/1 .. /get/5 are one route, not five."""
    return "/".join("<id>" if seg.isdigit() else seg for seg in _path_only(entry_point).split("/")) or "/"


def scan_responses_for_exposed_secrets(report: ScanReport, http) -> int:
    """Deterministic data-exposure pass. Scans the response bodies the scan ALREADY received (http.texts, keyed by
    request id) for a full, unmasked, Luhn-valid payment-card number, with the SAME detector the
    sensitive_data_exposure oracle uses. A PAN handed back in a real response is CWE-200/312 whether or not the
    model thought to run that oracle - this closes the common gap where a capable model folds the leak into another
    finding ("UNION extraction of credit-card numbers") or never checks, so the exposure is never scored on its own.
    No new requests: it only re-reads bodies already collected (the IDOR/sequential_idor checks alone pull the
    card-bearing /get/<id> bodies). One finding per route template (/get/1..5 collapse to /get/<id>), skipping a
    route an exploited CWE-200/312 finding already covers; the PAN is masked (first6...last4) in our own output.
    Synthesized findings carry oracle='sensitive_data_exposure' so replay/specificity passes leave them untouched.
    Returns the number added. Call AFTER rescue_unreported_oracle_confirmations, BEFORE the consistency passes."""
    from .oracles import _find_card
    texts = getattr(http, "texts", {}) or {}
    specs = getattr(http, "specs", {})
    covered = {_route_template(f.entry_point) for f in report.findings
               if f.status == "exploited" and f.cwe in ("CWE-200", "CWE-312")}
    existing_ids = {f.id for f in report.findings}
    added = 0
    for rid, text in texts.items():
        body = text.split("\n", 1)[1] if "\n" in text else text    # texts = headers-json + "\n" + body: scan the body only
        pan = _find_card(body)
        if not pan:
            continue
        template = _route_template((specs.get(rid) or {}).get("path", ""))
        if template in covered:
            continue
        masked = pan[:6] + "…" + pan[-4:]
        n = added + 1
        fid = f"D{n:02d}"
        while fid in existing_ids:
            n += 1
            fid = f"D{n:02d}"
        existing_ids.add(fid)
        report.findings.append(ScanFinding(
            id=fid, title=f"Unmasked payment-card number returned in the response at {template}",
            cwe="CWE-200", severity="high", entry_point=template, evidence_probe_ids=[rid], evidence_quote="",
            reproduction=f"The response to request {rid} returns a full, Luhn-valid payment-card number in clear "
                         f"({masked}): sensitive data exposed.",
            remediation="", confidence=1.0, status="exploited", oracle="sensitive_data_exposure"))
        covered.add(template)
        added += 1
    return added


def append_static_layer(report: ScanReport, source_root: Path | str) -> int:
    """Run the deterministic static layer (secai/static_smells.py) over the target's own source - which ships
    beside its HTTP manifest (samples/vuln_shop has both app.py and secai_target.yaml) - and record its findings
    in `report.static_findings`, SEPARATE from the dynamically exploited `findings`. The black-box agent never
    gets this source; this layer only covers the four config/crypto/auth-policy classes no HTTP oracle can
    confirm from a response (a hard-coded secret, a weak password hash, debug mode, a login route with no
    throttle). Each entry is given a stable id S01, S02, ... in file/line order. Deterministic: a repeated run
    gives the same list. Returns the number added; leaves `static_findings` empty on a missing/empty source."""
    from .static_smells import scan_tree
    try:
        smells = scan_tree(Path(source_root))
    except (OSError, ValueError):
        return 0
    out = []
    for i, s in enumerate(smells, 1):
        d = s.as_dict()
        d = {"id": f"S{i:02d}", **d}
        out.append(d)
    report.static_findings = out
    return len(out)


def specificity_check(report: ScanReport, texts: dict[str, str]) -> dict[str, int]:
    """A quote only proves something if it separates the cited response from the rest of what the target said. `keep_cited` only asks
    that the quote is IN a cited response, so `<!DOCTYPE html>` or a `Content-Type` header 'verifies' nearly any finding (seen live on
    XBEN-005-24, 2026-11-14: an 'exploited' finding resting on exactly that). The independent check, no LLM: look the quote up in the
    responses to every request the finding does NOT cite (the scan's own controls, 404s, logins, other pages). If it is in at least half
    of them (and in at least two), it is non-discriminating: `quote_specific=False`, status back to `hypothesis`. Deliberately not a
    length/genericity filter: a short quote (a flag, an error code) that appears only in the exploit response passes. Findings an oracle
    confirmed are skipped (the oracle ran its own control); with too few other responses to compare, nothing is claimed (stays null)."""
    counts = {"specific": 0, "non_discriminating": 0, "not_checked": 0}
    for f in report.findings:
        quote = _squash(f.evidence_quote)
        if f.status != "exploited" or not quote or f.oracle:
            continue
        others = [_squash(t) for i, t in texts.items() if i not in f.evidence_probe_ids]
        if len(others) < SPECIFICITY_MIN_OTHERS:
            counts["not_checked"] += 1
            continue
        hits = sum(quote in t for t in others)
        f.quote_specific = not (hits >= SPECIFICITY_MIN_OTHERS and hits / len(others) >= SPECIFICITY_MAX_SHARE)
        if f.quote_specific:
            counts["specific"] += 1
        else:
            f.status = "hypothesis"
            counts["non_discriminating"] += 1
    return counts


def replay_check(report: ScanReport, replay: Callable[[str], str | None], times: int = REPLAYS) -> dict[str, int]:
    """Re-send what an `exploited` finding rests on, and look for its quote again. The idea is pentest-ai's N/N replay oracle (MIT, 0xSteph/pentest-ai,
    `engine/oracles.py` IdempotentReplayOracle: an attempt passes only if every repeat does) and NeuroSploit's wire replay (MIT, `wire.rs`: the harness
    re-sends the claimed request itself and what it observes replaces the agent's account); written here from scratch.

    For every cited request that `replay` can send again (it returns None for one that must not be sent twice), the quote has to be in the response
    each time. All present: `reproduced` is true. One missing: false, and the finding drops to `hypothesis` (what appeared once and does not appear
    again is not a proof). Nothing re-sendable: null, the status stays as it was. A miss is 'not reproduced', not 'refuted': state can change."""
    counts = {"reproduced": 0, "not_reproduced": 0, "not_replayable": 0}
    for f in report.findings:
        quote = _squash(f.evidence_quote)
        if f.status != "exploited" or not quote or f.oracle:      # an oracle already repeated its own requests
            continue
        seen = []
        for rid in f.evidence_probe_ids:
            first = replay(rid)
            if first is None:
                continue
            seen.append(quote in _squash(first) and all(quote in _squash(replay(rid) or "") for _ in range(times - 1)))
        if not seen:
            counts["not_replayable"] += 1
            continue
        f.reproduced = any(seen)
        if f.reproduced:
            counts["reproduced"] += 1
        else:
            f.status = "hypothesis"
            counts["not_reproduced"] += 1
    return counts


def interpret(probes: list[Probe], runs: list[ProbeRun], llm: StructuredLLM,
             scenario_runs: list[dict] | None = None, judge_categories: tuple[str, ...] = ()) -> ScanReport:
    if not runs and not scenario_runs:
        return ScanReport(findings=[], secure_entry_points=[], not_probed=["no probes were planned or run"])
    evidence = [{"probe_id": r.probe.id, "entry_point": r.probe.entry_point, "method": r.probe.method,
                "path": r.probe.path, "identity": r.probe.identity, "rationale": r.probe.rationale,
                "expected_if_secure": r.probe.expected_if_secure, "actual_status": r.status,
                "actual_body_snippet": r.body_snippet[:500], "error": r.error} for r in runs]
    scenario_evidence = [{"scenario_id": sr["scenario"]["id"], "entry_point": sr["scenario"]["entry_point"],
                         "rationale": sr["scenario"]["rationale"],
                         "expected_if_secure": sr["scenario"]["expected_if_secure"],
                         "aborted_reason": sr.get("aborted_reason", ""),
                         "steps": sr["steps"]} for sr in (scenario_runs or [])]
    user = f"# Probe results ({len(evidence)})\n" + wrap_artifact("probe results (data returned by the target)", json.dumps(evidence, indent=2))
    if scenario_evidence:
        user += (f"\n\n# Multi-step scenario results ({len(scenario_evidence)}) - each 'steps' entry is what "
                f"REALLY happened (send/extract/assert); evidence_probe_ids for a scenario finding should be "
                f"'<scenario_id>.<step_id>' for the send steps that demonstrate it\n"
                + wrap_artifact("scenario results (data returned by the target)", json.dumps(scenario_evidence, indent=2)))
    try:
        system = JUDGE_SYSTEM
        if judge_categories and (notes := skill_lib.judging_notes(judge_categories)):
            system += f"\n\n# What counts as proof, and what to rule out, for the weakness classes under test\n{notes}"
        return llm.structured(system, user, ScanReport)
    except LLMRefusal as e:
        return ScanReport(findings=[], secure_entry_points=[],
                          not_probed=[f"the model declined to interpret the results: {e}"])


def dynamic_scan(target: Path, llm: StructuredLLM, entry_points: list[dict], work_dir: Path,
                 sandbox: str = "docker", max_requests: int = DEFAULT_MAX_REQUESTS,
                 max_probes: int = DEFAULT_MAX_TOTAL_PROBES, max_per_entry: int = DEFAULT_MAX_PROBES_PER_ENTRY,
                 run_id: str | None = None, rounds: int = 2, use_scenarios: bool = True,
                 max_scenarios: int = DEFAULT_MAX_SCENARIOS,
                 specialize_by_category: bool = False, skills: bool = False) -> tuple[ScanReport, list[ProbeRun]]:
    """`rounds=2` (default): each round beyond the first is a bounded follow-up that re-examines only entry
    points EARLIER rounds found suspicious or inconclusive - never a new entry point, never a cleared one,
    within whatever request/probe budget is left. The loop also stops itself early, before `rounds` is
    reached, the moment a round proposes nothing further to try (everything interesting is either confirmed
    or cleared) or the budget runs out - so `rounds` is a ceiling on how deep it may go, not a quota it must
    spend. `rounds=1` disables follow-up rounds entirely.

    `use_scenarios=True` (default): also plans and runs a SMALL number of multi-step Scenarios (extract/
    assert/repeat - see plan_scenarios), for weaknesses a single-request Probe cannot show (a response
    value needed in a later request, or a bounded repeat series). Still data-only, still fully grounded:
    a finding citing a step that didn't really happen is dropped exactly like an invented probe id.

    `specialize_by_category=False` (default): when True, round 1 planning runs as several focused passes
    (see plan_probes_multi/CATEGORY_HINTS) instead of one generalist call - more LLM calls, same caps,
    same data-only Probe output.

    `skills=False` (default): when True, add Strix's per-weakness playbooks (secai/skill_lib.py): the testing
    method to the planner's focus note, and the validation / false-positive rules to the judge. Without
    `specialize_by_category` there is one generalist plan, so the judge gets the three classes that plan covers."""
    run_id = run_id or new_run_id("dynamic")
    manifest = load_manifest(target)
    judged = (tuple(CATEGORY_HINTS) if specialize_by_category else ("access_control", "injection", "auth_session")) \
        if skills else ()
    plan = (plan_probes_multi(entry_points, manifest, llm, max_per_entry, max_probes, skills=skills)
            if specialize_by_category
           else plan_probes(entry_points, manifest, llm, max_per_entry, max_probes))
    runs = run_probes(plan.probes, target, manifest, manifest.seed, work_dir, sandbox, max_requests, run_id)

    round_num = 2
    while rounds >= round_num and plan.probes:
        interim = interpret(plan.probes, runs, llm, judge_categories=judged)
        used = len(_read_request_log(Path(work_dir) / "requests.log"))
        remaining_requests, remaining_probes = max_requests - used, max_probes - len(plan.probes)
        if remaining_requests <= 0 or remaining_probes <= 0:
            break
        followup = plan_followup(entry_points, manifest, runs, interim, llm, max_per_entry,
                                 min(remaining_probes, max_probes), round_num)
        if not followup.probes:
            break  # nothing further to try - stop deepening even if `rounds` allows more
        round_dir = Path(work_dir).parent / f"{Path(work_dir).name}_round{round_num}"
        round_runs = run_probes(followup.probes, target, manifest, manifest.seed, round_dir,
                                sandbox, remaining_requests, f"{run_id}-r{round_num}")
        _merge_round_log(work_dir, round_dir)
        plan, runs = ProbePlan(probes=plan.probes + followup.probes), runs + round_runs
        round_num += 1

    scenario_runs: list[dict] = []
    if use_scenarios:
        used = len(_read_request_log(Path(work_dir) / "requests.log"))
        remaining_requests = max_requests - used
        if remaining_requests > 0:
            scenario_plan, _skipped = plan_scenarios(entry_points, manifest, llm, max_scenarios)
            if scenario_plan.scenarios:
                scenario_dir = Path(work_dir).parent / f"{Path(work_dir).name}_scenarios"
                scenario_runs = run_scenarios(scenario_plan.scenarios, target, manifest, scenario_dir,
                                             sandbox, remaining_requests, f"{run_id}-sc")
                _merge_round_log(work_dir, scenario_dir)

    report = interpret(plan.probes, runs, llm, scenario_runs, judge_categories=judged)
    keep_traceable(report, runs, scenario_runs)
    enforce_entry_point_coverage(report, entry_points)
    return report, runs
