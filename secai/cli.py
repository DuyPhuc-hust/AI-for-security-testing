"""Command line entry point - five modules that can run alone or chained:

    secai requirements [--draft standard.md]     1. security requirements (policy)
    secai design  design.md                      2. design review against the requirements
    secai threats design.md                      3. STRIDE threat model
    secai review  src/ [--no-llm]                4a. code review of a code base
    secai pr      repo --base main --head fix    4b. code review of a pull request
    secai test    src/ [--fixed fixed_src/]      5a. security tests: reproduce and confirm known findings
    secai scan    src/ --review code_review.json 5b. dynamic scan: probe the attack surface, report findings
    secai all     src/ --design design.md
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from . import agents, pr_state, report
from .agent import DEFAULT_MAX_STEPS, DEFAULT_MAX_TOKENS, DEFAULT_TIMEOUT, AgentRun, trace_data, trace_markdown

# `scan --agent --planner` shares ONE step/time budget across the planner's own calls AND every worker's own
# calls (secai/agents.py's agent_scan_planned, Budget) - a single continuous agent loop only ever has the
# latter, so DEFAULT_MAX_STEPS/DEFAULT_TIMEOUT (sized for that one-loop case) leave little room for more than a
# couple of workers to use their own --worker-max-steps allotment before the shared pool runs out, well short
# of what --planner-rounds/--intents-per-round could otherwise explore. Used only when the user does not pass
# --max-steps/--agent-timeout explicitly (see main()'s resolution right after parsing) - an explicit value,
# including one that happens to equal DEFAULT_MAX_STEPS, is never overridden.
PLANNER_DEFAULT_MAX_STEPS = 200
PLANNER_DEFAULT_TIMEOUT = 3600
from .code_scan import scan_code
from .design_review import review_design, threat_model
from .dynamic_scan import dynamic_scan
from .llm import DEFAULT_EFFORT, LLMError, LLMRefusal
from .library import CATALOG, select_by_preset
from .models import Finding, ScanReport, ThreatModel
from .policy import check_policies, load_policies
from .pr_review import review_pr, review_pr_voted
from .requirements import draft_requirements, save, validate
from .security_test import finding_outcomes, security_test
from .threat_dragon import to_threat_dragon
from .threatlib import library_gaps
from .settings import PROVIDERS, Settings, SettingsError

DEFAULT_REQUIREMENTS = CATALOG


def _policies(args) -> list:
    """Requirements for this run: the --preset subset of the file. Default for the catalog: `design-review` (every policy
    that applies to a design, with criteria) for `design`, `baseline` for everything else."""
    policies = load_policies(args.requirements)
    default = "design-review" if getattr(args, "cmd", None) == "design" else "baseline"
    preset = args.preset or (default if args.requirements == CATALOG else None)
    return select_by_preset(preset, policies) if preset else policies


def _prior_ledger(args) -> list[dict] | None:
    """`--prior-ledger code_review.json`: the coverage ledger of the previous review, for incremental re-runs."""
    path = getattr(args, "prior_ledger", None)
    if path is None:
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if "ledger" not in data:
        raise ValueError(f"{path} has no coverage ledger (it predates `ledger`); run a full review first")
    return data["ledger"]


def _hunt(args) -> list[str] | None:
    from .hunters import parse_classes
    spec = getattr(args, "hunt", None)
    return parse_classes(spec) if spec is not None else None


def _limits(args) -> dict:
    out = {"max_steps": args.max_steps, "max_tokens": args.max_agent_tokens, "timeout": args.agent_timeout}
    if getattr(args, "budget", None) is not None:      # `all --agent`: every module draws from one pool
        out["budget"] = args.budget
    return out


def _save_trace(args, name: str, *runs: AgentRun) -> None:
    """Agent mode: write what the agent did, step by step, next to the report."""
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / f"{name}_agent_trace.md").write_text("\n".join(trace_markdown(r) for r in runs), encoding="utf-8")
    (args.out / f"{name}_agent_trace.json").write_text(json.dumps([trace_data(r) for r in runs], indent=2,
                                                                  ensure_ascii=False, default=str), encoding="utf-8")


def _requirements(args, llm):
    if args.draft:
        existing = load_policies(args.requirements) if args.requirements.exists() else []
        drafted = draft_requirements(args.draft, llm, start=len(existing) + 1, existing=existing)
        target = args.out / "drafted_requirements.yaml"
        args.out.mkdir(parents=True, exist_ok=True)
        save(drafted, target)
        print(f"[requirements] drafted {len(drafted)} requirements -> {target} (review, then merge into your policy file)")
        for problem in validate([*existing, *drafted]):          # said here: a draft with problems is not ready to merge
            print(f"[requirements] problem: {problem}", file=sys.stderr)
        return
    if args.flaw_coverage:
        from .design_flaws import coverage, coverage_markdown
        cov = coverage(_policies(args))
        paths = report.write(args.out, "design_flaw_coverage", coverage_markdown(cov, args.preset or ""), cov)
        print(f"[requirements] {cov['checked']}/{cov['total']} design flaws checked, {cov['touched']} touched, "
              f"{cov['gaps']} gaps -> {paths[0]}")
    if args.oscal:
        import json as _json
        from .design_flaws import oscal_catalog, oscal_profile
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "catalog.oscal.json").write_text(_json.dumps(oscal_catalog(load_policies(args.requirements)), indent=2), encoding="utf-8")
        written = ["catalog.oscal.json"]
        if args.preset:
            (args.out / f"profile_{args.preset}.oscal.json").write_text(
                _json.dumps(oscal_profile(args.preset, _policies(args)), indent=2), encoding="utf-8")
            written.append(f"profile_{args.preset}.oscal.json")
        print(f"[requirements] OSCAL -> {', '.join(str(args.out / w) for w in written)}")
    if args.overlap:
        from .policy_overlap import overlap, overlap_markdown
        files = args.overlap if args.overlap != ["all"] else sorted(Path("policies").glob("*.yaml"))
        pols = [p for f in files if Path(f).name not in ("presets.yaml", "scan_categories.yaml", "cwe_hints.yaml", "design_flaws.yaml") for p in load_policies(Path(f))]
        result = overlap(pols)
        paths = report.write(args.out, "policy_overlap", overlap_markdown(result, f"{len(files)} file(s)"), {k: v for k, v in result.items()})
        print(f"[requirements] {result['total']} requirements, {result['linked']} linked across catalogues in {len(result['clusters'])} clusters, "
              f"at most {result['unique_controls']} distinct controls -> {paths[0]}")
    if args.flaw_coverage or args.oscal or args.overlap:
        return
    if args.audit:
        from .policy_audit import audit, audit_markdown
        everything = load_policies(args.requirements)
        standard = load_policies(args.standard) if args.standard and args.standard.exists() else None
        if standard and args.requirements.resolve() == args.standard.resolve():
            standard = None                      # auditing the standard itself: nothing to trace it to
        result = audit(everything, standard, level=args.level)
        paths = report.write(args.out, "policy_audit", audit_markdown(result, str(args.requirements)), result)
        worst = sorted(result["checks"].items(), key=lambda kv: kv[1]["pass_rate"] if kv[1]["pass_rate"] is not None else 1)[:3]
        tr = result.get("traceability")
        print(f"[requirements] audit of {result['policies']} policies: weakest checks "
              + ", ".join(f"{k} {v['pass_rate']:.0%}" for k, v in worst)
              + (f"; {tr['total']['covered']}/{tr['total']['items']} L{tr['level']} items of the standard covered" if tr else "")
              + f" -> {paths[0]}")
        return
    policies = _policies(args)
    problems = validate(policies)
    paths = report.write(args.out, "requirements", report.requirements_markdown(policies, problems),
                         [p.model_dump() for p in policies])
    print(f"[requirements] {len(policies)} requirements, {len(problems)} problems -> {paths[0]}")
    if problems:
        raise SystemExit("\n".join(problems))


def _design(args, llm):
    policies = _policies(args)
    if args.agent:
        dr, run = agents.agent_design(args.design, llm, policies, **_limits(args))
        _save_trace(args, "design_review", run)
    else:
        dr = review_design(args.design, llm, policies, guides=getattr(args, "guides", False), knowledge=getattr(args, "knowledge", False))
    paths = report.write(args.out, "design_review", report.design_markdown(dr, args.design.name, policies),
                         dr.model_dump())
    fails = sum(1 for r in dr.checklist if r.status == "fail")
    print(f"[design] {len(dr.flaws)} flaws, {fails}/{len(dr.checklist)} requirements failed -> {paths[0]}")


def _threats(args, llm) -> ThreatModel:
    if args.agent:
        tm, run = agents.agent_threats(args.design, llm, catalog=getattr(args, "catalog", False), knowledge=not getattr(args, "no_knowledge", False), **_limits(args))
        _save_trace(args, "threat_model", run)
    else:
        tm = threat_model(args.design, llm, catalog=getattr(args, "catalog", False), complete=getattr(args, "complete", False),
                          knowledge=not getattr(args, "no_knowledge", False), runs=getattr(args, "runs", 1),
                          actors=getattr(args, "actors", False))
    gaps = library_gaps(tm)
    paths = report.write(args.out, "threat_model", report.threats_markdown(tm, args.design.name, gaps),
                         tm.model_dump() | {"library_gaps": gaps})
    td = args.out / "threat_model.tdmodel.json"
    td.write_text(json.dumps(to_threat_dragon(tm, f"{args.design.name} threat model"), indent=2, ensure_ascii=False),
                  encoding="utf-8")
    print(f"[threats] {len(tm.threats)} STRIDE threats -> {paths[0]} (Threat Dragon: {td.name})")
    return tm


def _variant_search(scan, llm) -> None:
    """`review --variants`: for every finding this scan confirmed (verdict true_positive), ask variant_search for a
    search pattern and grep the rest of the same code base for the same vulnerable pattern elsewhere. Candidates
    are triaged through the exact same per-file LLM triage pass as any other finding (code_scan.triage_added_findings
    reuses triage_checkpointed/_apply_verdicts), then merged in with code_scan's own dedup key/merge so a variant
    landing on a place already in the report - its own base finding, another finding, or another variant - is
    folded in rather than duplicated. Runs once, over the ORIGINAL confirmed findings only: variants of variants
    are never searched, to keep the extra cost bounded."""
    from . import variant_search
    from .code_scan import add_variant_findings, triage_added_findings
    root = Path(scan.target)
    confirmed = [f for f in scan.findings if f.verdict == "true_positive"]
    if not confirmed:
        return
    seen = {(f.file, f.line) for f in scan.findings}
    candidates: list[Finding] = []
    for f in confirmed:
        for v in variant_search.find_variants(root, f, llm):
            loc = (v.file, v.line)
            if loc in seen:
                continue  # exact-location duplicate of a finding already in the report: not worth triaging
            seen.add(loc)
            candidates.append(v)
    if not candidates:
        return
    problems = triage_added_findings(root, candidates, llm)
    scan.tool_errors += [f"variant search: {p}" for p in problems]
    scan.findings = add_variant_findings(scan.findings, candidates)


def _review(args, llm, threats: ThreatModel | None = None) -> list[Finding]:
    if args.agent and llm is not None:
        scan, run = agents.agent_review(args.target, llm, semgrep_config=args.semgrep_config,
                                        use_semgrep=not args.no_semgrep, use_bandit=not args.no_bandit,
                                        verify=args.verify, threats=threats, use_secrets=not args.no_secrets, exclusions=args.exclusions,
                                        skills=not args.no_skills, **_limits(args))
        _save_trace(args, "code_review", run)
    else:
        scan = scan_code(args.target, llm=llm, semgrep_config=args.semgrep_config,
                         use_semgrep=not args.no_semgrep, use_bandit=not args.no_bandit,
                         use_secrets=not args.no_secrets, second_pass=args.second_pass, verify=args.verify, threats=threats,
                         exclusions=args.exclusions, hunt=_hunt(args), prior_ledger=_prior_ledger(args),
                         candidate_rules={"on": True, "off": False}.get(args.candidate_rules), control_leads=args.control_leads == "on", agent_files=args.agent_files == "on", polyglot=args.polyglot == "on",
                         checkpoint=args.out / ".checkpoint" / "code_review" if args.resume else None)
    if llm is not None and getattr(args, "variants", False):
        _variant_search(scan, llm)
    policies = _policies(args)
    if llm is not None:
        try:
            scan.checklist, checklist_skipped = check_policies(policies, llm, code_root=args.target, findings=scan.findings)
            if checklist_skipped:
                scan.tool_errors.append(f"policy checklist: {len(checklist_skipped)} file(s) not included, "
                                        f"over budget or too large - {', '.join(checklist_skipped[:5])}"
                                        f"{' ...' if len(checklist_skipped) > 5 else ''}")
        except LLMRefusal as e:
            scan.tool_errors.append(f"policy checklist skipped: {e}")
    data = asdict(scan) | {"findings": [f.model_dump() for f in scan.findings],
                           "checklist": [r.model_dump() for r in scan.checklist],
                           "usage": llm.usage if llm is not None else None, "second_pass": args.second_pass}
    paths = report.write(args.out, "code_review", report.code_markdown(scan, policies), data, report.code_sarif(scan))
    active = sum(1 for f in scan.findings if f.reported)
    print(f"[review] {len(scan.entry_points)} entry points, {active} issues "
          f"({len(scan.findings)} total incl. filtered) -> {paths[0]}")
    for e in scan.tool_errors:
        print(f"[review] warning: {e}", file=sys.stderr)
    return scan.findings


def _pr(args, llm):
    known = []
    if args.known and args.known.exists():
        known = [Finding.model_validate(f) for f in json.loads(args.known.read_text())["findings"]]
    # --verify-rounds/--verify-quorum opt in to a second, independent ensemble shape (vote the REFUTATION step
    # instead of the detection passes --vote already votes): detection + exclusions run exactly as below, but the
    # single internal verify pass is suppressed (verify=False below) and replaced, after the fact, by
    # refine_review_voted() running `rounds` independent refutation passes per comment. Idea: arXiv:2604.19049
    # ("Refute-or-Promote"), reimplemented by shape only, not independently verified here.
    verify_rounds = getattr(args, "verify_rounds", None)
    voted_verify = bool(args.verify and verify_rounds)
    inner_verify = args.verify and not voted_verify
    if args.agent:
        pr, change, run = agents.agent_pr(args.repo, args.base, args.head, llm, _policies(args), known,
                                            verify=inner_verify, exclusions=args.exclusions, **_limits(args))
        _save_trace(args, "pr_review", run)
    elif args.vote:
        pr, change = review_pr_voted(args.repo, args.base, args.head, llm, _policies(args), known, args.vote,
                                      tiered=args.tiered, verify=inner_verify, exclusions=args.exclusions,
                                      near_miss_policy=args.vote_near_miss,
                                      raw_passes_dir=args.vote_raw_passes_dir)
    else:
        pr, change = review_pr(args.repo, args.base, args.head, llm, _policies(args), known, tiered=args.tiered,
                              verify=inner_verify, exclusions=args.exclusions)
    if voted_verify:
        from .pr_review import enforce_verdict
        from .pr_verify import refine_review_voted
        quorum = getattr(args, "verify_quorum", None) or (verify_rounds // 2 + 1)
        refine_review_voted(pr, change.files, llm, rounds=verify_rounds, keep_quorum=quorum, exclusions=None)
        enforce_verdict(pr, change)
    if getattr(args, "counterfactual", False):
        from .pr_counterfactual import counterfactual_check, drop_unattributed
        from .pr_review import enforce_verdict
        labels = counterfactual_check(pr, change.files, llm)
        dropped = drop_unattributed(pr) if getattr(args, "counterfactual_drop", False) else 0
        if dropped:
            from .allowlist import settle_verdict
            settle_verdict(pr)
            enforce_verdict(pr, change)
        print(f"[pr] counterfactual check: {labels}" + (f"; {dropped} not_attributed comment(s) dropped (listed)" if dropped else ""),
              file=sys.stderr)
    if not getattr(args, "no_sast", False):
        from .pr_sast import add_sast_comments
        n = add_sast_comments(pr, change)
        print(f"[pr] static analysis: {n['added']} comment(s) added, {n['agreed']} also found by the model"
              + (f"; {n['failed_tools']} tool(s) FAILED to run" if n["failed_tools"] else ""), file=sys.stderr)
    if getattr(args, "allowlist", None):
        from .allowlist import apply_allowlist, load_allowlist, settle_verdict
        from .pr_review import enforce_verdict
        accepted = apply_allowlist(pr, load_allowlist(args.allowlist))
        if accepted:
            settle_verdict(pr)
            enforce_verdict(pr, change)
            print(f"[pr] {accepted} comment(s) accepted by the allowlist (listed with their justification)", file=sys.stderr)
    md = report.pr_markdown(pr, change, {f.id: f for f in known})
    parsed = pr_state.parse_state(args.previous.read_text(encoding="utf-8")) if args.previous and args.previous.exists() \
        else pr_state.ParsedState(None, present=False, valid=True)
    if parsed.present and not parsed.valid:
        print("[pr] warning: the previous review's state marker is malformed - starting fresh, nothing is "
              "marked resolved", file=sys.stderr)
    # complete = every changed file was reviewed; a partial review must never declare a finding resolved
    rec = pr_state.reconcile(parsed.state, pr.comments, complete=not change.skipped, head_sha=change.head_sha,
                             files=change.files, dropped=pr.dropped_comments)
    md = pr_state.with_state(md, rec, previous_present=parsed.state is not None)
    paths = report.write(args.out, "pr_review", md, pr.model_dump() | {"review_state": rec.state})
    print(f"[pr] verdict {pr.verdict}: {len(pr.comments)} comments, {len(pr.fixed_finding_ids)} known findings fixed -> {paths[0]}")
    return 1 if (pr.verdict == "request_changes" and args.fail_on_request_changes) else 0


def _test(args, llm, findings: list[Finding], threats: ThreatModel | None):
    tests_dir = args.out / "security_tests"
    if args.agent:
        results, not_testable, runs = agents.agent_tests(
            args.target, findings, llm, tests_dir, threats=threats, sandbox=args.sandbox, fixed=args.fixed,
            mode=args.mode, max_requests=args.max_requests, **_limits(args))
        _save_trace(args, "security_tests", *runs)
    else:
        results, not_testable = security_test(args.target, findings, llm, tests_dir, threats=threats,
                                              sandbox=args.sandbox, fixed=args.fixed, mode=args.mode,
                                              max_requests=args.max_requests)
    outcomes = finding_outcomes([f.id for f in findings if f.reported], results, not_testable)
    data = {"results": [r.model_dump() | {"valid": r.valid} for r in results],
            "not_testable": [n.model_dump() for n in not_testable], "finding_outcomes": outcomes}
    paths = report.write(args.out, "security_tests",
                         report.tests_markdown(results, not_testable, tests_dir, outcomes), data)
    vuln = sum(1 for r in results if r.status == "vulnerable")
    print(f"[test] {vuln}/{len(results)} tests reproduced a vulnerability -> {paths[0]}")


def _black_box_checks(args) -> None:
    """Refuse a black-box (`--url`) run that is unsafe or unsupported. The authorisation gate is the important
    one: a live target is NOT the isolated sandbox the source path builds, so secai will not send to it until
    the operator states they are allowed to."""
    if not (args.url.startswith("http://") or args.url.startswith("https://")):
        raise SystemExit("error: --url must be an http:// or https:// base URL (scheme://host[:port][/base-path])")
    if not args.agent:
        raise SystemExit("error: --url is black-box agent mode; add --agent (the baseline scan plans from a source map)")
    if args.target is not None:
        raise SystemExit("error: pass EITHER a source directory OR --url, not both")
    if args.planner:
        raise SystemExit("error: --url does not support --planner yet; use plain --agent")
    if args.fixed:
        raise SystemExit("error: --fixed (retest a fixed build) does not apply to a black-box URL target")
    if not args.authorize:
        raise SystemExit("error: --url scans a LIVE target you must be authorised to test. Re-run with --authorize "
                         "to confirm you have permission; secai will not send a request to it otherwise.")


def _load_seed(path) -> tuple[dict, str]:
    """A black-box run's stand-in for the manifest: a YAML file with a `seed` block (login spec + users) and an
    optional `description`. A bare mapping (no `seed:` key) is taken as the seed itself."""
    if path is None:
        return {}, ""
    import yaml
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise SystemExit(f"error: --seed {path}: {e}")
    if not isinstance(data, dict):
        raise SystemExit(f"error: --seed {path}: expected a YAML mapping (a `seed:` block and an optional `description:`)")
    return data.get("seed", data), data.get("description", "")


def _scan(args, llm):
    url_mode = bool(getattr(args, "url", None))
    work_dir = args.out / "dynamic_scan"
    entry_points = []
    if url_mode:
        _black_box_checks(args)
    else:
        if args.target is None:
            raise SystemExit("error: give a source directory to scan, or --url BASE_URL to scan a live target black-box")
        if args.review.exists():
            entry_points = json.loads(args.review.read_text()).get("entry_points", [])
        # The deterministic probe planner needs module 4's attack-surface map; the agent can discover the surface
        # itself (crawl with run_scanner, read the source, probe paths), so it may run with none.
        if not entry_points and not args.agent:
            raise SystemExit(f"error: {args.review} has no entry points - run 'secai review' on this target first "
                             "(or use --agent, which discovers the attack surface itself)")
    shell_allow = None
    if args.shell_allow:
        from .argv_rules import parse_argv_pattern
        try:
            shell_allow = [parse_argv_pattern(p) for p in args.shell_allow]
        except ValueError as e:
            raise SystemExit(f"error: --shell-allow: {e}")
        if not args.shell:
            raise SystemExit("error: --shell-allow needs --shell")
    if args.shell_max_risk and not args.shell:
        raise SystemExit("error: --shell-max-risk needs --shell")
    if args.capability_strict and not args.planner:
        raise SystemExit("error: --capability-strict needs --planner")
    if args.worker_concurrency != 1 and not args.planner:
        raise SystemExit("error: --worker-concurrency needs --planner")
    if args.worker_concurrency < 1:
        raise SystemExit("error: --worker-concurrency must be at least 1")
    mcp_servers = None
    mcp_servers_raw = args.mcp_servers or os.environ.get("SECAI_MCP_SERVERS")
    if mcp_servers_raw:
        from .settings import parse_mcp_servers
        try:
            mcp_servers = parse_mcp_servers(mcp_servers_raw)
        except SettingsError as e:
            raise SystemExit(f"error: --mcp-servers: {e}")
        if not args.agent:
            raise SystemExit("error: --mcp-servers needs --agent")
    if url_mode:
        # Black-box: no source tree, no sandbox. The agent talks to the live target over url_transport (host-pinned
        # to args.url), using only http_request + run_oracle. --seed carries the login spec / known users.
        seed, description = _load_seed(args.seed)
        scan_report, run = agents.agent_scan(None, llm, [], work_dir, base_url=args.url, seed=seed,
                                             description=description, max_requests=args.max_requests,
                                             skills=args.skills or not args.no_skills, mcp_servers=mcp_servers,
                                             verify_tls=not args.insecure, request_timeout=args.timeout,
                                             **_limits(args))
        _save_trace(args, "dynamic_scan", run)
    elif args.agent:
        if args.sandbox != "docker":
            raise SystemExit("error: --agent scan needs --sandbox docker (the target runs in the isolated network)")
        if args.planner:
            scan_report, runs = agents.agent_scan_planned(args.target, llm, entry_points, work_dir,
                                                           max_requests=args.max_requests, allow_shell=args.shell,
                                                           allow_tools=not args.no_external_tools, skills=args.skills or not args.no_skills,
                                                           fixed_target=args.fixed, shell_allow=shell_allow,
                                                           shell_max_risk=args.shell_max_risk,
                                                           max_planner_rounds=args.planner_rounds,
                                                           max_intents_per_round=args.intents_per_round,
                                                           worker_max_steps=args.worker_max_steps,
                                                           capability_strict=args.capability_strict,
                                                           mcp_servers=mcp_servers, max_concurrent_workers=args.worker_concurrency,
                                                           **_limits(args))
            _save_trace(args, "dynamic_scan", *runs)
        else:
            scan_report, run = agents.agent_scan(args.target, llm, entry_points, work_dir,
                                                 max_requests=args.max_requests, allow_shell=args.shell,
                                                 allow_tools=not args.no_external_tools, skills=args.skills or not args.no_skills,
                                                 fixed_target=args.fixed, shell_allow=shell_allow,
                                                 shell_max_risk=args.shell_max_risk, mcp_servers=mcp_servers, **_limits(args))
            _save_trace(args, "dynamic_scan", run)
    else:
        if args.fixed:
            raise SystemExit("error: --fixed needs --agent (module 5b's retester is agent-mode only for now)")
        if args.planner:
            raise SystemExit("error: --planner needs --agent")
        scan_report, _runs = dynamic_scan(args.target, llm, entry_points, work_dir, sandbox=args.sandbox,
                                          max_requests=args.max_requests, max_probes=args.max_probes,
                                          max_per_entry=args.max_probes_per_entry, rounds=args.rounds,
                                          specialize_by_category=args.specialize, skills=args.skills)
    # Automatically run the whole external DAST tool suite (nuclei, nikto, sqlmap, wapiti) against the same
    # sandboxed target, unless explicitly turned off. Findings are appended to the report; a tool failure is
    # recorded as a note, never a crash of the scan. Runs in --agent mode too: the agent ALSO has run_scanner
    # as a tool it can reach for on its own (to re-run one tool narrowly, e.g. after a lead), but a model does
    # not reliably choose to call it (measured: a full run with the tool offered and budget to spare still
    # left it unused), so comprehensive coverage cannot depend on that choice - this runs unconditionally.
    if not url_mode and not args.no_external_tools and args.sandbox == "docker":
        from .external_scanners import run_external_scanners
        try:
            ext, tool_errors = run_external_scanners(args.target, args.out / "dynamic_scan_tools",
                                                     start=len(scan_report.findings) + 1)
            scan_report.findings += ext
            scan_report.not_probed += [f"external tool note: {e}" for e in tool_errors]
            print(f"[scan] external tools added {len(ext)} findings"
                  + (f", {len(tool_errors)} tool note(s)" if tool_errors else ""), file=sys.stderr)
        except Exception as e:  # tools are a bonus layer; their failure must not lose the probe-based report
            scan_report.not_probed.append(f"external tools skipped: {type(e).__name__}: {e}")
            print(f"[scan] warning: external tools skipped: {e}", file=sys.stderr)

    # Static layer: the four config/crypto/auth-policy classes no HTTP oracle can confirm (CWE-798/327/489/307).
    # The agent is black-box; this runs the deterministic secai/static_smells.py over the target's own source
    # (which ships beside the HTTP manifest) and records it in a SEPARATE report section. On by default when the
    # target is a source tree; --no-static-layer turns it off.
    if not url_mode and not getattr(args, "no_static_layer", False):
        from .dynamic_scan import append_static_layer
        n_static = append_static_layer(scan_report, args.target)
        if n_static:
            print(f"[scan] static layer added {n_static} source-config finding(s) "
                  f"({', '.join(sorted({f['cwe'] for f in scan_report.static_findings}))})", file=sys.stderr)

    paths = report.write(args.out, "dynamic_scan", report.scan_markdown(scan_report, work_dir), scan_report.model_dump())
    proven = sum(1 for f in scan_report.findings if f.status == "exploited")
    print(f"[scan] {proven} confirmed findings (quote verified in a real response, or an oracle), "
          f"{len(scan_report.findings) - proven} unconfirmed leads (not proven), {len(scan_report.secure_entry_points)} entry points clean -> {paths[0]}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="secai", description="AI security agent: requirements, design review, "
                                 "threat model, code review, security tests")
    ap.add_argument("--out", type=Path, default=Path("reports"), help="output directory")
    ap.add_argument("--provider", choices=list(PROVIDERS), help="LLM provider (default: $SECAI_PROVIDER or anthropic)")
    ap.add_argument("--model", help="model name (default: claude-opus-5-5 for anthropic; required for openai)")
    ap.add_argument("--base-url", help="endpoint for OpenAI-compatible servers, e.g. http://localhost:11434/v1 (Ollama)")
    ap.add_argument("--llm-cache", type=Path, metavar="DIR", help="record every model call in DIR and answer a repeated call from it (no quota spent twice)")
    ap.add_argument("--replay", action="store_true", help="with --llm-cache: never call the model; a call that was not recorded is an error (re-score offline)")
    ap.add_argument("--llm-fallback", metavar="JSON", help="a JSON array of additional LLM profiles tried, in order, "
                    "when the primary provider/model above fails (secai/llm_pool.py, ARTEX idea - its llmpool package's "
                    "failover chain): each entry is {\"provider\", \"model\", \"base_url\"?, \"api_key_env\"?} - "
                    "api_key_env names an ENV VAR to read that profile's key from, same env-only rule as the primary "
                    "key. A soft-trip circuit breaker (3 consecutive non-quota failures, or a daily/billing quota "
                    "message on the first one) skips a broken profile for a 1/5/30-minute cooldown ladder before "
                    "retrying it. Omit (default): unchanged, single-profile behavior")
    ap.add_argument("--effort", default=DEFAULT_EFFORT, choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--requirements", type=Path, default=DEFAULT_REQUIREMENTS,
                    help="policy library or custom requirements (YAML); default: policies/catalog.yaml")
    ap.add_argument("--preset", help="policy preset from policies/presets.yaml (default for the catalog: design-review for `design`, baseline otherwise)")
    ap.add_argument("--agent", action="store_true",
                    help="agent mode: the model decides what to read or request next through a bounded tool "
                    "loop (design, threats, review, pr, test, scan); same typed report, plus a step trace")
    ap.add_argument("--max-steps", type=int, default=None, help=f"agent mode: ceiling on model turns "
                    f"(default: {DEFAULT_MAX_STEPS}, or {PLANNER_DEFAULT_MAX_STEPS} for `scan --agent --planner` - "
                    "that mode shares this ONE ceiling across the planner's own calls AND every worker's, so the "
                    f"single-loop default of {DEFAULT_MAX_STEPS} leaves little room for more than a couple of "
                    "workers to use their own --worker-max-steps allotment before the shared pool runs out)")
    ap.add_argument("--max-agent-tokens", type=int, default=DEFAULT_MAX_TOKENS,
                    help="agent mode: ceiling on input+output tokens for one agent run")
    ap.add_argument("--agent-timeout", type=int, default=None, help=f"agent mode: wall-clock ceiling, seconds "
                    f"(default: {DEFAULT_TIMEOUT}, or {PLANNER_DEFAULT_TIMEOUT} for `scan --agent --planner`)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    q = sub.add_parser("requirements", help="1. validate requirements, or --draft them from a standard")
    q.add_argument("--draft", type=Path, help="prose security standard to turn into requirements (uses the LLM)")
    q.add_argument("--audit", action="store_true", help="mechanical audit of the policy file (no LLM): wording smells, "
                   "references, near-duplicates, and which items of --standard it covers")
    q.add_argument("--flaw-coverage", action="store_true", help="which of the 19 security design flaws (Tuma et al.) the "
                   "selected policies check, touch or leave as a gap (no LLM)")
    q.add_argument("--overlap", nargs="+", metavar="FILE", help="which requirements of different catalogues are about the same control (shared NIST, CWE, ASVS, "
                   "OpenCRE ids), no LLM: give policy files, or `all` for every file in policies/")
    q.add_argument("--oscal", action="store_true", help="export the policy file as an OSCAL catalog and the --preset as an "
                   "OSCAL profile into --out (no LLM)")
    q.add_argument("--standard", type=Path, default=Path("policies/asvs_5.0.yaml"),
                   help="reference standard for the audit's traceability matrix (default: ASVS 5.0)")
    q.add_argument("--level", type=int, choices=[1, 2, 3], default=1, help="ASVS level for the traceability matrix")
    for name, helptext in (("design", "2. design review against the requirements"),
                           ("threats", "3. STRIDE threat model")):
        d = sub.add_parser(name, help=helptext)
        d.add_argument("design", type=Path)
        if name == "design":
            d.add_argument("--guides", action="store_true", help="add Cloudflare's per-domain rules (web/auth, client "
                           "side, AI/LLM, data isolation, cloud) for the domains the design touches")
            d.add_argument("--knowledge", action="store_true", help="give the flaw pass the reference controls of the Microsoft cloud security benchmark "
                           "(network, identity, privileged access, data protection, logging). Off by default: its effect is not measured yet")
        if name == "threats":
            d.add_argument("--catalog", action="store_true", help="show the model a reference list of high-severity "
                           "catalog threats (OWASP pytm) per element type; the gap report is produced either way")
            d.add_argument("--runs", type=int, default=1, help="ask the model this many times (at most 5) and keep the union of the threats, each still checked "
                           "against the design by code; costs this many times as much")
            d.add_argument("--no-knowledge", action="store_true", help="leave out the calibration guidance, example threat statements and GenAI "
                           "reference threats copied from awslabs/threat-designer and threat-composer (to measure their effect)")
            d.add_argument("--actors", action="store_true", help="profile the likely attackers first (apt, crime, insider, negligent, hacktivist, opportunistic, "
                           "competitor, supply-chain: idea from RedHatProductSecurity/agentic-threat-modeling) and tag each threat with its actor; "
                           "off by default, effect measured in eval/results/2026-11-24-actors_*.json")
            d.add_argument("--complete", action="store_true", help="completeness pass: one extra call for every "
                           "component / boundary-crossing flow the first pass left without a threat; the model adds "
                           "threats or states why none applies, and what stays unaddressed is listed in the report")

    td = sub.add_parser("threats-diff", help="3b. what changed between two threat_model.json files (no LLM); exit 1 on a new threat at --fail-on")
    td.add_argument("old", type=Path)
    td.add_argument("new", type=Path)
    td.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit with status 1 if a threat at this severity or worse is new or rose to it")

    sd = sub.add_parser("scan-diff", help="5b. what changed between two dynamic_scan.json reports (no LLM) - "
                        "e.g. a scan before and after a fix, or two runs taken weeks apart against an evolving "
                        "target. Compares by a deterministic fingerprint (secai/finding_fingerprint.py, idea "
                        "from ARTEX), not by report-local id, since an id is only ever unique within one run")
    sd.add_argument("old", type=Path, help="an earlier dynamic_scan.json")
    sd.add_argument("new", type=Path, help="a later dynamic_scan.json")
    sd.add_argument("--fail-on-new", action="store_true", help="exit with status 1 if the new report has a "
                    "finding not present (by fingerprint) in the old one")

    sv = sub.add_parser("serve", help="start the web app")
    sv.add_argument("--host", default="127.0.0.1", help="bind address (there is no login: keep it local)")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--data-dir", type=Path, default=Path("data"), help="database and uploaded projects")

    r = sub.add_parser("review", help="4a. AI review of a code base (SAST + LLM)")
    pr = sub.add_parser("pr", help="4b. AI security review of a pull request / diff")
    t = sub.add_parser("test", help="5a. generate and run security tests to confirm known findings")
    sc = sub.add_parser("scan", help="5b. dynamic scan: probe the whole attack surface and report findings "
                        "(discovers new issues, not just known ones)")
    a = sub.add_parser("all", help="run threats -> design -> review -> test")
    for p in (r, t, a):
        p.add_argument("target", type=Path, help="source code directory")
    sc.add_argument("target", type=Path, nargs="?",
                    help="source code directory to build and scan in a sandbox (grey-box). Omit it and pass "
                         "--url to scan a live target black-box instead.")
    for p in (r, a):
        p.add_argument("--no-semgrep", action="store_true")
        p.add_argument("--no-bandit", action="store_true")
        p.add_argument("--exclusions", choices=["off", "default", "strict"], default=None,
                       help="drop known noise classes (DoS/rate-limit/leak/ReDoS/log-spoofing/test+doc files, from "
                       "claude-code-security-review) after review; default: on with an LLM, off for --no-llm; "
                       "strict also drops open redirect and SSRF")
        p.add_argument("--hunt", nargs="?", const="all", default=None, metavar="CLASSES",
                       help="specialist hunters: one extra LLM pass per attack class over every file (Cloudflare's "
                       "security-audit-skill guidance). CLASSES is 'all' (default when the flag is bare) or a "
                       "comma-separated subset of: injection, access-control, resource-and-file, crypto-and-secrets, "
                       "business-logic, feature-abuse, chained. Cost: files x classes extra calls")
        p.add_argument("--polyglot", choices=["on", "off"], default="on",
                       help="generic line patterns for every language without Semgrep rules (Go, PHP, Ruby, C#, C/C++, Rust, Kotlin, ...): leads, not proved flows; "
                            "the report states how deeply each language was analysed. Default: on")
        p.add_argument("--agent-files", choices=["on", "off"], default="off",
                       help="also scan the agent configuration and instruction files (mcp.json, SKILL.md, AGENTS.md, CLAUDE.md, .cursorrules) with Agent Threat "
                            "Rules (MIT, third_party/atr), no model; a security tool's own playbooks that describe attacks will trigger it")
        p.add_argument("--control-leads", choices=["on", "off"], default="off",
                       help="also report, without a model, the sites where a control belongs and none is found (no ownership check on a route "
                            "that takes an id, no lockout on a login, no session invalidation at logout); each is a lead for triage, not a proven flaw")
        p.add_argument("--candidate-rules", choices=["on", "off"], default=None,
                       help="high-recall taint rules (rules-candidates/): they find many more vulnerable files but "
                       "also flag many safe ones, so by default they run only when an LLM reviews the results")
        p.add_argument("--prior-ledger", type=Path, metavar="CODE_REVIEW_JSON",
                       help="incremental re-run: the previous code_review.json. (file, class) pairs it covered on "
                       "byte-identical files are not hunted again; changed or never-examined ones are")
        p.add_argument("--resume", action="store_true",
                       help="cache each file's LLM result under <out>/.checkpoint, so a run that died midway (quota, "
                       "network) continues where it stopped when you run the same command again. Off by default: "
                       "a plain re-run asks the model afresh, which repeated measurements need")
        p.add_argument("--no-secrets", action="store_true", help="skip the Gitleaks-rule secret scan (222 rules)")
        p.add_argument("--no-skills", action="store_true",
                       help="agent mode: do not give the agent `get_skill` (reference playbooks for frameworks and weakness classes - Strix's, secai's own, "
                            "and Claude-Red's, read on demand; on by default)")
        p.add_argument("--semgrep-config", help="semgrep --config value (default: local rules/)")
        p.add_argument("--verify", action="store_true",
                       help="adversarial verification: a fresh LLM call per finding tries to DISPROVE it and returns "
                       "confirmed / needs_validation / rejected (rejected findings drop out; one extra call each)")
        p.add_argument("--second-pass", action="store_true",
                       help="extra sceptical LLM pass that tries to drop false positives (more tokens, fewer false alarms)")
    r.add_argument("--no-llm", action="store_true", help="SAST tools only (baseline)")
    r.add_argument("--threat-model", type=Path, help="threat_model.json from module 3: the review then checks every "
                   "design threat against the code and reports which are realised, mitigated or not tied to code")
    r.add_argument("--variants", action="store_true",
                   help="variant search (secai/variant_search.py): for every finding this review confirms "
                   "(verdict true_positive), ask the model for a grep pattern + description and search the rest "
                   "of this code base for the same vulnerable pattern elsewhere; each hit is a new candidate "
                   "finding, triaged through the normal per-file triage pass like any other, and merged in "
                   "without duplicating a finding already in the report. One extra LLM call per confirmed "
                   "finding, plus one per file with a candidate - off by default")
    a.add_argument("--design", type=Path, required=True)
    a.add_argument("--total-steps", type=int, help="with --agent: one ceiling on model turns for ALL the modules together")
    a.add_argument("--total-agent-tokens", type=int, help="with --agent: one ceiling on input+output tokens for ALL the modules together")
    a.add_argument("--total-agent-timeout", type=int, help="with --agent: one wall-clock ceiling in seconds for ALL the modules together")

    pr.add_argument("repo", type=Path, help="git repository")
    pr.add_argument("--base", required=True, help="base ref (e.g. main)")
    pr.add_argument("--head", required=True, help="head ref (e.g. the PR branch)")
    pr.add_argument("--verify", action="store_true",
                    help="a fresh LLM call per comment tries to DISPROVE it (confirmed / needs validation / rejected); "
                    "rejected comments are dropped and listed, and a PR is only blocked on confirmed ones")
    pr.add_argument("--counterfactual", action="store_true",
                    help="experimental: label each comment by whether the weakness disappears when the line it cites is removed "
                    "(and stays when an unrelated line is) - 2 extra LLM calls per comment; labels only, nothing is dropped")
    pr.add_argument("--counterfactual-drop", action="store_true",
                    help="with --counterfactual: also drop (and list) comments labelled not_attributed")
    pr.add_argument("--exclusions", choices=["off", "default", "strict"],
                    help="drop known noise (DoS, rate limits, ReDoS, tests, docs) from the comments")
    pr.add_argument("--known", type=Path, help="code_review.json of the base branch, to track which findings the PR fixes")
    pr.add_argument("--previous", type=Path, help="the previous review comment (markdown) of this PR: its hidden state "
                    "marker lets this run report what is new, still open, or resolved by the latest push")
    pr.add_argument("--tiered", action="store_true", help="scale the review to the risk of the change: trivial (1 "
                    "reviewer), lite (+2 specialists), full (+4; always for auth/crypto/db/admin paths), then merge")
    pr.add_argument("--vote", type=int, metavar="N", help="N independent review passes, kept only when a majority "
                    "agree (same file/CWE, line within 3): costs ~N times the tokens, aimed at the false "
                    "positives one pass does not repeat, not the ones every pass repeats the same way")
    pr.add_argument("--vote-near-miss", choices=["precision", "recall"], default="precision",
                    help="with --vote, what to do with a candidate exactly one vote short of a majority: "
                    "'precision' (default) drops it like any other under-quorum candidate; 'recall' keeps it, "
                    "marked in its comment text, trading more false positives for fewer misses")
    pr.add_argument("--vote-raw-passes-dir", type=Path, metavar="DIR", help="with --vote: also write each "
                    "independent pass's raw PRReview as its own JSON file in DIR, before they are merged. "
                    "Default off, zero extra LLM calls either way - lets an offline experiment later recompute "
                    "vote_merge() at a different quorum (e.g. unanimous vs majority) from the same per-pass data")
    pr.add_argument("--verify-rounds", type=int, metavar="N", help="with --verify: run N independent adversarial "
                    "refutation passes per comment instead of one, and keep a comment only if it survives "
                    "(is not refuted) in --verify-quorum of them - votes the REFUTATION step, unlike --vote which "
                    "votes the detection passes (idea: arXiv:2604.19049, 'Refute-or-Promote', not independently "
                    "verified here). Omit for today's single-pass --verify behavior")
    pr.add_argument("--verify-quorum", type=int, metavar="N", help="with --verify-rounds: how many of the N rounds "
                    "must fail to refute a comment for it to be kept (default: majority of --verify-rounds)")
    pr.add_argument("--allowlist", type=Path, help="YAML list of accepted findings (file, optional cwe/evidence_contains, a required "
                    "justification); a matching comment is listed as accepted, not reported")
    pr.add_argument("--no-sast", action="store_true", help="do not add the findings of the static rules (Semgrep, Bandit, "
                    "secrets, ...) on the changed lines; they cost no tokens and never block a PR on their own")
    pr.add_argument("--fail-on-request-changes", action="store_true", help="exit 1 on request_changes (for CI)")

    sc.add_argument("--review", type=Path, default=Path("reports/code_review.json"),
                    help="code_review.json from module 4 (its attack-surface map drives the scan)")
    sc.add_argument("--no-static-layer", action="store_true",
                    help="do not run the deterministic static layer (secai/static_smells.py) over the target's source for "
                         "the four config/crypto/auth-policy classes no HTTP oracle can confirm (hard-coded secret CWE-798, "
                         "weak password hash CWE-327, debug mode CWE-489, no login throttle CWE-307). On by default; its "
                         "findings go in the report's separate `static_findings` section, never mixed with the dynamic ones")
    sc.add_argument("--url", metavar="BASE_URL",
                    help="black-box mode: scan a LIVE target at this base URL (scheme://host[:port]) instead of "
                         "building one from source. Needs --agent and --authorize; discovers the attack surface by "
                         "crawling/probing (no source), and the in-container tools + out-of-band oracles do not apply.")
    sc.add_argument("--authorize", action="store_true",
                    help="with --url: confirm you are authorised to security-test that live target. Required - the "
                         "scan refuses to send a single request without it.")
    sc.add_argument("--seed", type=Path, metavar="YAML",
                    help="with --url: a YAML file carrying a 'seed' block (login spec + users) and optional "
                         "'description', so the agent can authenticate; same shape as a manifest's (see "
                         "samples/vuln_shop/secai_target.yaml).")
    sc.add_argument("--insecure", action="store_true",
                    help="with --url: do NOT verify the target's TLS certificate (for a staging/internal host with a "
                         "self-signed or untrusted cert). Off by default - certificates are verified.")
    sc.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                    help="with --url: per-request timeout in seconds (default 10). Raise it for a slow target.")
    sc.add_argument("--max-requests", type=int, default=800, help="hard cap on requests the scan may send")
    sc.add_argument("--max-probes", type=int, default=120, help="hard cap on total probes planned")
    sc.add_argument("--max-probes-per-entry", type=int, default=5, help="hard cap on probes per entry point")
    sc.add_argument("--rounds", type=int, default=3, choices=range(1, 9),
                    help="1: single pass. 2+ (default 3, up to 8): a ceiling on how many bounded follow-up "
                    "rounds may re-examine entry points still suspicious or inconclusive, each within "
                    "whatever budget earlier rounds did not use - the scan stops deepening on its own as "
                    "soon as a round finds nothing further to try, even if --rounds allows more")
    sc.add_argument("--sandbox", choices=["docker", "none"], default="docker")
    sc.add_argument("--no-external-tools", action="store_true",
                    help="skip the external DAST tool suite (nuclei, nikto, sqlmap, wapiti) that otherwise "
                    "runs automatically against the sandboxed target on every scan (needs --sandbox docker)")
    sc.add_argument("--shell", action="store_true",
                    help="agent scan only (--agent): also give the agent a shell that runs commands INSIDE the "
                    "sandboxed target container (isolated --internal network, no host or internet access) - a "
                    "stronger, deeper scan of the target, still confined to that one box. Off by default")
    sc.add_argument("--shell-allow", action="append", metavar="JSON_ARGV_PREFIX", help="with --shell: an argv-"
                    "prefix pattern a shell command must match to be allowed, e.g. '[\"git\",\"push\"]' or "
                    "'[\"nmap\"]' (secai/argv_rules.py, ARTEX idea) - repeat for more than one allowed prefix. "
                    "Any command not matching one exactly is refused, including the same program reached "
                    "through ;/&&/||/a pipe/a substitution/a wrapper program. Omit (default) to allow any "
                    "command, as before - this only ever narrows --shell, never widens it")
    sc.add_argument("--shell-max-risk", choices=["low", "medium", "high"], help="with --shell: refuse a command "
                    "scoring above this risk level (secai/risk_score.py, ARTEX idea - pattern-based: destructive "
                    "commands, privilege escalation, reading secrets, exfiltration, reverse shells, scanners, "
                    "file writes). A second, independent signal from --shell-allow (which only checks SHAPE, "
                    "never content). Every command is always scored and shown back regardless of this flag; "
                    "omit it to only observe, never refuse on risk")
    sc.add_argument("--no-skills", action="store_true",
                    help="agent mode: do not give the agent `get_skill` / `get_playbook` (reference playbooks - Strix's, secai's own, and "
                         "Claude-Red's, read on demand; they are on by default)")
    sc.add_argument("--skills", action="store_true",
                    help="give the planner and the judge the per-weakness playbooks (testing method; what "
                    "counts as proof and what to rule out) for the classes under test, from Strix and secai's own; more prompt tokens")
    sc.add_argument("--specialize", action="store_true",
                    help="plan round-1 probes with several category-focused LLM calls (access control, "
                    "auth/session, injection, request tampering, business logic & race, SSRF, security "
                    "misconfiguration, CSRF, open redirect, insecure deserialization/XXE, information "
                    "disclosure, prompt injection) instead of one generalist call, merged under the same caps")
    sc.add_argument("--fixed", type=Path, metavar="FIXED_DIR", help="--agent only: a separately-supplied fixed/"
                    "patched build of the same target. After the scan, every exploited finding's own cited "
                    "request sequence is replayed, in order, against a FRESH sandboxed instance of FIXED_DIR, "
                    "setting fixed_status (still_reproducible/fixed/cannot_confirm - the last when there is no "
                    "evidence_quote to recheck, or a request could not be replayed). Needs --sandbox docker")
    sc.add_argument("--planner", action="store_true", help="--agent only: ARTEX-inspired planner/worker split "
                    "instead of one continuous loop - a planner (no tools) decides what to test next each "
                    "round, a worker (bounded tool loop) executes ONE intent and reports back; report.todolist "
                    "is every intent ever dispatched, in order, with its resolution. Opt-in: the default "
                    "--agent single-loop mode is unchanged and is still the measured, recommended path")
    sc.add_argument("--planner-rounds", type=int, default=10, metavar="N", help="with --planner: ceiling on how "
                    "many times the planner may be asked (each round may add up to --intents-per-round new "
                    "ones); the scan also stops the instant the shared request/step/token/time budget runs out")
    sc.add_argument("--intents-per-round", type=int, default=4, metavar="N", help="with --planner: ceiling on "
                    "new intents the planner may dispatch in one round")
    sc.add_argument("--worker-max-steps", type=int, default=15, metavar="N", help="with --planner: ceiling on "
                    "one worker's own turn count for its one intent (the shared step/token/time budget across "
                    "every worker combined is still --max-steps/--max-agent-tokens/--agent-timeout)")
    sc.add_argument("--worker-concurrency", type=int, default=1, metavar="N", help="with --planner: run up to N "
                    "of a round's intents in parallel THREADS instead of one at a time (ARTEX idea - its "
                    "N-worker-goroutine engine, server/engine.go). Default 1: unchanged, sequential. Merging a "
                    "finished worker's result back into the report always happens on the main thread, one "
                    "worker at a time, so this only widens how much gets EXPLORED per round, never how the "
                    "report is built. See agent_scan_planned's own docstring for the one accepted imprecision "
                    "(a bounded, non-security-relevant budget overshoot across one batch of N)")
    sc.add_argument("--capability-strict", action="store_true", help="with --planner: skip dispatching an intent "
                    "whose consumes/gains fails the exploitation capability ledger check (secai/capability_ledger.py, "
                    "ARTEX idea - its agent/capability.go) instead of the default shadow mode (dispatch anyway, "
                    "record the warning on its todolist entry). Same effect as SECAI_CAPABILITY_STRICT=1")
    sc.add_argument("--mcp-servers", metavar="JSON", help="(default: $SECAI_MCP_SERVERS) --agent only: a JSON array of remote MCP servers "
                    "(secai/mcp_client.py, ARTEX idea - its mcphttp package) whose tools the agent also gets, "
                    "named mcp__<server>__<tool>: each entry is {\"name\", \"url\", \"headers\"?, \"insecure\"?}. "
                    "Unlike every other tool here, this reaches OUTSIDE the sandboxed target over the open "
                    "network to a server configured in advance - see the module's own docstring for what that "
                    "does and does not mean. Omit (default): no MCP tools at all, unchanged from before this existed")

    t.add_argument("--review", type=Path, default=Path("reports/code_review.json"), help="code_review.json from module 4")
    t.add_argument("--threat-model", type=Path, help="threat_model.json from module 3 (optional)")
    for p in (t, a):
        p.add_argument("--fixed", type=Path, help="fixed build of the target, to validate the generated tests")
        p.add_argument("--sandbox", choices=["docker", "none"], default="docker",
                       help="where tests run; 'none' runs the AI-written tests on this machine and needs --allow-host-exec")
        p.add_argument("--allow-host-exec", action="store_true",
                       help="permit --sandbox none: AI-written code runs on this machine with no container (the AST "
                       "screen is not a security boundary). Only for a trusted target and model.")
        p.add_argument("--mode", choices=["inprocess", "http"], default="inprocess",
                       help="inprocess: Flask test client via secai_harness.py (default). "
                       "http: start the target in its own container on an isolated, internet-less network "
                       "and send it real HTTP requests (needs secai_target.yaml - see samples/vuln_shop)")
        p.add_argument("--max-requests", type=int, default=200,
                       help="http mode only: hard cap on requests a test run may send to the target")

    args = ap.parse_args(argv)
    planner_mode = args.cmd == "scan" and getattr(args, "planner", False)
    if args.max_steps is None:
        args.max_steps = PLANNER_DEFAULT_MAX_STEPS if planner_mode else DEFAULT_MAX_STEPS
    if args.agent_timeout is None:
        args.agent_timeout = PLANNER_DEFAULT_TIMEOUT if planner_mode else DEFAULT_TIMEOUT
    args.budget = None
    if args.cmd == "all" and args.agent and any(getattr(args, k, None) for k in ("total_steps", "total_agent_tokens", "total_agent_timeout")):
        from .agent import Budget
        args.budget = Budget(args.total_steps, args.total_agent_tokens, args.total_agent_timeout)
    if getattr(args, "allow_host_exec", False):
        os.environ["SECAI_ALLOW_HOST_EXEC"] = "1"
    if args.cmd == "threats-diff":
        from .threat_diff import diff_markdown, diff_threat_models, new_at_or_above
        old, new = (ThreatModel(**json.loads(p.read_text(encoding="utf-8"))) for p in (args.old, args.new))
        diff = diff_threat_models(old, new)
        text = diff_markdown(diff, args.old.name, args.new.name)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "threat_model_diff.md").write_text(text, encoding="utf-8")
        print(text)
        worse = new_at_or_above(diff, args.fail_on) if args.fail_on else []
        if worse:
            print(f"[threats-diff] {len(worse)} threat(s) at {args.fail_on} or worse are new: {', '.join(t.id for t in worse)}", file=sys.stderr)
        return 1 if worse else 0
    if args.cmd == "scan-diff":
        from .finding_fingerprint import diff_scan_reports
        old, new = (ScanReport.model_validate(json.loads(p.read_text(encoding="utf-8"))) for p in (args.old, args.new))
        diff = diff_scan_reports(old, new)
        text = report.scan_diff_markdown(diff, args.old.name, args.new.name)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "scan_diff.md").write_text(text, encoding="utf-8")
        print(text)
        return 1 if (args.fail_on_new and diff["new"]) else 0
    if args.cmd == "serve":
        import uvicorn

        from .web import create_app
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print(f"warning: binding to {args.host} - the app has no authentication", file=sys.stderr)
        uvicorn.run(create_app(args.data_dir), host=args.host, port=args.port)
        return 0
    if getattr(args, "sandbox", "docker") == "none":
        print("[test] warning: running generated attack tests WITHOUT a sandbox", file=sys.stderr)
    llm, code = None, 0
    try:
        needs_llm = (not getattr(args, "no_llm", False)
                    and not (args.cmd == "requirements" and not args.draft))
        if args.llm_cache:
            os.environ["SECAI_LLM_CACHE"] = str(args.llm_cache)
            os.environ["SECAI_LLM_CACHE_MODE"] = "replay" if args.replay else "cache"
        elif args.replay:
            ap.error("--replay needs --llm-cache DIR")
        if args.llm_fallback:
            from .settings import parse_llm_fallback
            try:
                parse_llm_fallback(args.llm_fallback)   # validate up front - a bad profile should not surface only mid-scan
            except SettingsError as e:
                ap.error(f"--llm-fallback: {e}")
            os.environ["SECAI_LLM_FALLBACK"] = args.llm_fallback
        if needs_llm:
            settings = Settings(env_key_on_custom_endpoint=True)
            settings.update(provider=args.provider, model=args.model, base_url=args.base_url, effort=args.effort)
            llm = settings.make_llm()
        if args.cmd == "requirements":
            _requirements(args, llm)
        elif args.cmd == "design":
            _design(args, llm)
        elif args.cmd == "threats":
            _threats(args, llm)
        elif args.cmd == "review":
            _review(args, llm, ThreatModel.model_validate_json(args.threat_model.read_text())
                    if args.threat_model else None)
        elif args.cmd == "pr":
            code = _pr(args, llm)
        elif args.cmd == "test":
            findings = [Finding.model_validate(f) for f in json.loads(args.review.read_text())["findings"]]
            threats = (ThreatModel.model_validate_json(args.threat_model.read_text()) if args.threat_model else None)
            _test(args, llm, findings, threats)
        elif args.cmd == "scan":
            _scan(args, llm)
        else:
            threats = _threats(args, llm)
            _design(args, llm)
            findings = _review(args, llm, threats)
            _test(args, llm, findings, threats)
            if args.budget is not None:
                print(f"[agent] shared budget after all modules: {args.budget.summary()}")
    except (LLMError, SettingsError, FileNotFoundError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        partial = getattr(e, "partial", None)
        if partial is not None:  # agent run cut short (quota, provider outage): keep the trace so far
            _save_trace(args, f"{args.cmd}_partial", partial)
            print(f"[agent] trace of the {partial.steps} steps completed -> {args.out}/{args.cmd}_partial_agent_trace.md",
                  file=sys.stderr)
        return 2
    if llm is not None:
        u = llm.usage
        print(f"[llm] {u['calls']} calls, {u['input_tokens']} in / {u['output_tokens']} out tokens ({llm.provider}: {llm.model})")
    return code


if __name__ == "__main__":
    sys.exit(main())
