"""Runs one module of the pipeline for a web project and returns its report.

This is the web counterpart of the CLI glue in cli.py: same module functions,
same report writers, but inputs come from a project directory and the policy
selection comes from the run (a snapshot), never from a global file.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from . import report
from .code_scan import iter_source_files, scan_code
from .design_review import review_design, threat_model
from .llm import LLMRefusal, StructuredLLM
from .models import Finding, Policy, ThreatModel
from .policy import check_policies
from .pr_review import review_pr
from .requirements import recommend_policies
from .dynamic_scan import dynamic_scan
from .security_test import finding_outcomes, security_test
from .threatlib import library_gaps
from . import agents
from .agent import AgentRun, trace_data, trace_markdown

MODULES = ("recommend", "design", "threats", "review", "pr", "test", "scan")
LLM_FREE = {"review"}  # review can run as a SAST-only baseline when options.no_llm is set


class RunError(RuntimeError):
    """A problem the user can fix (missing input, missing prerequisite)."""


# Per-module numeric options and their valid range, mirroring the CLI's own argparse bounds
# (secai/cli.py's --max-requests/--max-probes/--max-probes-per-entry/--rounds). Checked eagerly at
# POST /runs (see web.py's start_run) instead of surfacing as a run that goes straight from "running" to
# "error" once execute() hits `int(options.get(...))` - same outcome, just visible immediately instead of
# only after polling the run.
_AGENT_OPTIONS = {"max_steps": (1, 200), "max_agent_tokens": (10_000, 5_000_000), "agent_timeout": (60, 7_200)}
_NUMERIC_OPTIONS: dict[str, dict[str, tuple[int, int]]] = {
    **{m: dict(_AGENT_OPTIONS) for m in ("recommend", "design", "threats", "review", "pr")},
    "recommend": {"level": (1, 3), **_AGENT_OPTIONS},
    "test": {"max_requests": (1, 100_000), **_AGENT_OPTIONS},
    "scan": {"max_requests": (1, 100_000), "max_probes": (1, 10_000), "max_probes_per_entry": (1, 1_000),
            "rounds": (1, 8), **_AGENT_OPTIONS},
}


def validate_options(module: str, options: dict) -> str | None:
    """Return an error message, or None if `options` is well-formed enough to run `module`."""
    if options.get("hunt"):
        try:
            _hunt_option(options)
        except ValueError as e:
            return f"options.hunt: {e}"
    for name, allowed in (("exclusions", ("off", "default", "strict")), ("candidate_rules", ("on", "off"))):
        if options.get(name) not in (None, "", *allowed):
            return f"options.{name} must be one of {', '.join(allowed)}, got {options[name]!r}"
    if module == "test":
        mode = options.get("mode", "inprocess")
        if mode not in ("inprocess", "http"):
            return f"options.mode must be 'inprocess' or 'http', got {mode!r}"
    if module == "scan" and str(options.get("url") or "").strip():
        url = str(options["url"]).strip()
        if not (url.startswith("http://") or url.startswith("https://")):
            return "options.url must be an http:// or https:// base URL"
        if not options.get("agent"):
            return "A URL (black-box) scan is agent-only - turn on agent mode"
        if not options.get("authorize"):
            return "Tick the authorisation box: a URL scan hits a live target you must be permitted to test"
        if "timeout" in options:
            t = options["timeout"]
            if isinstance(t, bool) or not isinstance(t, (int, float)) or not (1 <= t <= 120):
                return f"options.timeout must be a number of seconds between 1 and 120, got {t!r}"
    for name, (lo, hi) in _NUMERIC_OPTIONS.get(module, {}).items():
        if name not in options:
            continue
        value = options[name]
        if isinstance(value, bool) or not isinstance(value, int):
            return f"options.{name} must be a whole number, got {value!r}"
        if not (lo <= value <= hi):
            return f"options.{name} must be between {lo} and {hi}, got {value}"
    return None


@dataclass
class ProjectFiles:
    root: Path

    @property
    def design(self) -> Path:
        return self.root / "design.md"

    @property
    def source(self) -> Path:
        return self.root / "source"

    @property
    def patched(self) -> Path:
        return self.root / "patched"

    def summary(self) -> dict:
        return {"design": self.design.exists(), "source": self.source.exists(), "patched": self.patched.exists(),
                "source_files": len(iter_source_files(self.source)) if self.source.exists() else 0}


@dataclass
class Result:
    markdown: str
    data: dict
    sarif: dict | None = None


def needs_llm(module: str, options: dict) -> bool:
    return not (module in LLM_FREE and options.get("no_llm"))


def _require(path: Path, what: str) -> Path:
    if not path.exists():
        raise RunError(f"This module needs {what}; upload it on the project's Inputs tab first.")
    return path


def project_summary(files: ProjectFiles, max_design: int = 8000) -> str:
    """Compact description of a project for policy recommendation."""
    parts = []
    if files.design.exists():
        from .design_input import DesignInputError, read_design_file_checked
        try:                                    # the visible text only: hidden content is not part of the design
            design = read_design_file_checked(files.design)[0]
        except DesignInputError:
            design = ""
        if design.strip():
            parts.append("## Design document\n" + design[:max_design])
    if files.source.exists():
        names = [str(p.relative_to(files.source)) for p in sorted(files.source.rglob("*")) if p.is_file()][:200]
        parts.append("## Source files\n" + "\n".join(names))
        for dep in ("requirements.txt", "package.json", "pom.xml", "go.mod", "Gemfile", "composer.json"):
            f = files.source / dep
            if f.exists():
                parts.append(f"## {dep}\n" + f.read_text(encoding="utf-8", errors="replace")[:3000])
        for p in iter_source_files(files.source)[:6]:
            parts.append(f"## {p.relative_to(files.source)} (excerpt)\n" + p.read_text(encoding="utf-8", errors="replace")[:2500])
    if not parts:
        raise RunError("Upload a design document and/or source code so policies can be matched to the project.")
    return "\n\n".join(parts)


def filter_findings_by_policies(findings: list[Finding], policies: list[Policy]) -> list[Finding]:
    """Policy-driven testing: keep findings whose CWE is covered by a selected policy."""
    wanted = {c for p in policies for c in p.cwe}
    return [f for f in findings if f.cwe in wanted]


def _make_pr_repo(files: ProjectFiles, workdir: Path) -> Path:
    """Build a throw-away git repo: `main` = source, `pr` = patched, so the PR module can diff them."""
    repo = workdir / "pr_repo"
    if repo.exists():
        shutil.rmtree(repo)

    def git(*args):
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=secai", "-c", "user.email=secai@localhost",
                        "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
                       check=True, capture_output=True)

    shutil.copytree(files.source, repo)
    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-q", "-m", "base", "--allow-empty")
    git("checkout", "-q", "-b", "pr")
    for child in repo.iterdir():
        if child.name != ".git":
            shutil.rmtree(child) if child.is_dir() else child.unlink()
    for child in files.patched.iterdir():
        dest = repo / child.name
        shutil.copytree(child, dest) if child.is_dir() else shutil.copy2(child, dest)
    git("add", "-A")
    git("commit", "-q", "-m", "patched", "--allow-empty")
    return repo


def _known_findings(latest_review: dict | None) -> list[Finding]:
    if not latest_review or not latest_review.get("data"):
        return []
    return [Finding.model_validate(f) for f in latest_review["data"]["findings"]]


def _candidate_option(options: dict) -> bool | None:
    return {"on": True, "off": False}.get(options.get("candidate_rules"))


def _hunt_option(options: dict) -> list[str] | None:
    """options.hunt: true / "all" / "injection,access-control" / [..] -> attack-class keys, or None when off."""
    from .hunters import parse_classes
    spec = options.get("hunt")
    return None if not spec else parse_classes("all" if spec is True else spec)


# The web runs the planner (agent_scan_planned) by default for a dynamic scan, so a target with many routes is
# covered breadth-first instead of the single continuous loop drifting into the first entry point. The planner
# spreads one shared budget across many intents, so - exactly as `secai scan --planner` raises steps/timeout on
# the CLI - the web's scan defaults are raised too; unlike the CLI it ALSO raises the token pool, because the
# token asymmetry (steps/timeout up but tokens left at 600k) is precisely what starves a planner on a big target
# (measured: Juice Shop full-power found FEWER at 600k; vuln_shop needed ~919k to reach 17/18). 1.5M is the
# measured breadth floor, not a target - the run still stops early when it has nothing left to try, and the user
# can lower it in the max-tokens box for a small quota.
PLANNER_WEB_DEFAULTS = {"max_steps": 200, "max_agent_tokens": 1_500_000, "agent_timeout": 3600}


def _agent_limits(options: dict, defaults: dict | None = None) -> dict:
    d = defaults or {}
    return {"max_steps": int(options.get("max_steps", d.get("max_steps", 80))),
            "max_tokens": int(options.get("max_agent_tokens", d.get("max_agent_tokens", 600_000))),
            "timeout": int(options.get("agent_timeout", d.get("agent_timeout", 1_800)))}


def _web_seed(raw) -> tuple[dict, str]:
    """A black-box web scan's stand-in for the manifest: the user may paste a YAML/JSON blob carrying a `seed`
    block (login spec + known users) and an optional `description`. Empty means an unauthenticated scan."""
    if not raw or not str(raw).strip():
        return {}, ""
    import yaml
    try:
        data = yaml.safe_load(str(raw))
    except yaml.YAMLError as e:
        raise RunError(f"Seed config is not valid YAML/JSON: {e}")
    if not isinstance(data, dict):
        raise RunError("Seed config must be a mapping (a `seed:` block and an optional `description:`).")
    return data.get("seed", data), data.get("description", "")


def _with_trace(result: "Result", *runs: AgentRun) -> "Result":
    """Agent mode: keep what the agent did with the result, so the run page can show it."""
    result.markdown += "\n" + "\n".join(trace_markdown(r) for r in runs)
    result.data = {**result.data, "agent": [trace_data(r) for r in runs]} if isinstance(result.data, dict) else result.data
    return result


# What a web run does on its own. The user supplies a key and a provider and presses Run: every step below has a
# reason to be on (verify: measured; the rest: cheap, or scoped to what the design/code actually contains) and none
# multiplies calls by the size of the project (so no hunters, no per-class planning). `economy` turns them all off for
# a small quota; a key set explicitly in `options` always wins.
AUTO_ADVANCED = {
    "design": {"guides": True},
    "threats": {"catalog": True, "complete": True},
    "review": {"verify": True, "variants": True},
    "pr": {"verify": True, "tiered": True, "exclusions": "default"},
    "scan": {"skills": True},
}


def effective_options(module: str, options: dict) -> dict:
    return dict(options) if options.get("economy") else {**AUTO_ADVANCED.get(module, {}), **options}


def _review_variants(scan, root: Path, llm: StructuredLLM) -> None:
    """Mirror of cli._variant_search for the web: for every confirmed finding, search the rest of the code
    base for the same vulnerable pattern, triage the candidates, and merge them in (deduped). `root` is passed
    explicitly because the web masks scan.target to "uploaded source" before the report is written. Runs once,
    over the ORIGINAL confirmed findings only, so the extra cost stays bounded."""
    from . import variant_search
    from .code_scan import add_variant_findings, triage_added_findings
    confirmed = [f for f in scan.findings if f.verdict == "true_positive"]
    if not confirmed:
        return
    seen = {(f.file, f.line) for f in scan.findings}
    candidates: list[Finding] = []
    for f in confirmed:
        for v in variant_search.find_variants(root, f, llm):
            loc = (v.file, v.line)
            if loc in seen:
                continue
            seen.add(loc)
            candidates.append(v)
    if not candidates:
        return
    problems = triage_added_findings(root, candidates, llm)
    scan.tool_errors += [f"variant search: {p}" for p in problems]
    scan.findings = add_variant_findings(scan.findings, candidates)


def run_module(module: str, files: ProjectFiles, policies: list[Policy], options: dict, llm: StructuredLLM | None,
               workdir: Path, latest: dict[str, dict | None]) -> Result:
    """`latest` maps module name -> latest finished run (used by pr and test for prior findings/threats)."""
    workdir.mkdir(parents=True, exist_ok=True)
    options = effective_options(module, options)
    agent = bool(options.get("agent")) and llm is not None
    lim = _agent_limits(options) if agent else {}
    runs: list[AgentRun] = []

    if module == "recommend":
        from .applicability import detect_profile
        profile = detect_profile(files.design if files.design.exists() else None,
                                 files.source if files.source.exists() else None)
        if agent:
            selected, run = agents.agent_recommend(project_summary(files), policies, llm, profile=profile, workdir=workdir,
                                                   level=int(options["level"]) if options.get("level") else None, **lim)
            if run is not None:
                runs.append(run)
        else:
            selected = recommend_policies(project_summary(files), policies, llm, profile=profile,
                                          level=int(options["level"]) if options.get("level") else None)
        by_id = {p.id: p for p in policies}
        md = ["# Recommended policies", "", f"{len(selected)} of {len(policies)} policies apply to this project.", "",
              "| Policy | Title | Why |", "|---|---|---|"]
        md += [f"| {s.policy_id} | {by_id[s.policy_id].title} | {s.reason.replace('|', '/')} |" for s in selected]
        res = Result("\n".join(md) + "\n", {"selected": [s.model_dump() for s in selected]})
        return _with_trace(res, *runs) if runs else res

    if module == "design":
        design = _require(files.design, "a design document")
        if agent:
            dr, run = agents.agent_design(design, llm, policies, **lim)
            return _with_trace(Result(report.design_markdown(dr, design.name, policies), dr.model_dump()), run)
        dr = review_design(design, llm, policies, guides=bool(options.get("guides")))
        return Result(report.design_markdown(dr, design.name, policies), dr.model_dump())

    if module == "threats":
        design = _require(files.design, "a design document")
        catalog = bool(options.get("catalog"))
        if agent:
            tm, run = agents.agent_threats(design, llm, catalog=catalog, **lim)
        else:
            tm, run = threat_model(design, llm, catalog=catalog, complete=bool(options.get("complete"))), None
        gaps = library_gaps(tm)
        res = Result(report.threats_markdown(tm, design.name, gaps), tm.model_dump() | {"library_gaps": gaps})
        return _with_trace(res, run) if run else res

    if module == "review":
        source = _require(files.source, "source code (zip)")
        threats = ThreatModel.model_validate(latest["threats"]["data"]) if latest.get("threats") else None
        checkpoint = workdir.parent.parent / "checkpoints" / "review"     # only the single-shot path writes it; the agent path has none
        if agent and not options.get("no_llm"):
            scan, run = agents.agent_review(source, llm, threats=threats, use_semgrep=not options.get("no_semgrep"),
                                            use_bandit=not options.get("no_bandit"),
                                            verify=bool(options.get("verify")),
                                            exclusions=options.get("exclusions") or None,
                                            use_secrets=not options.get("no_secrets"), skills=not options.get("no_skills"), **lim)
            runs.append(run)
        else:
            # per-file results survive a failed run (quota, network), so running the module again continues from there
            scan = scan_code(source, llm=llm if not options.get("no_llm") else None,
                             use_semgrep=not options.get("no_semgrep"), use_bandit=not options.get("no_bandit"),
                             second_pass=bool(options.get("second_pass")), verify=bool(options.get("verify")),
                             threats=threats if not options.get("no_llm") else None,
                             exclusions=options.get("exclusions") or None, hunt=_hunt_option(options),
                             use_secrets=not options.get("no_secrets"), candidate_rules=_candidate_option(options),
                             prior_ledger=((latest.get("review") or {}).get("data") or {}).get("ledger")
                             if options.get("incremental") else None,
                             checkpoint=checkpoint)
        shutil.rmtree(checkpoint, ignore_errors=True)   # reached only when the review finished; a failed one resumes
        if options.get("variants") and llm is not None and not options.get("no_llm"):
            try:
                _review_variants(scan, source, llm)
            except LLMRefusal as e:
                scan.tool_errors.append(f"variant search skipped: {e}")
        if llm is not None and not options.get("no_llm"):
            try:
                scan.checklist, _ = check_policies(policies, llm, code_root=source, findings=scan.findings)
            except LLMRefusal as e:
                scan.tool_errors.append(f"policy checklist skipped: {e}")
        scan.target = "uploaded source"  # do not leak server paths into the report
        data = asdict(scan) | {"findings": [f.model_dump() for f in scan.findings],
                               "checklist": [r.model_dump() for r in scan.checklist],
                               "usage": getattr(llm, "usage", None), "second_pass": bool(options.get("second_pass"))}
        res = Result(report.code_markdown(scan, policies), data, report.code_sarif(scan))
        return _with_trace(res, *runs) if runs else res

    if module == "pr":
        _require(files.source, "source code (the base version)")
        _require(files.patched, "a patched/PR version of the source code (zip)")
        repo = _make_pr_repo(files, workdir)
        known = _known_findings(latest.get("review"))
        if agent:
            review, change, run = agents.agent_pr(repo, "main", "pr", llm, policies, known, verify=bool(options.get("verify")),
                                                  exclusions=options.get("exclusions") or None, **lim)
            runs.append(run)
        else:
            review, change = review_pr(repo, "main", "pr", llm, policies, known, tiered=bool(options.get("tiered")),
                                       verify=bool(options.get("verify")), exclusions=options.get("exclusions") or None)
        if options.get("sast", True):          # free and deterministic, so on in every mode, economy included
            from .pr_sast import add_sast_comments
            add_sast_comments(review, change)
        res = Result(report.pr_markdown(review, change, {f.id: f for f in known}), review.model_dump())
        return _with_trace(res, *runs) if runs else res

    if module == "test":
        mode = options.get("mode", "inprocess")
        source = _require(files.source, "source code (zip)")
        if mode == "http":
            if not (source / "secai_target.yaml").exists():
                raise RunError("HTTP-mode tests need a secai_target.yaml at the root of the uploaded source "
                               "(start command, port, health check; see samples/vuln_shop/secai_target.yaml).")
        elif not (source / "secai_harness.py").exists():
            raise RunError("Dynamic tests need a secai_harness.py at the root of the uploaded source "
                           "(it sets up the app and seed data; see samples/vuln_shop/secai_harness.py), "
                           "or switch to HTTP mode with a secai_target.yaml.")
        review = latest.get("review")
        if not review:
            raise RunError("Run the code review first: security tests are generated from its findings.")
        findings = _known_findings(review)
        if policies:
            findings = filter_findings_by_policies(findings, policies)
        if not findings:
            raise RunError("No finding from the latest code review matches the selected policies "
                           "(matching is by CWE). Select more policies or run the code review with the LLM.")
        if shutil.which("docker") is None:
            raise RunError("Docker is required to run generated tests safely in a sandbox.")
        threats = ThreatModel.model_validate(latest["threats"]["data"]) if latest.get("threats") else None
        tests_dir = workdir / "security_tests"
        kw = dict(threats=threats, sandbox="docker", fixed=files.patched if files.patched.exists() else None,
                  mode=mode, max_requests=int(options.get("max_requests", 200)))
        if agent:
            results, not_testable, runs = agents.agent_tests(source, findings, llm, tests_dir, **kw, **lim)
        else:
            results, not_testable = security_test(source, findings, llm, tests_dir, **kw)
        outcomes = finding_outcomes([f.id for f in findings if f.reported], results, not_testable)
        data = {"results": [r.model_dump() | {"valid": r.valid} for r in results],
                "not_testable": [n.model_dump() for n in not_testable], "tested_findings": [f.id for f in findings],
                "finding_outcomes": outcomes}
        res = Result(report.tests_markdown(results, not_testable, tests_dir, outcomes), data)
        return _with_trace(res, *runs) if runs else res

    if module == "scan":
        scan_dir = workdir / "dynamic_scan"
        scan_url = str(options.get("url") or "").strip()
        if scan_url:
            # Black-box: scan a live URL directly, no source upload and no sandbox. The agent talks to the target
            # over a host-pinned transport with only http_request + run_oracle. It is agent-only (no source map
            # for the deterministic planner) and gated on an explicit authorisation tick - a live target is not
            # the isolated container a source build gives, so secai will not send a request without it.
            if not agent:
                raise RunError("Black-box URL scan is agent-only - turn on agent mode.")
            if not options.get("authorize"):
                raise RunError("Confirm you are authorised: a URL scan hits a LIVE target you must have permission "
                               "to security-test. secai will not send a request to it until you tick the box.")
            seed, description = _web_seed(options.get("seed"))
            scan_report, scan_run = agents.agent_scan(None, llm, [], scan_dir, base_url=scan_url, seed=seed,
                                                      description=description,
                                                      max_requests=int(options.get("max_requests", 400)),
                                                      skills=bool(options.get("skills")),
                                                      verify_tls=not options.get("insecure"),
                                                      request_timeout=float(options.get("timeout", 10.0)),
                                                      **_agent_limits(options))
            result = Result(report.scan_markdown(scan_report, scan_dir), scan_report.model_dump())
            return _with_trace(result, scan_run)
        source = _require(files.source, "source code (zip) containing secai_target.yaml")
        if not (source / "secai_target.yaml").exists():
            raise RunError("Dynamic scan needs a secai_target.yaml at the root of the uploaded source "
                           "(start command, port, health check, seed logins; see samples/vuln_shop/secai_target.yaml).")
        review = latest.get("review")
        entry_points = ((review or {}).get("data") or {}).get("entry_points") or []
        # The baseline (deterministic) scan plans its probes from module 4's attack-surface map, so it needs one;
        # agent mode discovers the surface itself (as the CLI's `scan --agent` does), so it runs without a prior
        # review. This mirrors cli.py, where only the non-agent path refuses an empty entry-point list.
        if not entry_points and not agent:
            raise RunError("Run the code review first: the baseline dynamic scan plans probes from its "
                           "attack-surface map (or use agent mode, which discovers the attack surface itself).")
        if shutil.which("docker") is None:
            raise RunError("Docker is required to run the scan safely in a sandbox.")
        if agent:
            # The web scan runs the planner (breadth-first over the attack surface) with its own raised budget,
            # not the single-loop agent_scan. Recompute lim against PLANNER_WEB_DEFAULTS so an unset max-tokens /
            # minutes / steps box falls back to the planner floor, while an explicit box value still wins.
            scan_lim = _agent_limits(options, PLANNER_WEB_DEFAULTS)
            scan_report, scan_runs = agents.agent_scan_planned(source, llm, entry_points, scan_dir,
                                                               max_requests=int(options.get("max_requests", 400)),
                                                               skills=bool(options.get("skills")), **scan_lim)
        else:
            scan_report, _runs = dynamic_scan(source, llm, entry_points, scan_dir, sandbox="docker",
                                              max_requests=int(options.get("max_requests", 400)),
                                              max_probes=int(options.get("max_probes", 60)),
                                              max_per_entry=int(options.get("max_probes_per_entry", 3)),
                                              rounds=int(options.get("rounds", 2)),
                                              specialize_by_category=bool(options.get("specialize")),
                                              skills=bool(options.get("skills")))
            scan_runs = []
        # The external DAST tool suite (nuclei, nikto, sqlmap, wapiti) runs against the same sandboxed target
        # automatically, in both modes: a model is not reliable about choosing to call run_scanner itself
        # (measured), so comprehensive coverage cannot depend on that choice. Its failure is a note, not a
        # crash of the scan - Docker's own absence was already checked above, before either path ran.
        if not options.get("no_external_tools"):
            from .external_scanners import run_external_scanners
            try:
                ext, tool_errors = run_external_scanners(source, workdir / "dynamic_scan_tools", start=len(scan_report.findings) + 1)
                scan_report.findings += ext
                scan_report.not_probed += [f"external tool note: {e}" for e in tool_errors]
            except Exception as e:  # tools are a bonus layer; their failure must not lose the probe-based report
                scan_report.not_probed.append(f"external tools skipped: {type(e).__name__}: {e}")
        result = Result(report.scan_markdown(scan_report, scan_dir), scan_report.model_dump())
        return _with_trace(result, *scan_runs) if scan_runs else result

    raise RunError(f"unknown module {module!r}")
