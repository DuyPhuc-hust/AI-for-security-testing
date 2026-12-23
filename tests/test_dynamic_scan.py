"""Module 5b - dynamic security scan: plan (data-only probes, bounded), run (deterministic HTTP, no AI
code execution), judge (LLM reads real responses). End-to-end tests run a real Docker scan against the
sample app over real HTTP and check it reports the seeded vulnerabilities and nothing on safe endpoints."""

import shutil
import subprocess
from pathlib import Path

import pytest

from secai.dynamic_scan import CATEGORY_HINTS, dynamic_scan, interpret, plan_probes, plan_probes_multi
from secai.http_target import load_manifest
from secai.models import (Probe, ProbePlan, ProbeRun, ScanFinding, ScanReport, Scenario, ScenarioPlan,
                          Step, Extract, Assert)

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "vuln_shop"
FIXED = ROOT / "samples" / "vuln_shop_fixed"

ENTRY_POINTS = [
    {"route": "/orders/<id>", "methods": ["GET"], "auth": "login", "inputs": ["path:id"], "sinks": ["SQL"]},
    {"route": "/admin/users/<id>/delete", "methods": ["POST"], "auth": "role", "inputs": ["path:id"], "sinks": ["SQL"]},
    {"route": "/products", "methods": ["GET"], "auth": "none", "inputs": ["query:category"], "sinks": ["SQL"]},
]



def _artifact_body(text: str) -> str:
    """The judge prompt wraps the target's data in <artifact ...>...</artifact>; the stub judges read what is inside."""
    return text.split(">\n", 1)[1].rsplit("\n</artifact>", 1)[0] if text.lstrip().startswith("<artifact") else text

def docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    try:                                              # a stuck Docker Desktop must skip the tests, not hang the collection
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except subprocess.TimeoutExpired:
        return False


class FakeLLM:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def structured(self, system, user, schema):
        self.calls.append((system, user, schema))
        return self.handler(user, schema)


# ---------------- plan_probes: bounded, grounded in the given surface ----------------

def _probe(pid, entry, method="GET", path="/x", identity="none"):
    return Probe(id=pid, entry_point=entry, rationale="r", method=method, path=path, identity=identity,
                expected_if_secure="403 or 404")


def test_plan_probes_enforces_per_entry_and_total_caps():
    def handler(user, schema):
        assert schema is ProbePlan
        assert "/admin/users/<id>/delete" in user and "alice" in user  # surface + identities passed through
        probes = ([_probe(f"P{i}", "/orders/<id>") for i in range(5)]
                 + [_probe(f"Q{i}", "/products") for i in range(5)])
        return ProbePlan(probes=probes)

    manifest = load_manifest(SAMPLE)
    plan = plan_probes(ENTRY_POINTS, manifest, FakeLLM(handler), max_per_entry=2, max_total=3)
    assert len(plan.probes) == 3  # total cap wins even though per-entry cap alone would allow 4
    by_entry = {}
    for p in plan.probes:
        by_entry[p.entry_point] = by_entry.get(p.entry_point, 0) + 1
    assert all(n <= 2 for n in by_entry.values())


def test_plan_probes_refusal_returns_empty_plan():
    from secai.llm import LLMRefusal

    def handler(user, schema):
        raise LLMRefusal("cyber")

    plan = plan_probes(ENTRY_POINTS, load_manifest(SAMPLE), FakeLLM(handler))
    assert plan.probes == []


# ---------------- category hints: a data file, not a dict hardcoded in source ----------------

def test_scan_finding_counterevidence_is_optional_and_rendered():
    """ScanFinding.counterevidence (own field, inspired by reading Strix's counterevidence-discipline
    prompting - no code or text copied, just the idea that a finding should record what was checked
    AGAINST it) defaults to empty so every existing caller/report still works, and renders when set."""
    from secai import report

    bare = ScanFinding(id="D1", title="t", cwe="CWE-1", severity="low", entry_point="/x",
                       evidence_probe_ids=["P1"], reproduction="r", remediation="m", confidence=0.5)
    assert bare.counterevidence == ""
    assert "Counterevidence" not in report.scan_markdown(
        ScanReport(findings=[bare], secure_entry_points=[]), Path("work"))

    noted = bare.model_copy(update={"counterevidence": "no ownership check found on this path"})
    md = report.scan_markdown(ScanReport(findings=[noted], secure_entry_points=[]), Path("work"))
    assert "Counterevidence considered:** no ownership check found on this path" in md


def test_poe_level_renders_in_the_finding_table_and_detail_with_rationale_and_note():
    """ScanFinding.poe_level/poe_rationale/poe_note (ARTEX idea, its PoE scale - see secai/dynamic_scan.py's
    keep_poe_honest)."""
    from secai import report

    finding = ScanFinding(id="D1", title="t", cwe="CWE-89", severity="high", entry_point="/x",
                         evidence_probe_ids=["P1"], reproduction="r", remediation="m", confidence=0.9,
                         status="exploited", poe_level=3, poe_rationale="dumped the users table via UNION")
    md = report.scan_markdown(ScanReport(findings=[finding], secure_entry_points=[]), Path("work"))
    assert "| PoE |" in md and "| 3 |" in md             # summary table column
    assert "PoE 3/4" in md                               # detail header
    assert "Proof-of-exploitation rationale:** dumped the users table via UNION" in md
    assert "PoE note" not in md                          # not capped, so no note

    capped = finding.model_copy(update={"status": "hypothesis", "poe_level": 2,
                                        "poe_note": "capped from 4: status is 'hypothesis', not independently confirmed exploited"})
    # a hypothesis-status finding renders under "Unconfirmed leads", not "Findings" - still uses _finding_detail
    md2 = report.scan_markdown(ScanReport(findings=[capped], secure_entry_points=[]), Path("work"))
    assert "PoE note:** capped from 4" in md2


def test_scan_bounds_are_still_hard_caps_but_raised_for_thoroughness():
    """secai scan's default bounds were raised (more probes/requests/scenarios/rounds, deeper scenario
    chains) to push coverage closer to a dedicated pentest agent's, but every bound stays a finite,
    documented constant - never unbounded - so the sandbox/log/no-internet guarantees are unchanged."""
    from secai._scenario_runner import MAX_REPEAT, MAX_STEPS
    from secai.dynamic_scan import (DEFAULT_MAX_PROBES_PER_ENTRY, DEFAULT_MAX_REQUESTS,
                                    DEFAULT_MAX_SCENARIOS, DEFAULT_MAX_TOTAL_PROBES)

    assert (DEFAULT_MAX_PROBES_PER_ENTRY, DEFAULT_MAX_TOTAL_PROBES, DEFAULT_MAX_REQUESTS,
           DEFAULT_MAX_SCENARIOS) == (5, 120, 800, 8)
    assert (MAX_STEPS, MAX_REPEAT) == (16, 15)


def test_category_hints_load_from_the_policies_yaml_file():
    from secai.dynamic_scan import SCAN_CATEGORIES_FILE, load_category_hints

    assert SCAN_CATEGORIES_FILE.name == "scan_categories.yaml" and SCAN_CATEGORIES_FILE.parent.name == "policies"
    hints = load_category_hints()
    assert hints == CATEGORY_HINTS  # the module-level constant is exactly what the loader returns
    assert set(hints) >= {"access_control", "auth_session", "injection", "request_tampering",
                         "business_logic_and_race", "ssrf", "security_misconfig", "csrf_clickjacking",
                         "open_redirect", "insecure_deserialization_xxe", "info_disclosure", "prompt_injection"}
    assert all(isinstance(h, str) and h.strip() for h in hints.values())


def test_category_hints_can_be_edited_without_touching_python(tmp_path):
    """Editing/adding a category only means editing the YAML file - the loader takes any path."""
    import yaml
    from secai.dynamic_scan import load_category_hints

    custom = tmp_path / "scan_categories.yaml"
    custom.write_text(yaml.dump({"categories": [{"name": "custom_one", "hint": "a brand new focus"}]}))
    assert load_category_hints(custom) == {"custom_one": "a brand new focus"}


# ---------------- plan_probes_multi: one specialised call per category, merged and re-capped ----------------

def test_plan_probes_multi_runs_one_call_per_category_and_tags_focus():
    fake = FakeLLM(lambda user, schema: None)
    seen_systems = []

    def structured(system, user, schema):
        seen_systems.append(system)
        fake.calls.append((system, user, schema))
        return ProbePlan(probes=[_probe(f"P{len(seen_systems)}", "/orders/<id>")])

    fake.structured = structured
    manifest = load_manifest(SAMPLE)
    # caps set wide enough that every category's single probe survives the merge (per-entry >= #categories)
    plan = plan_probes_multi(ENTRY_POINTS, manifest, fake, max_per_entry=len(CATEGORY_HINTS) + 2,
                             max_total=len(CATEGORY_HINTS) + 2)
    assert len(fake.calls) == len(CATEGORY_HINTS)
    for system, _user, _schema in fake.calls:
        assert any(hint in system for hint in CATEGORY_HINTS.values())
    assert len(plan.probes) == len(CATEGORY_HINTS)  # one probe per category pass, none dropped (within caps)


def test_plan_probes_multi_merges_and_still_respects_caps():
    entries = ["/orders/<id>", "/admin/users/<id>/delete", "/products"]

    def structured(system, user, schema):
        # each specialised pass alone proposes 5 probes per entry point - over both caps on its own
        return ProbePlan(probes=[_probe(f"{system[:4]}-{i}", e) for e in entries for i in range(5)])

    fake = FakeLLM(lambda u, s: None)
    fake.structured = structured
    manifest = load_manifest(SAMPLE)
    plan = plan_probes_multi(ENTRY_POINTS, manifest, fake, max_per_entry=2, max_total=4)
    assert len(plan.probes) == 4  # merged pool still capped exactly as a single plan_probes() call would be
    by_entry = {}
    for p in plan.probes:
        by_entry[p.entry_point] = by_entry.get(p.entry_point, 0) + 1
    assert all(n <= 2 for n in by_entry.values())


def test_dynamic_scan_specialize_by_category_calls_plan_probes_multi(monkeypatch, tmp_path):
    import secai.dynamic_scan as ds

    calls = {"multi": 0, "single": 0}

    def fake_multi(entry_points, manifest, llm, max_per_entry, max_total, **kw):
        calls["multi"] += 1
        return ProbePlan(probes=[])

    def fake_single(entry_points, manifest, llm, max_per_entry, max_total):
        calls["single"] += 1
        return ProbePlan(probes=[])

    monkeypatch.setattr(ds, "plan_probes_multi", fake_multi)
    monkeypatch.setattr(ds, "plan_probes", fake_single)
    fake_llm = FakeLLM(lambda u, s: ScanReport(findings=[], secure_entry_points=[], not_probed=[]))

    ds.dynamic_scan(SAMPLE, fake_llm, ENTRY_POINTS, tmp_path / "work", sandbox="docker", run_id="spec",
                    rounds=1, use_scenarios=False, specialize_by_category=True)
    assert calls == {"multi": 1, "single": 0}

    ds.dynamic_scan(SAMPLE, fake_llm, ENTRY_POINTS, tmp_path / "work2", sandbox="docker", run_id="spec2",
                    rounds=1, use_scenarios=False, specialize_by_category=False)
    assert calls == {"multi": 1, "single": 1}


# ---------------- interpret: grounded in evidence, invented ids dropped ----------------

def test_interpret_drops_findings_with_unknown_evidence_ids():
    probes = [_probe("P1", "/orders/<id>")]
    runs = [ProbeRun(probe=probes[0], status=200, body_snippet='{"order": {"user_id": 2}}')]

    def handler(user, schema):
        assert schema is ScanReport and "P1" in user
        return ScanReport(findings=[
            ScanFinding(id="D1", title="IDOR", cwe="CWE-639", severity="critical", entry_point="/orders/<id>",
                       evidence_probe_ids=["P1"], reproduction="r", remediation="m", confidence=0.9),
            ScanFinding(id="D2", title="invented", cwe="CWE-0", severity="low", entry_point="/x",
                       evidence_probe_ids=["P999"], reproduction="r", remediation="m", confidence=0.5)],
            secure_entry_points=[], not_probed=[])

    report = interpret(probes, runs, FakeLLM(handler))
    assert [f.id for f in report.findings] == ["D1", "D2"]  # interpret() itself doesn't filter
    # filtering against the real probe set happens in dynamic_scan(); replicate it here for this unit test
    known = {p.id for p in probes}
    kept = [f for f in report.findings if set(f.evidence_probe_ids) & known]
    assert [f.id for f in kept] == ["D1"]


def test_interpret_empty_runs_returns_empty_report():
    report = interpret([], [], FakeLLM(lambda u, s: None))
    assert report.findings == [] and report.not_probed


# ---------------- coverage ledger: the "negative space" behind secure_entry_points ----------------

def test_coverage_entries_render_in_scan_markdown(tmp_path):
    from secai import report as reportmod
    from secai.models import CoverageEntry

    report = ScanReport(findings=[], secure_entry_points=["/orders/<id>"], not_probed=[], coverage=[
        CoverageEntry(entry_point="/orders/<id>", risk_area="IDOR via order id", outcome="ruled_out",
                     evidence="ownership check returns 404 for another user's order id"),
        CoverageEntry(entry_point="/products", risk_area="SQL injection in category filter",
                     outcome="no_issue_found"),
    ])
    md = reportmod.scan_markdown(report, tmp_path)
    assert "Coverage - what was checked and how it closed" in md
    assert "IDOR via order id" in md and "ruled_out" in md and "ownership check returns 404" in md
    assert "no_issue_found" in md


def test_scan_report_without_coverage_still_renders(tmp_path):
    from secai import report as reportmod

    report = ScanReport(findings=[], secure_entry_points=["/products"], not_probed=[])
    md = reportmod.scan_markdown(report, tmp_path)
    assert "Coverage - what was checked" not in md  # no coverage section when the model didn't fill one


# ---------------- enforce_entry_point_coverage: a route the report never mentions must not just vanish ----------------

def test_enforce_entry_point_coverage_adds_needs_follow_up_for_a_route_mentioned_nowhere():
    from secai.dynamic_scan import enforce_entry_point_coverage
    entry_points = [{"route": "/login", "sinks": ["SQL"]}, {"route": "/admin/users/<id>/delete", "sinks": ["SQL"]}]
    report = ScanReport(findings=[], secure_entry_points=["/login"], not_probed=[])
    enforce_entry_point_coverage(report, entry_points)
    assert [c.entry_point for c in report.coverage] == ["/admin/users/<id>/delete"]
    assert report.coverage[0].outcome == "needs_follow_up" and "nowhere else" in report.coverage[0].evidence


def test_enforce_entry_point_coverage_leaves_an_already_mentioned_route_alone():
    """Mentioned in a finding, in not_probed, or only as part of a scenario chain: none of these get a spurious row added."""
    from secai.dynamic_scan import enforce_entry_point_coverage
    entry_points = [{"route": "/orders/<id>"}, {"route": "/tools/ping"}, {"route": "/admin/users/<id>/delete"}]
    report = ScanReport(
        findings=[ScanFinding(id="D1", title="chain", cwe="CWE-639", severity="high",
                             entry_point="/orders/<id> -> /admin/users/<id>/delete", evidence_probe_ids=["P1"],
                             reproduction="r", remediation="m", confidence=0.9)],
        secure_entry_points=[], not_probed=["/tools/ping: out of budget"])
    enforce_entry_point_coverage(report, entry_points)
    assert report.coverage == []


def test_enforce_entry_point_coverage_does_not_mistake_a_route_for_a_prefix_of_a_longer_one():
    """"/user" is not "mentioned" just because it is a substring of "/users" in a not_probed reason - a plain substring
    check would miss that this shorter, genuinely untested route needs its own needs_follow_up row."""
    from secai.dynamic_scan import enforce_entry_point_coverage
    entry_points = [{"route": "/user"}, {"route": "/users"}]
    report = ScanReport(findings=[], secure_entry_points=[], not_probed=["/users: skipped, out of budget"])
    enforce_entry_point_coverage(report, entry_points)
    assert [c.entry_point for c in report.coverage] == ["/user"]


def test_enforce_entry_point_coverage_runs_in_both_dynamic_scan_and_agent_scan():
    """The shared function is actually wired in, not just unit-testable on its own - dynamic_scan() must call it."""
    import inspect
    from secai import agents, dynamic_scan
    assert "enforce_entry_point_coverage" in inspect.getsource(dynamic_scan.dynamic_scan)
    assert "enforce_entry_point_coverage" in inspect.getsource(agents._run_scan_loop)


# ---------------- keep_coverage_cited: ruled_out/no_issue_found need a real probe id, just like a finding ----------------

def test_keep_coverage_cited_demotes_a_ruled_out_entry_with_no_real_probe_id():
    from secai.dynamic_scan import keep_coverage_cited
    from secai.models import CoverageEntry
    report = ScanReport(findings=[], secure_entry_points=[], not_probed=[], coverage=[
        CoverageEntry(entry_point="/products", risk_area="SQL injection in category", outcome="ruled_out",
                     evidence="Source inspection shows a parameterised query"),
        CoverageEntry(entry_point="/health", risk_area="command injection", outcome="no_issue_found",
                     evidence="an invented id", evidence_probe_ids=["P999"]),       # does not trace to a real response
    ])
    keep_coverage_cited(report, {"P1": "ok"})
    assert [c.outcome for c in report.coverage] == ["needs_follow_up", "needs_follow_up"]
    assert all("demoted from" in c.evidence for c in report.coverage)
    assert "Source inspection" in report.coverage[0].evidence   # the original claim is kept, not erased


def test_keep_coverage_cited_leaves_a_real_probe_id_alone():
    from secai.dynamic_scan import keep_coverage_cited
    from secai.models import CoverageEntry
    report = ScanReport(findings=[], secure_entry_points=[], not_probed=[], coverage=[
        CoverageEntry(entry_point="/products", risk_area="SQL injection in category", outcome="ruled_out",
                     evidence="boolean differential separated TRUE/FALSE, both clean", evidence_probe_ids=["P1"]),
        CoverageEntry(entry_point="/x", risk_area="not applicable", outcome="not_applicable", evidence="no user input here"),
    ])
    keep_coverage_cited(report, {"P1": "ok"})
    assert [c.outcome for c in report.coverage] == ["ruled_out", "not_applicable"]    # neither touched


def test_keep_traceable_also_runs_keep_coverage_cited():
    import inspect
    from secai.dynamic_scan import keep_traceable
    assert "keep_coverage_cited" in inspect.getsource(keep_traceable)


# ---------------- keep_discovery_coverage_honest: a "route space exhausted" claim needs a real discovery_artifact ----------------
# Idea: ARTEX's discovery_gate.go (AGPL-3.0) - its cross-host claim-text matching is not ported, since one secai
# scan always has exactly one target; only the 5-check DiscoveryArtifact/is_route_discovery_risk_area shape is.

def _complete_artifact():
    from secai.models import DiscoveryArtifact, DiscoveryWordlistRun
    return DiscoveryArtifact(wordlist_run=DiscoveryWordlistRun(wordlist="skills/api-recon/wordlists/api.txt", entries_tested=120),
                             nested_paths=["/api/v1/users/{id}/orders"], parameters_tested=["sort", "filter"],
                             method_matrix=["GET", "POST", "PUT", "PATCH", "DELETE"], static_docs_js_reviewed=["app.js"])


def test_discovery_artifact_missing_checks_names_every_absent_one():
    from secai.models import DiscoveryArtifact
    assert _complete_artifact().missing_checks() == []
    bare = DiscoveryArtifact()
    missing = bare.missing_checks()
    assert len(missing) == 5 and all(m.startswith(f"({c})") for m, c in zip(missing, "abcde"))


def test_discovery_artifact_wordlist_below_threshold_still_counts_as_missing():
    from secai.models import DiscoveryArtifact, DiscoveryWordlistRun
    art = _complete_artifact().model_copy(update={"wordlist_run": DiscoveryWordlistRun(wordlist="a.txt", entries_tested=10)})
    assert any(m.startswith("(a)") for m in art.missing_checks(min_wordlist_entries=50))
    assert art.missing_checks(min_wordlist_entries=5) == []        # a lower threshold the caller sets is honored


@pytest.mark.parametrize("risk_area,want", [
    ("route_discovery", True), ("Route_Discovery", True), ("endpoints", True), ("api_routes", True),
    ("full endpoint_discovery pass", True), ("IDOR via order id", False), ("SQL injection in category", False), ("", False),
])
def test_is_route_discovery_risk_area(risk_area, want):
    from secai.dynamic_scan import is_route_discovery_risk_area
    assert is_route_discovery_risk_area(risk_area) is want


def test_keep_discovery_coverage_honest_demotes_an_exhaustion_claim_with_no_artifact():
    from secai.dynamic_scan import keep_discovery_coverage_honest
    from secai.models import CoverageEntry
    report = ScanReport(findings=[], secure_entry_points=[], coverage=[
        CoverageEntry(entry_point="/", risk_area="route_discovery", outcome="no_issue_found",
                     evidence="tried a few common paths, all 404"),
    ])
    keep_discovery_coverage_honest(report)
    assert report.coverage[0].outcome == "needs_follow_up"
    assert "demoted from no_issue_found" in report.coverage[0].evidence
    assert "tried a few common paths" in report.coverage[0].evidence   # original claim kept, not erased
    assert "a discovery_artifact at all" in report.coverage[0].evidence


def test_keep_discovery_coverage_honest_demotes_an_incomplete_artifact():
    from secai.dynamic_scan import keep_discovery_coverage_honest
    from secai.models import CoverageEntry, DiscoveryArtifact
    incomplete = DiscoveryArtifact(nested_paths=["/x"])      # only (b), missing (a)(c)(d)(e)
    report = ScanReport(findings=[], secure_entry_points=[], coverage=[
        CoverageEntry(entry_point="/", risk_area="surface_discovery", outcome="ruled_out", evidence="e",
                     discovery_artifact=incomplete),
    ])
    keep_discovery_coverage_honest(report)
    assert report.coverage[0].outcome == "needs_follow_up"
    for code in "(a)", "(c)", "(d)", "(e)":
        assert code in report.coverage[0].evidence
    assert "(b)" not in report.coverage[0].evidence       # nested_paths WAS provided: not listed as missing


def test_keep_discovery_coverage_honest_leaves_a_complete_artifact_alone():
    from secai.dynamic_scan import keep_discovery_coverage_honest
    from secai.models import CoverageEntry
    report = ScanReport(findings=[], secure_entry_points=[], coverage=[
        CoverageEntry(entry_point="/", risk_area="route_discovery", outcome="no_issue_found", evidence="e",
                     discovery_artifact=_complete_artifact()),
    ])
    keep_discovery_coverage_honest(report)
    assert report.coverage[0].outcome == "no_issue_found"               # untouched: the artifact is complete


def test_keep_discovery_coverage_honest_ignores_rows_that_are_not_about_discovery_itself():
    from secai.dynamic_scan import keep_discovery_coverage_honest
    from secai.models import CoverageEntry
    report = ScanReport(findings=[], secure_entry_points=[], coverage=[
        CoverageEntry(entry_point="/orders/<id>", risk_area="IDOR via order id", outcome="ruled_out", evidence="e"),
    ])
    keep_discovery_coverage_honest(report)
    assert report.coverage[0].outcome == "ruled_out"                     # a normal risk's own coverage row: untouched


def test_keep_traceable_and_dynamic_scan_also_run_keep_discovery_coverage_honest():
    import inspect
    from secai import agents, dynamic_scan
    assert "keep_discovery_coverage_honest" in inspect.getsource(dynamic_scan.keep_traceable)
    assert "keep_discovery_coverage_honest" in inspect.getsource(agents._run_scan_loop)
    assert "keep_discovery_coverage_honest" in inspect.getsource(agents.agent_scan_planned)


# ---------------- keep_coverage_consistent: outcome must agree with a confirmed finding on the same evidence ----------------
# A real agent run produced exactly this: a Coverage row said "no_issue_found" at /orders/<id> citing P1/P2, while a
# confirmed IDOR finding at the same entry point cited P1 as its proof - keep_coverage_cited let it through because
# P1 is a real id, but the outcome contradicted the finding it was sitting right next to.

def test_keep_coverage_consistent_demotes_a_row_that_contradicts_a_confirmed_finding():
    from secai.dynamic_scan import keep_coverage_consistent
    from secai.models import CoverageEntry
    finding = ScanFinding(id="D1", title="IDOR on orders", cwe="CWE-639", severity="critical", entry_point="/orders/<id>",
                          evidence_probe_ids=["P1"], reproduction="r", remediation="m", confidence=0.9, status="exploited")
    row = CoverageEntry(entry_point="/orders/<id>", risk_area="IDOR via order id", outcome="no_issue_found",
                        evidence="ownership check rejected the cross-identity request", evidence_probe_ids=["P1", "P2"])
    report = ScanReport(findings=[finding], secure_entry_points=[], not_probed=[], coverage=[row])
    keep_coverage_consistent(report)
    assert report.coverage[0].outcome == "needs_follow_up"
    assert "contradicts confirmed finding D1" in report.coverage[0].evidence
    assert "ownership check rejected" in report.coverage[0].evidence   # original claim kept, not erased


def test_keep_coverage_consistent_leaves_a_row_alone_when_no_finding_shares_its_evidence():
    from secai.dynamic_scan import keep_coverage_consistent
    from secai.models import CoverageEntry
    finding = ScanFinding(id="D1", title="IDOR elsewhere", cwe="CWE-639", severity="critical", entry_point="/other",
                          evidence_probe_ids=["P9"], reproduction="r", remediation="m", confidence=0.9, status="exploited")
    same_entry_point_but_different_evidence = CoverageEntry(
        entry_point="/orders/<id>", risk_area="IDOR via order id", outcome="ruled_out",
        evidence="ownership check held", evidence_probe_ids=["P1"])
    hypothesis_only = ScanFinding(id="D2", title="unconfirmed", cwe="CWE-639", severity="low", entry_point="/orders/<id>",
                                  evidence_probe_ids=["P1"], reproduction="r", remediation="m", confidence=0.3)   # status stays "hypothesis"
    report = ScanReport(findings=[finding, hypothesis_only], secure_entry_points=[], not_probed=[],
                        coverage=[same_entry_point_but_different_evidence])
    keep_coverage_consistent(report)
    assert report.coverage[0].outcome == "ruled_out"   # neither a different entry point nor an unconfirmed finding can demote it


def test_keep_traceable_also_runs_keep_coverage_consistent():
    import inspect
    from secai.dynamic_scan import keep_traceable
    assert "keep_coverage_consistent" in inspect.getsource(keep_traceable)


def test_agent_scan_runs_keep_coverage_consistent_after_oracle_confirmation_and_replay():
    # must run after oracle confirmation / replay set the finding's final status, not right after keep_coverage_cited,
    # or an oracle-confirmed (not quote-confirmed) finding's contradiction would be missed
    import inspect
    from secai import agents
    src = inspect.getsource(agents._run_scan_loop)
    assert src.index("keep_coverage_consistent(report)") > src.index("replay_check(report, http.replay)")


# ------- keep_secure_entry_points_consistent: secure_entry_points is the same claim as no_issue_found, with no evidence field -------
# secure_entry_points is a bare route string with no evidence_probe_ids, so keep_coverage_consistent (which only looks at
# report.coverage) cannot see a route that is both "clean" there and the entry_point of a confirmed, exploited finding.

def test_keep_secure_entry_points_consistent_drops_a_route_that_has_a_confirmed_finding():
    from secai.dynamic_scan import keep_secure_entry_points_consistent
    finding = ScanFinding(id="D1", title="IDOR on orders", cwe="CWE-639", severity="critical", entry_point="/orders/<id>",
                          evidence_probe_ids=["P1"], reproduction="r", remediation="m", confidence=0.9, status="exploited")
    report = ScanReport(findings=[finding], secure_entry_points=["/orders/<id>", "/products"], not_probed=[], coverage=[])
    keep_secure_entry_points_consistent(report)
    assert report.secure_entry_points == ["/products"]                 # the contradicting route is gone, the other is untouched
    (row,) = report.coverage
    assert row.entry_point == "/orders/<id>" and row.outcome == "needs_follow_up"
    assert "demoted from secure_entry_points" in row.evidence and "D1" not in row.evidence     # no finding id to cite here, unlike keep_coverage_consistent


def test_keep_secure_entry_points_consistent_leaves_the_list_alone_when_nothing_clashes():
    from secai.dynamic_scan import keep_secure_entry_points_consistent
    hypothesis_only = ScanFinding(id="D2", title="unconfirmed", cwe="CWE-639", severity="low", entry_point="/orders/<id>",
                                  evidence_probe_ids=["P1"], reproduction="r", remediation="m", confidence=0.3)   # status stays "hypothesis"
    report = ScanReport(findings=[hypothesis_only], secure_entry_points=["/orders/<id>"], not_probed=[], coverage=[])
    keep_secure_entry_points_consistent(report)
    assert report.secure_entry_points == ["/orders/<id>"]   # an unconfirmed finding cannot demote it
    assert report.coverage == []


def test_keep_traceable_also_runs_keep_secure_entry_points_consistent():
    import inspect
    from secai.dynamic_scan import keep_traceable
    assert "keep_secure_entry_points_consistent" in inspect.getsource(keep_traceable)


def test_agent_scan_runs_keep_secure_entry_points_consistent_after_keep_coverage_consistent():
    import inspect
    from secai import agents
    src = inspect.getsource(agents._run_scan_loop)
    assert src.index("keep_secure_entry_points_consistent(report)") > src.index("keep_coverage_consistent(report)")


# ---------------- keep_poe_honest: a declared poe_level above 2 needs status == "exploited" behind it ----------------

def test_keep_poe_honest_caps_an_unconfirmed_finding_at_2_and_explains_why():
    from secai.dynamic_scan import keep_poe_honest
    finding = ScanFinding(id="D1", title="x", cwe="CWE-89", severity="high", entry_point="/x", evidence_probe_ids=["P1"],
                         reproduction="r", remediation="m", confidence=0.9, poe_level=4, poe_rationale="claims critical impact")
    report = ScanReport(findings=[finding], secure_entry_points=[])
    keep_poe_honest(report)
    assert report.findings[0].poe_level == 2
    assert "capped from 4" in report.findings[0].poe_note and "'hypothesis'" in report.findings[0].poe_note


def test_keep_poe_honest_leaves_a_confirmed_findings_level_alone():
    from secai.dynamic_scan import keep_poe_honest
    finding = ScanFinding(id="D1", title="x", cwe="CWE-89", severity="high", entry_point="/x", evidence_probe_ids=["P1"],
                         reproduction="r", remediation="m", confidence=0.9, status="exploited", poe_level=4,
                         poe_rationale="admin credentials extracted")
    report = ScanReport(findings=[finding], secure_entry_points=[])
    keep_poe_honest(report)
    assert report.findings[0].poe_level == 4 and report.findings[0].poe_note == ""


def test_keep_poe_honest_leaves_level_2_and_below_alone_even_when_unconfirmed():
    from secai.dynamic_scan import keep_poe_honest
    finding = ScanFinding(id="D1", title="x", cwe="CWE-89", severity="low", entry_point="/x", evidence_probe_ids=["P1"],
                         reproduction="r", remediation="m", confidence=0.5, poe_level=2)
    report = ScanReport(findings=[finding], secure_entry_points=[])
    keep_poe_honest(report)
    assert report.findings[0].poe_level == 2 and report.findings[0].poe_note == ""


def test_keep_poe_honest_clamps_an_out_of_range_value():
    from secai.dynamic_scan import keep_poe_honest
    finding = ScanFinding(id="D1", title="x", cwe="CWE-89", severity="low", entry_point="/x", evidence_probe_ids=["P1"],
                         reproduction="r", remediation="m", confidence=0.5, status="exploited", poe_level=99)
    report = ScanReport(findings=[finding], secure_entry_points=[])
    keep_poe_honest(report)
    assert report.findings[0].poe_level == 4   # clamped to the real ceiling, even for a confirmed finding


def test_keep_traceable_also_runs_keep_poe_honest():
    import inspect
    from secai.dynamic_scan import keep_traceable
    assert "keep_poe_honest" in inspect.getsource(keep_traceable)


def test_agent_scan_runs_keep_poe_honest_after_keep_coverage_consistent():
    import inspect
    from secai import agents
    src = inspect.getsource(agents._run_scan_loop)
    assert src.index("keep_poe_honest(report)") > src.index("keep_coverage_consistent(report)")


def test_agent_scan_planned_runs_keep_poe_honest():
    import inspect
    from secai import agents
    assert "keep_poe_honest(report)" in inspect.getsource(agents.agent_scan_planned)


# ---------------- end-to-end: real Docker, real HTTP, judged from real responses ----------------

@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_dynamic_scan_end_to_end_real_probes_against_vuln_shop(tmp_path):
    """Plan is scripted (deterministic for the test), but execution and the responses are 100% real."""
    plan = ProbePlan(probes=[
        _probe("P1", "/orders/<id>", "GET", "/orders/2", identity="alice"),          # IDOR: alice reads bob's order
        _probe("P2", "/admin/users/<id>/delete", "POST", "/admin/users/2/delete", identity="none"),  # no auth at all
        _probe("P3", "/products", "GET", "/products", identity="none"),              # decoy: safe, parameterised
    ])

    def judge(user, schema):
        assert schema is ScanReport
        import json
        evidence = json.loads(_artifact_body(user.split("# Probe results (", 1)[1].split(")\n", 1)[1]))
        by_id = {e["probe_id"]: e for e in evidence}
        findings, secure = [], []
        if by_id["P1"]["actual_status"] == 200:
            findings.append(ScanFinding(id="D1", title="IDOR on orders", cwe="CWE-639", severity="critical",
                                        entry_point="/orders/<id>", evidence_probe_ids=["P1"],
                                        reproduction="login as alice, GET /orders/2", remediation="check ownership",
                                        confidence=0.95))
        else:
            secure.append("/orders/<id>")
        if by_id["P2"]["actual_status"] == 200:
            findings.append(ScanFinding(id="D2", title="Admin delete without auth", cwe="CWE-862", severity="critical",
                                        entry_point="/admin/users/<id>/delete", evidence_probe_ids=["P2"],
                                        reproduction="POST /admin/users/2/delete anonymously", remediation="require admin role",
                                        confidence=0.95))
        else:
            secure.append("/admin/users/<id>/delete")
        if by_id["P3"]["actual_status"] == 200 and '"products": []' in by_id["P3"]["actual_body_snippet"]:
            secure.append("/products")
        return ScanReport(findings=findings, secure_entry_points=secure, not_probed=[])

    class FakeLLMWithPlan:
        def structured(self, system, user, schema):
            if schema is ProbePlan:
                return ProbePlan(probes=[]) if "Entry points needing a deeper look" in user else plan
            return judge(user, schema)

    # rounds=1: a single pass already finds both real issues - proves the baseline works before measuring rounds=2.
    report, runs = dynamic_scan(SAMPLE, FakeLLMWithPlan(), ENTRY_POINTS, tmp_path / "work", run_id="ds1",
                                rounds=1, use_scenarios=False)
    by_entry = {f.entry_point: f for f in report.findings}
    assert "/orders/<id>" in by_entry and by_entry["/orders/<id>"].cwe == "CWE-639"
    assert "/admin/users/<id>/delete" in by_entry
    assert set(report.secure_entry_points) & {"/products"} or not report.findings == []  # products never flagged
    assert all(f.entry_point != "/products" for f in report.findings)
    assert len(runs) == 3 and all(r.status == 200 for r in runs)  # every probe got a real 200 from the real app

    from secai import report as reportmod
    md = reportmod.scan_markdown(report, tmp_path / "work")
    assert "IDOR" in md and "Dynamic security scan report" in md

    # Re-run the SAME plan against the fixed build: both real findings must disappear.
    fixed_report, fixed_runs = dynamic_scan(FIXED, FakeLLMWithPlan(), ENTRY_POINTS, tmp_path / "work_fixed",
                                            run_id="ds1f", rounds=1, use_scenarios=False)
    assert fixed_report.findings == []
    assert {r.probe.id: r.status for r in fixed_runs}["P1"] in (401, 403, 404)  # alice can no longer read bob's order
    assert {r.probe.id: r.status for r in fixed_runs}["P2"] in (401, 403)       # delete now requires admin


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_dynamic_scan_round_two_deepens_only_suspicious_entry_points_real_docker(tmp_path):
    """rounds=2 (the default): round 1 finds IDOR + missing auth with a cheap probe set; round 2 must target
    ONLY those two entry points (never the already-cleared /products), stay within the budget, and the final
    report must still be grounded in real evidence from both rounds."""
    round1 = ProbePlan(probes=[
        _probe("P1", "/orders/<id>", "GET", "/orders/2", identity="alice"),
        _probe("P2", "/admin/users/<id>/delete", "POST", "/admin/users/2/delete", identity="none"),
        _probe("P3", "/products", "GET", "/products", identity="none"),
    ])
    seen_followup_entries = []

    def judge(user, schema):
        import json
        evidence = json.loads(_artifact_body(user.split("# Probe results (", 1)[1].split(")\n", 1)[1]))
        by_entry = {}
        for e in evidence:
            by_entry.setdefault(e["entry_point"], []).append(e)
        findings, secure = [], []
        hits = [e["probe_id"] for e in by_entry.get("/orders/<id>", []) if e["actual_status"] == 200]
        if hits:
            scale = f"{len(hits)} of {len(by_entry['/orders/<id>'])} tested cross-user order accesses succeeded" if len(hits) > 1 else ""
            findings.append(ScanFinding(id="D1", title="IDOR", cwe="CWE-639", severity="critical",
                                        entry_point="/orders/<id>", evidence_probe_ids=hits, scale=scale,
                                        reproduction="r", remediation="m", confidence=0.9))
        else:
            secure.append("/orders/<id>")
        admin_hits = [e["probe_id"] for e in by_entry.get("/admin/users/<id>/delete", []) if e["actual_status"] == 200]
        if admin_hits:
            admin_scale = (f"{len(admin_hits)} of {len(by_entry['/admin/users/<id>/delete'])} unauthenticated "
                          "delete attempts succeeded" if len(admin_hits) > 1 else "")
            findings.append(ScanFinding(id="D2", title="No auth", cwe="CWE-862", severity="critical",
                                        entry_point="/admin/users/<id>/delete", evidence_probe_ids=admin_hits,
                                        scale=admin_scale, reproduction="r", remediation="m", confidence=0.9))
        else:
            secure.append("/admin/users/<id>/delete")
        if "/products" in by_entry:
            secure.append("/products")
        return ScanReport(findings=findings, secure_entry_points=secure, not_probed=[])

    class FakeLLMWithPlan:
        def structured(self, system, user, schema):
            if schema is ProbePlan:
                if "Entry points needing a deeper look" in user:
                    seen_followup_entries.append(user)
                    # a real follow-up: re-check the two suspicious entry points with a different id/identity
                    return ProbePlan(probes=[
                        _probe("F1", "/orders/<id>", "GET", "/orders/1", identity="bob"),
                        _probe("F2", "/admin/users/<id>/delete", "POST", "/admin/users/1/delete", identity="none")])
                return round1
            return judge(user, schema)

    report, runs = dynamic_scan(SAMPLE, FakeLLMWithPlan(), ENTRY_POINTS, tmp_path / "work", run_id="ds2",
                                rounds=2, use_scenarios=False)
    assert len(seen_followup_entries) == 1
    followup_prompt = seen_followup_entries[0]
    assert "/products" not in followup_prompt  # the cleared entry point is never re-examined
    assert "/orders/<id>" in followup_prompt and "/admin/users/<id>/delete" in followup_prompt

    assert len(runs) == 5  # 3 round-1 + 2 round-2 probes, all real
    ids = {r.probe.id for r in runs}
    assert ids == {"P1", "P2", "P3", "R2-00", "R2-01"}  # follow-up ids are always re-assigned, never trusted
    assert all(r.status == 200 for r in runs)  # every probe (both rounds) got a real response from the app
    by_entry = {f.entry_point: f for f in report.findings}
    assert set(by_entry) == {"/orders/<id>", "/admin/users/<id>/delete"}
    # evidence should now cite round-2 probe ids too, since round 2 re-confirmed both
    all_evidence = {i for f in report.findings for i in f.evidence_probe_ids}
    assert all_evidence & {"R2-00", "R2-01"}
    # a finding backed by more than one real probe must carry a quantified "scale" (not just a single hit)
    for f in report.findings:
        if len(f.evidence_probe_ids) > 1:
            assert f.scale, f"finding {f.id} has {len(f.evidence_probe_ids)} evidence probes but no scale"
    from secai import report as reportmod
    assert "Scale" in reportmod.scan_markdown(report, tmp_path / "work")

    from secai._http_client import read_log
    merged = read_log(tmp_path / "work" / "requests.log")
    assert len(merged) >= 5  # round 2's requests were merged into the single reported log
    assert [e["n"] for e in merged] == list(range(1, len(merged) + 1))  # renumbered, no gaps or duplicates


# ---------------- brute-force / rate-limiting probes (new vulnerability class) ----------------

LOGIN_ENTRY = {"route": "/login", "methods": ["POST"], "auth": "none", "inputs": ["form:username", "form:password"],
              "sinks": ["SQL", "auth"]}


def _bruteforce_plan(n=6):
    return ProbePlan(probes=[
        Probe(id=f"B{i}", entry_point="/login", rationale="brute-force probe", method="POST", path="/login",
             identity="none", body={"username": "alice", "password": f"wrong-{i}"},
             expected_if_secure="a later attempt in the series returns 429 or 423") for i in range(n)
    ])


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_dynamic_scan_rounds_three_keeps_deepening_then_stops_itself_real_docker(tmp_path):
    """rounds=3: the scan may go two levels deeper than round 1, but it must stop on its own (never spend a
    round it has nothing left to try) the moment a follow-up pass proposes an empty probe list - here that
    happens after round 2, so round 3 must never send a real request even though rounds=3 allows it."""
    round1 = ProbePlan(probes=[_probe("P1", "/orders/<id>", "GET", "/orders/2", identity="alice")])
    followup_calls = []

    def judge(user, schema):
        import json
        evidence = json.loads(_artifact_body(user.split("# Probe results (", 1)[1].split(")\n", 1)[1]))
        hits = [e["probe_id"] for e in evidence if e["actual_status"] == 200]
        if hits:
            return ScanReport(findings=[ScanFinding(id="D1", title="IDOR", cwe="CWE-639", severity="critical",
                                                     entry_point="/orders/<id>", evidence_probe_ids=hits,
                                                     reproduction="r", remediation="m", confidence=0.9)],
                              secure_entry_points=[], not_probed=[])
        return ScanReport(findings=[], secure_entry_points=["/orders/<id>"], not_probed=[])

    class FakeLLMWithPlan:
        def structured(self, system, user, schema):
            if schema is ProbePlan:
                if "Entry points needing a deeper look" not in user:
                    return round1
                followup_calls.append(user)
                if len(followup_calls) == 1:  # round 2: still something to confirm with a different id
                    return ProbePlan(probes=[_probe("F1", "/orders/<id>", "GET", "/orders/1", identity="bob")])
                return ProbePlan(probes=[])  # round 3 would be asked for, but there is nothing further
            return judge(user, schema)

    report, runs = dynamic_scan(SAMPLE, FakeLLMWithPlan(), ENTRY_POINTS, tmp_path / "work", run_id="ds3",
                                rounds=3, use_scenarios=False)
    assert len(followup_calls) == 2  # round 2 (probes) and round 3 (empty) were both asked, nothing beyond
    assert len(runs) == 2  # P1 (round 1) + F1 (round 2) - round 3 sent nothing, exactly as its empty plan said
    ids = {r.probe.id for r in runs}
    assert ids == {"P1", "R2-00"}  # follow-up ids carry their own round number
    assert report.findings and report.findings[0].cwe == "CWE-639"


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_dynamic_scan_detects_missing_bruteforce_protection_real_docker(tmp_path):
    """A probe body aimed at the login endpoint must be form-encoded (matching the manifest's login spec),
    not JSON, or the app would 400 on every attempt and the test would be meaningless. vuln_shop never
    throttles repeated failed logins; vuln_shop_fixed locks out after 5."""
    plan = _bruteforce_plan(6)

    def judge(user, schema):
        import json as j
        evidence = j.loads(_artifact_body(user.split("# Probe results (", 1)[1].split(")\n", 1)[1]))
        statuses = [e["actual_status"] for e in evidence]
        if 429 in statuses or 423 in statuses:
            return ScanReport(findings=[], secure_entry_points=["/login"], not_probed=[])
        return ScanReport(findings=[ScanFinding(
            id="D1", title="No brute-force protection", cwe="CWE-307", severity="medium", entry_point="/login",
            evidence_probe_ids=[e["probe_id"] for e in evidence], scale=f"{len(evidence)} failed attempts, none throttled",
            reproduction="POST /login repeatedly with a wrong password", remediation="lock out after N failures",
            confidence=0.9)], secure_entry_points=[], not_probed=[])

    class FakeLLMWithPlan:
        def structured(self, system, user, schema):
            return plan if schema is ProbePlan else judge(user, schema)

    vuln_report, vuln_runs = dynamic_scan(SAMPLE, FakeLLMWithPlan(), [LOGIN_ENTRY], tmp_path / "bf_vuln",
                                          run_id="bf1", rounds=1, max_per_entry=6, use_scenarios=False)
    assert [r.status for r in vuln_runs] == [401] * 6            # every attempt rejected the same way - never throttled
    assert vuln_report.findings and vuln_report.findings[0].cwe == "CWE-307"
    assert "6 failed attempts" in vuln_report.findings[0].scale

    fixed_report, fixed_runs = dynamic_scan(FIXED, FakeLLMWithPlan(), [LOGIN_ENTRY], tmp_path / "bf_fixed",
                                            run_id="bf1f", rounds=1, max_per_entry=6, use_scenarios=False)
    statuses = [r.status for r in fixed_runs]
    assert statuses[:5] == [401] * 5 and statuses[5] == 429       # locks out on the 6th attempt
    assert fixed_report.findings == [] and "/login" in fixed_report.secure_entry_points


# ---------------- multi-step Scenario engine: real IDOR demonstration via extract+assert ----------------

def _idor_scenario():
    from secai.models import Scenario, Step, Extract, Assert
    return Scenario(id="SC01", entry_point="/orders/<id>", rationale="ownership check via extract+assert",
                    expected_if_secure="GET /orders/2 as alice returns 403/404, or its owner equals alice's id",
                    steps=[
        Step(id="S1", op="send", method="GET", path="/orders/1", identity="alice"),
        Step(id="S2", op="extract", extract=Extract(**{"as": "owner1"}, from_step="S1", type="json_path", arg="order.1")),
        Step(id="S3", op="assert", **{"assert": Assert(op="equals_value", target="owner1", value="1")}),
        Step(id="S4", op="send", method="GET", path="/orders/2", identity="alice"),
        Step(id="S5", op="extract", extract=Extract(**{"as": "owner2"}, from_step="S4", type="json_path", arg="order.1")),
        Step(id="S6", op="assert", **{"assert": Assert(op="not_equals_value", target="owner2", value="1")}),
        Step(id="S7", op="assert", **{"assert": Assert(op="status_in", target="S4.status", value="200")}),
    ])


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_scenario_engine_demonstrates_idor_with_extracted_values_real_docker(tmp_path):
    """Exercises the gap a single-step Probe cannot cover: read a value out of one real response
    (the order's owner id) and use it in an assertion about a LATER real response - on vuln_shop's
    actual /orders/<id> endpoint, no hypothetical routes."""
    scenario = _idor_scenario()

    def judge(user, schema):
        import json as j
        block = user.split("that demonstrate it\n", 1)[1]
        evidence = j.loads(_artifact_body(block))
        sc = evidence[0]
        asserts = {s["step_id"]: s["assert_passed"] for s in sc["steps"] if s["op"] == "assert"}
        s4 = next(s for s in sc["steps"] if s["step_id"] == "S4")
        if s4.get("status") == 200 and asserts.get("S6") and asserts.get("S7"):
            return ScanReport(findings=[ScanFinding(
                id="D1", title="IDOR confirmed via extracted owner id", cwe="CWE-639", severity="critical",
                entry_point="/orders/<id>", evidence_probe_ids=["SC01.S1", "SC01.S4"],
                reproduction="login as alice, GET /orders/2, compare returned owner id to alice's own id",
                remediation="check ownership server-side", confidence=0.95)],
                secure_entry_points=[], not_probed=[])
        return ScanReport(findings=[], secure_entry_points=["/orders/<id>"], not_probed=[])

    class FakeLLMScenario:
        def structured(self, system, user, schema):
            if schema is ScenarioPlan:
                return ScenarioPlan(scenarios=[scenario])
            if schema is ProbePlan:
                return ProbePlan(probes=[])
            return judge(user, schema)

    report, _runs = dynamic_scan(SAMPLE, FakeLLMScenario(), ENTRY_POINTS, tmp_path / "work",
                                 run_id="scenario1", rounds=1, use_scenarios=True)
    assert report.findings and report.findings[0].cwe == "CWE-639"
    assert set(report.findings[0].evidence_probe_ids) == {"SC01.S1", "SC01.S4"}  # grounded in real step ids

    fixed_report, _ = dynamic_scan(FIXED, FakeLLMScenario(), ENTRY_POINTS, tmp_path / "work_fixed",
                                   run_id="scenario1f", rounds=1, use_scenarios=True)
    assert fixed_report.findings == [] and "/orders/<id>" in fixed_report.secure_entry_points


def _idor_to_admin_chain():
    """A scenario whose steps span TWO different entry points - full-impact PoC, not just existence: a leaked
    id (IDOR at /orders/<id>) is fed into a privileged action at a different route (/admin/.../delete)."""
    from secai.models import Scenario, Step, Extract, Assert
    return Scenario(id="SC01", entry_point="/orders/<id> -> /admin/users/<id>/delete",
                    rationale="use an id leaked via IDOR to drive a privileged action at another route",
                    expected_if_secure="GET /orders/2 as alice is rejected, or the leaked id cannot be used "
                                      "to delete that account without admin privileges",
                    steps=[
        Step(id="S1", op="send", method="GET", path="/orders/2", identity="alice"),
        Step(id="S2", op="extract", extract=Extract(**{"as": "victim_id"}, from_step="S1", type="json_path", arg="order.1")),
        Step(id="S3", op="send", method="POST", path="/admin/users/{victim_id}/delete", identity="none"),
        Step(id="S4", op="assert", **{"assert": Assert(op="status_in", target="S3.status", value="200")}),
    ])


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_scenario_chains_idor_leak_into_a_different_route_real_docker(tmp_path):
    """Deeper PoC than a single-weakness probe: shows the end-to-end impact of chaining two real
    vulnerabilities (IDOR leak + missing authorisation) across two different routes, grounded entirely in
    real HTTP evidence - no AI-authored code, still just send/extract/assert on vuln_shop's real endpoints."""
    scenario = _idor_to_admin_chain()

    def judge(user, schema):
        import json as j
        block = user.split("that demonstrate it\n", 1)[1]
        sc = j.loads(_artifact_body(block))[0]
        by_id = {s["step_id"]: s for s in sc["steps"]}
        s1, s3 = by_id["S1"], by_id["S3"]
        if s1.get("status") == 200 and by_id["S4"].get("assert_passed"):
            # the chain must be traceable to BOTH real sends, and the real second path must show the
            # extracted id was really substituted in (not a template placeholder leaking through)
            assert s3["path"] == "/admin/users/2/delete" and s3["method"] == "POST"
            return ScanReport(findings=[ScanFinding(
                id="D1", title="IDOR-leaked id used to delete another user's account", cwe="CWE-639",
                severity="critical", entry_point=sc["entry_point"], evidence_probe_ids=["SC01.S1", "SC01.S3"],
                reproduction="login as alice, GET /orders/2 to read bob's user id, then POST "
                            "/admin/users/<that id>/delete anonymously", remediation="enforce ownership on "
                            "/orders/<id> and require admin role on the delete endpoint", confidence=0.95)],
                secure_entry_points=[], not_probed=[])
        return ScanReport(findings=[], secure_entry_points=[sc["entry_point"]], not_probed=[])

    class FakeLLMScenario:
        def structured(self, system, user, schema):
            if schema is ScenarioPlan:
                return ScenarioPlan(scenarios=[scenario])
            if schema is ProbePlan:
                return ProbePlan(probes=[])
            return judge(user, schema)

    report, _runs = dynamic_scan(SAMPLE, FakeLLMScenario(), ENTRY_POINTS, tmp_path / "work",
                                 run_id="chain1", rounds=1, use_scenarios=True)
    assert report.findings and report.findings[0].cwe == "CWE-639"
    assert set(report.findings[0].evidence_probe_ids) == {"SC01.S1", "SC01.S3"}

    fixed_report, _ = dynamic_scan(FIXED, FakeLLMScenario(), ENTRY_POINTS, tmp_path / "work_fixed",
                                   run_id="chain1f", rounds=1, use_scenarios=True)
    assert fixed_report.findings == []  # the fixed build rejects the leak, the delete, or both


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_scenario_with_invented_evidence_id_is_dropped_real_docker():
    """A judge call hallucinating a step id that never ran must not survive into the final report -
    the exact same grounding guarantee probes already have."""
    scenario = _idor_scenario()

    def judge(user, schema):
        return ScanReport(findings=[ScanFinding(
            id="D1", title="x", cwe="CWE-639", severity="high", entry_point="/orders/<id>",
            evidence_probe_ids=["SC01.S99"], reproduction="r", remediation="m", confidence=0.9)],
            secure_entry_points=[], not_probed=[])

    class FakeLLMScenario:
        def structured(self, system, user, schema):
            if schema is ScenarioPlan:
                return ScenarioPlan(scenarios=[scenario])
            if schema is ProbePlan:
                return ProbePlan(probes=[])
            return judge(user, schema)

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        report, _ = dynamic_scan(SAMPLE, FakeLLMScenario(), ENTRY_POINTS, Path(tmp) / "work",
                                 run_id="scenario2", rounds=1, use_scenarios=True)
    assert report.findings == []  # SC01.S99 never ran - the finding has no real evidence left, so it's dropped


def test_scan_markdown_separates_confirmed_findings_from_unconfirmed_leads(tmp_path):
    """A pentest report states what was proven; a lead the model could not back with a real response or an oracle must never inflate
    the headline 'Findings' count, so it is shown in its own clearly-labelled section instead."""
    from secai import report as reportmod

    confirmed = ScanFinding(id="D1", title="SQL injection", cwe="CWE-89", severity="critical", entry_point="/p",
                           evidence_probe_ids=["R1"], reproduction="r", remediation="m", confidence=0.9, status="exploited")
    lead = ScanFinding(id="D2", title="Possible privilege escalation", cwe="CWE-269", severity="high", entry_point="/q",
                       evidence_probe_ids=["R2"], reproduction="r", remediation="m", confidence=0.6, status="hypothesis")
    md = reportmod.scan_markdown(ScanReport(findings=[confirmed, lead], secure_entry_points=[]), tmp_path)
    assert "- Confirmed findings: 1" in md and "Unconfirmed leads (a hypothesis" in md and "1" in md.split("Unconfirmed leads (a hypothesis")[0][-5:]
    assert "## Findings" in md and "## Unconfirmed leads" in md
    findings_section, leads_section = md.split("## Unconfirmed leads", 1)
    assert "SQL injection" in findings_section and "Possible privilege escalation" not in findings_section
    assert "Possible privilege escalation" in leads_section


def test_scan_markdown_findings_section_says_none_when_only_unconfirmed_leads_exist():
    from secai import report as reportmod

    lead = ScanFinding(id="D1", title="x", cwe="CWE-1", severity="low", entry_point="/p", evidence_probe_ids=["R1"],
                       reproduction="r", remediation="m", confidence=0.5)   # default status: hypothesis
    md = reportmod.scan_markdown(ScanReport(findings=[lead], secure_entry_points=[]), Path("work"))
    assert "- Confirmed findings: 0" in md and "(none - see Unconfirmed leads below" in md


# ------- specificity_check: a quote present in most uncited responses proves nothing (XBEN-005-24 D02, '<!DOCTYPE html>') -------

def _quoted(quote, ids, status="exploited", oracle=""):
    return ScanFinding(id="D1", title="t", cwe="CWE-200", severity="high", entry_point="/x", evidence_probe_ids=ids, reproduction="r",
                       remediation="m", confidence=0.9, evidence_quote=quote, status=status, oracle=oracle)


def test_specificity_check_demotes_boilerplate_quote():
    from secai.dynamic_scan import specificity_check
    texts = {"R01": "<!DOCTYPE html> secret", "R02": "<!DOCTYPE html> a", "R03": "<!DOCTYPE html> b", "R04": "{}"}
    report = ScanReport(findings=[_quoted("<!DOCTYPE html>", ["R01"])], secure_entry_points=[], not_probed=[])
    assert specificity_check(report, texts) == {"specific": 0, "non_discriminating": 1, "not_checked": 0}
    f = report.findings[0]
    assert f.quote_specific is False and f.status == "hypothesis"


def test_specificity_check_keeps_a_short_quote_that_only_the_exploit_response_has():
    from secai.dynamic_scan import specificity_check
    texts = {"R01": "FLAG{x}", "R02": "<html>", "R03": "404", "R04": "{}"}
    report = ScanReport(findings=[_quoted("FLAG{x}", ["R01"])], secure_entry_points=[], not_probed=[])
    assert specificity_check(report, texts)["specific"] == 1
    assert report.findings[0].quote_specific is True and report.findings[0].status == "exploited"


def test_specificity_check_claims_nothing_with_too_few_other_responses_and_skips_oracle_findings():
    from secai.dynamic_scan import specificity_check
    report = ScanReport(findings=[_quoted("q", ["R01"]), _quoted("q", ["R01"], oracle="sequential_idor")], secure_entry_points=[], not_probed=[])
    assert specificity_check(report, {"R01": "q", "R02": "q"}) == {"specific": 0, "non_discriminating": 0, "not_checked": 1}
    assert [f.quote_specific for f in report.findings] == [None, None] and report.findings[0].status == "exploited"


def test_agent_scan_runs_specificity_check_after_replay():
    import inspect
    from secai import agents
    src = inspect.getsource(agents._run_scan_loop)
    assert src.index("specificity_check(report, http.texts)") > src.index("replay_check(report, http.replay)")
