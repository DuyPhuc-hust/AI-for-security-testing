"""secai/exploration_graph.py: the ARTEX-inspired dual asset/exploration graph, built deterministically by code
from a scan's already-verified records (never from the model's own account of what it did)."""

from types import SimpleNamespace

from secai.exploration_graph import Graph, build_from_scan
from secai.models import CoverageEntry, ScanFinding, ScanReport
from secai.oracles import OracleResult


def _http(oracle_results, users=("alice", "bob")):
    return SimpleNamespace(oracle_results=oracle_results, seed={"users": {u: {} for u in users}})


ENTRY_POINTS = [{"route": "/profile"}, {"route": "/admin/users"}]


def test_build_from_scan_creates_one_asset_per_entry_point_and_identity():
    g = build_from_scan(ScanReport(findings=[], secure_entry_points=[]), _http([]), ENTRY_POINTS)
    assert {a.label for a in g.assets.values() if a.kind == "entry_point"} == {"/profile", "/admin/users"}
    assert {a.label for a in g.assets.values() if a.kind == "identity"} == {"alice", "bob"}


def test_confirmed_oracle_is_a_fact_not_confirmed_is_an_intent_anchored_to_its_route():
    confirmed = OracleResult("confirmed", "mass_assignment", "role=admin took effect at /profile", requests=["R01"])
    not_confirmed = OracleResult("not_confirmed", "sql_boolean", "no split seen at /admin/users", requests=["R02"])
    g = build_from_scan(ScanReport(findings=[], secure_entry_points=[]), _http([confirmed, not_confirmed]), ENTRY_POINTS)
    by_label = {n.label: n for n in g.nodes.values()}
    fact = by_label["mass_assignment: role=admin took effect at /profile"]
    intent = by_label["sql_boolean: no split seen at /admin/users"]
    assert fact.kind == "fact" and fact.requests == ["R01"]
    assert intent.kind == "intent" and intent.requests == ["R02"]
    cov = g.asset_coverage()
    profile_asset = next(a.id for a in g.assets.values() if a.label == "/profile")
    admin_asset = next(a.id for a in g.assets.values() if a.label == "/admin/users")
    assert fact.id in cov[profile_asset] and intent.id in cov[admin_asset]
    assert fact.id not in cov[admin_asset]     # the /profile-only detail text must not anchor to /admin/users too


def test_untested_assets_lists_entry_points_nothing_ever_anchored():
    g = build_from_scan(ScanReport(findings=[], secure_entry_points=[]), _http([]), ENTRY_POINTS)
    assert set(g.untested_assets()) == set(g.assets)      # nothing ran at all: every declared asset is untested
    g2 = build_from_scan(ScanReport(findings=[], secure_entry_points=[],
                                    coverage=[CoverageEntry(entry_point="/profile", risk_area="idor", outcome="ruled_out", evidence_probe_ids=["R01"])]),
                         _http([]), ENTRY_POINTS)
    profile_asset = next(a.id for a in g2.assets.values() if a.label == "/profile")
    admin_asset = next(a.id for a in g2.assets.values() if a.label == "/admin/users")
    assert profile_asset not in g2.untested_assets() and admin_asset in g2.untested_assets()


def test_a_finding_chained_from_a_confirmed_oracle_is_derived_from_that_oracles_node():
    """The lineage edge a report's own Markdown already shows as `chained_from` text becomes a real graph edge:
    the finding node points back at the exact oracle-call node it reused, not just any earlier node."""
    jwt = OracleResult("confirmed", "jwt_weak_key_forged", "forged sub=admin accepted", requests=["R01"],
                       artifact={"forged_token": "x.y.z"})
    finding = ScanFinding(id="D01", title="Forged admin JWT reaches the admin panel", cwe="CWE-321", severity="critical",
                          entry_point="/admin/users", evidence_probe_ids=["R02"], chained_from=["R01"],
                          reproduction="r", remediation="m", confidence=0.9)
    report = ScanReport(findings=[finding], secure_entry_points=[])
    g = build_from_scan(report, _http([jwt]), ENTRY_POINTS)
    oracle_node = next(n for n in g.nodes.values() if n.kind == "fact")
    finding_node = next(n for n in g.nodes.values() if n.kind == "finding")
    assert finding_node.derived_from == [oracle_node.id]


def test_a_finding_with_no_chain_and_no_matching_oracle_request_has_no_derived_from():
    finding = ScanFinding(id="D01", title="t", cwe="CWE-79", severity="low", entry_point="/profile",
                         evidence_probe_ids=["R09"], reproduction="r", remediation="m", confidence=0.5)
    g = build_from_scan(ScanReport(findings=[finding], secure_entry_points=[]), _http([]), ENTRY_POINTS)
    finding_node = next(n for n in g.nodes.values() if n.kind == "finding")
    assert finding_node.derived_from == []


def test_to_dict_and_from_dict_round_trip():
    jwt = OracleResult("confirmed", "jwt_weak_key_forged", "ok at /profile", requests=["R01"])
    g = build_from_scan(ScanReport(findings=[], secure_entry_points=[]), _http([jwt]), ENTRY_POINTS)
    restored = Graph.from_dict(g.to_dict())
    assert restored.to_dict() == g.to_dict()
    assert restored.untested_assets() == g.untested_assets()


def test_to_mermaid_is_valid_looking_flowchart_with_both_subgraphs_and_an_anchor_edge():
    jwt = OracleResult("confirmed", "jwt_weak_key_forged", "ok at /profile", requests=["R01"])
    g = build_from_scan(ScanReport(findings=[], secure_entry_points=[]), _http([jwt]), ENTRY_POINTS)
    mer = g.to_mermaid()
    assert mer.startswith("flowchart LR")
    assert 'subgraph EG["Exploration graph"]' in mer and 'subgraph AG["Asset graph"]' in mer
    assert "-. anchor .->" in mer


def test_to_mermaid_on_an_empty_graph_does_not_crash():
    assert "flowchart LR" in Graph().to_mermaid()


def test_scan_markdown_renders_the_graph_section_only_when_present():
    from secai import report as report_mod
    from pathlib import Path
    bare = ScanReport(findings=[], secure_entry_points=[])
    assert "## Exploration graph" not in report_mod.scan_markdown(bare, Path("work"))
    jwt = OracleResult("confirmed", "jwt_weak_key_forged", "ok at /profile", requests=["R01"])
    g = build_from_scan(bare, _http([jwt]), ENTRY_POINTS)
    with_graph = bare.model_copy(update={"graph": g.to_dict()})
    md = report_mod.scan_markdown(with_graph, Path("work"))
    assert "## Exploration graph" in md and "```mermaid" in md
