"""Mechanical policy audit: wording smells, references, near-duplicates, traceability to a standard."""

from secai.models import Policy
from secai.policy_audit import audit, audit_policy, near_duplicates, traceability


def _p(i, req, cwe=(), refs=("ASVS 5.0.0 6.2.1",), cat="authentication", tags=()):
    return Policy(id=i, title=f"t{i}", requirement=req, applies_to=["code"], severity="high", category=cat,
                  references=list(refs), cwe=list(cwe), tags=list(tags))


GOOD = "User passwords must be hashed with bcrypt, scrypt or Argon2 using a per-user salt of at least 16 bytes."


def test_a_concrete_single_obligation_passes_every_wording_check():
    assert audit_policy(_p("P1", GOOD, cwe=["CWE-916"])) == {}


def test_each_wording_smell_is_reported():
    assert "singular" in audit_policy(_p("P", "Passwords must be hashed with bcrypt and sessions must expire in 15 minutes."))
    weak = audit_policy(_p("P", "Passwords should be hashed with bcrypt for all accounts."))
    assert "strong_modal" in weak and "should" in weak["strong_modal"]
    assert "appropriate" in audit_policy(_p("P", "Input must be validated with appropriate controls for 3 fields."))["no_vague_terms"]
    assert "verifiable_anchor" in audit_policy(_p("P", "The login must be rate limited or lock out after repeated failures."))
    assert "length" in audit_policy(_p("P", "Data must be encrypted with AES " + "and more words " * 30))
    assert "category" in audit_policy(_p("P", GOOD, cat="vibes"))
    assert "has_reference" in audit_policy(_p("P", GOOD, refs=()))
    assert "has_cwe" in audit_policy(_p("P", GOOD))


def test_unversioned_and_unknown_asvs_references():
    assert "versioned_reference" in audit_policy(_p("P", GOOD, refs=("ASVS 2.4.1",)))
    assert "versioned_reference" not in audit_policy(_p("P", GOOD, refs=("ASVS 5.0.0 2.4.1", "RFC 8725")))
    assert "known_reference" in audit_policy(_p("P", GOOD, refs=("ASVS 5.0.0 9.9.9",)), standard_ids={"ASVS-6.2.1"})
    assert "known_reference" not in audit_policy(_p("P", GOOD, refs=("ASVS 5.0.0 6.2.1",)), standard_ids={"ASVS-6.2.1"})


def test_near_duplicates_are_pairs_to_review():
    a = _p("A", "Passwords must be hashed with bcrypt, scrypt or Argon2 and a per-user salt.")
    b = _p("B", "Passwords must be hashed using bcrypt, scrypt or Argon2 with a per-user salt.")
    c = _p("C", "Session cookies must set the HttpOnly and Secure flags.")
    pairs = near_duplicates([a, b, c])
    assert [(d["a"], d["b"]) for d in pairs] == [("A", "B")]


def _std(i, cwe, level, chapter="v6"):
    return _p(f"ASVS-{i}", "Verify that x must hold.", cwe=cwe, tags=("asvs", f"asvs-l{level}", chapter))


def test_traceability_matches_on_shared_cwe_or_explicit_id_and_separates_unmappable():
    standard = [_std("6.2.1", ["CWE-916"], 1), _std("6.2.2", ["CWE-307"], 1), _std("6.2.3", [], 1),
                _std("6.2.4", ["CWE-319"], 1), _std("6.9.9", ["CWE-1"], 2)]
    mine = [_p("P1", GOOD, cwe=["CWE-916"], refs=("ASVS 5.0.0 6.2.4",)), _p("P2", GOOD, cwe=["CWE-5"], refs=())]
    tr = traceability(mine, standard, level=1)
    status = {r["id"]: r["status"] for r in tr["items"]}
    assert status == {"ASVS-6.2.1": "covered", "ASVS-6.2.2": "gap", "ASVS-6.2.3": "unmappable", "ASVS-6.2.4": "covered"}
    assert tr["total"] == {"items": 4, "covered": 2, "gap": 1, "unmappable": 1} and tr["coverage_of_mappable"] == 0.67
    assert tr["policies_tracing_to_nothing"] == ["P2"]
    assert traceability(mine, standard, level=2)["total"]["items"] == 5      # levels are cumulative


def test_audit_reports_pass_rates_and_only_failing_policies():
    res = audit([_p("P1", GOOD, cwe=["CWE-916"]), _p("P2", "Passwords should be strong.")])
    assert res["checks"]["strong_modal"] == {"description": res["checks"]["strong_modal"]["description"],
                                             "failed": 1, "passed": 1, "pass_rate": 0.5}
    assert list(res["issues"]) == ["P2"] and "traceability" not in res


def test_cli_audit_runs_on_the_shipped_catalog(tmp_path):
    from secai import cli
    import sys
    argv = sys.argv
    sys.argv = ["secai", "--out", str(tmp_path), "requirements", "--audit"]
    try:
        cli.main()
    finally:
        sys.argv = argv
    assert (tmp_path / "policy_audit.md").is_file() and (tmp_path / "policy_audit.json").is_file()


def test_design_command_defaults_to_the_design_review_preset_and_other_commands_to_baseline():
    import argparse

    from secai.cli import CATALOG, _policies
    design = _policies(argparse.Namespace(requirements=CATALOG, preset=None, cmd="design"))
    other = _policies(argparse.Namespace(requirements=CATALOG, preset=None, cmd="review"))
    assert len(design) == 47 and all("design" in p.applies_to and p.compliance_criteria for p in design)
    assert len(other) == 15
    assert len(_policies(argparse.Namespace(requirements=CATALOG, preset="baseline", cmd="design"))) == 15
