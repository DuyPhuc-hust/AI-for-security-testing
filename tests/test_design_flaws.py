from secai.design_flaws import coverage, coverage_markdown, load_flaws, oscal_catalog, oscal_profile
from secai.library import load_catalog, select_by_preset


def test_catalog_of_19_flaws_maps_only_to_real_policies():
    flaws, ids = load_flaws(), {p.id for p in load_catalog()}
    assert len(flaws) == 19 and len({f["id"] for f in flaws}) == 19
    for f in flaws:
        assert set(f["direct"]) | set(f["partial"]) <= ids, f["id"]
        assert not set(f["direct"]) & set(f["partial"]), f["id"]


def test_coverage_follows_the_selection():
    everything = load_catalog()
    full = coverage(everything)
    assert full["total"] == 19 and full["checked"] + full["touched"] + full["gaps"] == 19
    none = coverage([])
    assert none["gaps"] == 19 and none["checked"] == 0
    only_mfa = coverage([p for p in everything if p.id == "POL-28"])
    by = {r["id"]: r["status"] for r in only_mfa["flaws"]}
    assert by["F03"] == "checked" and by["F09"] == "touched" and by["F18"] == "gap"
    assert "F03" in coverage_markdown(only_mfa, "x")


def test_oscal_catalog_and_profile_are_consistent_and_deterministic():
    policies = load_catalog()
    cat = oscal_catalog(policies)
    again = oscal_catalog(policies)
    assert cat == again
    controls = [c for g in cat["catalog"]["groups"] for c in g["controls"]]
    assert sorted(c["id"] for c in controls) == sorted(p.id for p in policies)
    assert all(c["parts"][0]["name"] == "statement" for c in controls)
    preset = select_by_preset("design-review", policies)
    prof = oscal_profile("design-review", preset)["profile"]
    assert set(prof["imports"][0]["include-controls"][0]["with-ids"]) == {p.id for p in preset} <= {c["id"] for c in controls}


def test_oscal_is_valid_for_an_empty_selection():
    import pytest
    from secai.design_flaws import oscal_catalog, oscal_profile
    assert "groups" not in oscal_catalog([])["catalog"]
    with pytest.raises(ValueError):
        oscal_profile("x", [])


def test_an_odd_category_still_gives_a_valid_oscal_group_id():
    import re
    from secai.design_flaws import oscal_catalog
    from secai.models import Policy
    p = Policy(id="POL-90", title="t", requirement="Sessions must be invalidated on logout always.", applies_to=["design"], category="x y / z")
    group = oscal_catalog([p])["catalog"]["groups"][0]
    assert re.fullmatch(r"[A-Za-z0-9_.-]+", group["id"]) and group["controls"][0]["id"] == "POL-90"
