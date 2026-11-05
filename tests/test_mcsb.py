import importlib.util
from pathlib import Path

import yaml

from secai.library import MCSB, load_mcsb, select_by_preset

ROOT = Path(__file__).resolve().parent.parent


def _importer():
    spec = importlib.util.spec_from_file_location("import_mcsb", ROOT / "scripts" / "import_mcsb.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_committed_file_matches_a_fresh_import():
    assert _importer().build() == yaml.safe_load(MCSB.read_text(encoding="utf-8"))["policies"], "run scripts/import_mcsb.py"


def test_controls_are_the_benchmark_as_written_and_carry_their_nist_ids():
    pols = load_mcsb()
    assert len(pols) == 86 and len({p.id for p in pols}) == 86
    by = {p.id: p for p in pols}
    assert by["MCSB-NS-1"].title == "Establish network segmentation boundaries" and "NIST SP 800-53 r4 SC-7" in by["MCSB-NS-1"].references
    assert "data at rest" in by["MCSB-DP-4"].title.lower() and by["MCSB-PA-1"].title.startswith("Separate and limit highly privileged")
    assert {p.tags[1] for p in pols} == {f"mcsb-{d}" for d in ("ns", "im", "pa", "dp", "am", "lt", "ir", "pv", "es", "br", "ds", "gs")}
    assert all(p.cwe == [] and p.level == 2 and "design" in p.applies_to for p in pols)


def test_the_licence_notice_and_attribution_travel_with_the_data():
    d = ROOT / "third_party" / "mcsb"
    assert "Attribution 4.0 International" in (d / "LICENSE").read_text() and "CC BY 4.0" in (d / "NOTICE").read_text()
    assert "Microsoft Corporation" in MCSB.read_text()[:1500] and "No endorsement" in MCSB.read_text()[:1500]


def test_the_preset_selects_exactly_the_mcsb_controls():
    mixed = load_mcsb()
    assert [p.id for p in select_by_preset("mcsb", mixed)] == [p.id for p in mixed]
