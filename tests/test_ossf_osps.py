import importlib.util
from pathlib import Path

import yaml

from secai.library import OSPS, load_osps, select_by_preset

ROOT = Path(__file__).resolve().parent.parent


def _importer():
    spec = importlib.util.spec_from_file_location("import_ossf_osps", ROOT / "scripts" / "import_ossf_osps.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_committed_file_matches_a_fresh_import():
    assert _importer().build() == yaml.safe_load(OSPS.read_text(encoding="utf-8"))["policies"], "run scripts/import_ossf_osps.py"


def test_the_baseline_is_loaded_whole_with_levels_and_cross_walks():
    pols = load_osps()
    assert len(pols) == 67 and len({p.id for p in pols}) == 67
    by = {p.id: p for p in pols}
    assert by["OSPS-AC-01.01"].level == 1 and any(r.startswith("OpenCRE ") for r in by["OSPS-AC-01.01"].references)
    assert any(r.startswith("NIST SSDF ") for r in by["OSPS-AC-01.01"].references) or any(r.startswith("NIST SSDF ") for p in pols for r in p.references)
    assert {p.tags[1] for p in pols} == {f"osps-{f}" for f in ("ac", "br", "do", "gv", "le", "qa", "sa", "vm")}
    sa = [p for p in pols if "design-completeness" in p.tags]
    assert [p.id for p in sa] == ["OSPS-SA-01.01", "OSPS-SA-02.01", "OSPS-SA-03.01", "OSPS-SA-03.02"] and "all actions and actors" in sa[0].requirement


def test_maturity_presets_are_cumulative():
    pols = load_osps()
    sizes = [len(select_by_preset(f"osps-l{n}", pols)) for n in (1, 2, 3)]
    assert sizes[0] < sizes[1] < sizes[2] == 67


def test_licence_notice_and_every_copied_file_travel_together():
    d = ROOT / "third_party" / "ossf-security-baseline"
    assert "Apache License" in (d / "LICENSE").read_text()[:200] and "UNMODIFIED" in (d / "NOTICE").read_text()
    assert len(list(d.glob("OSPS-*.yaml"))) == 8 and len(list((d / "mappings").glob("osps-to-*.yaml"))) == 14
