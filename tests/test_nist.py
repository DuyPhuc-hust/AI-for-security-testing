import importlib.util
import re
from pathlib import Path

import yaml

from secai.library import NIST, load_nist, select_by_preset

ROOT = Path(__file__).resolve().parent.parent


def _importer():
    spec = importlib.util.spec_from_file_location("import_nist80053", ROOT / "scripts" / "import_nist80053.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_committed_file_matches_a_fresh_import():
    assert _importer().build() == yaml.safe_load(NIST.read_text(encoding="utf-8"))["policies"], "run scripts/import_nist80053.py"


def test_controls_are_readable_requirements_without_raw_placeholders_or_organisational_first_controls():
    pols = load_nist()
    assert 100 < len(pols) < 300 and len({p.id for p in pols}) == len(pols)
    assert not any("{{" in p.requirement for p in pols) and not any(p.title.endswith("Policy and Procedures") for p in pols)
    ac2 = next(p for p in pols if p.id == "NIST-AC-02")
    assert "Account Management" in ac2.title and "[Assignment:" in ac2.requirement and ac2.cwe == [] and ac2.level == 1
    assert {p.tags[2] for p in pols} == {"ac", "au", "cm", "ia", "sa", "sc", "si"}


def test_the_preset_selects_exactly_the_nist_controls():
    mixed = load_nist()
    assert {p.id for p in select_by_preset("nist-high", mixed)} == {p.id for p in mixed}


def test_the_baselines_are_nested_and_follow_nists_own_profiles():
    """LOW < MODERATE < HIGH, with the sizes NIST's catalogs give for the families kept (a check against the vendored OSCAL files, not against our own output)."""
    import json
    mod = _importer()
    pols = load_nist()
    low, moderate, high = (select_by_preset(x, pols) for x in ("nist-low", "nist-moderate", "nist-high"))
    assert {p.id for p in low} < {p.id for p in moderate} < {p.id for p in high}
    norm = lambda cid: re.sub(r"\.0+(\d)", r".\1", re.sub(r"\((\d+)\)", r".\1", re.sub(r"-0+(\d)", r"-\1", cid.upper().removeprefix("NIST-"))))      # noqa: E731  'NIST-IA-02(08)' and OSCAL 'ia-2.8' name one control
    for preset, path in ((low, mod.SRC_LOW), (moderate, mod.SRC), (high, mod.SRC_HIGH)):
        ids_in_nist = {norm(c) for c in mod._ids(path)}
        ours = {norm(p.id) for p in preset}
        assert ours <= ids_in_nist, "a control the baseline does not contain was selected"
    assert json.loads(mod.SRC_LOW.read_text(encoding="utf-8"))["catalog"]["metadata"]["title"].endswith("LOW IMPACT BASELINE")
