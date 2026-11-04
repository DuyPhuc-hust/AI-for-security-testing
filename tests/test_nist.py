import importlib.util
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
    assert "Account Management" in ac2.title and "[Assignment:" in ac2.requirement and ac2.cwe == [] and ac2.level == 2
    assert {p.tags[2] for p in pols} == {"ac", "au", "cm", "ia", "sa", "sc", "si"}


def test_the_preset_selects_exactly_the_nist_controls():
    mixed = load_nist()
    assert [p.id for p in select_by_preset("nist-moderate", mixed)] == [p.id for p in mixed]
