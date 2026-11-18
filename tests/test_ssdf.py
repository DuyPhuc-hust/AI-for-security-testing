import importlib.util
from pathlib import Path

import yaml

from secai.library import SSDF, load_ssdf, select_by_preset

ROOT = Path(__file__).resolve().parent.parent


def _importer():
    spec = importlib.util.spec_from_file_location("import_ssdf", ROOT / "scripts" / "import_ssdf.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_committed_file_matches_a_fresh_import():
    assert _importer().build() == yaml.safe_load(SSDF.read_text(encoding="utf-8"))["policies"], "run scripts/import_ssdf.py"


def test_tasks_are_the_framework_as_written_with_its_own_cross_walks():
    pols = load_ssdf()
    assert len(pols) == 42 and len({p.id for p in pols}) == 42
    by = {p.id: p for p in pols}
    assert by["SSDF-PO.1.1"].requirement.startswith("Identify and document all security requirements") and "NIST SP 800-218 PO.1.1" in by["SSDF-PO.1.1"].references
    assert any(r.startswith("OWASP ASVS 4.0 ") for r in by["SSDF-PO.1.1"].references) and any(r.startswith("NIST SP 800-53 ") for r in by["SSDF-PO.1.1"].references)
    assert {p.tags[1] for p in pols} == {"ssdf-po", "ssdf-ps", "ssdf-pw", "ssdf-rv"}
    assert [p.id for p in select_by_preset("ssdf", pols)] == [p.id for p in pols]


def test_licence_notice_travel_with_the_copied_catalog():
    d = ROOT / "third_party" / "nist-ssdf"
    assert "public domain" in (d / "LICENSE.md").read_text()[:200] and "unmodified" in (d / "NOTICE").read_text() and (d / "NIST_SP800-218_ver1_catalog.json").is_file()
