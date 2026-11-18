import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import microsecend as M  # noqa: E402

from secai.models import Policy  # noqa: E402


def test_the_dataset_is_17_applications_times_25_rules_with_a_label_for_every_cell():
    assert len(M.apps()) == 17 and len(M.rules()) == 25
    gold = M.labels()
    assert len(gold) == 425 and set(gold.values()) == {"compliant", "non_compliant"}


def test_a_design_is_rendered_from_the_diagram_and_does_not_leak_the_verdicts():
    text = M.render("sqshq_piggymetrics")
    assert "Service `config`" in text and "Information flows" in text and "`config` sends to `registry`" in text
    assert "verdict" not in text.lower() and "R04" not in text and "adhered" not in text.lower()


def test_the_rules_load_as_design_requirements_and_the_constant_baseline_is_the_dataset_not_a_guess():
    pols = [Policy(**p) for p in M.requirement_policies()]
    assert len(pols) == 25 and all(p.applies_to == ["design"] for p in pols)
    b = M.constant_baseline()
    assert b["violated"] + b["adhered"] == 425 and b["always_fail_agreement"] > 0.5
