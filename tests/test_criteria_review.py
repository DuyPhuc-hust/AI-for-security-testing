import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
from apply_criteria_review import apply  # noqa: E402


def test_only_approved_policies_are_marked_and_nothing_else_changes(tmp_path):
    cat = tmp_path / "c.yaml"
    cat.write_text("policies:\n  - id: POL-01\n    title: a\n    criteria_reviewed: false\n"
                   "  - id: POL-02\n    title: b\n    criteria_reviewed: false\n"
                   "  - id: POL-10\n    title: c\n    criteria_reviewed: false\n", encoding="utf-8")
    sheet = tmp_path / "s.csv"
    with sheet.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["policy_id", "approve"])
        w.writerows([["POL-01", "yes"], ["POL-02", "fix"], ["POL-10", ""]])
    done, left = apply(sheet, cat)
    assert done == ["POL-01"] and left == ["POL-02", "POL-10"]
    assert cat.read_text(encoding="utf-8") == ("policies:\n  - id: POL-01\n    title: a\n    criteria_reviewed: true\n"
                                              "  - id: POL-02\n    title: b\n    criteria_reviewed: false\n"
                                              "  - id: POL-10\n    title: c\n    criteria_reviewed: false\n")


def test_reviewer_is_recorded_next_to_the_flag(tmp_path):
    cat = tmp_path / "c.yaml"
    cat.write_text("policies:\n  - id: POL-01\n    criteria_reviewed: false\n    tags: []\n", encoding="utf-8")
    sheet = tmp_path / "s.csv"
    sheet.write_text("policy_id,approve\nPOL-01,yes\n", encoding="utf-8")
    apply(sheet, cat, "AI (Claude), 2026-10-31")
    assert "criteria_reviewed: true\n    criteria_reviewer: AI (Claude), 2026-10-31\n    tags: []" in cat.read_text(encoding="utf-8")
