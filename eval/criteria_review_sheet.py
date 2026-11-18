"""Sheet for a human to review the compliance criteria of every policy (what `criteria_reviewed: true` stands for).

  python eval/criteria_review_sheet.py [--out eval/labelling/criteria_review.csv]

One row per policy that has criteria. Columns: the requirement, the text of the standard items the criteria were
written from, the criteria and the not-applicable condition, what the mechanical audit already found (so the reviewer
spends time on meaning, not on typos), then the four questions to answer ok / fix / no and a notes column.
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

QUESTIONS = ["q1_every_condition_is_in_the_source", "q2_three_branches_exclusive", "q3_not_applicable_needs_the_design_to_say_so",
             "q4_each_condition_answerable_with_one_quote"]


def main() -> None:
    from secai.policy import load_policies
    from secai.policy_audit import audit_criteria
    ap = argparse.ArgumentParser()
    ap.add_argument("--policies", type=Path, default=ROOT / "policies" / "catalog.yaml")
    ap.add_argument("--standard", type=Path, default=ROOT / "policies" / "asvs_5.0.yaml")
    ap.add_argument("--out", type=Path, default=ROOT / "eval" / "labelling" / "criteria_review.csv")
    args = ap.parse_args()
    policies = [p for p in load_policies(args.policies) if p.compliance_criteria]
    standard = {p.id: p for p in load_policies(args.standard)}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["policy_id", "title", "requirement", "source_text", "compliance_criteria", "not_applicable_when",
                    "audit_findings", *QUESTIONS, "approve", "notes"])
        for p in policies:
            source = "\n".join(f"{i}: {standard[i].requirement}" for i in p.criteria_source if i in standard)
            found = "; ".join(f"{k}: {v}" for k, v in audit_criteria(p, standard).items())
            w.writerow([p.id, p.title, p.requirement, source, p.compliance_criteria, p.not_applicable_when,
                        found or "none", *[""] * len(QUESTIONS), "", ""])
    print(f"[sheet] {len(policies)} policies -> {args.out}")


if __name__ == "__main__":
    main()
