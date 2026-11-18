"""Mark policies as reviewed from a filled-in criteria_review.csv (column `approve` = yes).

  python eval/apply_criteria_review.py eval/labelling/criteria_review.csv [--policies policies/catalog.yaml]

Only rows with approve = yes change anything (`--reviewer` records who approved): their `criteria_reviewed: false` becomes `true`, as a text edit so the
rest of the file stays byte for byte as it was. Rows marked fix / no / empty are left alone and listed.
"""

from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path


def apply(sheet: Path, policies: Path, reviewer: str = "") -> tuple[list[str], list[str]]:
    rows = list(csv.DictReader(sheet.open(newline="", encoding="utf-8")))
    approved = {r["policy_id"] for r in rows if (r.get("approve") or "").strip().lower() == "yes"}
    text, done = policies.read_text(encoding="utf-8"), []
    for pid in sorted(approved):
        block = re.search(rf"(^  - id: {re.escape(pid)}\n(?:(?!^  - id: ).*\n?)*)", text, re.M)
        if block and "criteria_reviewed: false" in block.group(1):
            marked = "criteria_reviewed: true" + (f"\n    criteria_reviewer: {reviewer}" if reviewer else "")
            text = text.replace(block.group(1), block.group(1).replace("criteria_reviewed: false", marked, 1))
            done.append(pid)
    policies.write_text(text, encoding="utf-8")
    return done, sorted({r["policy_id"] for r in rows} - approved)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("sheet", type=Path)
    ap.add_argument("--policies", type=Path, default=Path(__file__).resolve().parent.parent / "policies" / "catalog.yaml")
    ap.add_argument("--reviewer", default="", help="who approved, written next to the flag (e.g. 'Nguyen Van A' or 'AI (Claude), 2026-10-31')")
    args = ap.parse_args()
    done, left = apply(args.sheet, args.policies, args.reviewer)
    print(f"[review] {len(done)} policies marked reviewed; {len(left)} not approved: {', '.join(left)}")


if __name__ == "__main__":
    main()
