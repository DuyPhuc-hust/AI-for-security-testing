"""Why module 2 sent cells to `needs_review`, from saved design_review.json files, with no model call.

  python eval/abstention_report.py --labels eval/labelling/criteria_labels_A.csv RUN_DIR [RUN_DIR ...]

A run directory holds `<design>/design_review.json` (the design name is the folder name, as the measurement scripts write them).
Every `needs_review` cell is put in one reason bucket from the rationale the judge recorded, and the buckets are split by what the
adopted label says: a cell the label calls `insufficient` is a CORRECT abstention; a cell the label decides (compliant,
non_compliant, not_applicable) is a MISSED decision, and the bucket says what stopped it:

  quote_rejected    the model's evidence was not a sentence of the document (code refused it, the model was asked again)
  nothing_checkable the model could not name any compliance condition it could check
  missing_statement the model named conditions the design does not state ("Missing: ...")
  other             anything else

A missed decision in `missing_statement` is as often a label that credits the design with more than it says as a judge that is too
strict, so the report does not call it an error; it lists the cells for the author to read.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

BUCKETS = ("quote_rejected", "nothing_checkable", "missing_statement", "other")


def bucket(rationale: str) -> str:
    low = rationale.lower()
    if "its quote is not in the document" in low or "the quote is not a sentence of the document" in low:
        return "quote_rejected"
    if "no compliance condition could be checked" in low:
        return "nothing_checkable"
    if "missing:" in low:
        return "missing_statement"
    return "other"


def report(run_dirs: list[Path], gold: dict) -> dict:
    table: dict[str, collections.Counter] = {b: collections.Counter() for b in BUCKETS}
    cells: dict[str, list[tuple[str, str, str]]] = {b: [] for b in BUCKETS}
    total = reviewed = 0
    for run in run_dirs:
        for f in sorted(run.glob("*/design_review.json")):
            design = f.parent.name
            for x in json.loads(f.read_text(encoding="utf-8")).get("checklist", []):
                total += 1
                if x["status"] != "needs_review":
                    continue
                reviewed += 1
                label = gold.get((design, x["policy_id"]), "unlabelled")
                b = bucket(x.get("rationale", ""))
                table[b][label] += 1
                if label in ("compliant", "non_compliant", "not_applicable"):
                    cells[b].append((design, x["policy_id"], label))
    return {"cells": total, "needs_review": reviewed, "by_bucket": {b: dict(c) for b, c in table.items()}, "missed": cells}


def main() -> None:
    from criteria_eval import load_labels
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("runs", type=Path, nargs="+")
    args = ap.parse_args()
    r = report(args.runs, load_labels(args.labels))
    print(f"{r['needs_review']} of {r['cells']} cells went to needs_review")
    for b in BUCKETS:
        counts = r["by_bucket"][b]
        missed = sum(v for k, v in counts.items() if k != "insufficient" and k != "unlabelled")
        print(f"  {b:<18} {sum(counts.values()):>4}   correct abstention (label insufficient): {counts.get('insufficient', 0):>3}   "
              f"missed decision: {missed:>3}   {dict(counts)}")
    for b in BUCKETS:
        for design, pid, label in r["missed"][b]:
            print(f"    missed [{b}] {design} {pid}: label says {label}")


if __name__ == "__main__":
    main()
