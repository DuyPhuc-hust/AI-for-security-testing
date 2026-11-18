"""Compare one `secai design` run (design_review.json) with the labels of that design.

    python eval/compare_design_run.py RUN/design_review.json d1_shop_monolith [--labels eval/labelling/criteria_labels_A.csv]

Prints: cells compared, agreement, the verdicts the run gave (pass / fail / not_applicable / needs_review), and every
disagreement with the run's rationale, split by direction. A disagreement where the run said needs_review for a cell labelled
compliant, non_compliant or not_applicable is cautious (the run declined to decide); the other directions are the ones that
matter: `pass` for a cell that is not compliant (a false pass) and `not_applicable` for a cell that applies (a policy dropped).
The labels were drafted by an AI and adopted by the thesis author, so agreement is with those labels, not with an independent truth.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TO_LABEL = {"pass": "compliant", "fail": "non_compliant", "not_applicable": "not_applicable", "needs_review": "insufficient"}


def compare(run: dict, labels: dict[str, str]) -> dict:
    """{cells, agree, verdicts, cautious, false_pass, dropped, other, details} for one run against {policy_id: label}."""
    results = {c["policy_id"]: c for c in run.get("checklist", [])}
    out = {"cells": 0, "agree": 0, "verdicts": Counter(), "cautious": [], "false_pass": [], "dropped": [], "other": []}
    for pid, label in sorted(labels.items()):
        c = results.get(pid)
        if c is None:
            continue
        status = c["status"]
        if status not in TO_LABEL:
            raise ValueError(f"{pid}: unknown status {status!r}")
        out["cells"] += 1
        out["verdicts"][status] += 1
        got = TO_LABEL[status]
        if got == label:
            out["agree"] += 1
            continue
        row = (pid, status, label, (c.get("rationale") or "")[:140].replace("\n", " "))
        if status == "needs_review":
            out["cautious"].append(row)
        elif status == "pass":
            out["false_pass"].append(row)
        elif status == "not_applicable":
            out["dropped"].append(row)
        else:
            out["other"].append(row)
    out["verdicts"] = dict(out["verdicts"])
    return out


def load_design_labels(path: Path, design: str) -> dict[str, str]:
    with path.open(newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["design"] == design and (r.get("label") or "").strip()]
    labels: dict[str, str] = {}
    for r in rows:
        if r["policy_id"] in labels:
            raise ValueError(f"{path}: {design}/{r['policy_id']} is labelled twice")
        labels[r["policy_id"]] = r["label"].strip().lower()
    if not labels:
        raise ValueError(f"{path}: no labels for design {design!r}")
    return labels


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run", type=Path)
    ap.add_argument("design")
    ap.add_argument("--labels", type=Path, default=ROOT / "eval" / "labelling" / "criteria_labels_A.csv")
    args = ap.parse_args()
    r = compare(json.loads(args.run.read_text(encoding="utf-8")), load_design_labels(args.labels, args.design))
    print(f"{args.design}: {r['agree']}/{r['cells']} agree; verdicts {r['verdicts']}")
    for title, key in (("FALSE PASS (run said pass, label is not compliant)", "false_pass"),
                       ("POLICY DROPPED (run said not_applicable, label says it applies)", "dropped"),
                       ("other disagreements", "other"), ("cautious (run said needs_review)", "cautious")):
        if r[key]:
            print(f"\n{title}: {len(r[key])}")
            for pid, status, label, why in r[key]:
                print(f"  {pid}: run {status}, label {label} | {why}")


if __name__ == "__main__":
    main()
