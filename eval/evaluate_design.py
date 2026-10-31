"""Score stage-2/3 reports (design review flaws, STRIDE threats) against eval/ground_truth_design.yaml
(RQ1 - see docs/de_cuong.md).

    python eval/evaluate_design.py --design reports/design_review.json --threats reports/threat_model.json

Unlike eval/evaluate.py (module 4), there is no file:line to match against here - a design flaw or threat is
free-form text. Matching is therefore a declared heuristic, not an exact comparison: a ground-truth item
counts as found (a hit) when some AI-reported item's title + description/evidence (lowercased) contains
EVERY one of that item's `keywords`. This is recall only. Precision is NOT computed the same way: an AI item
matching no ground-truth entry might be a real issue this ground truth missed, not a false positive - that
judgement needs a human to read the unmatched item against samples/design/shop_design.md. The script prints
the unmatched AI items for exactly that manual pass.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

GROUND_TRUTH = Path(__file__).with_name("ground_truth_design.yaml")


def _hit(item_text: str, keywords: list[str]) -> bool:
    text = item_text.lower()
    return all(k.lower() in text for k in keywords)


def _score(ground_truth: list[dict], reported: list[dict], text_fields: tuple[str, ...]) -> dict:
    texts = [" ".join(str(r.get(f, "")) for f in text_fields) for r in reported]
    found, missed = [], []
    for g in ground_truth:
        if any(_hit(t, g["keywords"]) for t in texts):
            found.append(g["id"])
        else:
            missed.append(g["id"])
    matched_report_idx = {i for i, t in enumerate(texts) if any(_hit(t, g["keywords"]) for g in ground_truth)}
    unmatched_reported = [reported[i] for i in range(len(reported)) if i not in matched_report_idx]
    recall = len(found) / len(ground_truth) if ground_truth else 0.0
    return {"recall": recall, "found": found, "missed": missed,
           "reported": len(reported), "unmatched_reported": unmatched_reported}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--design", type=Path, help="design_review.json (module 2)")
    ap.add_argument("--threats", type=Path, nargs="+", help="threat_model.json (module 3); several files = repeated runs "
                    "of the same design, which adds the run-to-run overlap")
    ap.add_argument("--truth", type=Path, default=GROUND_TRUTH)
    args = ap.parse_args()
    if not args.design and not args.threats:
        raise SystemExit("give at least one of --design / --threats")

    truth = yaml.safe_load(args.truth.read_text(encoding="utf-8"))

    if args.design:
        flaws = json.loads(args.design.read_text(encoding="utf-8")).get("flaws", [])
        r = _score(truth["design_flaws"], flaws, ("title", "description", "design_evidence"))
        print(f"Design flaws: recall {r['recall']:.2f} ({len(r['found'])}/{len(truth['design_flaws'])}) "
             f"- {r['reported']} reported by the model")
        if r["missed"]:
            print(f"  missed: {', '.join(r['missed'])}")
        if r["unmatched_reported"]:
            print(f"  {len(r['unmatched_reported'])} model flaw(s) matched no ground-truth entry - "
                 "read these against the design by hand (new finding, or a false positive?):")
            for f in r["unmatched_reported"]:
                print(f"    - {f.get('id', '?')}: {f.get('title', '')}")

    if args.threats:
        found_sets = []
        for path in args.threats:
            doc = json.loads(path.read_text(encoding="utf-8"))
            threats = doc.get("threats", [])
            r = _score(truth["threats"], threats, ("title", "description", "design_evidence"))
            found_sets.append(set(r["found"]))
            print(f"\nSTRIDE threats ({path.name}): recall {r['recall']:.2f} ({len(r['found'])}/{len(truth['threats'])}) "
                  f"- {r['reported']} reported by the model")
            by_cat: dict[str, int] = {}
            for g in truth["threats"]:
                by_cat.setdefault(g["stride"], [0, 0])
            for g in truth["threats"]:
                by_cat[g["stride"]][1] += 1
                if g["id"] in r["found"]:
                    by_cat[g["stride"]][0] += 1
            print("  by STRIDE category (found/total):")
            for cat, (found, total) in sorted(by_cat.items()):
                print(f"    {cat:<22} {found}/{total}")
            if r["missed"]:
                print(f"  missed: {', '.join(r['missed'])}")
            _label_free(doc)
            if r["unmatched_reported"]:
                print(f"  {len(r['unmatched_reported'])} model threat(s) matched no ground-truth entry - "
                      "read these by hand:")
                for t in r["unmatched_reported"]:
                    print(f"    - {t.get('id', '?')} [{t.get('stride', '?')}]: {t.get('title', '')}")
        if len(found_sets) > 1:
            union, common = set.union(*found_sets), set.intersection(*found_sets)
            print(f"\nRun-to-run: {len(found_sets)} runs; ground-truth threats found in every run {len(common)}, "
                  f"in at least one run {len(union)}"
                  + (f" (overlap {len(common) / len(union):.2f})" if union else ""))


def _label_free(doc: dict) -> None:
    """Checks that need no ground truth, taken from what secai itself recorded in the report (see secai/threat_checks.py)."""
    threats = doc.get("threats", [])
    if threats and any("evidence_verified" in t for t in threats):
        ok = sum(1 for t in threats if t.get("evidence_verified"))
        print(f"  evidence found verbatim in the design: {ok}/{len(threats)}")
    checks = doc.get("checks") or {}
    if checks:
        cells = checks["stride_cells"]
        print(f"  STRIDE cells with a threat (Microsoft 2006 table): {cells['expected'] - len(cells['missing'])}/{cells['expected']}")
        rules = checks["rules"]
        print(f"  structural rules met: {sum(1 for r in rules if r['met'])}/{len(rules)}")
        refs = checks["references"]
        print(f"  reference ids that exist: {refs['checked'] - len(refs['unknown'])}/{refs['checked']}")


if __name__ == "__main__":
    main()
