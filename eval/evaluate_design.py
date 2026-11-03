"""Score stage-2/3 reports (design review flaws, STRIDE threats) against eval/ground_truth_design.yaml
(RQ1 - see docs/de_cuong.md).

    python eval/evaluate_design.py --design reports/design_review.json --threats reports/threat_model.json

Unlike eval/evaluate.py (module 4), there is no file:line to match against here - a design flaw or threat is
free-form text. Matching is therefore a declared heuristic, not an exact comparison: a ground-truth item
counts as found (a hit) when some AI-reported item's title + description (lowercased; the quoted design evidence is not
read, it repeats the design's own words) contains EVERY one of that item's `keywords`, for a threat in the same STRIDE
category, and each reported item credits at most one ground-truth entry. This is recall only. Precision is NOT computed the same way: an AI item
matching no ground-truth entry might be a real issue this ground truth missed, not a false positive - that
judgement needs a human to read the unmatched item against samples/design/shop_design.md. The script prints
the unmatched AI items for exactly that manual pass.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import yaml

GROUND_TRUTH = Path(__file__).with_name("ground_truth_design.yaml")


_SUFFIXES = ("ation", "ions", "ion", "ing", "ed", "es", "s", "e")


def _stem(word: str) -> str:
    """A crude stem so that "expire" and "expiration", "encrypt" and "encryption", "logging" and "logged" meet: one common ending
    is removed when at least 4 letters stay."""
    for suffix in _SUFFIXES:
        if word.endswith(suffix) and len(word) - len(suffix) >= 4:
            return word[: -len(suffix)]
    return word


def _has(text: str, keyword: str) -> bool:
    """The keyword (a word stem, or several words in a row) starts words of the text, after stemming: "git" is not in
    "digital", "log" is not in "catalog", "no" is not in "notable"; "expire" is in "expiration" and "rate limit" in "rate
    limiting". A keyword word of 2 letters or fewer must be a whole word."""
    tokens = re.findall(r"[a-z0-9]+", text.lower())
    stems = [_stem(t) for t in tokens]
    words = re.findall(r"[a-z0-9]+", keyword.lower())
    if not words:
        return False
    for i in range(len(tokens) - len(words) + 1):
        if all((tokens[i + k] == w) if len(w) <= 2 else (stems[i + k].startswith(_stem(w)) or tokens[i + k].startswith(w))
               for k, w in enumerate(words)):
            return True
    return False


def _hit(item_text: str, keywords: list[str]) -> bool:
    """Every keyword must be present; a keyword may list synonyms with "|" ("plain|unencrypted": any one of them counts)."""
    text = item_text.lower()
    return bool(keywords) and all(any(_has(text, alt) for alt in k.split("|")) for k in keywords)


def _score(ground_truth: list[dict], reported: list[dict], text_fields: tuple[str, ...], by_stride: bool = False) -> dict:
    """Recall of the ground truth by keyword matching, with four guards against crediting what was not found:
    keywords are read in the reported title and description only (the design-evidence quote repeats the design's own
    words, so it would match anything that quotes the right sentence); with `by_stride` the reported STRIDE category must
    equal the ground-truth one; one reported item credits at most one ground-truth entry (the first, in file order); an
    item whose evidence is known not to be in the design is not counted. An entry without keywords is an error."""
    for g in ground_truth:
        if not g.get("keywords"):
            raise ValueError(f"ground-truth item {g.get('id', '?')} has no keywords: it would match any report")
    eligible = [r for r in reported if r.get("evidence_verified") is not False]
    texts = [" ".join(str(r.get(f, "")) for f in text_fields) for r in eligible]
    used: set[int] = set()
    found, missed = [], []
    for g in ground_truth:
        hit = next((i for i, t in enumerate(texts) if i not in used and _hit(t, g["keywords"])
                    and (not by_stride or eligible[i].get("stride") == g.get("stride"))), None)
        if hit is None:
            missed.append(g["id"])
        else:
            used.add(hit)
            found.append(g["id"])
    other_category = []                       # right threat, another STRIDE category: not in the recall, but not "missed" either
    if by_stride:
        for g in ground_truth:
            if g["id"] in missed:
                hit = next((i for i, t in enumerate(texts) if i not in used and _hit(t, g["keywords"])), None)
                if hit is not None:
                    used.add(hit)
                    other_category.append(g["id"])
        missed = [m for m in missed if m not in other_category]
    unmatched_reported = [eligible[i] for i in range(len(eligible)) if i not in used]
    recall = len(found) / len(ground_truth) if ground_truth else None
    recall_any = (len(found) + len(other_category)) / len(ground_truth) if ground_truth else None
    return {"recall": recall, "recall_any_category": recall_any, "found": found, "other_category": other_category,
            "missed": missed, "reported": len(reported),
            "unverified_excluded": len(reported) - len(eligible), "unmatched_reported": unmatched_reported}


def _recall(r: dict) -> str:
    return "n/a (no ground truth)" if r["recall"] is None else f"{r['recall']:.2f}"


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
        r = _score(truth["design_flaws"], flaws, ("title", "description"))
        print(f"Design flaws: recall {_recall(r)} ({len(r['found'])}/{len(truth['design_flaws'])}) "
             f"- {r['reported']} reported by the model"
             + (f", {r['unverified_excluded']} not counted (evidence not in the design)" if r["unverified_excluded"] else ""))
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
            r = _score(truth["threats"], threats, ("title", "description"), by_stride=True)
            found_sets.append(set(r["found"]))
            print(f"\nSTRIDE threats ({path.name}): recall {_recall(r)} ({len(r['found'])}/{len(truth['threats'])}) "
                  f"- {r['reported']} reported by the model"
                  + (f", {r['unverified_excluded']} not counted (evidence not in the design)" if r["unverified_excluded"] else ""))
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
            if r["other_category"]:
                print(f"  found under another STRIDE category: {', '.join(r['other_category'])} "
                      f"(recall counting them: {r['recall_any_category']:.2f})")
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
        ruled = cells.get("ruled_out", 0)
        print(f"  STRIDE cells with a threat (Microsoft 2006 table): {cells['expected'] - len(cells['missing']) - ruled}/{cells['expected']}"
              + (f" (+{ruled} explained away by the completeness pass)" if ruled else ""))
        rules = checks["rules"]
        print(f"  structural rules met: {sum(1 for r in rules if r['met'])}/{len(rules)}")
        refs = checks["references"]
        print(f"  reference ids that exist: {refs['checked'] - len(refs['unknown'])}/{refs['checked']}")


if __name__ == "__main__":
    main()
