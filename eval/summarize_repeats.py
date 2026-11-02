"""Summarise repeated `secai threats` runs of several designs against their STRIDE ground truth.

    python eval/summarize_repeats.py --truth-dir eval/ground_truth_threats RUNS_DIR --runs 5

RUNS_DIR holds one folder per run and design, named k<run>_m3_<design>/threat_model.json (the layout of the measurement script).
Prints, per design: threats per run, strict recall per run (same STRIDE category as the ground truth) and recall that also counts a
right threat filed under another category; then the recall by the ground truth's own `confidence` and `kind`, the entries never
found in any run, and how many of the model's "no threat applies" reasons the code accepted or rejected. Every figure comes from
`evaluate_design._score` and the runs' own files; the ground truth was drafted by an AI and adopted by the thesis author.
"""

from __future__ import annotations

import argparse
import json
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluate_design import _score  # noqa: E402


def summarize(truth_dir: Path, runs_dir: Path, runs: int) -> dict:
    designs = sorted(p.stem for p in truth_dir.glob("d*.yaml"))
    out = {"designs": {}, "by": defaultdict(lambda: [0, 0, 0]), "per_item": {}, "per_repeat": [[0, 0] for _ in range(runs)], "items": 0}
    for d in designs:
        truth = yaml.safe_load((truth_dir / f"{d}.yaml").read_text(encoding="utf-8"))["threats"]
        out["items"] += len(truth)
        row = {"items": len(truth), "threats": [], "strict": [], "lenient": [], "accepted": 0, "rejected": 0, "unaddressed": []}
        for r in range(1, runs + 1):
            path = runs_dir / f"k{r}_m3_{d}" / "threat_model.json"
            if not path.is_file():
                raise FileNotFoundError(f"{path} is missing: {runs} runs of every design are expected")
            tm = json.loads(path.read_text(encoding="utf-8"))
            sc = _score(truth, tm["threats"], ("title", "description"), by_stride=True)
            strict, lenient = len(sc["found"]), len(sc["found"]) + len(sc["other_category"])
            row["threats"].append(len(tm["threats"]))
            row["strict"].append(strict)
            row["lenient"].append(lenient)
            row["accepted"] += sum(a.startswith("No threat identified") for a in tm["assumptions"])
            row["rejected"] += sum(a.startswith("Reason not accepted") for a in tm["assumptions"])
            row["unaddressed"].append(len(tm["unaddressed"]))
            out["per_repeat"][r - 1][0] += strict
            out["per_repeat"][r - 1][1] += lenient
            for t in truth:
                hit_strict, hit_any = t["id"] in sc["found"], t["id"] in sc["found"] or t["id"] in sc["other_category"]
                for key in (("kind", t["kind"]), ("confidence", t["confidence"])):
                    b = out["by"][key]
                    b[0] += hit_strict
                    b[1] += hit_any
                    b[2] += 1
                pi = out["per_item"].setdefault(t["id"], [0, 0])
                pi[0] += hit_strict
                pi[1] += hit_any
        out["designs"][d] = row
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs_dir", type=Path)
    ap.add_argument("--truth-dir", type=Path, default=Path(__file__).resolve().parent / "ground_truth_threats")
    ap.add_argument("--runs", type=int, default=5)
    a = ap.parse_args()
    s = summarize(a.truth_dir, a.runs_dir, a.runs)
    for d, r in s["designs"].items():
        print(f"{d}: {r['items']} entries; threats per run {r['threats']}; strict hits {r['strict']}; incl. other STRIDE {r['lenient']}; "
              f"reasons accepted/rejected {r['accepted']}/{r['rejected']}; unaddressed per run {r['unaddressed']}")
    n = s["items"]
    strict = [x[0] for x in s["per_repeat"]]
    lenient = [x[1] for x in s["per_repeat"]]
    print(f"\nAll designs ({n} entries), per repeat: strict {strict} = {[round(x / n, 2) for x in strict]}; "
          f"incl. other STRIDE {lenient} = {[round(x / n, 2) for x in lenient]}")
    print(f"mean strict {st.mean(strict) / n:.2f} (min {min(strict) / n:.2f}, max {max(strict) / n:.2f}); "
          f"incl. other STRIDE {st.mean(lenient) / n:.2f} (min {min(lenient) / n:.2f}, max {max(lenient) / n:.2f})")
    for key in sorted(s["by"]):
        h, an, t = s["by"][key]
        print(f"{key[0]:10} {key[1]:9} strict {h}/{t} = {h / t:.2f} | incl. other STRIDE {an}/{t} = {an / t:.2f}")
    print("never found in any run:", [i for i, (_, an) in s["per_item"].items() if an == 0])


if __name__ == "__main__":
    main()
