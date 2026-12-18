"""Does giving a policy compliance criteria improve the design review? A before / after test.

  python eval/criteria_eval.py sheet A                       # labelling sheet: design x policy-with-criteria, empty `label`
  python eval/criteria_eval.py run --out base.json --baseline --repeat 3 [llm options]
  python eval/criteria_eval.py run --out crit.json --repeat 3 [llm options]
  python eval/criteria_eval.py score --a labels_A.csv [--b labels_B.csv] base.json crit.json

Labels (by humans, who must not look at either output): compliant / non_compliant / not_applicable / insufficient
(the design does not say enough to judge). `run --baseline` strips the criteria so the model sees only the one-sentence
requirement, as before. `score` reports per method: agreement with the labels, the FALSE-PASS rate (said pass when the
truth is not compliant: the costly error), the not-applicable false-positive rate, the share sent to review, and the
run-to-run FLIP rate (cells whose verdict changed between repeats); plus an exact McNemar test on the paired
correctness of the two methods. With ~100-150 labelled cells only differences of roughly 10-15 points can be detected;
the designs here were written by the authors, so treat the result as a pilot.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
DESIGNS = Path(__file__).with_name("design_samples")
LABELS = ("compliant", "non_compliant", "not_applicable", "insufficient")
TO_LABEL = {"pass": "compliant", "fail": "non_compliant", "not_applicable": "not_applicable", "needs_review": "insufficient"}


def load_labels(path: Path) -> dict[tuple[str, str], str]:
    out = {}
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            label = (row.get("label") or "").strip().lower()
            if label:
                if label not in LABELS:
                    raise ValueError(f"{path}: {row['design']}/{row['policy_id']}: {label!r} is not one of {LABELS}")
                key = (row["design"], row["policy_id"])
                if key in out:
                    raise ValueError(f"{path}: {key[0]}/{key[1]} is labelled twice (a later row would silently replace the first)")
                out[key] = label
    return out


def gold_from(a: dict, b: dict | None) -> tuple[dict, list]:
    """Cells both annotators agree on (or A's labels when there is only one annotator) and the disagreements."""
    if b is None:
        return dict(a), []
    gold = {k: v for k, v in a.items() if b.get(k) == v}
    return gold, sorted(k for k in a if k in b and a[k] != b[k])


def unpaired(a: dict, b: dict | None) -> list:
    """Cells that only one of the two annotators labelled: `gold_from` leaves them out, so they are listed, not lost."""
    return [] if b is None else sorted(set(a) ^ set(b))


def mcnemar_exact(only_a_right: int, only_b_right: int) -> float:
    """Two-sided exact McNemar p-value from the discordant counts."""
    n = only_a_right + only_b_right
    if n == 0:
        return 1.0
    k = min(only_a_right, only_b_right)
    return min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)


def score_method(results: dict, gold: dict) -> dict:
    """results: {design: {policy_id: [status per repeat]}}. The first repeat is the verdict used for accuracy."""
    n = ok = false_pass = na_fp = review = 0
    not_compliant = non_na = flips = cells = 0
    correct: dict[tuple, bool] = {}
    for (design, pid), truth in gold.items():
        runs = results.get(design, {}).get(pid)
        if not runs:
            continue
        if runs[0] not in TO_LABEL:
            raise ValueError(f"{design}/{pid}: unknown verdict {runs[0]!r} (expected one of {sorted(TO_LABEL)})")
        got = TO_LABEL[runs[0]]
        n += 1
        correct[(design, pid)] = got == truth
        ok += got == truth
        review += got == "insufficient"
        if truth != "compliant":
            not_compliant += 1
            false_pass += got == "compliant"
        if truth != "not_applicable":
            non_na += 1
            na_fp += got == "not_applicable"
        cells += 1
        flips += len(set(runs)) > 1
    rate = lambda a, b: None if not b else round(a / b, 3)
    return {"cells": n, "agreement": rate(ok, n), "false_pass_rate": rate(false_pass, not_compliant),
            "not_applicable_false_positive_rate": rate(na_fp, non_na), "sent_to_review": rate(review, n),
            "flip_rate": rate(flips, cells), "_correct": correct}


def cmd_sheet(args) -> None:
    from secai.policy import load_policies
    policies = [p for p in load_policies(args.policies) if p.compliance_criteria]
    out = args.out or Path(f"criteria_labels_{args.annotator}.csv")
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["design", "policy_id", "title", "requirement", "label", "notes"])
        for d in sorted(DESIGNS.glob("*.md")):
            for p in policies:
                w.writerow([d.stem, p.id, p.title, p.requirement, "", ""])
    print(f"[sheet] {out}: label each row {'/'.join(LABELS)} from the design document alone (insufficient = it does not say)")


def cmd_run(args) -> None:
    from secai.design_review import review_design
    from secai.policy import load_policies
    from secai.settings import Settings
    policies = [p for p in load_policies(args.policies) if p.compliance_criteria]
    if args.baseline:
        policies = [p.model_copy(update={"compliance_criteria": "", "not_applicable_when": ""}) for p in policies]
    s = Settings(env_key_on_custom_endpoint=True)
    s.update(provider=args.provider, model=args.model, base_url=args.base_url)
    llm = s.make_llm()
    results: dict = defaultdict(lambda: defaultdict(list))
    # Resume from a checkpoint: a run on an unstable gateway/quota can die mid-way, and the
    # file is rewritten after every review, so re-invoking with the same --out continues where
    # it stopped instead of repaying for the reviews already done.
    if args.out.exists():
        for design, pol in json.loads(args.out.read_text()).items():
            for pid, runs in pol.items():
                results[design][pid].extend(runs)
    designs = sorted(DESIGNS.glob("*.md"))
    def done_runs(stem: str) -> int:   # completed repeats already on disk for this design
        pol = results.get(stem)
        return min((len(v) for v in pol.values()), default=0) if pol else 0
    # run-major order (all designs once, then the second time, ...) so an interrupted run still
    # yields a complete lower-repeat result (all designs at repeat 1) early, instead of every
    # repeat of the first design and nothing of the rest. Resume (done_runs) is per-design, so it
    # is correct whatever the order.
    for i in range(args.repeat):
        for d in designs:
            if i < done_runs(d.stem):
                continue               # already recorded in the checkpoint
            review = review_design(d, llm, policies)
            got = {r.policy_id: r.status for r in review.checklist}
            for p in policies:
                results[d.stem][p.id].append(got.get(p.id, "needs_review"))
            # checkpoint after each review: a crash now loses at most this one review
            args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[run] {args.out}: {len(policies)} policies x {len(designs)} designs x {args.repeat}; "
          f"usage {llm.usage}")


def cmd_score(args) -> None:
    a = load_labels(args.a)
    b = load_labels(args.b) if args.b else None
    gold, disagree = gold_from(a, b)
    left_out = unpaired(a, b)
    print(f"gold: {len(gold)} cells; {len(disagree)} disagreements between annotators"
          + (f"; {len(left_out)} cells labelled by only one annotator are NOT in the gold set" if left_out else ""))
    scored = {}
    for path in args.results:
        scored[path.stem] = score_method(json.loads(path.read_text()), gold)
    if len({m["cells"] for m in scored.values()}) > 1:
        print("warning: the methods were scored on different numbers of cells (a method is missing results); compare with care")
    print(f"{'method':14} {'cells':>5} {'agree':>6} {'false-pass':>11} {'NA-FP':>6} {'review':>7} {'flip':>6}")
    for name, m in scored.items():
        print(f"{name:14} {m['cells']:>5} {m['agreement']!s:>6} {m['false_pass_rate']!s:>11} "
              f"{m['not_applicable_false_positive_rate']!s:>6} {m['sent_to_review']!s:>7} {m['flip_rate']!s:>6}")
    report = {k: {x: y for x, y in v.items() if x != "_correct"} for k, v in scored.items()}
    if len(scored) == 2:
        (n1, m1), (n2, m2) = scored.items()
        keys = set(m1["_correct"]) & set(m2["_correct"])
        only1 = sum(m1["_correct"][k] and not m2["_correct"][k] for k in keys)
        only2 = sum(m2["_correct"][k] and not m1["_correct"][k] for k in keys)
        p = mcnemar_exact(only1, only2)
        report["mcnemar"] = {"only_" + n1: only1, "only_" + n2: only2, "p": round(p, 4)}
        print(f"McNemar ({len(keys)} paired cells): only {n1} right {only1}, only {n2} right {only2}, p = {p:.4f}")
    report["disagreements"] = [list(k) for k in disagree]
    report["labelled_by_one_annotator_only"] = [list(k) for k in left_out]
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policies", type=Path, default=ROOT / "policies" / "catalog.yaml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sheet")
    s.add_argument("annotator")
    s.add_argument("--out", type=Path)
    r = sub.add_parser("run")
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--baseline", action="store_true", help="strip the criteria (the one-sentence requirement only)")
    r.add_argument("--repeat", type=int, default=3)
    r.add_argument("--provider", default="anthropic")
    r.add_argument("--model")
    r.add_argument("--base-url")
    c = sub.add_parser("score")
    c.add_argument("--a", type=Path, required=True)
    c.add_argument("--b", type=Path)
    c.add_argument("--out", type=Path, default=Path("criteria_scores.json"))
    c.add_argument("results", type=Path, nargs="+")
    args = ap.parse_args()
    {"sheet": cmd_sheet, "run": cmd_run, "score": cmd_score}[args.cmd](args)


if __name__ == "__main__":
    main()
