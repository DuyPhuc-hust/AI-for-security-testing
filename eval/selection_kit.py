"""Gold standard for module 1's policy SELECTION: which policies apply to which project.

No public dataset exists for this (see the research notes in docs/), so the gold standard is built by hand, cheaply:

  python eval/selection_kit.py fetch                       # shallow-clone the projects in selection_projects.yaml
  python eval/selection_kit.py sheet A                      # one labeling CSV per annotator: project x policy, empty label
  ... two people fill `label` (applicable / not_applicable / unsure), WITHOUT looking at secai's selection ...
  python eval/selection_kit.py score --a labels_A.csv --b labels_B.csv [--selection llm.json]

`score` reports inter-annotator agreement (Cohen's kappa), the disagreements to resolve, and for each selection method
precision / recall / F2 (recall weighted higher: a missed policy is worse than an extra one) against the agreed
labels, with the baselines that make the number meaningful: select everything, and secai's deterministic stage alone
(applicable; applicable + uncertain). The labeling sheet shows no secai output on purpose, to avoid anchoring.
Items either annotator marks `unsure`, or the two disagree on, are left out of the scores (and counted).
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PROJECTS = Path(__file__).with_name("selection_projects.yaml")
LABELS = ("applicable", "not_applicable", "unsure")


def load_projects(path: Path = PROJECTS) -> list[dict]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["projects"]


def load_labels(path: Path) -> dict[tuple[str, str], str]:
    """{(project, policy_id): label}; rows with an empty label are not yet labelled and are skipped."""
    out = {}
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            label = (row.get("label") or "").strip().lower()
            if label:
                if label not in LABELS:
                    raise ValueError(f"{path}: {row['project']}/{row['policy_id']}: label {label!r} is not one of {LABELS}")
                out[(row["project"], row["policy_id"])] = label
    return out


def cohen_kappa(a: dict, b: dict) -> tuple[float | None, int]:
    """Cohen's kappa on the items both annotators labelled applicable / not_applicable (unsure excluded)."""
    keys = [k for k in a if k in b and a[k] != "unsure" and b[k] != "unsure"]
    if not keys:
        return None, 0
    n = len(keys)
    agree = sum(a[k] == b[k] for k in keys) / n
    pa = sum(a[k] == "applicable" for k in keys) / n
    pb = sum(b[k] == "applicable" for k in keys) / n
    chance = pa * pb + (1 - pa) * (1 - pb)
    return (1.0 if chance == 1 else round((agree - chance) / (1 - chance), 3)), n


def agreed_gold(a: dict, b: dict | None) -> tuple[dict, list[tuple[str, str]], int]:
    """(gold {(project, policy): bool applicable}, disagreements, number left out as unsure)."""
    gold, disagree, unsure = {}, [], 0
    for k, la in a.items():
        lb = b.get(k) if b is not None else la
        if lb is None:
            continue
        if "unsure" in (la, lb):
            unsure += 1
        elif la != lb:
            disagree.append(k)
        else:
            gold[k] = la == "applicable"
    return gold, sorted(disagree), unsure


def prf(selected: set, truth: set) -> dict:
    tp, fp, fn = len(selected & truth), len(selected - truth), len(truth - selected)
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f2 = (5 * p * r) / (4 * p + r) if p and r else (0.0 if p is not None and r is not None else None)
    rnd = lambda x: None if x is None else round(x, 3)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": rnd(p), "recall": rnd(r), "f2": rnd(f2), "selected": len(selected)}


def score_method(selection: dict[str, set], gold: dict, categories: dict[str, str]) -> dict:
    """Micro-averaged over every (project, policy) pair with a gold label, plus per-category recall."""
    sel, truth, by_cat = set(), set(), defaultdict(lambda: [0, 0])
    for (project, pid), applicable in gold.items():
        chosen = pid in selection.get(project, set())
        if chosen:
            sel.add((project, pid))
        if applicable:
            truth.add((project, pid))
            by_cat[categories.get(pid, "?")][1] += 1
            by_cat[categories.get(pid, "?")][0] += chosen
    out = prf(sel, truth)
    out["recall_by_category"] = {c: round(h / n, 2) for c, (h, n) in sorted(by_cat.items())}
    return out


def baselines(projects: list[dict], policies: list, root: Path) -> dict[str, dict[str, set]]:
    """The deterministic selections for each fetched project: everything, applicable, applicable + uncertain."""
    from secai.applicability import classify_all, detect_profile
    out: dict[str, dict[str, set]] = {"select_all": {}, "deterministic_applicable": {}, "deterministic_plus_uncertain": {}}
    for pr in projects:
        src = root / pr["name"]
        if not src.is_dir():
            continue
        groups = classify_all(policies, detect_profile(None, src))
        out["select_all"][pr["name"]] = {p.id for p in policies}
        out["deterministic_applicable"][pr["name"]] = {p.id for p, _ in groups["applicable"]}
        out["deterministic_plus_uncertain"][pr["name"]] = {p.id for p, _ in groups["applicable"] + groups["uncertain"]}
    return out


def cmd_fetch(args) -> None:
    root = args.root
    root.mkdir(parents=True, exist_ok=True)
    lock = []
    for pr in load_projects():
        if args.only and pr["name"] not in args.only:
            continue
        dest = root / pr["name"]
        if not (dest / ".git").is_dir():
            subprocess.run(["git", "clone", "-q", "--depth", "1", pr["url"], str(dest)], check=True)
        head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        lock.append(f"{pr['name']} {pr['url']} {head}")
        print(f"[fetch] {pr['name']} @ {head[:10]}")
    (root / "LOCK.txt").write_text("\n".join(lock) + "\n", encoding="utf-8")


def cmd_sheet(args) -> None:
    from secai.policy import load_policies
    policies = load_policies(args.policies)
    out = args.out or Path(f"selection_labels_{args.annotator}.csv")
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["project", "policy_id", "title", "requirement", "label", "notes"])
        for pr in load_projects():
            for p in policies:
                w.writerow([pr["name"], p.id, p.title, p.requirement, "", ""])
    print(f"[sheet] {out}: label each row {'/'.join(LABELS)} from the project's README and a skim of its code")


def cmd_score(args) -> None:
    from secai.policy import load_policies
    policies = load_policies(args.policies)
    cats = {p.id: p.category for p in policies}
    a = load_labels(args.a)
    b = load_labels(args.b) if args.b else None
    gold, disagree, unsure = agreed_gold(a, b)
    report: dict = {"labelled_pairs": len(gold), "applicable": sum(gold.values()), "unsure_left_out": unsure,
                    "disagreements": [list(k) for k in disagree]}
    if b is not None:
        kappa, n = cohen_kappa(a, b)
        report["cohen_kappa"], report["kappa_items"] = kappa, n
    methods = baselines(load_projects(), policies, args.root)
    for path in args.selection or []:
        methods[path.stem] = {proj: set(ids) for proj, ids in json.loads(path.read_text()).items()}
    report["methods"] = {name: score_method(sel, gold, cats) for name, sel in methods.items() if sel}
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"gold: {len(gold)} labelled pairs, {report['applicable']} applicable; {len(disagree)} disagreements, {unsure} unsure"
          + (f"; kappa {report['cohen_kappa']} (n={report['kappa_items']})" if b is not None else ""))
    print(f"{'method':32} {'prec':>6} {'recall':>7} {'F2':>6} {'selected':>9}")
    for name, m in report["methods"].items():
        print(f"{name:32} {m['precision']!s:>6} {m['recall']!s:>7} {m['f2']!s:>6} {m['selected']:>9}")
    print(f"-> {args.out}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=ROOT / "targets" / "selection")
    ap.add_argument("--policies", type=Path, default=ROOT / "policies" / "catalog.yaml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--only", nargs="*", help="project names to fetch (default: all)")
    s = sub.add_parser("sheet")
    s.add_argument("annotator")
    s.add_argument("--out", type=Path)
    c = sub.add_parser("score")
    c.add_argument("--a", type=Path, required=True)
    c.add_argument("--b", type=Path)
    c.add_argument("--selection", type=Path, nargs="*", help='JSON {"project": ["POL-01", ...]} per method to score')
    c.add_argument("--out", type=Path, default=Path("selection_scores.json"))
    args = ap.parse_args()
    {"fetch": cmd_fetch, "sheet": cmd_sheet, "score": cmd_score}[args.cmd](args)


if __name__ == "__main__":
    main()
