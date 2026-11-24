"""Score the results of eval/run_pr_eval.py against the PR benchmark's ground truth.

    python eval/evaluate_pr.py reports/pr_sast --benchmark [--strict-cwe] [--tolerance 3] [--json out.json]
    python eval/evaluate_pr.py reports/pr_new --benchmark --baseline reports/pr_old/evaluation_pr.json   # regression gate
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pr_cases  # noqa: E402
import pr_scoring as ps  # noqa: E402


def load_results(directory: Path) -> list[ps.Result]:
    out = []
    for f in sorted(directory.glob("*.json")):
        if f.name.startswith("evaluation") or f.name.endswith((".known.json",)):
            continue
        d = json.loads(f.read_text(encoding="utf-8"))
        if "case_id" not in d:
            continue
        out.append(ps.Result(
            case_id=d["case_id"], status=d.get("status", "ok"), verdict=d.get("verdict", ""),
            comments=[ps.Comment(c["file"], c["line"], c.get("cwe", ""), c.get("severity", ""), c.get("evidence_verified"))
                      for c in d.get("comments", [])],
            fixed_ids=d.get("fixed_finding_ids", []), remaining_ids=d.get("remaining_finding_ids", []),
            added_lines={k: v for k, v in d.get("added_lines", {}).items()}, latency_s=d.get("latency_s"),
            input_tokens=d.get("input_tokens", 0), output_tokens=d.get("output_tokens", 0), detail=d.get("detail", "")))
    return out


def pct(x: float | None, ci=None) -> str:
    if x is None:
        return "n/a"
    return f"{x:.2f}" + (f" ({ci[0]:.2f}-{ci[1]:.2f})" if ci else "")


def render(rep: dict) -> str:
    o = rep["overall"]
    lines = [f"cases {rep['cases']}, scored {rep['scored_cases']}, unscored {rep['unscored']} {rep['status']}"
             + (f", no result for {len(rep['missing_results'])}" if rep["missing_results"] else ""),
             f"matching: same file, line within {rep['tolerance']}, {'exact' if rep['strict_cwe'] else 'equivalent'} CWE; one-to-one",
             "", f"issues expected: found {o['tp']} / missed {o['fn']}   recall {pct(o['recall'], o['recall_ci'])}",
             f"comments that matched nothing: {o['fp']}   grounded precision {pct(o['precision'], o['precision_ci'])}"
             f"  ({rep['decoy_hits']} of them on a known-safe decoy line = certainly wrong)",
             f"clean PRs flagged: {rep['clean_cases_flagged']} / {rep['clean_cases']}   rate "
             f"{pct(rep['clean_case_fp_rate'], rep['clean_case_fp_ci'])}   ({rep['findings_on_clean_cases']} comments on clean PRs, all certainly wrong)",
             f"comments on a line the PR changed: {pct(rep['comments_on_changed_lines'])} of {rep['comments']}"
             f"   quoted evidence found in the file: {pct(rep['evidence_verified_rate'])}",
             f"overall verdict acceptable: {pct(rep['verdict_accuracy'], rep['verdict_ci'])} of {rep['verdict_cases']} PRs"]
    f = rep["fixed_tracking"]
    if f["tp"] + f["fp"] + f["fn"]:
        lines.append(f"known findings the PR fixed: recall {pct(f['recall'])} precision {pct(f['precision'])} (tp {f['tp']}, wrongly claimed {f['fp']}, missed {f['fn']})")
    if rep["per_cwe"]:
        lines += ["", "recall by weakness (vulnerable PRs):"]
        lines += [f"  {k:8s} {v['tp'] + v['fn']:3d} PRs  recall {pct(v['recall'])}" for k, v in rep["per_cwe"].items()]
    t = rep["tokens"]
    if t["input"] or t["output"]:
        lines.append(f"\ntokens {t['input']} in / {t['output']} out; mean latency {pct(rep['latency_s_mean'])} s")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("results", type=Path)
    ap.add_argument("--benchmark", action="store_true", help="the run included the OWASP Benchmark PRs")
    ap.add_argument("--benchmark-java", action="store_true", help="the run included the OWASP BenchmarkJava PRs")
    ap.add_argument("--ossf", action="store_true", help="include the OpenSSF CVE Benchmark PRs (eval/ossf_cases.py; needs `--fetch --write` once)")
    ap.add_argument("--tolerance", type=int)
    ap.add_argument("--strict-cwe", action="store_true")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--baseline", type=Path, help="a previous evaluation_pr.json: fail (exit 3) on a regression")
    ap.add_argument("--max-recall-drop", type=float, default=0.05)
    ap.add_argument("--max-precision-drop", type=float, default=0.05)
    ap.add_argument("--max-unscored", type=int, default=0)
    args = ap.parse_args()

    truth = pr_cases.load(args.benchmark, args.benchmark_java, args.ossf)
    cases = pr_cases.to_cases(truth["cases"])
    ran = {r.case_id for r in load_results(args.results)}
    cases = [c for c in cases if c.id in ran] or cases            # a partial run (--limit / --only) is scored on what ran
    rep = ps.score(cases, load_results(args.results), args.tolerance or truth["tolerance"],
                   truth.get("cwe_equivalents"), args.strict_cwe)
    rep["fingerprint"] = ps.fingerprint(cases)
    print(render(rep))
    (args.json or args.results / "evaluation_pr.json").write_text(json.dumps(rep, indent=1, default=list), encoding="utf-8")
    if args.baseline:
        checks = ps.gate(json.loads(args.baseline.read_text()), rep, args.max_recall_drop, args.max_precision_drop,
                         args.max_unscored)
        print("\nregression gate:")
        for name, ok, detail in checks:
            print(f"  {'PASS' if ok else 'FAIL'}  {name}: {detail}")
        return 0 if all(ok for _, ok, _ in checks) else 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
