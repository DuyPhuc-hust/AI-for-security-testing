"""Score stage-4 and stage-5 reports against eval/ground_truth.yaml.

    python eval/evaluate.py reports/code_review.json [more runs ...] [--tests reports/security_tests.json]

Views computed from one code-review report (a view is only shown when its data exists):
  SAST only                 every tool finding, LLM verdicts ignored (baseline)
  SAST + LLM                tool findings the LLM kept, plus issues only the LLM found
  + evidence check          also drops LLM-only issues whose quoted code is not in the file
  + second pass             also drops findings the sceptical second pass rejected
Metrics: precision, recall, F1, false-positive rate on the decoys (safe code that naive scanners flag) and
Youden's index = recall - decoy FPR (the scoring idea of the OWASP Benchmark). With several reports of the same
configuration it prints mean +- standard deviation, because LLM output is not deterministic.
"""

from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

import yaml

METRICS = ("precision", "recall", "f1", "youden")


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a proportion k/n (better than the normal approximation for small n)."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def matches(f: dict, v: dict, tol: int) -> bool:
    return f["file"] == v["file"] and abs(f["line"] - v["line"]) <= tol and f.get("cwe") in v["cwe"]


def score_file_mode(findings: list[dict], truth: dict, strict_cwe: bool = False) -> dict:
    """Benchmark-style scoring: one test per file. A finding with the test's CWE in that file is a hit; on a
    vulnerable test that is a true positive, on a safe twin a false positive. Findings with other CWEs are
    ignored (the Benchmark only asks whether the test's own category was reported)."""
    reported: dict[str, set] = {}
    for f in findings:
        if f.get("cwe"):
            reported.setdefault(f["file"], set()).add(f["cwe"])
    equivalents = {} if strict_cwe else truth.get("cwe_equivalents", {})

    def accepted(item) -> set:  # the test's own CWE plus author-curated parent/child equivalents
        return set(item["cwe"]).union(*(equivalents.get(c, ()) for c in item["cwe"]))

    hit = lambda item: bool(accepted(item) & reported.get(item["file"], set()))
    vulns, decoys = truth["vulnerabilities"], truth["decoys"]
    found = [v for v in vulns if hit(v)]
    flagged = [d for d in decoys if hit(d)]
    tp, fp = len(found), len(flagged)
    fn, tn = len(vulns) - tp, len(decoys) - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / len(vulns) if vulns else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / len(decoys) if decoys else 0.0
    per_cwe = {}
    for cwe in sorted({c for item in vulns + decoys for c in item["cwe"]}):
        v_c = [v for v in vulns if cwe in v["cwe"]]
        d_c = [d for d in decoys if cwe in d["cwe"]]
        per_cwe[cwe] = {"vulns": len(v_c), "decoys": len(d_c),
                        "tpr": sum(1 for v in v_c if hit(v)) / len(v_c) if v_c else None,
                        "fpr": sum(1 for d in d_c if hit(d)) / len(d_c) if d_c else None}
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall, "f1": f1,
            "decoy_fpr": fpr, "youden": recall - fpr,
            "recall_ci": wilson(tp, len(vulns)), "decoy_fpr_ci": wilson(fp, len(decoys)),
            "found": sorted(v["id"] for v in found), "missed": sorted(v["id"] for v in vulns if not hit(v)),
            "decoys_flagged": fp, "false_positives": sorted(d["id"] for d in flagged), "per_cwe": per_cwe}


def score(findings: list[dict], truth: dict, strict_cwe: bool = False) -> dict:
    if truth.get("mode") == "file":
        return score_file_mode(findings, truth, strict_cwe)
    tol, vulns = truth["tolerance"], truth["vulnerabilities"]
    found, fps = set(), []
    for f in findings:
        hit = [v["id"] for v in vulns if matches(f, v, tol)]
        if hit:
            found.update(hit)
        else:
            fps.append(f)
    decoys = truth.get("decoys", [])
    decoy_hits = [d for d in decoys if any(f["file"] == d["file"] and f["line"] == d["line"] for f in fps)]
    tp, fp, fn = len(found), len(fps), len(vulns) - len(found)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / len(vulns) if vulns else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    decoy_fpr = len(decoy_hits) / len(decoys) if decoys else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1,
            "decoy_fpr": decoy_fpr, "youden": recall - decoy_fpr,
            "found": sorted(found), "missed": sorted({v["id"] for v in vulns} - found),
            "decoys_flagged": len(decoy_hits),
            "false_positives": [f"{f['file']}:{f['line']} {f.get('cwe')} {f['rule_id']}" for f in fps]}


def score_tests(tests: list[dict], findings: list[dict], truth: dict) -> dict:
    tol, vulns = truth["tolerance"], truth["vulnerabilities"]
    finding_to_vulns = {f["id"]: {v["id"] for v in vulns if matches(f, v, tol)} for f in findings}
    confirmed = set()
    for t in tests:
        if t["status"] == "vulnerable":
            for target in t["targets"]:
                confirmed |= finding_to_vulns.get(target, set())
    statuses = {s: sum(1 for t in tests if t["status"] == s) for s in ("vulnerable", "secure", "error", "rejected")}
    validated = [t for t in tests if t.get("valid") is not None]
    return {"tests": len(tests), **statuses,
            "valid": sum(1 for t in validated if t["valid"]) if validated else None,
            "confirmed": sorted(confirmed), "confirmed_recall": len(confirmed) / len(vulns) if vulns else 0.0}


def build_views(findings: list[dict]) -> dict[str, list[dict]]:
    views = {"SAST only": [f for f in findings if f["source"] != "llm"]}
    if any(str(f.get("excluded_by", "")).startswith(("constant-flow", "inert-line")) for f in findings):
        # the tool findings minus those code proved constant (secai/const_flow.py): still no model involved
        views["SAST + code refutation"] = [f for f in views["SAST only"] if not str(f.get("excluded_by", "")).startswith(("constant-flow", "inert-line"))]
    if any(f.get("verdict") for f in findings):
        llm_view = [f for f in findings if f.get("verdict") != "false_positive"]
        views["SAST + LLM"] = llm_view
        if any(f.get("evidence_verified") is not None for f in findings):
            views["+ evidence check"] = [f for f in llm_view if f.get("evidence_verified") is not False]
        if any(f.get("filter_keep") is not None for f in findings):
            views["+ second pass"] = [f for f in llm_view if f.get("filter_keep") is not False]
    return views


def aggregate(runs: list[dict[str, dict]]) -> dict[str, dict]:
    """runs: one {view: score} dict per report. Returns mean/std per view and metric."""
    out = {}
    for view in runs[0]:
        samples = [r[view] for r in runs if view in r]
        out[view] = {"runs": len(samples)}
        for m in METRICS:
            values = [s[m] for s in samples]
            out[view][m] = {"mean": statistics.fmean(values),
                            "std": statistics.stdev(values) if len(values) > 1 else 0.0}
    return out


def line_anchor(findings: list[dict]) -> tuple[int, int]:
    """(verified, total) over LLM-only issues - how often quoted code was found in the file."""
    llm_only = [f for f in findings if f["source"] == "llm" and f.get("evidence_verified") is not None]
    return sum(1 for f in llm_only if f["evidence_verified"]), len(llm_only)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("reports", type=Path, nargs="+", help="code_review.json (several = repeated runs of one setup)")
    ap.add_argument("--truth", type=Path, default=Path(__file__).with_name("ground_truth.yaml"))
    ap.add_argument("--tests", type=Path, help="security_tests.json from stage 5")
    ap.add_argument("--strict-cwe", action="store_true",
                    help="file mode: ignore cwe_equivalents and require the exact CWE of the test")
    args = ap.parse_args()
    truth = yaml.safe_load(args.truth.read_text())
    reports = [json.loads(p.read_text()) for p in args.reports]
    per_run = [{name: score(fs, truth, args.strict_cwe) for name, fs in build_views(r["findings"]).items()}
               for r in reports]
    if truth.get("mode") == "file":
        eq = truth.get("cwe_equivalents") or {}
        print("CWE matching: " + ("strict (exact CWE of each test)" if args.strict_cwe or not eq else
              f"lenient, {len(eq)} author-curated parent/child equivalents (see cwe_equivalents in the truth file); "
              "use --strict-cwe for exact matching"))
    results: dict = {}

    first = per_run[0]
    print(f"{'View':<18} {'TP':>3} {'FP':>3} {'FN':>3} {'Prec':>6} {'Recall':>7} {'F1':>6} {'DecoyFPR':>9} {'Youden':>7}  Missed")
    for name, s in first.items():
        print(f"{name:<18} {s['tp']:>3} {s['fp']:>3} {s['fn']:>3} {s['precision']:>6.2f} {s['recall']:>7.2f} {s['f1']:>6.2f} "
              f"{s['decoy_fpr']:>9.2f} {s['youden']:>7.2f}  "
              + (", ".join(s["missed"][:4]) + (f" (+{len(s['missed']) - 4} more)" if len(s["missed"]) > 4 else "") or "-"))
    results["views"] = first

    vulns = truth["vulnerabilities"]
    if len(vulns) <= 30:
        print("\nWhich seeded vulnerabilities each view found (first report):")
        print(f"  {'':<5}{'':<46}" + " ".join(f"{n[:12]:<12}" for n in first))
        for v in vulns:
            print(f"  {v['id']:<5}{v['title'][:44]:<46}" + " ".join(f"{('yes' if v['id'] in s['found'] else '-'):<12}" for s in first.values()))
    else:
        print(f"\n{len(vulns)} vulnerable and {len(truth['decoys'])} safe tests (file mode).")
        for name, s in first.items():
            if "recall_ci" in s:
                lo, hi = s["recall_ci"]
                flo, fhi = s["decoy_fpr_ci"]
                print(f"  {name}: recall {s['recall']:.2f} (95% CI {lo:.2f}-{hi:.2f}), safe-file FPR {s['decoy_fpr']:.2f} (95% CI {flo:.2f}-{fhi:.2f})")
        view = next(iter(first.values()))
        if "per_cwe" in view:
            print(f"\n  {'CWE':<9}{'vuln':>5}{'safe':>5}  " + "  ".join(f"{n[:19]:<19}" for n in first))
            for cwe, info in view["per_cwe"].items():
                cells = []
                for s in first.values():
                    c = s["per_cwe"][cwe]
                    cells.append((f"TPR {c['tpr']:.2f}  FPR {c['fpr']:.2f}" if c["tpr"] is not None and c["fpr"] is not None
                                  else "-").ljust(19))
                print(f"  {cwe:<9}{info['vulns']:>5}{info['decoys']:>5}  " + "  ".join(cells))

    for name, s in first.items():
        if s["false_positives"] and len(s["false_positives"]) <= 15:
            print(f"\nFalse positives ({name}):")
            print("\n".join(f"  - {x}" for x in s["false_positives"]))

    ok, total = line_anchor(reports[0]["findings"])
    if total:
        print(f"\nLine-anchor accuracy (LLM-only issues whose quoted code exists in the file): {ok}/{total}")
        results["line_anchor"] = {"verified": ok, "total": total}
    usage = reports[0].get("usage")
    if usage:
        print(f"Tokens (first report): {usage.get('input_tokens', 0)} in / {usage.get('output_tokens', 0)} out, "
              f"{usage.get('calls', 0)} calls; second pass: {reports[0].get('second_pass')}")
        results["usage"] = usage

    if len(per_run) > 1:
        agg = aggregate(per_run)
        print(f"\nMean +- std over {len(per_run)} runs:")
        for name, a in agg.items():
            print(f"  {name:<18} " + "  ".join(f"{m} {a[m]['mean']:.2f}+-{a[m]['std']:.2f}" for m in METRICS))
        results["aggregate"] = agg

    if args.tests:
        findings = reports[0]["findings"]
        t = results["security tests"] = score_tests(json.loads(args.tests.read_text())["results"], findings, truth)
        print(f"\nSecurity tests: {t['tests']} generated - {t['vulnerable']} reproduced a vulnerability, "
              f"{t['secure']} passed, {t['error']} broken, {t['rejected']} rejected")
        if t["valid"] is not None:
            print(f"Valid tests (fail on original, pass on fixed build): {t['valid']}/{t['tests']}")
        print(f"Ground-truth vulnerabilities confirmed at runtime: {len(t['confirmed'])}/{len(vulns)} "
              f"({', '.join(t['confirmed']) or '-'})")
    out = args.reports[0].with_name("evaluation.json")
    out.write_text(json.dumps(results, indent=2))
    print(f"\n-> {out}")


if __name__ == "__main__":
    main()
