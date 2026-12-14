#!/usr/bin/env python3
"""Score an ensemble of DSVW --agent runs (file-mode, CWE-class): cumulative union recall N=1..K.

DSVW is a single file (dsvw.py); eval/ground_truth_dsvw.yaml is mode=file (one hit per CWE class, with
author-curated cwe_equivalents). A dynamic ScanFinding has no file/line, so each confirmed (status=exploited)
finding is mapped to {file: dsvw.py, line: 0, cwe}. Union across runs = concatenate all runs' findings, then
score_file_mode once (set union of reported CWEs per file). Also reports the honest number: the scorer's
cwe_equivalents maps CWE-918<-CWE-22, so a path-traversal (CWE-22) finding can be double-counted as SSRF (DS08)
even when no SSRF was reported - that phantom is flagged.

Usage: python score_ensemble_dsvw.py <run_dir1> <run_dir2> ...
"""
import json
import sys
from pathlib import Path

REPO = Path("/Users/maccuaphuc/Desktop/AI-for-security-testing")
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "eval"))

import yaml
from evaluate import score_file_mode
from secai.models import ScanReport

TRUTH = yaml.safe_load((REPO / "eval" / "ground_truth_dsvw.yaml").read_text())


def findings_of(d: Path) -> list[dict]:
    rep = ScanReport.model_validate(json.loads((d / "dynamic_scan.json").read_text()))
    return [{"file": "dsvw.py", "line": 0, "cwe": f.cwe}
            for f in rep.findings if f.status == "exploited" and f.cwe]


def recall(findings: list[dict]) -> dict:
    return score_file_mode(findings, TRUTH)


def reported_cwes(findings: list[dict]) -> set:
    return {f["cwe"] for f in findings}


def main():
    dirs = [Path(a) for a in sys.argv[1:]]
    per_run = []
    for d in dirs:
        try:
            fs = findings_of(d)
            per_run.append(fs)
            s = recall(fs)
            print(f"{d.name}: {len(fs)} confirmed findings, recall {s['recall']:.2f} "
                  f"({round(s['recall']*len(TRUTH['vulnerabilities']))}/{len(TRUTH['vulnerabilities'])}), "
                  f"CWEs {sorted(reported_cwes(fs))}")
        except FileNotFoundError as e:
            print(f"{d.name}: MISSING ({e})")

    n_bugs = len(TRUTH["vulnerabilities"])
    print(f"\nCumulative union over {n_bugs} CWE-classes:")
    print(f"{'N':>3}  {'union recall':>13}  reported-CWEs(new)")
    seen = set()
    for k in range(1, len(per_run) + 1):
        acc = [f for fs in per_run[:k] for f in fs]
        s = recall(acc)
        now = reported_cwes(acc)
        new = sorted(now - seen)
        seen = now
        print(f"{k:>3}  {s['recall']:.2f} ({round(s['recall']*n_bugs)}/{n_bugs})  +{new}")

    # honest check: did CWE-918 (DS08 SSRF) get credited only via the CWE-22<-918 equivalence?
    final = {f["cwe"] for fs in per_run for f in fs}
    print(f"\nAll union CWEs: {sorted(final)}")
    if "CWE-918" not in final and "CWE-22" in final:
        print("NOTE: DS08 (CWE-918/SSRF) is credited only via cwe_equivalents (CWE-918<-CWE-22); no SSRF was "
              "actually reported, so the honest union recall is 1 lower than the scorer's figure.")


if __name__ == "__main__":
    main()
