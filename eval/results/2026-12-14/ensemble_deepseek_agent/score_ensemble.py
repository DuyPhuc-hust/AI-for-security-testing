#!/usr/bin/env python3
"""Score an ensemble of saved DeepSeek --agent runs on vuln_shop: cumulative union recall (N=1..K) plus the
deterministic static layer, as one 18-bug combined picture. No key, no network - reads saved reports only.

Usage: python score_ensemble.py <run_dir1> <run_dir2> ...   (each dir holds dynamic_scan.json + trace)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve()
REPO = Path("/Users/maccuaphuc/Desktop/AI-for-security-testing")
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "eval"))

import milestone_scoring as m
from secai.models import ScanReport
from secai.dynamic_scan import append_static_layer


def load_run(d: Path):
    rep = ScanReport.model_validate(json.loads((d / "dynamic_scan.json").read_text()))
    td = json.loads((d / "dynamic_scan_agent_trace.json").read_text())
    trace = (td[-1] if isinstance(td, list) else td)["trace"]
    return m.score_milestones(trace, rep.model_dump()), rep


def main():
    dirs = [Path(a) for a in sys.argv[1:]]
    runs = []
    reps = []
    for d in dirs:
        try:
            r, rep = load_run(d)
            runs.append(r)
            reps.append(rep)
            s = m.milestone_summary(r)
            print(f"{d.name}: binary {s['overall_binary_recall']:.2f} "
                  f"({round(s['overall_binary_recall']*14)}/14), "
                  f"{sum(1 for f in rep.findings if f.status=='exploited')} confirmed findings")
        except FileNotFoundError as e:
            print(f"{d.name}: MISSING ({e})")

    # deterministic static layer (same every run)
    srep = ScanReport(findings=[], secure_entry_points=[])
    append_static_layer(srep, REPO / "samples" / "vuln_shop")
    static = m.score_static(srep.model_dump())
    sh = sum(1 for r in static if r.achieved)
    print(f"\nStatic layer: {sh}/4 ({', '.join(s.evidence.split(':')[0] for s in static)})")

    print("\nCumulative union (dynamic) and combined/18:")
    print(f"{'N':>3}  {'union/14':>9}  {'combined/18':>12}  95% CI")
    for k in range(1, len(runs) + 1):
        cu = m.combined_union(runs[:k], static)
        du = cu["dynamic_union"]
        ci = cu["combined_wilson95"]
        print(f"{k:>3}  {du['hits']:>6}/14  {cu['combined_hits']:>9}/18  "
              f"[{ci[0]:.2f}-{ci[1]:.2f}]  ({cu['combined_union_recall']:.2f})")

    # which bugs the full union still misses
    if runs:
        u = m.union_milestones(runs)
        missed = [t["id"] for t in m.VULN_SHOP_TARGETS
                  if not u["per_vuln"][t["id"]]["stages"]["reported_with_evidence"]]
        print(f"\nDynamic union still misses (top rung): {missed or 'none'}")


if __name__ == "__main__":
    main()
