"""Replay saved agent reports under different rules for what a model may dismiss (no model call), with paired, repository-clustered statistics.

    python eval/replay_dismissals.py NAME=report.json:ground_truth.yaml [...]

Views (per labelled vulnerability: found or missed):
  sast                SAST only, the model's verdicts ignored
  as_left             the report as the model left it (verdicts + evidence check)
  adds_only           SAST + the model's evidence-verified additions; no dismissal accepted
  dataflow_dismissals as adds_only, but a dismissal of a tool finding stands when its CWE is a data-flow class (the finding claims that input reaches a sink, which a reading of the code can refute);
                      a dismissal of a crypto / cookie / configuration / credential finding is not accepted (what the code does is the claim, there is no flow to refute)
Also prints which dismissals each rule would have accepted, per CWE, and how many of them hid a labelled vulnerability.
"""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from evaluate import score  # noqa: E402
from stats import paired  # noqa: E402

from secai.demotion_guard import DATAFLOW_CWES  # noqa: E402  (the one definition the product uses)


def views(findings: list[dict]) -> dict[str, list[dict]]:
    tool = [f for f in findings if f["source"] != "llm"]
    ok = lambda f: f.get("evidence_verified") is not False and f.get("verdict") != "false_positive"  # noqa: E731
    adds = [f for f in findings if f["source"] == "llm" and ok(f)]
    kept_by_gate = [f for f in tool if f.get("verdict") != "false_positive" or (f.get("cwe") or "") not in DATAFLOW_CWES]
    return {"sast": tool, "as_left": [f for f in findings if ok(f)], "adds_only": tool + adds, "dataflow_dismissals": kept_by_gate + adds}


def main() -> None:
    per_item: dict[str, dict[str, list[float]]] = {}
    clusters: list[str] = []
    dismissed = Counter()
    hid = Counter()
    decoys = {k: 0 for k in ("sast", "as_left", "adds_only", "dataflow_dismissals")}
    for arg in sys.argv[1:]:
        name, rest = arg.split("=", 1)
        rep, gt = rest.split(":", 1)
        truth, findings = yaml.safe_load(open(gt)), json.load(open(rep))["findings"]
        ids = [v["id"] for v in truth["vulnerabilities"]]
        print(f"{name}: {len(ids)} labelled, {len(truth.get('decoys', []))} decoys")
        for view, fs in views(findings).items():
            r = score(fs, truth)
            found = set(r["found"])
            per_item.setdefault(view, {}).setdefault("v", []).extend(1.0 if i in found else 0.0 for i in ids)
            decoys[view] += r.get("decoys_flagged", 0)
            print(f"  {view:20s} findings={len(fs):3d} found={len(found):2d}/{len(ids)} missed={sorted(set(ids) - found)}")
        clusters += [name] * len(ids)
        with_all = {f["id"] for f in views(findings)["adds_only"]}
        for f in findings:
            if f["source"] != "llm" and f.get("verdict") == "false_positive":
                dismissed[f.get("cwe") or "-"] += 1
                # a dismissal "hid" a labelled vulnerability when the SAST-only view found it and the as-left view does not
        sast_found, left_found = set(score(views(findings)["sast"], truth)["found"]), set(score(views(findings)["as_left"], truth)["found"])
        for i in sast_found - left_found:
            hid[name + ":" + i] += 1
    print("\nvulnerabilities found, all repos (paired by labelled vulnerability, clustered by repository):")
    base = per_item["as_left"]["v"]
    for view in ("sast", "adds_only", "dataflow_dismissals"):
        r = paired(base, per_item[view]["v"], clusters, n_boot=5000)
        print(f"  {view:20s} vs as_left: found {sum(per_item[view]['v']):.0f}/{r['n']} (as_left {sum(base):.0f}); diff {r['diff']:+.3f}  95% CI [{r['ci'][0]:+.3f}, {r['ci'][1]:+.3f}]  "
              f"SE naive {r['se_naive']:.3f} clustered {r['se_clustered']:.3f}  better/worse items {r['b_better']}/{r['a_better']}  ({r['clusters']} repos)")
    print("\ndecoys flagged (only repos that have decoys):", decoys)
    print("model dismissals of tool findings, by CWE:", dict(dismissed.most_common()))
    print("labelled vulnerabilities the model's dismissals hid:", dict(hid) or "none")


if __name__ == "__main__":
    main()
