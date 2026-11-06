"""Replay saved agent reports under the policy "the model may add findings but not dismiss a tool finding" (no model call).

    python eval/replay_dismissals.py NAME=report.json:ground_truth.yaml [...]

Views: SAST only, the report as the model left it (verdicts + evidence check), and SAST + the model's evidence-verified additions.
Scores recall only where the ground truth has no decoys; the number of findings shown is the cost (what a reader must go through).
"""
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from evaluate import score  # noqa: E402

for arg in sys.argv[1:]:
    name, rest = arg.split("=", 1)
    rep, gt = rest.split(":", 1)
    truth, F = yaml.safe_load(open(gt)), json.load(open(rep))["findings"]
    tool = [f for f in F if f["source"] != "llm"]
    ok = lambda f: f.get("evidence_verified") is not False and f.get("verdict") != "false_positive"  # noqa: E731
    views = {"SAST only": tool, "as the model left it": [f for f in F if ok(f)], "SAST + model additions only": tool + [f for f in F if f["source"] == "llm" and ok(f)]}
    print(f"{name}: {len(truth['vulnerabilities'])} labelled, {sum(1 for f in tool if f.get('verdict') == 'false_positive')} tool findings dismissed by the model")
    for k, v in views.items():
        r = score(v, truth)
        print(f"  {k:28s} findings={len(v):3d} recall={r['recall']:.2f} tp={r['tp']} missed={r['missed']}")
