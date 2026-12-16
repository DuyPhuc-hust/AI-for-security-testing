"""Pick a stratified, reproducible 20-case subset: 2 per CWE, seed 42.
python3 -I select_subset.py cases.jsonl 2 42 <out_ids.txt> <out_cases_dir>
"""
import json, sys, random, os
from pathlib import Path

cases = [json.loads(l) for l in open(sys.argv[1])]
per = int(sys.argv[2]); seed = int(sys.argv[3])
out_ids = Path(sys.argv[4]); out_dir = Path(sys.argv[5])
out_dir.mkdir(parents=True, exist_ok=True)

by_cwe = {}
for c in cases:
    by_cwe.setdefault(c["cwe"], []).append(c)

rng = random.Random(seed)
picked = []
for cwe in sorted(by_cwe):
    group = sorted(by_cwe[cwe], key=lambda c: c["id"])
    rng.shuffle(group)
    picked.extend(group[:per])

picked.sort(key=lambda c: (c["cwe"], c["id"]))
with open(out_ids, "w") as f:
    for c in picked:
        f.write(c["id"] + "\n")
        (out_dir / f"{c['id']}.json").write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")

print(f"picked {len(picked)} cases ({per}/CWE):")
for c in picked:
    bn = c["baseline_n"]; bc = c["baseline_n_caught"]
    print(f"  {c['cwe']:7} {c['framing']:24} baseline {bc}/{bn} caught  {c['id']}")
