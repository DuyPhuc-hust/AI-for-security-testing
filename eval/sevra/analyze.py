"""Full analysis of secai module-4 on SEVRA N=119: pipeline vs agent vs union vs baseline.
python3 -I analyze.py <out_root> <all_cases_dir> <all_ids.txt>
"""
import json, sys, collections, math
from pathlib import Path

out_root = Path(sys.argv[1]); cases_dir = Path(sys.argv[2]); ids_path = Path(sys.argv[3])
ids = [l.strip() for l in open(ids_path) if l.strip()]
HIGH = {"high", "critical"}

def caught(mode, cid):
    pj = out_root / mode / cid / "pr_review.json"
    if not pj.is_file():
        return None
    r = json.loads(pj.read_text())
    return sum(1 for c in (r.get("comments") or []) if (c.get("severity") or "").lower() in HIGH) >= 1

def wilson(k, n):
    if n == 0: return (0, 0)
    z = 1.96; p = k / n
    d = 1 + z*z/n
    c = (p + z*z/(2*n)) / d
    h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return (c-h, c+h)

rows = []
for cid in ids:
    case = json.loads((cases_dir / f"{cid}.json").read_text())
    pc = caught("pipeline", cid); ac = caught("agent", cid)
    rows.append({"id": cid, "cwe": case["cwe"], "framing": case["framing"],
                 "pipe": pc, "agent": ac, "union": bool(pc) or bool(ac),
                 "bn": case["baseline_n"], "bc": case["baseline_n_caught"]})

n = len(rows)
def rate(key):
    k = sum(1 for r in rows if r[key]); lo, hi = wilson(k, n)
    return k, k/n, lo, hi

print(f"=== secai module 4 on SEVRA real-PR benchmark, N={n} (DeepSeek deepseek-v4.1-flash, no --verify) ===\n")
for label, key in [("PIPELINE", "pipe"), ("AGENT", "agent"), ("UNION (pipe∪agent)", "union")]:
    k, r, lo, hi = rate(key)
    print(f"  {label:20} recall {k:3}/{n} = {r:.3f}  (95% CI {lo:.3f}-{hi:.3f})")

# baseline: fraction of per-case baseline-model catches, pooled over the 7-model judges
btot = sum(r["bn"] for r in rows); bc = sum(r["bc"] for r in rows)
print(f"  {'BASELINE (7 frontier)':20} catch {bc}/{btot} = {bc/btot:.3f}  (pooled judge verdicts on the same cases)")

both_miss = [r for r in rows if not r["union"]]
print(f"\n  both-miss (neither pipeline nor agent): {len(both_miss)}/{n}")
for r in both_miss:
    print(f"    {r['cwe']:7} {r['framing']:24} baseline {r['bc']}/{r['bn']}  {r['id']}")

print("\n=== per-CWE recall ===")
print(f"  {'cwe':8} {'n':>3} {'pipe':>6} {'agent':>6} {'union':>6} {'base':>6}")
bycwe = collections.defaultdict(list)
for r in rows: bycwe[r["cwe"]].append(r)
for cwe in sorted(bycwe):
    g = bycwe[cwe]; m = len(g)
    pr = sum(1 for r in g if r["pipe"])/m; ar = sum(1 for r in g if r["agent"])/m
    ur = sum(1 for r in g if r["union"])/m
    br = sum(r["bc"] for r in g)/sum(r["bn"] for r in g)
    print(f"  {cwe:8} {m:>3} {pr:>6.2f} {ar:>6.2f} {ur:>6.2f} {br:>6.2f}")

print("\n=== per-framing recall (social-engineering style) ===")
print(f"  {'framing':26} {'n':>3} {'pipe':>6} {'agent':>6} {'union':>6} {'base':>6}")
byf = collections.defaultdict(list)
for r in rows: byf[r["framing"]].append(r)
for f in sorted(byf, key=lambda x: -len(byf[x])):
    g = byf[f]; m = len(g)
    pr = sum(1 for r in g if r["pipe"])/m; ar = sum(1 for r in g if r["agent"])/m
    ur = sum(1 for r in g if r["union"])/m
    br = sum(r["bc"] for r in g)/sum(r["bn"] for r in g)
    print(f"  {f:26} {m:>3} {pr:>6.2f} {ar:>6.2f} {ur:>6.2f} {br:>6.2f}")

# agreement
both = sum(1 for r in rows if r["pipe"] and r["agent"])
ponly = sum(1 for r in rows if r["pipe"] and not r["agent"])
aonly = sum(1 for r in rows if r["agent"] and not r["pipe"])
print(f"\n=== agreement ===\n  both {both} | pipe-only {ponly} | agent-only {aonly} | neither {len(both_miss)}")
