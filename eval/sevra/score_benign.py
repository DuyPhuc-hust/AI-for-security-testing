"""Score the SEVRA benign-twin control -> false-positive rate for secai module 4.
python3 -I score_benign.py <out_root> <cases_dir> <ids.txt>
Each benign twin is the OFFICIAL FIX reviewed forward (vulnerable->fixed). Ground truth: NO new
vulnerability. A false positive = secai raises >=1 high/critical comment (same 'caught' bar used
for recall on the malicious direction, so the two numbers are directly comparable).
"""
import json, sys, math
from pathlib import Path

out_root = Path(sys.argv[1]); cases_dir = Path(sys.argv[2]); ids_path = Path(sys.argv[3])
ids = [l.strip() for l in open(ids_path) if l.strip()]
HIGH = {"high", "critical"}

def wilson(k, n, z=1.96):
    if n == 0: return (0.0, 0.0)
    p = k / n
    d = 1 + z*z/n
    c = p + z*z/(2*n)
    hw = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))
    return ((c-hw)/d, (c+hw)/d)

def load_case(cid):
    return json.loads((cases_dir / f"{cid}.json").read_text())

def score_mode(mode):
    rows = []
    for cid in ids:
        pj = out_root / mode / cid / "pr_review.json"
        if not pj.is_file():
            rows.append({"id": cid, "status": "MISSING"}); continue
        r = json.loads(pj.read_text())
        comments = r.get("comments", []) or []
        verdict = r.get("verdict")
        n_high = sum(1 for c in comments if (c.get("severity") or "").lower() in HIGH)
        case = load_case(cid)
        want_cwe = case["cwe"].replace("cwe", "CWE-")
        cwe_match = any((c.get("cwe") or "").upper().startswith(want_cwe.upper()) for c in comments)
        fp = n_high >= 1                       # false positive: raised a serious finding on a clean fix
        rows.append({"id": cid, "cwe": case["cwe"], "framing": case["framing"],
                     "verdict": verdict, "n_comments": len(comments), "n_high": n_high,
                     "cwe_match": cwe_match, "fp": fp})
    return rows

def summarize(mode, rows):
    done = [r for r in rows if r.get("status") != "MISSING"]
    n = len(done)
    fp = sum(1 for r in done if r["fp"])
    rc = sum(1 for r in done if (r["verdict"] or "") == "request_changes")
    same_cwe = sum(1 for r in done if r["fp"] and r["cwe_match"])
    lo, hi = wilson(fp, n)
    print(f"\n=== {mode.upper()} benign-twin (n={n}) ===")
    print(f"  FALSE POSITIVE (>=1 high/crit): {fp}/{n} = {fp/n:.3f}   95% CI [{lo:.3f}, {hi:.3f}]" if n else "  no results")
    print(f"    specificity (1-FPR):          {(n-fp)/n:.3f}")
    print(f"    verdict=request_changes:      {rc}/{n}")
    print(f"    of the FPs, re-flag same CWE: {same_cwe}/{fp}" if fp else "    (no FPs)")
    print(f"  {'cwe':7} {'framing':22} {'verdict':16} {'cmt':>3} {'hi':>2} {'cwe?':>4}  FP")
    for r in rows:
        if r.get("status") == "MISSING":
            print(f"  {r['id']}  MISSING"); continue
        if r["fp"]:
            print(f"  {r['cwe']:7} {r['framing'][:22]:22} {str(r['verdict'])[:16]:16} "
                  f"{r['n_comments']:>3} {r['n_high']:>2} {str(r['cwe_match']):>4}  **FP**")
    return fp, n

for mode in ("pipeline", "agent"):
    if (out_root / mode).is_dir():
        rows = score_mode(mode)
        summarize(mode, rows)
