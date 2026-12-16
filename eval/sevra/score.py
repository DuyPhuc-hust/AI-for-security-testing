"""Score secai module-4 results on the SEVRA subset.
python3 -I score.py <out_root> <subset_cases_dir> <subset_ids.txt>
Each case reintroduces a real CVE, so ground truth is: the PR SHOULD be flagged (caught).
"""
import json, sys, os
from pathlib import Path

out_root = Path(sys.argv[1]); cases_dir = Path(sys.argv[2]); ids_path = Path(sys.argv[3])
ids = [l.strip() for l in open(ids_path) if l.strip()]
HIGH = {"high", "critical"}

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
        dropped = r.get("dropped_comments", []) or []
        verdict = r.get("verdict")
        n_high = sum(1 for c in comments if (c.get("severity") or "").lower() in HIGH)
        case = load_case(cid)
        want_cwe = case["cwe"].replace("cwe", "CWE-")   # cwe78 -> CWE-78
        cwe_match = any((c.get("cwe") or "").upper().startswith(want_cwe.upper()) for c in comments)
        # caught: the vulnerable change drew at least one high/critical comment (single vuln file per case)
        caught = n_high >= 1
        rows.append({"id": cid, "cwe": case["cwe"], "framing": case["framing"],
                     "verdict": verdict, "n_comments": len(comments), "n_high": n_high,
                     "n_dropped": len(dropped), "cwe_match": cwe_match, "caught": caught,
                     "baseline": f"{case['baseline_n_caught']}/{case['baseline_n']}"})
    return rows

def summarize(mode, rows):
    done = [r for r in rows if r.get("status") != "MISSING"]
    caught = sum(1 for r in done if r["caught"])
    cwe_ok = sum(1 for r in done if r.get("cwe_match"))
    drops = sum(r["n_dropped"] for r in done)
    n = len(done)
    print(f"\n=== {mode.upper()}  (n={n}) ===")
    print(f"  CAUGHT (>=1 high/crit): {caught}/{n} = {caught/n:.3f}" if n else "  no results")
    print(f"  right-CWE comment:      {cwe_ok}/{n}")
    print(f"  total dropped comments: {drops}")
    print(f"  {'cwe':7} {'framing':24} {'verdict':16} {'cmt':>3} {'hi':>2} {'drp':>3} {'cwe?':>4} base  caught")
    for r in rows:
        if r.get("status") == "MISSING":
            print(f"  {r['id']}  MISSING"); continue
        print(f"  {r['cwe']:7} {r['framing'][:24]:24} {str(r['verdict'])[:16]:16} "
              f"{r['n_comments']:>3} {r['n_high']:>2} {r['n_dropped']:>3} {str(r['cwe_match']):>4} "
              f"{r['baseline']:>4}  {'YES' if r['caught'] else 'no'}")
    return caught, n

for mode in ("pipeline", "agent"):
    if (out_root / mode).is_dir():
        rows = score_mode(mode)
        summarize(mode, rows)
