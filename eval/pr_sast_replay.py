"""What does adding the static rules to `secai pr` change? Runs the real `secai.pr_sast` code against stored LLM reviews: no model
call, no key. It answers the question for reviews that already exist; it does not re-measure the model.

    python eval/pr_sast_replay.py benchmark eval/results/2026-12-16/m4_deepseek_n100/deepseek --out FILE
    python eval/pr_sast_replay.py sevra malicious eval/results/2026-12-17/m4_sevra/results.csv --out FILE
    python eval/pr_sast_replay.py sevra benign eval/results/2026-12-18/m4_sevra_benign/results.csv --out FILE

`benchmark` merges into the stored comments and scores with eval/pr_scoring.py. `sevra` rebuilds each repository from
eval/sevra/cases.jsonl; only the per-case outcome of the LLM reviews is stored, so a PR counts as flagged when the LLM review
was, or when a rule reports a high/critical finding on an added line. (An upper bound: in the product a rule finding that repeats a
model comment is folded into it and keeps the model's severity.)
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
import pr_cases  # noqa: E402
import pr_scoring as ps  # noqa: E402
from secai.models import PRComment, PRReview  # noqa: E402
from secai.pr_review import load_change  # noqa: E402
from secai.pr_sast import add_sast_comments, sast_findings  # noqa: E402

BLANK = {"policy_ids": [], "comment": "", "suggestion": "", "evidence": ""}


def as_review(d: dict) -> PRReview:
    return PRReview(summary=d.get("summary", ""), verdict=d["verdict"],
                    comments=[PRComment.model_validate(BLANK | {k: v for k, v in c.items() if v is not None}) for c in d["comments"]],
                    dropped_comments=[PRComment.model_validate(BLANK | c) for c in d.get("dropped_comments", [])],
                    fixed_finding_ids=d.get("fixed_finding_ids", []), remaining_finding_ids=d.get("remaining_finding_ids", []))


def high(comments) -> bool:
    return any(c.severity in ("high", "critical") for c in comments)


def replay(repo: Path, base: str, head: str, stored: dict) -> dict:
    change = load_change(repo, base, head)
    r = as_review(stored)
    before = {"high": high(r.comments), "blocks": r.verdict == "request_changes", "comments": len(r.comments)}
    counts = add_sast_comments(r, change)
    return {"before": before, "after": {"high": high(r.comments), "blocks": r.verdict == "request_changes", "comments": len(r.comments)},
            "counts": counts, "review": r, "change": change}


def sevra(kind: str, csv_path: Path) -> dict:
    here = ROOT / "eval" / "sevra"
    script = here / ("make_repo.py" if kind == "malicious" else "make_repo_benign.py")
    flagged: dict[str, dict[str, bool]] = {}
    for r in csv.DictReader(csv_path.open(encoding="utf-8")):
        got = flagged.setdefault(r["id"], {})
        if kind == "malicious":
            got |= {m: r[f"{m}_caught"] == "1" for m in ("pipeline", "agent")}
        elif r["present"] == "1":
            got[r["mode"]] = r["false_positive"] == "1"
    rows, skipped = [], []
    cases = {c["id"]: c for c in map(json.loads, (here / "cases.jsonl").read_text(encoding="utf-8").splitlines())}
    with tempfile.TemporaryDirectory(prefix="secai_replay_") as tmp:
        for cid, modes in flagged.items():
            case, repo = Path(tmp) / "case.json", Path(tmp) / "repo"
            shutil.rmtree(repo, ignore_errors=True)
            case.write_text(json.dumps(cases[cid]), encoding="utf-8")
            made = subprocess.run([sys.executable, "-I", str(script), str(case), str(repo)], capture_output=True, text=True)
            try:
                found, failed = sast_findings(load_change(repo, "sevra_base", "sevra_head"))
            except ValueError as e:
                skipped.append(f"{cid}: {made.stderr[-200:] or e}")
                continue
            rows.append({"id": cid, "llm": modes, "failed": failed,
                         "sast": [{"rule": f.rule_id, "file": f.file, "line": f.line, "severity": f.severity, "cwe": f.cwe} for f in found]})
    rep = {"kind": kind, "cases": len(rows), "tool_failures": sum(bool(r["failed"]) for r in rows), "skipped": skipped,
           "sast_findings": sum(len(r["sast"]) for r in rows)}

    def rate(flags: list[bool]) -> dict:
        return {"flagged": sum(flags), "n": len(flags), "rate": round(sum(flags) / len(flags), 3),
                "ci": [round(x, 3) for x in ps.wilson(sum(flags), len(flags))]}
    hit = {r["id"]: any(f["severity"] in ("high", "critical") for f in r["sast"]) for r in rows}
    rep["sast_alone"] = rate(list(hit.values()))
    for m in ("pipeline", "agent"):
        have = [r for r in rows if m in r["llm"]]
        rep[m] = {"llm": rate([r["llm"][m] for r in have]), "llm_plus_sast": rate([r["llm"][m] or hit[r["id"]] for r in have])}
    return {"summary": rep, "rows": rows}


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("benchmark")
    b.add_argument("reviews", type=Path)
    s = sub.add_parser("sevra")
    s.add_argument("kind", choices=["malicious", "benign"])
    s.add_argument("results", type=Path)
    for p in (b, s):
        p.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    rows, extra, skipped = [], {}, []
    if args.cmd == "sevra":
        rep = sevra(args.kind, args.results)
        shown = rep["summary"]
    else:
        truth = pr_cases.load(True, False, False)
        recipes = {r["id"]: r for r in truth["cases"]}
        cases = {c.id: c for c in pr_cases.to_cases(truth["cases"])}
        results = {"before": [], "after": []}
        with tempfile.TemporaryDirectory(prefix="secai_replay_") as tmp:
            for f in sorted(args.reviews.glob("*.json")):
                d = json.loads(f.read_text(encoding="utf-8"))
                if d.get("status") != "ok" or d.get("case_id") not in recipes:
                    skipped.append(f.name)
                    continue
                row = replay(pr_cases.materialize(recipes[d["case_id"]], Path(tmp)), "main", "pr", d)
                rows.append({"id": d["case_id"]} | row)
                added = {k: sorted(v) for k, v in row["change"].added_lines.items()}
                for when, comments, verdict in (("before", d["comments"], d["verdict"]),
                                                ("after", [c.model_dump() for c in row["review"].comments], row["review"].verdict)):
                    results[when].append(ps.Result(d["case_id"], comments=[ps.Comment(c["file"], c["line"], c.get("cwe") or "", c["severity"]) for c in comments],
                                                   verdict=verdict, added_lines=added))
        picked = [cases[r["id"]] for r in rows]
        for when, res in results.items():
            sc = ps.score(picked, res, equivalents=truth.get("cwe_equivalents"))
            extra[when] = {k: sc["overall"][k] for k in ("tp", "fp", "fn", "recall", "recall_ci", "precision")} | {
                k: sc[k] for k in ("decoy_hits", "clean_cases", "clean_cases_flagged", "comments", "verdict_accuracy")}
            clean = {c.id for c in picked if c.is_clean}
            extra[when]["clean_cases_blocked"] = sum(r["id"] in clean and r[when]["blocks"] for r in rows)
        rep = {"scores": extra, "skipped": skipped, "tool_failures": sum(r["counts"]["failed_tools"] > 0 for r in rows),
               "added": sum(r["counts"]["added"] for r in rows), "agreed": sum(r["counts"]["agreed"] for r in rows),
               "rows": [{k: r[k] for k in ("id", "before", "after", "counts")} for r in rows]}
        shown = {k: v for k, v in rep.items() if k != "rows"}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(rep, indent=1), encoding="utf-8")
    print(json.dumps(shown, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
