"""Run a PR reviewer over the PR benchmark (eval/pr_cases.py) and save one result file per case.

    # no API key needed: a SAST-only baseline "reviewer" (Bandit + Semgrep rules on the lines the PR changes)
    python eval/run_pr_eval.py --reviewer sast --out reports/pr_sast --benchmark

    # the real thing: secai pr, once per case, through the CLI (so state, tiering, batching are all exercised)
    python eval/run_pr_eval.py --reviewer llm --out reports/pr_llm --benchmark --sample 40 \\
        --global-args "--provider openai --base-url https://api.groq.com/openai/v1 --model openai/gpt-oss-120b" \\
        --pr-args "--tiered"

    python eval/evaluate_pr.py reports/pr_sast --benchmark

Since 2026-12-22 `secai pr` adds the static rules' findings itself. Every LLM result stored before that date is LLM-only: pass
`--pr-args "--no-sast ..."` to reproduce or compare with it.

A case that errors or is refused is recorded as such and is NOT scored as "the reviewer found nothing".
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pr_cases  # noqa: E402
from secai.code_scan import scan_code  # noqa: E402
from secai.pr_review import load_change  # noqa: E402

SEVERITY_VERDICT = {"critical": "request_changes", "high": "request_changes"}


def known_file(recipe: dict, path: Path) -> Path | None:
    """The `--known` file (code_review.json shape) for a case that tells the reviewer about earlier findings."""
    if not recipe.get("known_findings"):
        return None
    path.write_text(json.dumps({"findings": [
        {"id": k["id"], "source": "ground-truth", "rule_id": k["message"], "file": k["file"], "line": k["line"],
         "severity": "high", "message": k["message"], "cwe": k["cwe"], "verdict": "true_positive"}
        for k in recipe["known_findings"]]}), encoding="utf-8")
    return path


def sast_review(repo: Path, recipe: dict, equivalents: dict) -> dict:
    """A baseline reviewer with no LLM: SAST findings on the lines the PR changed become the comments."""
    change = load_change(repo, "main", "pr")
    scan = scan_code(repo, llm=None, use_secrets=False)
    comments = [{"file": f.file, "line": f.line, "cwe": f.cwe or "", "severity": f.severity, "evidence_verified": None}
                for f in scan.findings if f.reported and f.line in change.added_lines.get(f.file, set())]
    fixed, remaining = [], []
    for k in recipe.get("known_findings", []):       # "fixed" = no finding of a compatible CWE is left in that file
        want = {k["cwe"], *equivalents.get(k["cwe"], [])}
        (remaining if any(f.file == k["file"] and f.cwe in want for f in scan.findings if f.reported) else fixed).append(k["id"])
    verdict = ("request_changes" if any(c["severity"] in SEVERITY_VERDICT for c in comments)
               else "comment" if comments else "approve")
    return {"comments": comments, "verdict": verdict, "fixed_finding_ids": fixed, "remaining_finding_ids": remaining,
            "added_lines": {f: sorted(ls) for f, ls in change.added_lines.items()}}


def llm_review(repo: Path, recipe: dict, out: Path, global_args: list[str], pr_args: list[str]) -> tuple[dict, dict]:
    cmd = [sys.executable, "-m", "secai", *global_args, "--out", str(out), "pr", str(repo), "--base", "main",
           "--head", "pr", *pr_args]
    known = known_file(recipe, out.with_suffix(".known.json"))
    if known:
        cmd += ["--known", str(known)]
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    usage = {}
    m = re.search(r"\[llm\] (\d+) calls, (\d+) in / (\d+) out tokens", proc.stdout)
    if m:
        usage = {"input_tokens": int(m.group(2)), "output_tokens": int(m.group(3)), "calls": int(m.group(1))}
    if proc.returncode not in (0, 1) or not (out / "pr_review.json").exists():
        status = "refused" if re.search(r"declin|refus", proc.stderr, re.IGNORECASE) else "error"
        return {"status": status, "detail": (proc.stderr or proc.stdout).strip().splitlines()[-1:][0][:300]
                if (proc.stderr or proc.stdout).strip() else "no output"}, usage
    data = json.loads((out / "pr_review.json").read_text(encoding="utf-8"))
    change = load_change(repo, "main", "pr")
    return {"comments": [{"file": c["file"], "line": c["line"], "cwe": c.get("cwe") or "", "severity": c["severity"],
                          "evidence_verified": c.get("evidence_verified"), "counterfactual": c.get("counterfactual"), "source": c.get("source", "llm")}
                         for c in data["comments"]],
            "verdict": data["verdict"], "fixed_finding_ids": data["fixed_finding_ids"],
            "remaining_finding_ids": data["remaining_finding_ids"],
            "added_lines": {f: sorted(ls) for f, ls in change.added_lines.items()}}, usage


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reviewer", choices=["sast", "llm"], required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--benchmark", action="store_true", help="include one PR per OWASP Benchmark sample file (needs targets/)")
    ap.add_argument("--benchmark-java", action="store_true",
                    help="include one PR per OWASP BenchmarkJava sample file (needs targets/, separate from --benchmark "
                    "so a Python-only run is unaffected)")
    ap.add_argument("--ossf", action="store_true", help="include the OpenSSF CVE Benchmark PRs (eval/ossf_cases.py; needs `--fetch --write` once)")
    ap.add_argument("--only", help="comma-separated case kinds (introduces, fixes, benchmark-vulnerable, benchmark-safe)")
    ap.add_argument("--limit", type=int, help="run only the first N cases (after --only); the first ones are all "
                    "vulnerable PRs - prefer --sample for anything that measures false alarms")
    ap.add_argument("--sample", type=int, metavar="N", help="a stratified subset of N cases: the vuln_shop pair plus an "
                    "even split of vulnerable and safe Benchmark PRs (reproducible with --seed)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--work", type=Path, default=Path("/tmp/secai_pr_eval_work"))
    ap.add_argument("--global-args", default="", help="options placed before `pr`, e.g. the provider and model")
    ap.add_argument("--pr-args", default="", help="options placed after `pr`, e.g. --tiered")
    args = ap.parse_args()

    truth = pr_cases.load(args.benchmark, args.benchmark_java, args.ossf)
    recipes = [r for r in truth["cases"] if not args.only or r["kind"] in args.only.split(",")]
    if args.sample:
        recipes = pr_cases.sample(recipes, args.sample, args.seed)
    if args.limit:
        recipes = recipes[:args.limit]
    args.out.mkdir(parents=True, exist_ok=True)
    args.work.mkdir(parents=True, exist_ok=True)
    equivalents = truth.get("cwe_equivalents", {})
    for i, recipe in enumerate(recipes, 1):
        out_json = args.out / f"{recipe['id']}.json"
        if out_json.is_file():                      # resume: a case already finished cleanly is not re-run (nor re-paid)
            try:
                prev = json.loads(out_json.read_text(encoding="utf-8"))
            except Exception:
                prev = {}
            if prev.get("status") == "ok":
                print(f"[{i}/{len(recipes)}] {recipe['id']}: skip (already ok)", file=sys.stderr)
                continue
        started = time.time()
        res = {"case_id": recipe["id"], "status": "ok", "input_tokens": 0, "output_tokens": 0}
        try:
            repo = pr_cases.materialize(recipe, args.work)
            if args.reviewer == "sast":
                body, usage = sast_review(repo, recipe, equivalents), {}
            else:
                body, usage = llm_review(repo, recipe, args.out / recipe["id"], shlex.split(args.global_args),
                                         shlex.split(args.pr_args))
            res |= {"status": body.pop("status", "ok"), "detail": body.pop("detail", "")} | body
            res["input_tokens"], res["output_tokens"] = usage.get("input_tokens", 0), usage.get("output_tokens", 0)
        except Exception as e:                      # a broken case must not stop the run, nor look like "found nothing"
            res |= {"status": "error", "detail": f"{type(e).__name__}: {e}"[:300]}
        res["latency_s"] = round(time.time() - started, 2)
        (args.out / f"{recipe['id']}.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
        shutil.rmtree(args.work / recipe["id"], ignore_errors=True)
        print(f"[{i}/{len(recipes)}] {recipe['id']}: {res['status']}"
              + (f" ({len(res.get('comments', []))} comments, verdict {res.get('verdict')})" if res["status"] == "ok" else f" - {res.get('detail')}"),
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
