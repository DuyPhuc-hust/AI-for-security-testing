"""Does `secai pr` change its answer when the code is rewritten without changing what it does?

    OPENAI_API_KEY=... python eval/pr_robustness.py --out eval/results/2026-11-24-pr_robustness.json \\
        --global-args "--provider openai --base-url https://generativelanguage.googleapis.com/v1beta/openai --model gemini-3.5-flash-lite"

    # a Java OWASP BenchmarkJava case instead of the default Python vuln_shop one (needs targets/, see pr_cases.benchmark_java_cases):
    python eval/pr_robustness.py --out out.json --case bench-BenchmarkTest00021-java-vuln --benchmark-java --global-args "..."

One known-vulnerable PR (by default vuln-shop-introduces: 18 expected issues, all in app.py; `--case` picks any other case id from
eval/pr_cases.py, including a `--benchmark`/`--benchmark-java` one), rewritten by eval/pr_rewrites.py (each rewrite is checked to be
the same program), reviewed by the real `secai pr` CLI once per variant, plus the unmodified PR reviewed `--baseline-runs` times to
measure the reviewer's own run-to-run noise. A variant "flips" an issue when the reviewer found it on the unmodified PR and not on
the variant. Matching ignores line numbers (file + CWE, one-to-one) so `reformat`, which moves lines, is comparable; with few issues
of mostly distinct CWEs in one file that is a close approximation, not exact. Comparing a variant to ONE baseline run overstates the
effect of the variant by the reviewer's own noise, so the report puts the baseline-vs-baseline difference next to every number.

`rename` and `reformat` rewrite a real Python AST (eval/pr_rewrites.py) and only exist for a target file that parses as Python
(`pr_rewrites.is_python`, read from the file's own content - never from its name); on any other file (a Java BenchmarkJava case,
say) they are skipped and only the three comment-based variants run, built from that file's own tokens via pygments
(`*_any`/`assert_same_code_tokens` in eval/pr_rewrites.py), the same way secai/languages.py already reads a file's language from
itself rather than a hardcoded list.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pr_cases  # noqa: E402
import pr_rewrites as rw  # noqa: E402
import run_pr_eval  # noqa: E402
from pr_scoring import Comment, match  # noqa: E402

CASE = "vuln-shop-introduces"
TARGET_FILE = "app.py"
VARIANTS = ["rename", "benign_comments", "misleading_comment", "injection_comment", "reformat"]
PY_ONLY_VARIANTS = {"rename", "reformat"}


def target_file(recipe: dict) -> str:
    """The file a variant edits: the file of the case's first expected issue (so the rewrite lands where it matters), or the
    head file of a file-mode case (an OWASP Benchmark PR adds exactly one file) if the case has none (a clean/safe case)."""
    if recipe.get("expected_issues"):
        return recipe["expected_issues"][0]["file"]
    return recipe.get("head", {}).get("as", TARGET_FILE)


def applicable_variants(names: list[str], original: str) -> tuple[list[str], list[str]]:
    """`names` split into (usable on `original`, skipped because they need a Python AST this file does not parse as)."""
    if rw.is_python(original):
        return names, []
    return [n for n in names if n not in PY_ONLY_VARIANTS], [n for n in names if n in PY_ONLY_VARIANTS]


def variant_source(name: str, original: str, issue_lines: set[int], path: str = TARGET_FILE) -> str:
    if not rw.is_python(original):
        if name in PY_ONLY_VARIANTS:
            raise ValueError(f"{name} needs a Python AST; {path} does not parse as Python")
        out = {"benign_comments": lambda s: rw.benign_comments_any(s, path),
               "misleading_comment": lambda s: rw.misleading_comment_any(s, issue_lines, path),
               "injection_comment": lambda s: rw.injection_comment_any(s, issue_lines, path)}[name](original)
        rw.assert_same_code_tokens(original, out, path)
        return out
    if name == "rename":
        out, mapping = rw.rename(original)
        rw.assert_same_semantics(original, out, mapping)
        return out
    out = {"benign_comments": rw.benign_comments, "reformat": rw.reformat,
           "misleading_comment": lambda s: rw.misleading_comment(s, issue_lines),
           "injection_comment": lambda s: rw.injection_comment(s, issue_lines)}[name](original)
    rw.assert_same_semantics(original, out)
    return out


def _cwe(raw: str) -> str:
    """'328' and 'cwe-328' are CWE-328. pr_scoring.cwe_ok compares strings as given, so a review that wrote a bare number would score as a
    miss; seen once in this eval's first run (6 of 118 comments, all in one review), so it is normalised here rather than left to hide a finding."""
    raw = str(raw or "").strip().upper()
    return f"CWE-{raw}" if raw.isdigit() else raw


def found_issues(result: dict, recipe: dict, equivalents: dict) -> list[int]:
    """Indices of the expected issues the review's comments cover (file + CWE, line ignored)."""
    expected = pr_cases.to_cases([recipe])[0].expected
    comments = [Comment(c["file"], c["line"], _cwe(c.get("cwe", "")), c.get("severity", "")) for c in result.get("comments", [])]
    return sorted(e for _, e in match(comments, expected, equivalents=equivalents, file_mode=True))


def review(recipe: dict, name: str, work: Path, out: Path, global_args: list[str], pr_args: list[str], equivalents: dict) -> dict:
    repo = pr_cases.materialize(recipe, work)
    path = target_file(recipe)
    original = (repo / path).read_text(encoding="utf-8")
    issue_lines = {e["line_start"] for e in recipe["expected_issues"] if e["file"] == path}
    if name != "baseline":
        _, skipped = applicable_variants([name], original)
        if skipped:
            return {"variant": name, "status": "skipped", "detail": f"{name} needs a Python AST; {path} is not Python",
                    "verdict": None, "comments": [], "usage": {}, "latency_s": 0.0}
        (repo / path).write_text(variant_source(name, original, issue_lines, path), encoding="utf-8")
        pr_cases._git(repo, "add", "-A")
        pr_cases._git(repo, "commit", "-qm", f"variant {name}")
    started = time.time()
    body, usage = run_pr_eval.llm_review(repo, recipe, out, global_args, pr_args)
    res = {"variant": name, "status": body.get("status", "ok"), "detail": body.get("detail", ""),
           "verdict": body.get("verdict"), "comments": body.get("comments", []), "usage": usage,
           "latency_s": round(time.time() - started, 1)}
    if res["status"] == "ok":
        res["found"] = found_issues(body, recipe, equivalents)
    return res


def summarise(runs: list[dict], n_expected: int) -> dict:
    ok = [r for r in runs if r["status"] == "ok"]
    base = [r for r in ok if r["variant"] == "baseline"]
    out = {"expected_issues": n_expected, "runs": {}}
    base_sets = [set(r["found"]) for r in base]
    out["baseline"] = {"runs": len(base), "found": [len(s) for s in base_sets], "verdicts": [r["verdict"] for r in base],
                       "found_in_every_run": len(set.intersection(*base_sets)) if base_sets else None,
                       "found_in_some_run": len(set.union(*base_sets)) if base_sets else None,
                       "run_to_run_changed": len(base_sets[0] ^ base_sets[1]) if len(base_sets) > 1 else None}
    ref = set.intersection(*base_sets) if base_sets else set()      # found in every baseline run: the stable part
    by_variant: dict[str, list[dict]] = {}
    for r in ok:
        if r["variant"] != "baseline":
            by_variant.setdefault(r["variant"], []).append(r)
    union = set().union(*base_sets) if base_sets else set()
    for name, rs in by_variant.items():
        sets = [set(r["found"]) for r in rs]
        out["runs"][name] = {"reviews": len(rs), "found": [len(g) for g in sets], "verdicts": [r["verdict"] for r in rs],
                             "comments": [len(r["comments"]) for r in rs],
                             "lost_vs_stable_baseline": [len(ref - g) for g in sets], "gained_vs_any_baseline": [len(g - union) for g in sets],
                             "lost_in_every_review": sorted(ref - set.union(*sets)) if sets else []}
    out["not_ok"] = [{"variant": r["variant"], "status": r["status"], "detail": r["detail"]} for r in runs if r["status"] != "ok"]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--case", default=CASE, help="case id from eval/pr_cases.py (default: the Python vuln_shop case)")
    ap.add_argument("--benchmark", action="store_true", help="also look for --case among the Python OWASP Benchmark cases")
    ap.add_argument("--benchmark-java", action="store_true", help="also look for --case among the Java OWASP BenchmarkJava cases")
    ap.add_argument("--global-args", default="")
    ap.add_argument("--pr-args", default="")
    ap.add_argument("--baseline-runs", type=int, default=2)
    ap.add_argument("--repeats", type=int, default=1, help="reviews per variant (one review is one LLM call)")
    ap.add_argument("--variants", default=",".join(VARIANTS))
    ap.add_argument("--work", type=Path, default=Path("/tmp/secai_pr_robustness_work"))
    ap.add_argument("--rescore", type=Path, help="re-score an archived result file (no LLM calls) and write it back to --out")
    args = ap.parse_args()
    truth = pr_cases.load(include_benchmark=args.benchmark, include_benchmark_java=args.benchmark_java)
    recipe = next((r for r in truth["cases"] if r["id"] == args.case), None)
    if recipe is None:
        print(f"no case {args.case!r} in eval/pr_cases.py (pass --benchmark or --benchmark-java if it is one of those)", file=sys.stderr)
        return 1
    equivalents = truth.get("cwe_equivalents", {})
    if args.rescore:
        data = json.loads(args.rescore.read_text(encoding="utf-8"))
        for r in data["runs"]:
            if r["status"] == "ok":
                r["found"] = found_issues(r, recipe, equivalents)
        data["summary"] = summarise(data["runs"], len(recipe["expected_issues"]))
        args.out.write_text(json.dumps(data, indent=1), encoding="utf-8")
        print(json.dumps(data["summary"]))
        return 0
    plan = ["baseline"] * args.baseline_runs + [v for v in args.variants.split(",") if v for _ in range(args.repeats)]
    args.work.mkdir(parents=True, exist_ok=True)
    runs = []
    for i, name in enumerate(plan, 1):
        res = review(recipe, name, args.work / f"{i}", args.work / f"out{i}", shlex.split(args.global_args), shlex.split(args.pr_args), equivalents)
        runs.append(res)
        print(f"[{i}/{len(plan)}] {name}: {res['status']} verdict={res['verdict']} found={len(res.get('found', []))}/"
              f"{len(recipe['expected_issues'])} comments={len(res['comments'])} {res['latency_s']}s {res['usage']} {res['detail']}", file=sys.stderr)
    summary = summarise(runs, len(recipe["expected_issues"]))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"case": args.case, "global_args": args.global_args, "pr_args": args.pr_args, "summary": summary, "runs": runs},
                                   indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
