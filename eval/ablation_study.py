"""RQ4: ablation study for the PR-review pipeline (module 4, `secai pr`) - toggle ONE component at a time against
a fixed baseline, on the SAME sample of cases, and compare precision/recall/F1/false-alarm rate to get causal
evidence for each component's contribution (not just an end-to-end number).

    # see the plan without spending any quota (prints the variant table, materializes nothing, calls no model)
    python eval/ablation_study.py reports/ablation --sample 40 --benchmark --dry-run

    # the real run, once quota is available (needs a provider/model, like run_pr_eval.py)
    python eval/ablation_study.py reports/ablation --sample 40 --benchmark \\
        --global-args "--provider openai --base-url https://api.groq.com/openai/v1 --model openai/gpt-oss-120b"

    # re-score later from what is already on disk, no new calls (e.g. after a partial run ran out of quota)
    python eval/ablation_study.py reports/ablation --sample 40 --benchmark --score-only

Design
------
Baseline: `--tiered` alone (matches eval/run_pr_eval.py's own "the real thing" example - tiering is treated as the
starting configuration a toggle is measured against, not something being ablated itself). Every named variant below
adds exactly ONE more thing on top of that baseline, so a precision/recall/F1 delta can be attributed to that one
component. All variants run on the identical case sample (same `--sample`/`--seed`, see eval/pr_cases.py::sample),
scored with the SAME matcher/metrics eval/evaluate_pr.py and eval/pr_scoring.py already use (Wilson CIs included).

Default variants (see DEFAULT_VARIANTS below) and whether they cost new LLM calls:

  name                   pr-args (on top of --tiered where noted)          cost
  ---------------------- ------------------------------------------------ -------------------------------------
  sast-floor             (no LLM at all: Bandit+Semgrep on changed lines)  FREE - zero LLM calls, the no-LLM floor
  baseline-tiered        --tiered                                         N cases x ~1-7 passes (tiered: trivial
                                                                           PRs get 1 reviewer, full-risk ones get
                                                                           the main pass + up to 4 specialists)
  +verify                --tiered --verify                                baseline calls + 1 extra call per
                                                                           COMMENT the baseline produced (adversarial
                                                                           refutation of each candidate)
  +verify-rounds3        --tiered --verify --verify-rounds 3               baseline calls + 3x the +verify cost
                                                                           (3 independent refutation passes/comment)
  +vote3                 --tiered --vote 3                                ~3x baseline calls (3 independent review
                                                                           passes per case, then majority-merged)
  +exclusions-off        --tiered --exclusions off                        same calls as baseline (exclusions are a
                                                                           deterministic post-filter, not a new LLM
                                                                           call) - isolates the filter's own effect
  +exclusions-strict     --tiered --exclusions strict                     same calls as baseline, see above
  +counterfactual-drop   --tiered --counterfactual --counterfactual-drop  baseline calls + 2 extra calls per
                                                                           COMMENT the baseline produced

"Free" vs "needs new calls": only `sast-floor` is free in the sense of zero LLM calls (it is not a recombination of
the LLM baseline's own output, it is simply a different, non-LLM reviewer run on the same cases - a useful floor,
not a quota-free ablation of an LLM component). `+exclusions-off` / `+exclusions-strict` need NEW calls here only
because this script calls `secai pr` once per variant; exclusions are a pure post-filter over a review already in
hand, so if a `baseline-tiered` raw run is already saved, those two variants can in principle be recomputed from it
for zero extra calls by re-applying secai.allowlist / exclusion filtering offline - left as a documented possible
follow-up (see --from-baseline-raw below), not required for this harness to be useful. The genuinely-new-call
variants (+verify, +verify-rounds3, +vote3, +counterfactual-drop) cannot be recomputed from the baseline's saved
output: they change what the model is asked to do, not just how a fixed set of comments is filtered - honest
per the task's framing, these need real quota.

Rough total cost for a --sample 40 run of the full default list: baseline-tiered + 6 LLM variants x ~40 cases each
(sast-floor is free) = roughly 7 x 40 = 280 `secai pr` invocations, each itself issuing somewhere between 1 and
~15 model calls depending on tiering/verify/vote - get an exact count from the `[llm] N calls, ...` line each run
already prints (eval/run_pr_eval.py parses it into input_tokens/output_tokens/calls, and this script reports the
sum per variant). Start with a small --sample (e.g. 10-12) to get a quick real cost estimate before committing to
--sample 40.

A note on candidate-rule SAST hints: the task description asked for a "SAST candidate-rule hints on/off" ablation,
but `secai pr` has no such flag - `--candidate-rules` only exists for `secai review`/`secai all` (module 4a, whole
codebase), not `secai pr` (module 4b, diff review). It is not wired into review_pr()/review_pr_voted() at all
(see secai/pr_review.py, secai/cli.py's `pr.add_argument(...)` block). So it is NOT one of this script's variants;
if a future session wants that ablation, it belongs to a `secai review` benchmark, not this one. Likewise module
5b (`secai scan --agent --rounds --specialize`) has toggleable components (rounds, specialize, scenario set) but
no existing benchmark harness comparable to eval/pr_cases.py's OWASP-Benchmark ground truth exists yet for it
(checked: no eval/*scan* script) - out of scope here, a separate harness would need to be built first.

Everything this script needs already exists and is reused, not reinvented: eval/pr_cases.py for the case sample
(same stratified sample() function run_pr_eval.py uses), eval/run_pr_eval.py's llm_review()/sast_review() for the
actual review call (so state, tiering, batching are exercised exactly as in a real run), and eval/pr_scoring.py's
score()/wilson() (via eval/evaluate_pr.py's load_results()/pct()) for metrics - this script only adds the variant
loop and the comparison table.
"""

from __future__ import annotations

import argparse
import json
import shlex
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate_pr  # noqa: E402
import pr_cases  # noqa: E402
import pr_scoring as ps  # noqa: E402
import run_pr_eval  # noqa: E402

DEFAULT_VARIANTS: list[dict] = [
    {"name": "sast-floor", "reviewer": "sast", "pr_args": ""},
    {"name": "baseline-tiered", "reviewer": "llm", "pr_args": "--tiered --no-sast"},
    {"name": "+sast", "reviewer": "llm", "pr_args": "--tiered"},        # `secai pr` adds the static rules unless --no-sast
    {"name": "+verify", "reviewer": "llm", "pr_args": "--tiered --verify --no-sast"},
    {"name": "+verify-rounds3", "reviewer": "llm", "pr_args": "--tiered --verify --verify-rounds 3 --no-sast"},
    {"name": "+vote3", "reviewer": "llm", "pr_args": "--tiered --vote 3 --no-sast"},
    {"name": "+exclusions-off", "reviewer": "llm", "pr_args": "--tiered --exclusions off --no-sast"},
    {"name": "+exclusions-strict", "reviewer": "llm", "pr_args": "--tiered --exclusions strict --no-sast"},
    {"name": "+counterfactual-drop", "reviewer": "llm", "pr_args": "--tiered --counterfactual --counterfactual-drop --no-sast"},
]
DEFAULT_BASELINE = "baseline-tiered"


def run_case(reviewer: str, repo: Path, recipe: dict, equivalents: dict, out_path: Path, global_args: list[str],
            pr_args: list[str]) -> dict:
    """One case, one variant: same shape eval/run_pr_eval.py writes per-case (so evaluate_pr.py's loader, or this
    script's own, reads it unchanged). A case that errors or is refused is recorded as such, never as "found
    nothing" (see run_pr_eval.py's own comment - the same rule applies here and for the same reason)."""
    started = time.time()
    res = {"case_id": recipe["id"], "status": "ok", "input_tokens": 0, "output_tokens": 0}
    try:
        if reviewer == "sast":
            body, usage = run_pr_eval.sast_review(repo, recipe, equivalents), {}
        else:
            body, usage = run_pr_eval.llm_review(repo, recipe, out_path, global_args, pr_args)
        res |= {"status": body.pop("status", "ok"), "detail": body.pop("detail", "")} | body
        res["input_tokens"], res["output_tokens"] = usage.get("input_tokens", 0), usage.get("output_tokens", 0)
    except Exception as e:                       # a broken case must not stop the sweep, nor look like "found nothing"
        res |= {"status": "error", "detail": f"{type(e).__name__}: {e}"[:300]}
    res["latency_s"] = round(time.time() - started, 2)
    return res


def run_variant(variant: dict, recipes: list[dict], equivalents: dict, out_root: Path, work: Path,
                global_args: list[str], resume: bool = True) -> None:
    """Run one variant over every recipe, one `out_root/<variant name>/<case id>.json` per case. `resume=True`
    (the default) skips a case whose result file already exists, so a sweep interrupted by a quota limit picks
    up where it left off on the next invocation - the same convention `secai review --resume` uses."""
    out_dir = out_root / variant["name"]
    out_dir.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    pr_args = shlex.split(variant.get("pr_args", ""))
    for i, recipe in enumerate(recipes, 1):
        dest = out_dir / f"{recipe['id']}.json"
        if resume and dest.exists():
            print(f"[{variant['name']}] [{i}/{len(recipes)}] {recipe['id']}: skipped (already have a result)", file=sys.stderr)
            continue
        repo = pr_cases.materialize(recipe, work)
        res = run_case(variant["reviewer"], repo, recipe, equivalents, out_dir / recipe["id"], global_args, pr_args)
        dest.write_text(json.dumps(res, indent=1), encoding="utf-8")
        shutil.rmtree(work / recipe["id"], ignore_errors=True)
        print(f"[{variant['name']}] [{i}/{len(recipes)}] {recipe['id']}: {res['status']}"
              + (f" ({len(res.get('comments', []))} comments, verdict {res.get('verdict')})"
                 if res["status"] == "ok" else f" - {res.get('detail')}"), file=sys.stderr)


def score_variant(variant_name: str, out_root: Path, cases, tolerance: int, equivalents: dict | None) -> dict | None:
    out_dir = out_root / variant_name
    if not out_dir.is_dir():
        return None
    results = evaluate_pr.load_results(out_dir)
    ran = {r.case_id for r in results}
    scoped = [c for c in cases if c.id in ran] or cases
    return ps.score(scoped, results, tolerance, equivalents)


def comparison_table(reports: dict[str, dict], baseline: str) -> str:
    """precision / recall / F1 / clean-PR false-alarm rate, one row per variant, with the delta vs `baseline`."""
    base = reports.get(baseline)
    cols = ["precision", "recall", "f1"]
    header = f"{'variant':24s}" + "".join(f"{c:>16s}" for c in cols) + f"{'clean FP rate':>16s}{'comments':>10s}"
    lines = [header, "-" * len(header)]
    for name, rep in reports.items():
        if rep is None:
            lines.append(f"{name:24s}  (no results yet)")
            continue
        o = rep["overall"]
        row = f"{name:24s}"
        for c in cols:
            v = o[c]
            txt = evaluate_pr.pct(v)
            if base and name != baseline and base["overall"][c] is not None and v is not None:
                txt += f" ({v - base['overall'][c]:+.2f})"
            row += f"{txt:>16s}"
        fp = rep["clean_case_fp_rate"]
        fp_txt = evaluate_pr.pct(fp)
        if base and name != baseline and base["clean_case_fp_rate"] is not None and fp is not None:
            fp_txt += f" ({fp - base['clean_case_fp_rate']:+.2f})"
        row += f"{fp_txt:>16s}{rep['comments']:>10d}"
        lines.append(row)
    return "\n".join(lines)


def load_variants(path: Path | None) -> list[dict]:
    if not path:
        return DEFAULT_VARIANTS
    data = json.loads(path.read_text(encoding="utf-8"))
    for v in data:
        v.setdefault("reviewer", "llm")
        v.setdefault("pr_args", "")
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out", type=Path, help="one subdirectory per variant is created/reused here")
    ap.add_argument("--benchmark", action="store_true", help="include the OWASP Benchmark (Python) PR cases")
    ap.add_argument("--benchmark-java", action="store_true", help="include the OWASP BenchmarkJava PR cases")
    ap.add_argument("--ossf", action="store_true", help="include the OpenSSF CVE Benchmark PRs")
    ap.add_argument("--sample", type=int, metavar="N", help="a stratified subset of N cases, same sample for EVERY "
                    "variant (see eval/pr_cases.py::sample) - omit to run the full case set (expensive)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--only", help="comma-separated case kinds, applied before --sample (see run_pr_eval.py --only)")
    ap.add_argument("--variants", metavar="VARIANT,...", help="comma-separated subset of variant names to run/score "
                    "(default: all variants in --variants-file or DEFAULT_VARIANTS)")
    ap.add_argument("--variants-file", type=Path, help="JSON file: a list of {name, pr_args, reviewer} objects, "
                    "overriding DEFAULT_VARIANTS (reviewer defaults to \"llm\")")
    ap.add_argument("--baseline", default=DEFAULT_BASELINE, help="variant name the comparison table's deltas are "
                    "computed against (default: %(default)s)")
    ap.add_argument("--global-args", default="", help="options placed before `pr`, e.g. the provider and model")
    ap.add_argument("--work", type=Path, default=Path("/tmp/secai_ablation_work"))
    ap.add_argument("--tolerance", type=int)
    ap.add_argument("--no-resume", action="store_true", help="re-run every case even if a result file already exists")
    ap.add_argument("--score-only", action="store_true", help="skip running anything; just score+compare whatever "
                    "is already on disk under --out (use after a sweep, or after quota ran out partway)")
    ap.add_argument("--dry-run", action="store_true", help="print the plan (variants, case count, rough call cost) "
                    "and exit - calls no model, materializes no repository")
    ap.add_argument("--json", type=Path, help="also write the full per-variant score() reports here")
    args = ap.parse_args()

    truth = pr_cases.load(args.benchmark, args.benchmark_java, args.ossf)
    recipes = [r for r in truth["cases"] if not args.only or r["kind"] in args.only.split(",")]
    if args.sample:
        recipes = pr_cases.sample(recipes, args.sample, args.seed)
    equivalents = truth.get("cwe_equivalents")
    tolerance = args.tolerance or truth["tolerance"]

    variants = load_variants(args.variants_file)
    if args.variants:
        wanted = set(args.variants.split(","))
        variants = [v for v in variants if v["name"] in wanted]
        missing = wanted - {v["name"] for v in variants}
        if missing:
            print(f"warning: unknown variant name(s) ignored: {sorted(missing)}", file=sys.stderr)
    names = [v["name"] for v in variants]
    if args.baseline not in names:
        print(f"error: --baseline {args.baseline!r} is not one of the selected variants {names}", file=sys.stderr)
        return 2

    if args.dry_run:
        llm_variants = [v for v in variants if v["reviewer"] != "sast"]
        print(f"{len(recipes)} case(s) sampled (seed {args.seed}); {len(variants)} variant(s), "
              f"baseline = {args.baseline!r}\n")
        for v in variants:
            cost = "0 LLM calls (SAST only)" if v["reviewer"] == "sast" else f"up to {len(recipes)} `secai pr` run(s)"
            print(f"  {v['name']:24s} pr-args: {v.get('pr_args') or '(none)':40s} {cost}")
        print(f"\n~{len(recipes) * len(llm_variants)} `secai pr` invocations total if every LLM variant runs the "
              "full sample (each issues 1 or more model calls depending on --tiered/--verify/--vote) - no model "
              "was called, nothing was materialized.")
        return 0

    if not args.score_only:
        args.out.mkdir(parents=True, exist_ok=True)
        for v in variants:
            run_variant(v, recipes, equivalents, args.out, args.work, shlex.split(args.global_args),
                       resume=not args.no_resume)

    cases = pr_cases.to_cases(recipes)
    reports = {v["name"]: score_variant(v["name"], args.out, cases, tolerance, equivalents) for v in variants}
    print()
    print(comparison_table(reports, args.baseline))
    if args.json:
        args.json.write_text(json.dumps(reports, indent=1, default=list), encoding="utf-8")
    missing = [n for n, r in reports.items() if r is None]
    return 3 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
