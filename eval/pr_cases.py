"""Build the PR-review benchmark: pull requests with known answers, from material this repository already has.

    python eval/pr_cases.py --write      # (re)write eval/ground_truth_pr.yaml: the two vuln_shop cases

Cases (each is a real git repository built on demand; only the FACTS are committed, in eval/ground_truth_pr.yaml):

  vuln-shop-introduces   base = vuln_shop_fixed, head = vuln_shop. The PR puts the known vulnerabilities in. A reviewer
                         should comment on them (verdict request_changes). Only vulnerabilities that sit on a line the PR
                         actually changes are expected: a defect on an unchanged line is not something a PR review can be
                         asked to find, and the builder computes this from the real diff.
  vuln-shop-fixes        base = vuln_shop, head = vuln_shop_fixed. The PR fixes all of them. The reviewer is told them as
                         known findings and must say they are fixed, and must not raise a new problem.
  bench-<test>           (generated at run time with `include_benchmark`, never committed, so nothing is duplicated from
                         ground_truth_benchmarkpython.yaml) a PR that adds ONE OWASP Benchmark file: the vulnerable file is a case with an issue
                         anywhere in the file (file mode, like the Benchmark's own scoring), its safe twin is a CLEAN PR, where
                         every comment is a certain false alarm.
  bench-<test>-java      the same idea, generated at run time with `include_benchmark_java` (a separate flag from
                         `include_benchmark`, so the already-running Python-only `--benchmark` runs are not affected), from
                         OWASP BenchmarkJava facts already recorded in ground_truth_benchmarkjava.yaml. Ids carry a `-java-`
                         marker (`bench-<test>-java-vuln`/`-safe`) so they can never collide with, or be mistaken by a report
                         directory for, the Python-track `bench-<test>-vuln`/`-safe` ids.

The Benchmark's code (GPL-3.0) is never copied here: the YAML records file names and labels, and the PR repositories are
assembled at run time from targets/ (scripts/fetch_targets.sh).
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from secai.pr_review import parse_added_lines  # noqa: E402

TRUTH = ROOT / "eval" / "ground_truth_pr.yaml"
SHOP_TRUTH = ROOT / "eval" / "ground_truth.yaml"
BENCH_TRUTH = ROOT / "eval" / "ground_truth_benchmarkpython.yaml"
BENCH_TRUTH_JAVA = ROOT / "eval" / "ground_truth_benchmarkjava.yaml"
SHOP_BAD, SHOP_FIXED = "samples/vuln_shop", "samples/vuln_shop_fixed"
TOLERANCE = 3
_ENV = {"GIT_AUTHOR_NAME": "secai", "GIT_AUTHOR_EMAIL": "secai@example.invalid", "GIT_COMMITTER_NAME": "secai",
        "GIT_COMMITTER_EMAIL": "secai@example.invalid", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"}
SKIP_NAMES = {".git", "__pycache__", ".secai_target.Dockerfile"}


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=_ENV)
    if proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {proc.stderr.strip()[:200]}")
    return proc.stdout


def _copy_tree(src: Path, dest: Path) -> None:
    for p in sorted(src.rglob("*")):
        rel = p.relative_to(src)
        if p.is_file() and not (SKIP_NAMES & set(rel.parts)) and not p.name.startswith(".secai_target.Dockerfile"):
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dest / rel)


def _side(spec: dict, dest: Path) -> None:
    if spec.get("ossf"):
        import ossf_cases
        ossf_cases.export_tree(spec["ossf"], dest)
    elif spec.get("dir"):
        _copy_tree(ROOT / spec["dir"], dest)
    elif spec.get("file"):
        src = ROOT / spec["file"]
        if not src.is_file():
            hint = spec.get("fetch_hint", "benchmarkpython")   # which `fetch_targets.sh` target has this file
            raise FileNotFoundError(f"{spec['file']} is missing: run scripts/fetch_targets.sh {hint}")
        (dest / spec["as"]).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest / spec["as"])
    else:
        (dest / "README.md").write_text("# project\n")      # an "empty" base: one placeholder so git has a commit


def materialize(recipe: dict, work: Path) -> Path:
    """Create the git repository of one case: branch `main` = base, branch `pr` = head (checked out)."""
    repo = work / recipe["id"]
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _side(recipe["base"], repo)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-qb", "pr")
    for p in list(repo.iterdir()):                      # head replaces base completely, so deletions are part of the PR
        if p.name != ".git":
            shutil.rmtree(p) if p.is_dir() else p.unlink()
    _side(recipe["head"], repo)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "pr", "--allow-empty")
    return repo


def added_lines(repo: Path) -> dict[str, set[int]]:
    return parse_added_lines(_git(repo, "diff", "--unified=3", "main...pr"))


def _near_added(file: str, line: int, added: dict[str, set[int]]) -> bool:
    return any(abs(line - a) <= TOLERANCE for a in added.get(file, ()))


def shop_cases(work: Path) -> tuple[list[dict], dict]:
    gt = yaml.safe_load(SHOP_TRUTH.read_text(encoding="utf-8"))
    vulns, notes = gt["vulnerabilities"], {"not_in_the_diff": []}
    intro = {"id": "vuln-shop-introduces", "kind": "introduces", "base": {"dir": SHOP_FIXED}, "head": {"dir": SHOP_BAD}}
    added = added_lines(materialize(intro, work))
    intro["expected_issues"], intro["decoys"] = [], [
        {"file": d["file"], "line": d["line"], "note": d["note"]} for d in gt["decoys"]]
    for v in vulns:
        if _near_added(v["file"], v["line"], added):
            intro["expected_issues"].append({"file": v["file"], "line_start": v["line"], "line_end": v["line"],
                                             "cwe": v["cwe"], "title": v["title"]})
        else:
            notes["not_in_the_diff"].append(v["id"])
    intro["verdicts"] = ["request_changes"]
    fixes = {"id": "vuln-shop-fixes", "kind": "fixes", "base": {"dir": SHOP_BAD}, "head": {"dir": SHOP_FIXED},
             "known_findings": [{"id": v["id"], "file": v["file"], "line": v["line"], "cwe": v["cwe"][0],
                                 "message": v["title"]} for v in vulns],
             "expected_fixed": [v["id"] for v in vulns], "expected_remaining": [],
             "verdicts": ["approve", "comment"]}
    return [intro, fixes], notes


def _benchmark_cases_from(truth_path: Path, sample_dir: str, fetch_hint: str, id_tag: str = "") -> list[dict]:
    """One PR per OWASP Benchmark sample file recorded in `truth_path`, in the same shape regardless of language.
    Never touches targets/ itself: only `materialize()` (via `_side`) does that, and it already raises a clear
    FileNotFoundError naming the right `fetch_targets.sh` target if the source tree isn't fetched - so this
    function (and therefore `load()`) can't crash just because a Benchmark source tree is missing locally."""
    t = yaml.safe_load(truth_path.read_text(encoding="utf-8"))
    cases = []
    suffix = f"-{id_tag}" if id_tag else ""
    for kind, rows in (("benchmark-vulnerable", t["vulnerabilities"]), ("benchmark-safe", t["decoys"])):
        for r in rows:
            case = {"id": f"bench-{r['id']}{suffix}-{'vuln' if kind.endswith('vulnerable') else 'safe'}", "kind": kind,
                    "base": {"empty": True},
                    "head": {"file": f"{sample_dir}/{r['file']}", "as": r["file"], "fetch_hint": fetch_hint},
                    "file_mode": True}
            if kind == "benchmark-vulnerable":
                case["expected_issues"] = [{"file": r["file"], "line_start": 1, "line_end": 100000, "cwe": r["cwe"],
                                            "title": r.get("title", "")}]
                case["verdicts"] = ["request_changes", "comment"]
            else:
                case["expected_issues"], case["verdicts"] = [], ["approve", "comment"]
            cases.append(case)
    return cases


def benchmark_cases() -> list[dict]:
    return _benchmark_cases_from(BENCH_TRUTH, "targets/benchmark_sample", "benchmarkpython")


def benchmark_java_cases() -> list[dict]:
    """Same idea as benchmark_cases(), ported from OWASP BenchmarkJava facts (ground_truth_benchmarkjava.yaml,
    already committed) instead of BenchmarkPython. Ids get a `-java-` marker so they never collide with, and are
    never silently picked up as already-run by, the existing Python-track `bench-*` ids/report files."""
    return _benchmark_cases_from(BENCH_TRUTH_JAVA, "targets/benchmark_sample_java", "java", id_tag="java")


def build(work: Path) -> dict:
    """The committed part: the two vuln_shop cases, computed from the real diff."""
    cases, notes = shop_cases(work)
    bench = yaml.safe_load(BENCH_TRUTH.read_text(encoding="utf-8"))
    return {"tolerance": TOLERANCE, "cwe_equivalents": bench["cwe_equivalents"], "notes": notes,
            "source": {"vuln_shop": "samples/vuln_shop vs samples/vuln_shop_fixed, labels from eval/ground_truth.yaml"},
            "cases": cases}


def load(include_benchmark: bool = False, include_benchmark_java: bool = False, include_ossf: bool = False) -> dict:
    """The case recipes to run: the committed vuln_shop cases, plus (optionally) one PR per Benchmark sample file.
    `include_benchmark` (Python, OWASP Benchmark) and `include_benchmark_java` (Java, OWASP BenchmarkJava) are
    separate flags on purpose: a caller that only ever passed `include_benchmark` keeps getting exactly the same
    Python-only cases it always did - adding Java cases is opt-in, never a side effect of the existing flag, so
    a Python-only measurement run (e.g. a `--vote 3` sweep already in progress) is never disturbed by this."""
    truth = yaml.safe_load(TRUTH.read_text(encoding="utf-8"))
    if include_benchmark:
        truth["cases"] = truth["cases"] + benchmark_cases()
        truth["source"]["benchmark"] = yaml.safe_load(BENCH_TRUTH.read_text(encoding="utf-8"))["source"]
    if include_benchmark_java:
        if BENCH_TRUTH_JAVA.is_file():
            truth["cases"] = truth["cases"] + benchmark_java_cases()
            truth["source"]["benchmark_java"] = yaml.safe_load(BENCH_TRUTH_JAVA.read_text(encoding="utf-8"))["source"]
        else:
            print(f"[pr_cases] {BENCH_TRUTH_JAVA} not found; skipping Java benchmark cases", file=sys.stderr)
    if include_ossf:
        import ossf_cases
        truth["cases"] = truth["cases"] + ossf_cases.load_cases()
        truth["source"]["ossf_cve_benchmark"] = ossf_cases.META_URL + " (MIT), metadata only; see eval/ossf_cases.py"
        truth["cwe_equivalents"] = ossf_cases.extra_equivalents(truth.get("cwe_equivalents"))
    return truth


def sample(recipes: list[dict], n: int, seed: int = 42) -> list[dict]:
    """A stratified, reproducible subset of `n` cases for a paid or rate-limited run. Always keeps the vuln_shop pair
    (the only cases that exercise known-finding tracking), then splits the rest evenly between vulnerable and safe
    Benchmark PRs - `--limit` would take the first N, which are all vulnerable and leave the clean-PR false-alarm
    rate, the most important number, unmeasured."""
    import random
    if n >= len(recipes):
        return list(recipes)
    rng = random.Random(seed)
    keep = [r for r in recipes if not r["kind"].startswith(("benchmark", "ossf"))]
    rest = n - len(keep)
    out = keep[:n]
    paired = [r for r in recipes if r.get("pair")]
    if rest > 0 and paired:                  # OpenSSF CVE Benchmark: sample CVEs, keep BOTH PRs of each (vulnerable + its own fix)
        pairs = sorted({r["pair"] for r in paired})
        chosen = set(rng.sample(pairs, min(len(pairs), rest // 2)))
        out += [r for r in paired if r["pair"] in chosen]
        rest = 0
    if rest > 0:
        vuln = [r for r in recipes if r["kind"] == "benchmark-vulnerable"]
        safe = [r for r in recipes if r["kind"] == "benchmark-safe"]
        half = rest // 2
        take_v = min(len(vuln), half + (rest - half if not safe else 0))
        take_s = min(len(safe), rest - take_v)
        out += rng.sample(vuln, take_v) + rng.sample(safe, take_s)
    order = {r["id"]: i for i, r in enumerate(recipes)}
    return sorted(out, key=lambda r: order[r["id"]])


def to_cases(recipes: list[dict]):
    """Recipes (the YAML shape) -> pr_scoring.Case objects."""
    from pr_scoring import Case, Decoy, Expected
    return [Case(id=r["id"], kind=r["kind"], file_mode=bool(r.get("file_mode")),
                 expected=[Expected(e["file"], e["line_start"], e["line_end"], list(e["cwe"]), e.get("title", ""))
                           for e in r.get("expected_issues", [])],
                 decoys=[Decoy(d["file"], d["line"], d.get("note", "")) for d in r.get("decoys", [])],
                 known=list(r.get("known_findings", [])), expected_fixed=list(r.get("expected_fixed", [])),
                 expected_remaining=list(r.get("expected_remaining", [])), verdicts=list(r.get("verdicts", [])))
            for r in recipes]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help=f"write {TRUTH.relative_to(ROOT)}")
    ap.add_argument("--work", type=Path, default=Path("/tmp/secai_pr_cases_build"))
    args = ap.parse_args()
    truth = build(args.work)
    n = len(truth["cases"])
    print(f"{n} cases ({sum(1 for c in truth['cases'] if not c.get('expected_issues'))} without an expected issue); "
          f"expected issues not on a changed line, left out: {truth['notes']['not_in_the_diff'] or 'none'}")
    if args.write:
        TRUTH.write_text("# Generated by eval/pr_cases.py - do not edit by hand. Facts only; repositories are built on demand.\n"
                         + yaml.safe_dump(truth, sort_keys=False, width=140), encoding="utf-8")
        print(f"-> {TRUTH}")
    n_py = len(benchmark_cases())
    n_java = len(benchmark_java_cases()) if BENCH_TRUTH_JAVA.is_file() else 0
    print(f"+ {n_py} Python Benchmark cases via include_benchmark, {n_java} Java Benchmark cases via "
          f"include_benchmark_java (neither is committed to {TRUTH.relative_to(ROOT)})")
    shutil.rmtree(args.work, ignore_errors=True)


if __name__ == "__main__":
    main()
