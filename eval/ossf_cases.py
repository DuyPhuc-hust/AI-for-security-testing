"""Second, independent PR-review evaluation set: the OpenSSF CVE Benchmark (real JS/TS CVEs), built into the PR benchmark's shape.

    python eval/ossf_cases.py --fetch            # shallow-fetch the two commits of every CVE into targets/ossf_repos (untracked)
    python eval/ossf_cases.py --write            # (re)write eval/ground_truth_ossf.yaml (facts only; needs the fetch)

Source: github.com/ossf-cve-benchmark/ossf-cve-benchmark (MIT). The repository holds METADATA only: one JSON per CVE with the project's git
URL, a `prePatch` commit (vulnerable, with the weakness's file and line) and a `postPatch` commit (fixed). Nothing of it, and no code of
the 200+ projects, is committed here: the metadata is cloned into targets/ossf-cve-benchmark and the project commits are fetched into
targets/ossf_repos (both untracked), and the PR repositories are assembled at run time. Only the FACTS (case ids, commits, file lists,
expected lines) are committed, in eval/ground_truth_ossf.yaml.

Two PRs per CVE, the pairing that makes this set worth having (it scores detection AND recognising the patch as safe, like the benchmark's own
design):

  ossf-<CVE>-vuln      base = postPatch, head = prePatch. The PR puts the vulnerability (back) in. Expected: a comment on the weakness's
                       line, if that line is one the PR actually changes (computed from the real diff, as for vuln_shop; otherwise the case is
                       left out and listed in notes - a defect on an unchanged line is not something a PR review can be asked to find).
  ossf-<CVE>-patched   base = prePatch, head = postPatch. The real fix PR. Treated as a CLEAN PR: every comment on it counts as a false alarm.
                       Caveat (also in the docs): a patched commit is "the fix is applied", not "the touched code is free of every other
                       defect", so a comment on it is not as certain a false alarm as one on OWASP Benchmark's safe twin.

Only the files that differ between the two commits are put in the PR repository (and only text files of a modest size outside dist/,
minified, lock and vendored paths; a CVE whose diff touches more than MAX_FILES such files is left out), so a case is the PR itself, not the
whole project. That is also what the reviewer sees in a real PR; what it cannot do here is read unchanged files of the project.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from secai.pr_review import parse_added_lines  # noqa: E402

META_URL = "https://github.com/ossf-cve-benchmark/ossf-cve-benchmark"
META_DIR = ROOT / "targets" / "ossf-cve-benchmark"
REPOS_DIR = ROOT / "targets" / "ossf_repos"
TRUTH = ROOT / "eval" / "ground_truth_ossf.yaml"
TOLERANCE = 3
MAX_FILES = 10
MAX_BYTES = 200_000
_SKIP_PATH = re.compile(r"(^|/)(dist|build|node_modules|vendor|third_party|min|docs?)/|\.min\.|\.map$|package-lock\.json$|yarn\.lock$|"
                        r"\.(png|jpe?g|gif|ico|woff2?|ttf|eot|zip|gz|pdf)$", re.I)
# never prompt: a repository that was deleted or made private makes GitHub ask for a login; here that must just fail (the CVE is skipped and listed)
_ENV = {"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "true", "GCM_INTERACTIVE": "never"}
_NOCRED = ["-c", "credential.helper="]
# JS weakness classes beyond the Python Benchmark's table in eval/ground_truth_benchmarkpython.yaml (which is merged first, not replaced):
# 1321 prototype pollution is reported as 471 (modification of assumed-immutable data) or 915 depending on the tool, and 94/95/96 are the
# code-injection family. Written by hand, no external table copied; the report prints strict-CWE numbers too (evaluate_pr.py --strict-cwe).
EXTRA_EQUIVALENTS = {"CWE-1321": ["CWE-471", "CWE-915", "CWE-20"], "CWE-94": ["CWE-95", "CWE-96"], "CWE-95": ["CWE-94"],
                     "CWE-400": ["CWE-1333", "CWE-770"], "CWE-1333": ["CWE-400"], "CWE-116": ["CWE-79"]}


def norm_cwe(c: str) -> str:
    m = re.fullmatch(r"CWE-0*(\d+)", c.strip(), re.I)
    return f"CWE-{m.group(1)}" if m else c.strip().upper()


def _git(repo: Path, *args: str, check: bool = True) -> str:
    proc = subprocess.run(["git", *_NOCRED, "-C", str(repo), *args], capture_output=True, text=True, env=_ENV, timeout=600)
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {proc.stderr.strip()[:200]}")
    return proc.stdout


def ensure_metadata() -> Path:
    if not (META_DIR / "CVEs").is_dir():
        META_DIR.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", *_NOCRED, "clone", "-q", "--depth", "1", META_URL, str(META_DIR)], check=True, env=_ENV, timeout=600)
    return META_DIR / "CVEs"


def entries() -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(ensure_metadata().glob("CVE-*.json"))]


def repo_dir(cve: str) -> Path:
    return REPOS_DIR / cve


def fetch_one(e: dict) -> tuple[str, str]:
    """Shallow-fetch exactly the two commits of one CVE (GitHub serves a commit by its SHA). Returns (cve, "ok" | reason)."""
    d = repo_dir(e["CVE"])
    try:
        if not (d / ".git").exists():
            d.mkdir(parents=True, exist_ok=True)
            _git(d, "init", "-q")
            _git(d, "remote", "add", "origin", e["repository"])
        for sha in (e["prePatch"]["commit"], e["postPatch"]["commit"]):
            if _git(d, "cat-file", "-t", sha, check=False).strip() != "commit":
                _git(d, "fetch", "-q", "--depth", "1", "origin", sha)
        return e["CVE"], "ok"
    except Exception as ex:                                    # a repository that moved or was deleted: the CVE is skipped, not fatal
        return e["CVE"], f"{type(ex).__name__}: {ex}"[:160]


def local_status(e: dict) -> str:
    """"ok" only when both commits of this CVE are already in targets/ossf_repos (no network)."""
    d = repo_dir(e["CVE"])
    if not (d / ".git").exists():
        return "not fetched"
    have = all(_git(d, "cat-file", "-t", e[k]["commit"], check=False).strip() == "commit" for k in ("prePatch", "postPatch"))
    return "ok" if have else "not fetched (commit missing: fetch timed out, or the repository is unavailable)"


def fetch_all(es: list[dict], workers: int = 8) -> dict[str, str]:
    with ThreadPoolExecutor(workers) as pool:
        return dict(pool.map(fetch_one, es))


def _eligible_path(p: str) -> bool:
    return not _SKIP_PATH.search(p)


def changed_files(cve: str, a: str, b: str) -> list[str]:
    """Text files that differ between commits a and b and are worth putting in a PR (see the module docstring)."""
    out = []
    for p in _git(repo_dir(cve), "diff", "--name-only", a, b).splitlines():
        if not _eligible_path(p):
            continue
        sizes = []
        for sha in (a, b):
            blob = subprocess.run(["git", *_NOCRED, "-C", str(repo_dir(cve)), "cat-file", "-s", f"{sha}:{p}"], capture_output=True, text=True, env=_ENV)
            sizes.append(int(blob.stdout) if blob.returncode == 0 else 0)
        if max(sizes) <= MAX_BYTES:
            out.append(p)
    return out


def export_tree(spec: dict, dest: Path) -> None:
    """Write `paths` of `commit` (a case's side, see `_side` in pr_cases.py) into `dest`. A path absent at that commit is simply
    not written, so a file the PR adds or deletes shows up as an addition or a deletion."""
    d = repo_dir(spec["cve"])
    for p in spec["paths"]:
        blob = subprocess.run(["git", *_NOCRED, "-C", str(d), "show", f"{spec['commit']}:{p}"], capture_output=True, env=_ENV)
        if blob.returncode == 0:
            (dest / p).parent.mkdir(parents=True, exist_ok=True)
            (dest / p).write_bytes(blob.stdout)


def _added(cve: str, base: str, head: str, paths: list[str]) -> dict[str, set[int]]:
    return parse_added_lines(_git(repo_dir(cve), "diff", "--unified=3", base, head, "--", *paths))


def build(es: list[dict], status: dict[str, str]) -> dict:
    cases, notes = [], {"fetch_failed": {}, "too_many_files": [], "no_text_diff": [], "weakness_not_in_the_diff": []}
    for e in es:
        cve = e["CVE"]
        if status.get(cve) != "ok":
            notes["fetch_failed"][cve] = {"repository": e["repository"], "reason": status.get(cve, "not fetched")}   # "repo unavailable"
            continue
        pre, post = e["prePatch"]["commit"], e["postPatch"]["commit"]
        paths = changed_files(cve, post, pre)
        if not paths:
            notes["no_text_diff"].append(cve)
            continue
        if len(paths) > MAX_FILES:
            notes["too_many_files"].append(cve)
            continue
        added = _added(cve, post, pre, paths)
        cwes = list(dict.fromkeys(norm_cwe(c) for c in e.get("CWEs", [])))      # the benchmark's own order: the first one is the primary class
        expected = []
        for w in e["prePatch"].get("weaknesses", []):
            f, ln = w["location"]["file"], int(w["location"]["line"])
            if f in paths and any(abs(ln - a) <= TOLERANCE for a in added.get(f, ())):
                expected.append({"file": f, "line_start": ln, "line_end": ln, "cwe": cwes, "title": w.get("explanation", "")})
        if not expected:
            notes["weakness_not_in_the_diff"].append(cve)
            continue
        side = lambda sha: {"ossf": {"cve": cve, "commit": sha, "paths": paths}}  # noqa: E731
        cases.append({"id": f"ossf-{cve}-vuln", "kind": "ossf-vulnerable", "pair": cve, "base": side(post), "head": side(pre),
                      "expected_issues": expected, "verdicts": ["request_changes", "comment"], "repository": e["repository"]})
        cases.append({"id": f"ossf-{cve}-patched", "kind": "ossf-patched", "pair": cve, "base": side(pre), "head": side(post),
                      "expected_issues": [], "verdicts": ["approve", "comment"], "repository": e["repository"]})
    return {"tolerance": TOLERANCE, "source": {"ossf_cve_benchmark": META_URL + " (MIT); metadata only, project commits fetched at run time"},
            "notes": notes, "cases": cases}


def load_cases() -> list[dict]:
    if not TRUTH.is_file():
        raise FileNotFoundError(f"{TRUTH} is missing: run `python eval/ossf_cases.py --fetch --write`")
    return yaml.safe_load(TRUTH.read_text(encoding="utf-8"))["cases"]


def extra_equivalents(base: dict) -> dict:
    out = {k: list(v) for k, v in (base or {}).items()}
    for k, v in EXTRA_EQUIVALENTS.items():
        out[k] = sorted(set(out.get(k, [])) | set(v))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fetch", action="store_true", help="fetch the two commits of every CVE into targets/ossf_repos")
    ap.add_argument("--write", action="store_true", help=f"write {TRUTH.relative_to(ROOT)}")
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()
    es = entries()
    status = fetch_all(es, args.workers) if args.fetch else {e["CVE"]: local_status(e) for e in es}
    truth = build(es, status)
    n = len(truth["cases"])
    print(f"{len(es)} CVEs -> {n // 2} usable pairs ({n} PRs); left out: "
          f"{len(truth['notes']['fetch_failed'])} fetch failed, {len(truth['notes']['too_many_files'])} more than {MAX_FILES} files, "
          f"{len(truth['notes']['no_text_diff'])} no text diff, {len(truth['notes']['weakness_not_in_the_diff'])} weakness not on a changed line")
    if args.write:
        TRUTH.write_text("# Generated by eval/ossf_cases.py - do not edit by hand. Facts only; the PR repositories are built on demand from targets/ossf_repos.\n"
                         + yaml.safe_dump(truth, sort_keys=False, width=140), encoding="utf-8")
        print(f"-> {TRUTH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
