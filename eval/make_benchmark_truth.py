"""Build a stratified-sample ground truth from OWASP Benchmark for Python (v0.1).

    scripts/fetch_targets.sh benchmarkpython
    python eval/make_benchmark_truth.py --per-cwe 8 --copy-to targets/benchmark_sample

Reads targets/BenchmarkPython/expectedresults-0.1.csv (columns: test name, category, real vulnerability,
CWE) and writes eval/ground_truth_benchmarkpython.yaml in "file mode": a finding with the test's CWE in the
test's file counts as a hit. Every vulnerable test has "safe twins" (same category, not exploitable), so
false-positive rate is measured on hundreds of safe files instead of a handful of decoys.

The sample is seeded and sorted, so the same command always yields the same files. Only facts (file names, CWE ids,
true/false labels) are written to the YAML; the GPL-3.0 test code itself is never copied into this repository.
"""

from __future__ import annotations

import argparse
import csv
import random
import shutil
import subprocess
from pathlib import Path

import yaml

SOURCE = {
    "name": "OWASP Benchmark for Python",
    "version": "0.1",
    "url": "https://github.com/OWASP-Benchmark/BenchmarkPython",
    "license": "GPL-3.0 (code is not redistributed here; only file names, CWE ids and labels are recorded)",
}


# Author-curated parent/child CWE relations, so a tool that reports the parent (or a close sibling) of a test's
# CWE is not penalised for naming. Judgement calls: review them, and compare with `evaluate.py --strict-cwe`.
CWE_EQUIVALENTS = {
    "CWE-328": ["CWE-327"],            # weak hash <-> broken/risky cryptographic algorithm
    "CWE-330": ["CWE-338", "CWE-331"],  # insufficient randomness <-> weak PRNG
    "CWE-78": ["CWE-77"],              # OS command injection <-> command injection
    "CWE-22": ["CWE-23", "CWE-36"],    # path traversal variants
    "CWE-79": ["CWE-80"],              # XSS <-> basic XSS
    "CWE-94": ["CWE-95", "CWE-96"],    # code injection <-> eval / static code injection
}


def read_expected(csv_path: Path) -> list[dict]:
    rows = []
    with open(csv_path, newline="", encoding="utf-8") as fh:
        for r in csv.reader(fh):
            if not r or r[0].startswith("#"):
                continue
            name, category, real, cwe = (c.strip() for c in r[:4])
            rows.append({"name": name, "category": category, "real": real.lower() == "true", "cwe": f"CWE-{cwe}"})
    return rows


def sample(rows: list[dict], per_cwe: int, seed: int) -> list[dict]:
    """Up to `per_cwe` vulnerable and `per_cwe` safe tests for every CWE, chosen reproducibly."""
    chosen = []
    for cwe in sorted({r["cwe"] for r in rows}):
        for real in (True, False):
            pool = sorted((r for r in rows if r["cwe"] == cwe and r["real"] == real), key=lambda r: r["name"])
            chosen += random.Random(f"{seed}-{cwe}-{real}").sample(pool, min(per_cwe, len(pool)))
    return sorted(chosen, key=lambda r: r["name"])


def build_truth(chosen: list[dict], commit: str, ext: str = "py", source: dict | None = None) -> dict:
    path = lambda r: f"testcode/{r['name']}.{ext}"
    return {
        "mode": "file",
        "tolerance": 0,
        "cwe_equivalents": CWE_EQUIVALENTS,
        "source": (source or SOURCE) | {"commit": commit},
        "vulnerabilities": [{"id": r["name"], "file": path(r), "cwe": [r["cwe"]], "title": r["category"]}
                            for r in chosen if r["real"]],
        "decoys": [{"id": r["name"], "file": path(r), "cwe": [r["cwe"]], "note": f"safe case, category {r['category']}"}
                   for r in chosen if not r["real"]],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", type=Path, default=Path("targets/BenchmarkPython"))
    ap.add_argument("--per-cwe", type=int, default=8, help="vulnerable and safe tests per CWE (default 8)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", type=Path, default=Path(__file__).with_name("ground_truth_benchmarkpython.yaml"))
    ap.add_argument("--copy-to", type=Path, help="copy the sampled test files here so they can be scanned alone")
    ap.add_argument("--exclude", type=Path, action="append", default=[],
                    help="a ground truth whose tests must not be sampled again (a held-out sample next to a development one)")
    ap.add_argument("--java", action="store_true", help="OWASP Benchmark for Java v1.2 (targets/BenchmarkJava) instead of the Python one")
    args = ap.parse_args()

    if args.java:
        if args.benchmark == Path("targets/BenchmarkPython"):
            args.benchmark = Path("targets/BenchmarkJava")
        if args.out == Path(__file__).with_name("ground_truth_benchmarkpython.yaml"):
            args.out = Path(__file__).with_name("ground_truth_benchmarkjava.yaml")
        csv_name, ext, test_dir = "expectedresults-1.2.csv", "java", args.benchmark / "src/main/java/org/owasp/benchmark/testcode"
        source = {"name": "OWASP Benchmark for Java", "version": "1.2", "url": "https://github.com/OWASP-Benchmark/BenchmarkJava",
                  "license": "GPL-2.0 (code is not redistributed here; only file names, CWE ids and labels are recorded)"}
    else:
        csv_name, ext, test_dir, source = "expectedresults-0.1.csv", "py", args.benchmark / "testcode", None
    rows = read_expected(args.benchmark / csv_name)
    excluded = [yaml.safe_load(t.read_text(encoding="utf-8")) or {} for t in args.exclude]
    used = {Path(v["file"]).stem for t in excluded for v in t.get("vulnerabilities", []) + t.get("decoys", [])}
    rows = [r for r in rows if r["name"] not in used]
    chosen = sample(rows, args.per_cwe, args.seed)
    commit = subprocess.run(["git", "-C", str(args.benchmark), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    truth = build_truth(chosen, commit or "unknown", ext, source)
    args.out.write_text("# Generated by eval/make_benchmark_truth.py - do not edit by hand.\n"
                        + yaml.safe_dump(truth, sort_keys=False), encoding="utf-8")
    print(f"{len(truth['vulnerabilities'])} vulnerable + {len(truth['decoys'])} safe tests "
          f"over {len({r['cwe'] for r in chosen})} CWEs -> {args.out}")
    if args.copy_to:
        dest = args.copy_to / "testcode"
        if args.copy_to.exists():
            shutil.rmtree(args.copy_to)
        dest.mkdir(parents=True)
        for r in chosen:
            shutil.copy2(test_dir / f"{r['name']}.{ext}", dest / f"{r['name']}.{ext}")
        print(f"copied {len(chosen)} files -> {dest}")


if __name__ == "__main__":
    main()
