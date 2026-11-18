"""Out-of-sample check of the generic Go patterns against gosec's own code samples.

    python eval/gosec_samples.py /path/to/gosec-checkout [--write-dir targets/gosec_samples]

gosec (securego/gosec, Apache-2.0, (c) Hewlett Packard Enterprise Development LP and contributors) ships, per rule Gxxx, Go programs with the number of
issues it expects (testutils/g*_samples.go). Each sample with one source file becomes a file here: expected 0 = safe, expected > 0 = vulnerable.
A sample counts as a hit when scan_polyglot reports at least one finding in it. Reported per rule id: vulnerable files found, safe files flagged.
The samples are test data of an Apache-2.0 project and are not copied into this repository (the script reads a checkout).
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from secai.polyglot import scan_polyglot  # noqa: E402

SAMPLE = re.compile(r"\{\[\]string\{\s*`(.*?)`\s*\}\s*,\s*(\d+)\s*,", re.S)


def load(checkout: Path) -> dict[str, list[tuple[str, int]]]:
    out: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for f in sorted((checkout / "testutils").glob("g*_samples.go")):
        rid = f.name.split("_")[0].upper()
        for code, errors in SAMPLE.findall(f.read_text(encoding="utf-8")):
            out[rid].append((code, int(errors)))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("checkout", type=Path)
    ap.add_argument("--write-dir", type=Path)
    ap.add_argument("--only", help="comma-separated rule ids, e.g. G201,G204")
    ap.add_argument("--split", choices=["all", "dev", "holdout"], default="all",
                    help="dev = the even-numbered samples of every rule (the ones failures may be read from), holdout = the odd-numbered ones")
    args = ap.parse_args()
    samples = load(args.checkout)
    only = set(args.only.split(",")) if args.only else None
    total = {"vuln": 0, "found": 0, "safe": 0, "flagged": 0}
    print(f"{'rule':6} {'vuln':>5} {'found':>6} {'safe':>5} {'flagged':>8}")
    with tempfile.TemporaryDirectory() as tmp:
        for rid, items in sorted(samples.items()):
            if only and rid not in only:
                continue
            row = {"vuln": 0, "found": 0, "safe": 0, "flagged": 0}
            base = args.write_dir or Path(tmp)
            for i, (code, errors) in enumerate(items):
                if (args.split == "dev" and i % 2) or (args.split == "holdout" and not i % 2):
                    continue
                d = base / rid
                d.mkdir(parents=True, exist_ok=True)
                p = d / f"s{i:02d}_{'vuln' if errors else 'safe'}.go"
                p.write_text(code, encoding="utf-8")
                hit = bool(scan_polyglot(d)[0] and any(f.file == p.name for f in scan_polyglot(d)[0]))
                row["vuln" if errors else "safe"] += 1
                if errors and hit:
                    row["found"] += 1
                if not errors and hit:
                    row["flagged"] += 1
            for k in total:
                total[k] += row[k]
            print(f"{rid:6} {row['vuln']:5} {row['found']:6} {row['safe']:5} {row['flagged']:8}")
    print(f"{'ALL':6} {total['vuln']:5} {total['found']:6} {total['safe']:5} {total['flagged']:8}   "
          f"recall {total['found'] / max(1, total['vuln']):.2f}  safe-flagged {total['flagged'] / max(1, total['safe']):.2f}")


if __name__ == "__main__":
    main()
