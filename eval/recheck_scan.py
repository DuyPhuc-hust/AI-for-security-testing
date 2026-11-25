"""Re-run the offline verification of a finished agent scan, no LLM, no Docker: `keep_cited` (is the quote in a cited response) and
`specificity_check` (does the quote also sit in most uncited responses) over `dynamic_scan.json` + `responses.jsonl` (written by the agent
since 2026-11-24). Prints what each finding would be after the checks, so a check can be tuned or audited on a real run without spending quota.

  python eval/recheck_scan.py OUT_DIR/dynamic_scan.json            # responses.jsonl is read from the same directory
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from secai.dynamic_scan import keep_cited, specificity_check  # noqa: E402
from secai.models import ScanReport  # noqa: E402


def recheck(scan_json: Path) -> dict:
    texts: dict[str, str] = {}
    sidecar = scan_json.with_name("responses.jsonl")
    if not sidecar.exists():
        raise SystemExit(f"{sidecar} not found: that run predates response logging, so its bodies cannot be re-checked")
    for line in sidecar.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            texts[row["id"]] = row["text"]
    report = ScanReport.model_validate(json.loads(scan_json.read_text(encoding="utf-8")))
    keep_cited(report, texts)
    counts = specificity_check(report, texts)
    return {"specificity": counts, "findings": [{"id": f.id, "cwe": f.cwe, "status": f.status, "oracle": f.oracle,
                                                  "quote_verified": f.quote_verified, "quote_specific": f.quote_specific,
                                                  "quote": f.evidence_quote[:80]} for f in report.findings]}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(json.dumps(recheck(Path(sys.argv[1])), indent=2, ensure_ascii=False))
