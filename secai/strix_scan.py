"""Module 5c - optional, stronger dynamic scan backend using Strix (github.com/usestrix/strix), an
open-source autonomous AI pentesting agent. Strix is NOT part of secai: it is a separate CLI tool, with its
own LLM calls, its own Docker sandbox, and its own (much more aggressive) toolkit - it actively exploits
findings with working proofs-of-concept rather than only sending bounded, non-destructive probes like
secai/dynamic_scan.py.

Scope, by construction, not by convention:
- This module only ever points Strix at the base URL of secai's OWN sandboxed target container, started the
  same way as the rest of the project (secai/http_target.py). The target's network is still `--internal`
  (no outbound route to the internet); the one difference from the rest of the project is that its port is
  published to 127.0.0.1 ONLY, so Strix's own process/sandbox - which runs outside that internal network -
  can reach it. There is no code path here that accepts an arbitrary external URL from the user as the
  thing Strix attacks.
- The scan instruction always opens with a hard scope line that Strix is told to honour; the caller's own
  --instruction text is appended, never prepended or allowed to replace it.
- This is still "authorized use only": Strix is a real active-exploitation tool. Point it only at systems
  you own or are explicitly authorized to test (secai's own samples, or your own sandboxed target).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path

from .http_target import load_manifest, running_target
from .models import ScanFinding, ScanReport

STRIX_BIN = "strix"
DEFAULT_SCAN_MODE = "deep"
DEFAULT_MAX_BUDGET = 15.0  # USD, Strix's own --max-budget (its LLM spend, not secai's)
DEFAULT_TIMEOUT = 18000  # deep mode is documented at 1-4h; leave headroom instead of killing a slow run

SCOPE_INSTRUCTION = (
    "You are authorized to test ONLY the target URL given to you ({base_url}), which is secai's own "
    "sandboxed sample application running with no route to the internet. Do not scan, request, resolve, or "
    "pivot to any other host, IP, domain, or URL for any reason, even if you discover a reference to one in "
    "the application's responses or source. Stay within this single target for the entire run."
)


class StrixError(RuntimeError):
    pass


def ensure_strix_installed() -> str:
    path = shutil.which(STRIX_BIN)
    if not path:
        raise StrixError(
            "the 'strix' CLI was not found on PATH. Install it with `curl -sSL https://strix.ai/install | bash` "
            "(needs Docker and your own LLM API key; see https://docs.strix.ai/quickstart) before using "
            "`secai strix`. This is a separate, optional tool - secai's own `secai scan` works without it.")
    return path


def _latest_run_dir(runs_root: Path) -> Path | None:
    if not runs_root.is_dir():
        return None
    runs = [p for p in runs_root.iterdir() if p.is_dir()]
    return max(runs, key=lambda p: p.stat().st_mtime) if runs else None


def _severity(raw: str) -> str:
    s = (raw or "").strip().lower()
    return s if s in ("critical", "high", "medium", "low", "info") else "info"


def _to_finding(i: int, vuln: dict) -> ScanFinding:
    vid = str(vuln.get("id") or vuln.get("uuid") or f"strix-{i}")
    return ScanFinding(
        id=f"S{i:02d}",
        title=str(vuln.get("title") or vuln.get("name") or "untitled Strix finding"),
        cwe=str(vuln.get("cwe") or vuln.get("cwe_id") or ""),
        severity=_severity(vuln.get("severity", "")),
        entry_point=str(vuln.get("endpoint") or vuln.get("target") or vuln.get("url") or "unknown"),
        evidence_probe_ids=[f"strix:{vid}"],
        scale="",
        reproduction=str(vuln.get("poc") or vuln.get("proof_of_concept") or vuln.get("reproduction")
                         or vuln.get("description") or ""),
        remediation=str(vuln.get("remediation") or vuln.get("fix") or ""),
        confidence=0.9 if vuln.get("validated") or vuln.get("confirmed") else 0.6,
    )


def parse_strix_report(run_dir: Path) -> ScanReport:
    vulns_path = run_dir / "vulnerabilities.json"
    if not vulns_path.exists():
        return ScanReport(findings=[], secure_entry_points=[], not_probed=[],
                          coverage=[])
    raw = json.loads(vulns_path.read_text(encoding="utf-8"))
    items = raw if isinstance(raw, list) else raw.get("vulnerabilities", raw.get("findings", []))
    findings = [_to_finding(i, v) for i, v in enumerate(items, 1)]
    return ScanReport(findings=findings, secure_entry_points=[], not_probed=[], coverage=[])


def run_strix_scan(target: Path, out_dir: Path, scan_mode: str = DEFAULT_SCAN_MODE,
                   max_budget: float = DEFAULT_MAX_BUDGET, timeout: int = DEFAULT_TIMEOUT,
                   instruction: str = "") -> tuple[ScanReport, Path]:
    """Start secai's own sandboxed target, run Strix against it non-interactively, and parse its
    vulnerabilities.json into a secai ScanReport (shares its schema and markdown renderer with
    secai/dynamic_scan.py's module 5b). Returns (report, strix_run_dir)."""
    strix = ensure_strix_installed()
    manifest = load_manifest(target)
    out_dir.mkdir(parents=True, exist_ok=True)
    run_id = uuid.uuid4().hex[:10]

    with running_target(target, manifest, run_id, publish=True) as (base_url, _port):
        scope = SCOPE_INSTRUCTION.format(base_url=base_url)
        full_instruction = f"{scope}\n\n{instruction}" if instruction else scope
        cmd = [strix, "-n", "--target", base_url, "--scan-mode", scan_mode,
              "--max-budget", str(max_budget), "--instruction", full_instruction, "--fail-on", "critical"]
        start = time.time()
        try:
            proc = subprocess.run(cmd, cwd=out_dir, env=os.environ, capture_output=True, text=True,
                                  timeout=timeout)
        except subprocess.TimeoutExpired as e:
            raise StrixError(f"strix did not finish within {timeout}s") from e
        if proc.returncode == 1:
            raise StrixError(f"strix exited with a fatal error:\n{(proc.stderr or proc.stdout)[-2000:]}")
        elapsed = time.time() - start

    run_dir = _latest_run_dir(out_dir / "strix_runs")
    if run_dir is None:
        raise StrixError(f"strix produced no run directory under {out_dir / 'strix_runs'} "
                         f"(exit code {proc.returncode}, {elapsed:.0f}s):\n{(proc.stderr or proc.stdout)[-2000:]}")
    return parse_strix_report(run_dir), run_dir
