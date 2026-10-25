"""Module 5c - the optional Strix-backed scan. Unit-tested without Docker or a real `strix` binary: we mock
the CLI subprocess and the target sandbox, and check (1) secai's hard scope line always names the sandbox's
own base URL and nothing else, (2) a missing `strix` binary fails clearly instead of silently, and (3)
vulnerabilities.json is parsed into the same ScanReport/ScanFinding schema as module 5b."""

import json
from contextlib import contextmanager
from pathlib import Path

import pytest

from secai import strix_scan
from secai.models import ScanReport
from secai.strix_scan import StrixError, parse_strix_report, run_strix_scan


def test_ensure_strix_installed_raises_clearly(monkeypatch):
    monkeypatch.setattr(strix_scan.shutil, "which", lambda _name: None)
    with pytest.raises(StrixError, match="strix"):
        strix_scan.ensure_strix_installed()


def test_parse_strix_report_maps_fields(tmp_path):
    run_dir = tmp_path / "strix_runs" / "run-1"
    run_dir.mkdir(parents=True)
    (run_dir / "vulnerabilities.json").write_text(json.dumps([
        {"id": "v1", "title": "IDOR on /orders/<id>", "cwe": "CWE-639", "severity": "HIGH",
         "endpoint": "/orders/<id>", "poc": "GET /orders/2 as user 1 returns user 2's order",
         "remediation": "check ownership server-side", "validated": True},
        {"id": "v2", "title": "unknown severity", "endpoint": "/x"},
    ]), encoding="utf-8")

    report = parse_strix_report(run_dir)
    assert isinstance(report, ScanReport)
    assert len(report.findings) == 2
    f1, f2 = report.findings
    assert f1.severity == "high" and f1.cwe == "CWE-639" and f1.confidence == 0.9
    assert f1.evidence_probe_ids == ["strix:v1"]
    assert f2.severity == "info"  # unrecognised/missing severity falls back, never crashes


def test_parse_strix_report_missing_file_is_empty(tmp_path):
    report = parse_strix_report(tmp_path / "nope")
    assert report.findings == []


def test_run_strix_scan_scopes_to_sandbox_url_only(monkeypatch, tmp_path):
    """The instruction handed to the strix CLI must open with secai's own scope line naming the sandbox's
    base URL, and --target must be that same URL - never anything the caller supplied."""
    target = tmp_path / "target"
    target.mkdir()
    captured = {}

    monkeypatch.setattr(strix_scan, "ensure_strix_installed", lambda: "/usr/bin/strix")
    monkeypatch.setattr(strix_scan, "load_manifest", lambda _target: object())

    @contextmanager
    def fake_running_target(_target, _manifest, _run_id, publish=False):
        assert publish is True  # must publish to host - strix runs outside the internal network
        yield "http://127.0.0.1:54321", 8000

    monkeypatch.setattr(strix_scan, "running_target", fake_running_target)

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        run_dir = kw["cwd"] / "strix_runs" / "run-1"
        run_dir.mkdir(parents=True)
        (run_dir / "vulnerabilities.json").write_text("[]", encoding="utf-8")

        class Result:
            returncode = 0
            stdout = stderr = ""
        return Result()

    monkeypatch.setattr(strix_scan.subprocess, "run", fake_run)

    out_dir = tmp_path / "out"
    report, run_dir = run_strix_scan(target, out_dir, instruction="only test login and checkout")

    assert report.findings == []
    assert run_dir == out_dir / "strix_runs" / "run-1"
    cmd = captured["cmd"]
    assert cmd[0] == "/usr/bin/strix"
    assert "--target" in cmd and cmd[cmd.index("--target") + 1] == "http://127.0.0.1:54321"
    instruction = cmd[cmd.index("--instruction") + 1]
    assert instruction.startswith("You are authorized to test ONLY the target URL given to you "
                                  "(http://127.0.0.1:54321)")
    assert "only test login and checkout" in instruction


def test_run_strix_scan_no_run_dir_raises(monkeypatch, tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    monkeypatch.setattr(strix_scan, "ensure_strix_installed", lambda: "/usr/bin/strix")
    monkeypatch.setattr(strix_scan, "load_manifest", lambda _target: object())

    @contextmanager
    def fake_running_target(_target, _manifest, _run_id, publish=False):
        yield "http://127.0.0.1:1", 8000

    monkeypatch.setattr(strix_scan, "running_target", fake_running_target)

    class Result:
        returncode = 0
        stdout = stderr = ""

    monkeypatch.setattr(strix_scan.subprocess, "run", lambda cmd, **kw: Result())

    with pytest.raises(StrixError, match="no run directory"):
        run_strix_scan(target, tmp_path / "out")
