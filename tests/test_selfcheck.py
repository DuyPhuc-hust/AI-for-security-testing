"""secai reviewed by secai: guards for what its own SAST pass found in its own code."""

import shutil
import unicodedata
from pathlib import Path

import pytest

from secai.code_scan import scan_code
from secai.models import SecurityTestResult
from secai.security_test import MAX_JUNIT_BYTES, parse_junit
from secai.store import Store

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIRS = ("secai", "eval", "tests", "scripts", "rules", "rules-candidates", "policies", ".github")
SOURCE_SUFFIXES = {".py", ".js", ".html", ".css", ".yaml", ".yml", ".sh"}


def _invisible(c: str) -> bool:
    cat = unicodedata.category(c)
    return cat in ("Cf", "Zl", "Zp") or (cat == "Cc" and c not in "\n\t\r")


def test_no_bidirectional_or_invisible_characters_in_source_files():
    """Trojan Source: a literal U+202E (or a zero-width space) in code lets the text a reviewer sees differ from what runs.
    secai's own scan found some in ledger.py and trace_check.py - written as \\uXXXX escapes, saved as the real characters."""
    bad = []
    for d in SOURCE_DIRS:
        for p in (ROOT / d).rglob("*"):
            if p.is_file() and p.suffix in SOURCE_SUFFIXES and "__pycache__" not in p.parts:
                text = p.read_text(encoding="utf-8")
                bad += [f"{p.relative_to(ROOT)}:{text[:i].count(chr(10)) + 1} U+{ord(c):04X}" for i, c in enumerate(text) if _invisible(c)]
    assert not bad, bad[:10]


@pytest.mark.skipif(shutil.which("bandit") is None, reason="bandit not installed")
def test_bandit_reports_nothing_of_high_severity_in_secai_itself():
    scan = scan_code(ROOT / "secai", use_semgrep=False, use_secrets=False)
    high = [f"{f.file}:{f.line} {f.rule_id}" for f in scan.findings if f.severity == "high"]
    assert not high, high


def test_a_run_may_only_update_known_columns(tmp_path):
    store = Store(tmp_path / "s.db")
    pid = store.create_project("p")["id"]
    rid = store.create_run(pid, "design", {}, [])
    store.update_run(rid, status="done", markdown="# x", data={"a": 1})
    with pytest.raises(ValueError, match="cannot update run column"):
        store.update_run(rid, **{"status = 'done', error": "x"})            # a key that is really SQL
    with pytest.raises(ValueError):
        store.update_run(rid, id="other")
    assert store.get_run(rid)["status"] == "done"


def _junit(tmp_path, body: bytes):
    p = tmp_path / "r.xml"
    p.write_bytes(body)
    return p


def _results():
    return [SecurityTestResult(name="test_a", targets=["F1"], cwe="CWE-1", title="t", status="error")]


def test_junit_with_a_dtd_or_too_big_is_not_read(tmp_path):
    ok = (b'<?xml version="1.0"?><testsuite><testcase name="test_a"><failure message="AssertionError: leaked"/>'
          b'</testcase></testsuite>')
    assert parse_junit(_junit(tmp_path, ok), _results(), "")[0].status == "vulnerable"
    bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><testsuite><testcase name="test_a"/></testsuite>'
    r = parse_junit(_junit(tmp_path, bomb), _results(), "")[0]
    assert r.status == "error" and "DTD" in r.detail
    big = b"<testsuite>" + b"<!-- -->" * (MAX_JUNIT_BYTES // 7 + 1) + b"</testsuite>"
    assert "too large" in parse_junit(_junit(tmp_path, big), _results(), "")[0].detail
