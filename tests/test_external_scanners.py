"""External DAST scanner suite (module 5b): output parsers and the orchestration, offline (no docker, no
real tools - the container run and tool output are mocked)."""

import contextlib
import json

import pytest

from secai import external_scanners as es


def test_parse_nuclei_jsonl():
    out = "\n".join([
        '{"template-id":"tech-detect","info":{"name":"Flask detected","severity":"info"},"matched-at":"http://target:8000/"}',
        '{"template-id":"sqli","info":{"name":"SQLi","severity":"high","classification":{"cwe-id":["CWE-89"]}},"matched-at":"http://target:8000/orders"}',
        'garbage line that is not json',
    ])
    findings = es.parse_nuclei(out)
    assert [f["title"] for f in findings] == ["Flask detected", "SQLi"]
    assert findings[1]["severity"] == "high" and findings[1]["cwe"] == "CWE-89"


def test_parse_nikto_json_with_progress_noise():
    out = ('- Nikto v2.5.0 starting\n'
           '{"host":"target","vulnerabilities":[{"id":"999986","method":"GET","url":"/admin","msg":"Admin panel found"}]}\n'
           'scan finished')
    findings = es.parse_nikto(out)
    assert len(findings) == 1
    assert findings[0]["entry_point"] == "/admin" and "Admin panel" in findings[0]["title"]


def test_parse_wapiti_json():
    out = ('{"vulnerabilities":{"SQL Injection":[{"path":"/orders","info":"Injectable id parameter","level":3}],'
           '"Cross Site Scripting":[]}}')
    findings = es.parse_wapiti(out)
    assert len(findings) == 1
    assert findings[0]["title"] == "SQL Injection" and findings[0]["severity"] == "high"


def test_parse_sqlmap_confirms_once_per_parameter():
    out = ("[INFO] testing connection\n"
           "[INFO] GET parameter 'q' appears to be 'AND boolean-based blind' injectable\n"     # heuristic only ...
           "[WARNING] false positive or unexploitable injection point detected\n"            # ... and sqlmap drops it
           "[WARNING] GET parameter 'q' does not seem to be injectable\n"
           "[INFO] GET parameter 'id' appears to be 'AND boolean-based blind' injectable\n"
           "GET parameter 'id' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N\n"
           "sqlmap identified the following injection point(s) with a total of 40 HTTP(s) requests:\n"
           "---\n"
           "Parameter: id (GET)\n"
           "    Type: boolean-based blind\n")
    findings = es.parse_sqlmap(out)
    refs = sorted(f["ref"] for f in findings)
    assert refs == ["id"]  # confirmed once; a heuristic "appears to be" that sqlmap later rejected is not a finding
    assert all(f["cwe"] == "CWE-89" for f in findings)


def test_parse_graphql_cop_json_with_skip_noise():
    out = (
        "http://target:8000/ does not seem to be running GraphQL. (Consider using -f to force the scan)\n"
        + json.dumps([
            {"result": True, "title": "Introspection", "description": "Introspection Query Enabled",
             "impact": "Information Leakage - /graphql", "severity": "HIGH", "color": "red", "curl_verify": "curl ..."},
            {"result": False, "title": "Alias Overloading", "description": "x", "impact": "Denial of Service - /graphql",
             "severity": "HIGH", "color": "red", "curl_verify": ""},
            {"result": True, "title": "Mutation is allowed over GET (possible CSRF)", "description": "x",
             "impact": "Possible Cross Site Request Forgery - /graphql", "severity": "MEDIUM", "color": "yellow", "curl_verify": "curl ..."},
        ])
    )
    findings = es.parse_graphql_cop(out)
    assert [f["title"] for f in findings] == ["Introspection", "Mutation is allowed over GET (possible CSRF)"]
    assert findings[0]["cwe"] == "CWE-200" and findings[0]["entry_point"] == "/graphql"
    assert findings[1]["cwe"] == "CWE-352" and findings[1]["severity"] == "medium"


def test_parse_handles_empty_and_garbage():
    assert es.parse_nuclei("") == es.parse_nikto("") == es.parse_wapiti("") == es.parse_sqlmap("") == es.parse_graphql_cop("") == []
    assert es.parse_nikto("not json at all {broken") == []
    assert es.parse_graphql_cop("not json at all {broken") == []


def test_run_external_scanners_runs_every_tool_and_numbers_findings(monkeypatch, tmp_path):
    monkeypatch.setattr(es, "_ensure_scanner_image", lambda: None)
    monkeypatch.setattr(es, "load_manifest", lambda target: object())

    @contextlib.contextmanager
    def fake_target(target, manifest, run_id):
        yield "secai-net-test", 8000

    monkeypatch.setattr(es, "running_target", fake_target)

    canned = {
        "nuclei": ('{"template-id":"sqli","info":{"name":"SQLi","severity":"high","classification":'
                   '{"cwe-id":["CWE-89"]}},"matched-at":"http://target:8000/orders"}'),
        "nikto": '{"host":"target","vulnerabilities":[{"id":"1","method":"GET","url":"/admin","msg":"Admin found"}]}',
        "sqlmap": "[CRITICAL] parameter 'id' is vulnerable to SQL injection",
        "wapiti": '{"vulnerabilities":{"Cross Site Scripting":[{"path":"/search","info":"reflected","level":3}]}}',
        "graphql-cop": json.dumps([{"result": True, "title": "Introspection", "impact": "Information Leakage - /graphql",
                                    "severity": "HIGH", "curl_verify": "curl ..."}]),
    }
    ran = []

    def fake_run_tool(scanner, net, base_url, timeout):
        ran.append(scanner.name)
        assert net == "secai-net-test" and base_url == "http://target:8000"
        return canned[scanner.name], None

    monkeypatch.setattr(es, "_run_tool", fake_run_tool)

    findings, errors = es.run_external_scanners(tmp_path / "t", tmp_path / "work", start=5)
    assert ran == [s.name for s in es.TOOLS]          # every registered tool ran, no selection
    assert [f.id for f in findings] == ["D005", "D006", "D007", "D008", "D009"]  # numbered from `start`
    assert {f.title for f in findings} == {"SQLi", "Admin found", "SQL injection in parameter 'id'", "Cross Site Scripting", "Introspection"}
    assert errors == []
    assert (tmp_path / "work" / "nuclei.out").exists()


def test_scanner_tool_runs_one_tool_and_returns_parsed_summary(monkeypatch, tmp_path):
    monkeypatch.setattr(es, "_ensure_scanner_image", lambda: None)
    monkeypatch.setattr(es, "_run_tool", lambda scanner, net, base_url, timeout: (
        '{"template-id":"sqli","info":{"name":"SQLi","severity":"high"},"matched-at":"/orders"}', None))
    tool = es.scanner_tool("secai-net-x", 8000, tmp_path / "out")
    assert tool.name == "run_scanner"
    raw = tool.handler({"tool": "nuclei"})
    assert raw.startswith('<artifact name="run_scanner: nuclei">')   # same untrusted-content wrapping every other tool's output gets
    out = json.loads(raw.split("\n", 1)[1].rsplit("\n", 1)[0])
    assert out["tool"] == "nuclei" and out["count"] == 1
    assert out["findings"][0]["title"] == "SQLi" and out["findings"][0]["evidence_id"].startswith("nuclei:")
    with pytest.raises(ValueError, match="tool must be one of"):
        tool.handler({"tool": "not-a-tool"})


def test_run_external_scanners_records_tool_error_without_crashing(monkeypatch, tmp_path):
    monkeypatch.setattr(es, "_ensure_scanner_image", lambda: None)
    monkeypatch.setattr(es, "load_manifest", lambda target: object())

    @contextlib.contextmanager
    def fake_target(target, manifest, run_id):
        yield "net", 8000

    monkeypatch.setattr(es, "running_target", fake_target)
    monkeypatch.setattr(es, "_run_tool",
                        lambda scanner, net, base_url, timeout: ("", f"{scanner.name} timed out after 900s"))

    findings, errors = es.run_external_scanners(tmp_path / "t", tmp_path / "work")
    assert findings == []
    assert len(errors) == len(es.TOOLS)  # one timeout note per tool, scan did not crash


# ---------------- end-to-end: the real secai-scanner image, real nikto/nuclei/sqlmap/wapiti, real HTTP ----------------

import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except subprocess.TimeoutExpired:
        return False


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_run_external_scanners_real_image_against_vuln_shop(tmp_path):
    """Builds secai-scanner (docker/scanner.Dockerfile) if not already built and runs the whole suite for real
    against samples/vuln_shop. Guards against the Dockerfile silently breaking (an unpinned base image drifting
    to a newer Debian release dropped the `nikto` apt package from its repos and broke every build; nikto is
    not a Debian package at all and is installed from its own pinned release instead - see the Dockerfile)."""
    findings, errors = es.run_external_scanners(ROOT / "samples" / "vuln_shop", tmp_path)
    assert errors == []
    assert isinstance(findings, list)  # some tool noise is fine; what matters is every tool ran without error
