"""Black-box (URL-target) dynamic scan: agent_scan against a live base URL instead of a container it built
from source. The transport is the one pluggable seam - url_transport - so these tests check (1) it honours the
exact request/response contract docker_transport does and pins the host, and (2) agent_scan's black-box branch
wires that transport in and drops the source-reading / in-container tools. No network and no Docker: the
transport and the scan loop are both stubbed."""

from pathlib import Path

import pytest


class _FakeHeaders(list):
    """A list of (name, value) pairs that also answers .items() - mirrors urllib's HTTPMessage.items() and
    urllib3's HTTPHeaderDict.items(), both of which keep duplicate Set-Cookie headers."""
    def items(self):
        return list(self)


class _FakeRaw:
    def __init__(self, headers):
        self.headers = headers


class _FakeResp:
    def __init__(self, status, headers, text):
        self.status_code, self.raw, self.text = status, _FakeRaw(headers), text


def test_url_transport_matches_the_contract_and_pins_the_host(monkeypatch):
    import requests

    from secai.agent import url_transport

    seen = {}

    def fake_request(method, url, headers=None, data=None, allow_redirects=None, timeout=None, verify=None):
        seen.update(method=method, url=url, data=data, headers=headers, allow_redirects=allow_redirects)
        return _FakeResp(200, _FakeHeaders([("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"), ("X-T", "v")]), "body-text")

    monkeypatch.setattr(requests, "request", fake_request)
    send = url_transport("http://target.example:8080/")   # trailing slash is trimmed

    out = send({"method": "GET", "path": "/users?id=1", "headers": {"X-H": "1"}, "body": None})
    # exact dict shape docker_transport returns: status int, headers as (name, value) pairs incl. duplicate Set-Cookie, body str
    assert out == {"status": 200,
                   "headers": [("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"), ("X-T", "v")],
                   "body": "body-text"}
    assert seen["url"] == "http://target.example:8080/users?id=1"    # base + path, host comes from base
    assert seen["allow_redirects"] is False                          # a 3xx off-host is never followed

    # a path that tries to carry its own scheme/host is refused before any request goes out (defence in depth;
    # TargetHTTP._send already validates this upstream)
    with pytest.raises(RuntimeError, match="target-relative"):
        send({"method": "GET", "path": "http://evil.example/", "headers": {}, "body": None})

    # even an ordinary path can never change the host: it is only ever appended to the fixed base
    send({"method": "GET", "path": "/@evil.example/x", "headers": {}, "body": None})
    assert seen["url"].startswith("http://target.example:8080/")

    # a base64 body is decoded back to bytes before sending (as the agent sends raw bodies)
    import base64
    send({"method": "POST", "path": "/x", "headers": {}, "body": base64.b64encode(b"\x00\x01").decode(), "body_encoding": "base64"})
    assert seen["data"] == b"\x00\x01"


def test_agent_scan_black_box_uses_url_transport_and_drops_the_source_tools(monkeypatch, tmp_path):
    """The black-box branch runs with no source dir and no manifest: `base_url` + `seed` stand in. It must wire
    url_transport in, pass the seed through to TargetHTTP, and give the agent only the HTTP + oracle tools - no
    source reading (list_files/read_file/grep), no in-container shell (run_in_target), no DAST scanner."""
    from secai import agents
    from secai.agent import AgentRun
    from secai.models import ScanReport

    captured = {}

    def fake_url_transport(base_url):
        captured["base_url"] = base_url
        return lambda req: {"status": 200, "headers": [], "body": "ok"}

    def fake_loop(llm, tools, http, task, entry_points, limits):
        captured["tool_names"] = [t.name for t in tools]
        captured["seed"] = http.seed
        captured["task"] = task
        return ScanReport(findings=[], secure_entry_points=[]), AgentRun(result=None), {}

    monkeypatch.setattr(agents, "url_transport", fake_url_transport)
    monkeypatch.setattr(agents, "_run_scan_loop", fake_loop)

    report, run = agents.agent_scan(None, object(), [], tmp_path / "w",
                                    base_url="http://target.example:7000",
                                    seed={"users": {"alice": {"username": "alice", "password": "p"}}},
                                    description="A black-box target.")
    assert isinstance(report, ScanReport)
    assert captured["base_url"] == "http://target.example:7000"
    assert "http_request" in captured["tool_names"] and "run_oracle" in captured["tool_names"]
    # black-box: no source-reading, no in-container shell, no external DAST scanner
    assert not any(n in captured["tool_names"] for n in ("list_files", "read_file", "grep", "run_in_target", "run_scanner"))
    # the seed (login/users) reaches TargetHTTP, so the agent can still act as a seeded identity
    assert captured["seed"] == {"users": {"alice": {"username": "alice", "password": "p"}}}
    # the task tells the model it is black-box (no source), so it crawls/probes instead of reading code
    assert "BLACK-BOX" in captured["task"] and "no source code" in captured["task"]


def test_cli_black_box_gates_fail_closed():
    """`_black_box_checks` is the CLI's fail-closed gate: a live-URL scan must be http(s), agent mode, carry no
    source dir, no planner, no fixed build, and above all must be authorised - each is refused before any run."""
    from types import SimpleNamespace

    from secai.cli import _black_box_checks

    def args(**over):
        base = {"url": "https://t.example", "agent": True, "target": None, "planner": False,
                "fixed": None, "authorize": True}
        return SimpleNamespace(**{**base, **over})

    assert _black_box_checks(args()) is None                      # the fully-valid combination passes
    for over, msg in [({"url": "ftp://t.example"}, "http"), ({"agent": False}, "agent"),
                      ({"target": Path("src")}, "EITHER"), ({"planner": True}, "planner"),
                      ({"fixed": Path("f")}, "fixed"), ({"authorize": False}, "authorised")]:
        with pytest.raises(SystemExit, match=msg):
            _black_box_checks(args(**over))


def test_agent_scan_black_box_ignores_fixed_target_retest(monkeypatch, tmp_path):
    """fixed_target spins up a second sandboxed build to re-run proofs against; a black-box URL has no build to
    spin up, so the retest is skipped (not attempted and crashed)."""
    from secai import agents
    from secai.agent import AgentRun
    from secai.models import ScanReport

    monkeypatch.setattr(agents, "url_transport", lambda base: (lambda req: {"status": 200, "headers": [], "body": ""}))
    monkeypatch.setattr(agents, "_run_scan_loop",
                        lambda *a, **k: (ScanReport(findings=[], secure_entry_points=[]), AgentRun(result=None), {}))
    called = {"retest": False}
    import secai.retester as retester
    monkeypatch.setattr(retester, "retest_against_fixed", lambda *a, **k: called.update(retest=True) or {})

    report, _ = agents.agent_scan(None, object(), [], tmp_path / "w", base_url="http://t.example",
                                  seed={}, description="d", fixed_target=Path("/does/not/matter"))
    assert called["retest"] is False and report.retest == {}
