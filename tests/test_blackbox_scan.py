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

    def fake_url_transport(base_url, timeout=10.0, verify_tls=True):
        captured["base_url"] = base_url
        captured["timeout"] = timeout
        captured["verify_tls"] = verify_tls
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
                                    description="A black-box target.", verify_tls=False, request_timeout=30.0)
    assert isinstance(report, ScanReport)
    assert captured["base_url"] == "http://target.example:7000"
    # TLS-verify / timeout overrides reach the transport (for a slow or self-signed staging host)
    assert captured["verify_tls"] is False and captured["timeout"] == 30.0
    assert "http_request" in captured["tool_names"] and "run_oracle" in captured["tool_names"]
    # black-box: no source-reading, no in-container shell, no external DAST scanner
    assert not any(n in captured["tool_names"] for n in ("list_files", "read_file", "grep", "run_in_target", "run_scanner"))
    # the seed (login/users) reaches TargetHTTP, so the agent can still act as a seeded identity
    assert captured["seed"] == {"users": {"alice": {"username": "alice", "password": "p"}}}
    # the task tells the model it is black-box (no source), so it crawls/probes instead of reading code
    assert "BLACK-BOX" in captured["task"] and "no source code" in captured["task"]


def test_url_transport_against_a_real_server_pins_the_host_and_carries_a_seed_login(tmp_path):
    """Integration: the two security-critical behaviours against a REAL local HTTP server (what a mock of
    requests cannot prove) - a 3xx pointing off-host is NOT followed (allow_redirects=False actually holds),
    and a seed login POSTed through url_transport sets a session cookie that later requests under that identity
    carry automatically. Guards url_transport against a refactor that silently re-enables redirects."""
    import http.cookies
    import threading
    import urllib.parse
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from secai.agent import TargetHTTP, url_transport

    sessions = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/redir":            # 302 to another host - must NOT be followed
                self.send_response(302); self.send_header("Location", "http://evil.example/x"); self.end_headers(); return
            if self.path == "/me":
                c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
                who = sessions.get(c["sid"].value) if "sid" in c else None
                self.send_response(200 if who else 401); self.end_headers()
                self.wfile.write((f"you are {who}" if who else "anon").encode()); return
            self.send_response(404); self.end_headers()

        def do_POST(self):
            if self.path == "/login":
                form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
                if (form.get("username") or [""])[0] == "alice" and (form.get("password") or [""])[0] == "pw":
                    sessions["t"] = "alice"
                    self.send_response(200); self.send_header("Set-Cookie", "sid=t; Path=/"); self.end_headers(); return
                self.send_response(401); self.end_headers(); return
            self.send_response(404); self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        seed = {"login": {"path": "/login", "method": "POST", "form": True},
                "users": {"alice": {"username": "alice", "password": "pw"}}}
        client = TargetHTTP(url_transport(base), seed, budget=50, log_path=tmp_path / "r.log")

        # a 302 off-host is returned as-is, never chased to evil.example
        out = client._send("none", "GET", "/redir", {}, {}, None)
        assert out["status"] == 302
        assert [v for k, v in out["headers"].items() if k.lower() == "location"] == ["http://evil.example/x"]

        # seed login (the tool handler does _login then _send) -> cookie -> authenticated request
        client._login("alice")
        assert client._send("alice", "GET", "/me", {}, {}, None)["body"] == "you are alice"
        # identity 'none' never logs in, stays anonymous
        assert client._send("none", "GET", "/me", {}, {}, None)["status"] == 401
    finally:
        srv.shutdown()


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


def test_cli_load_seed_reads_a_mapping_and_refuses_bad_yaml(tmp_path):
    """--seed parses a seed-block (or a bare mapping) and fails CLEANLY on malformed YAML or a non-mapping -
    a raw yaml traceback used to escape here (the web twin _web_seed already wrapped it)."""
    from secai.cli import _load_seed

    assert _load_seed(None) == ({}, "")
    p = tmp_path / "s.yaml"
    p.write_text("description: d\nseed:\n  users: {a: {}}\n", encoding="utf-8")
    assert _load_seed(p) == ({"users": {"a": {}}}, "d")
    p.write_text("users: {a: {}}\n", encoding="utf-8")       # bare mapping = the seed itself
    assert _load_seed(p) == ({"users": {"a": {}}}, "")
    p.write_text("- not\n- a\n- mapping\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="expected a YAML mapping"):
        _load_seed(p)
    p.write_text("key: [unclosed\n", encoding="utf-8")       # malformed YAML -> clean SystemExit, not a traceback
    with pytest.raises(SystemExit, match="s.yaml"):
        _load_seed(p)


def test_cli_wires_the_tls_and_timeout_overrides_into_the_black_box_scan():
    """--insecure / --timeout reach agent_scan (and so url_transport) - the knobs a self-signed or slow
    authorised staging host needs. Checked at the source so it cannot silently regress."""
    import inspect

    from secai import cli

    src = inspect.getsource(cli._scan)
    assert "verify_tls=not args.insecure" in src and "request_timeout=args.timeout" in src


def test_agent_scan_black_box_ignores_fixed_target_retest(monkeypatch, tmp_path):
    """fixed_target spins up a second sandboxed build to re-run proofs against; a black-box URL has no build to
    spin up, so the retest is skipped (not attempted and crashed)."""
    from secai import agents
    from secai.agent import AgentRun
    from secai.models import ScanReport

    monkeypatch.setattr(agents, "url_transport", lambda base, **kw: (lambda req: {"status": 200, "headers": [], "body": ""}))
    monkeypatch.setattr(agents, "_run_scan_loop",
                        lambda *a, **k: (ScanReport(findings=[], secure_entry_points=[]), AgentRun(result=None), {}))
    called = {"retest": False}
    import secai.retester as retester
    monkeypatch.setattr(retester, "retest_against_fixed", lambda *a, **k: called.update(retest=True) or {})

    report, _ = agents.agent_scan(None, object(), [], tmp_path / "w", base_url="http://t.example",
                                  seed={}, description="d", fixed_target=Path("/does/not/matter"))
    assert called["retest"] is False and report.retest == {}
