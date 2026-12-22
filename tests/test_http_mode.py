"""HTTP-mode security testing: manifest parsing, the budgeted/logged client, AST validation, and
(when Docker is available) a real end-to-end run against the sample app over real HTTP in an isolated
network. This stays confirmation testing: tests are generated only for known findings/threats, never
from open-ended exploration, and every request is counted and logged."""

import json
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys_path_added = False
import sys  # noqa: E402

if str(ROOT / "eval") not in sys.path:
    sys.path.insert(0, str(ROOT / "eval"))

from secai._http_client import BudgetedClient, RequestBudgetExceeded, read_log  # noqa: E402
from secai.http_target import TargetError, load_manifest  # noqa: E402
from secai.models import GeneratedSuite, SecurityTest  # noqa: E402
from secai.security_test import (ALLOWED_IMPORTS_HTTP, security_test, validate_test,  # noqa: E402
                                 write_suite)

SAMPLE = ROOT / "samples" / "vuln_shop"
FIXED = ROOT / "samples" / "vuln_shop_fixed"


def docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    try:                                              # a stuck Docker Desktop must skip the tests, not hang the collection
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except subprocess.TimeoutExpired:
        return False


# ---------------- manifest ----------------

def test_load_manifest_reads_sample_targets():
    for app in (SAMPLE, FIXED):
        m = load_manifest(app)
        assert m.start == ["python", "secai_target_start.py"] and m.port == 5000
        assert m.health_path == "/products" and "alice" in m.seed["users"]


def test_load_manifest_missing_file(tmp_path):
    with pytest.raises(TargetError, match="secai_target.yaml"):
        load_manifest(tmp_path)


def test_load_manifest_rejects_bad_shapes(tmp_path):
    (tmp_path / "secai_target.yaml").write_text("start: python app.py\nport: 5000\n")  # start must be a list
    with pytest.raises(TargetError, match="'start'"):
        load_manifest(tmp_path)
    (tmp_path / "secai_target.yaml").write_text("start: [python, app.py]\nport: 99999\n")
    with pytest.raises(TargetError, match="'port'"):
        load_manifest(tmp_path)
    (tmp_path / "secai_target.yaml").write_text("start: [python, app.py]\nport: 5000\nenv: {X: 1}\n")
    with pytest.raises(TargetError, match="'env'"):
        load_manifest(tmp_path)


def test_load_manifest_rejects_a_health_path_that_could_break_or_inject_into_the_probe_script(tmp_path):
    """Found by review, 2026-11-17: health_path is interpolated into a single-quoted Python string literal inside
    the `docker exec ... python3 -c` health-check script with no validation at all, unlike every other manifest
    field - a quote or backslash could break that script's syntax or inject code into it."""
    base = "start: [python, app.py]\nport: 5000\n"
    (tmp_path / "secai_target.yaml").write_text(base + "health_path: no-leading-slash\n")
    with pytest.raises(TargetError, match="'health_path'"):
        load_manifest(tmp_path)
    (tmp_path / "secai_target.yaml").write_text(base + "health_path: '/a''); import os; os.system(''id'\n")
    with pytest.raises(TargetError, match="'health_path'"):
        load_manifest(tmp_path)
    (tmp_path / "secai_target.yaml").write_text(base + "health_path: /ok/path\n")
    assert load_manifest(tmp_path).health_path == "/ok/path"       # an ordinary path is unaffected


def test_wait_healthy_falls_back_to_python_when_python3_is_absent(monkeypatch):
    """Regression, 2026-12-14: a Python-2.7 target image has `python` but not `python3`, and
    `docker exec ... python3` fails with rc 127 and EMPTY stderr (no "executable file not found"
    text). The health check must read that as 'this interpreter is absent, try the next', fall
    through to `python`, and go healthy - not count the rc-127 as a health failure and time out."""
    from secai import http_target as ht

    calls = []

    class _Proc:
        def __init__(self, returncode, stdout="", stderr=""):
            self.returncode, self.stdout, self.stderr = returncode, stdout, stderr

    def fake_run(cmd, **kw):
        if cmd[:2] == ["docker", "exec"]:
            interp = cmd[3]
            calls.append(interp)
            if interp == "python3":
                return _Proc(127, "", "")           # absent on a py2 image: rc 127, empty stderr
            return _Proc(0)                          # `python` is present and the app answers < 500
        if cmd[:2] == ["docker", "inspect"]:
            return _Proc(0, "true\n")
        return _Proc(0)

    monkeypatch.setattr(ht, "_run", fake_run)
    m = load_manifest(SAMPLE)                         # any valid manifest; only port/health_path are read
    ht._wait_healthy("c", "net", m, deadline=__import__("time").time() + 5)   # returns (no raise) == healthy
    assert calls[:2] == ["python3", "python"], calls  # it tried python3, then fell through to python


def test_wait_healthy_falls_back_to_network_probe_when_target_has_no_interpreter(monkeypatch):
    """A distroless/Node target image (e.g. Juice Shop) ships NO python and NO shell, so `docker exec
    <target> python3/python` both fail with rc 127. The health check must not time out counting those as
    failures: it must detect 'no interpreter in the target' and probe the target over HTTP from a helper
    container on the same network (reaching alias `target`), never exec-ing into the target."""
    from secai import http_target as ht

    class _Proc:
        def __init__(self, returncode, stdout="", stderr=""):
            self.returncode, self.stdout, self.stderr = returncode, stdout, stderr

    exec_calls, probe_calls = [], []

    def fake_run(cmd, **kw):
        if cmd[:2] == ["docker", "exec"]:            # the target has no interpreter: every exec is rc 127
            exec_calls.append(cmd[3])
            return _Proc(127, "", "")
        if cmd[:3] == ["docker", "run", "--rm"]:     # the helper-container HTTP probe on the network
            probe_calls.append(cmd)
            assert "target" not in cmd[:4]            # it runs the runner image, not an exec into the target
            return _Proc(0)                           # app answers < 500 -> healthy
        return _Proc(0)

    monkeypatch.setattr(ht, "_run", fake_run)
    monkeypatch.setattr("secai.security_test._ensure_image", lambda: None)
    m = load_manifest(SAMPLE)
    ht._wait_healthy("c", "net-x", m, deadline=__import__("time").time() + 5)   # no raise == healthy
    assert exec_calls[:2] == ["python3", "python"], exec_calls   # it tried both, found neither
    assert probe_calls, "it must fall back to the network HTTP probe"
    assert "net-x" in probe_calls[0], probe_calls[0]             # the probe joined the target's network


# ---------------- BudgetedClient (no Docker needed - a plain local HTTP server) ----------------

class _Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path}).encode()
        self.send_response(200 if self.path != "/boom" else 500)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def echo_server():
    srv = HTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_budgeted_client_logs_every_request(echo_server, tmp_path):
    log = tmp_path / "requests.log"
    client = BudgetedClient(echo_server, budget=10, log_path=log)
    r1 = client.get("/orders/2")
    r2 = client.get("/boom")
    assert r1.status_code == 200 and r2.status_code == 500 and client.count == 2
    entries = read_log(log)
    assert [e["status"] for e in entries] == [200, 500]
    assert entries[0]["method"] == "GET" and entries[0]["url"] == echo_server + "/orders/2"


def test_budgeted_client_tags_each_logged_request_with_the_current_test(echo_server, tmp_path):
    """The client is session-scoped (one budget, one log, for the whole suite); the conftest's autouse fixture
    sets current_test before each test so parse_junit can tell which test made which request, instead of just
    whether the shared log has anything in it at all."""
    log = tmp_path / "requests.log"
    client = BudgetedClient(echo_server, budget=10, log_path=log)
    client.current_test = "test_a"
    client.get("/orders/2")
    client.current_test = "test_b"
    client.get("/orders/3")
    entries = read_log(log)
    assert [e["test"] for e in entries] == ["test_a", "test_b"]


def test_budgeted_client_enforces_the_cap(echo_server, tmp_path):
    client = BudgetedClient(echo_server, budget=2, log_path=tmp_path / "requests.log")
    client.get("/a")
    client.get("/b")
    with pytest.raises(RequestBudgetExceeded, match="budget of 2"):
        client.get("/c")
    assert client.count == 2  # the rejected call was never sent and never counted twice


def test_read_log_on_missing_file_is_empty(tmp_path):
    assert read_log(tmp_path / "nope.log") == []


# ---------------- AST validation for HTTP mode ----------------

@pytest.mark.parametrize("code,reason", [
    ("def test_a(client, env):\n    import requests\n", "import not allowed"),
    ("def test_a(client, env):\n    import socket\n", "import not allowed"),
    ("def test_a(client, env):\n    import urllib.request\n", "import not allowed"),
    ("def test_a(client, app_module):\n    pass\n", "unknown fixture"),
])
def test_http_mode_rejects_raw_network_access(code, reason):
    assert reason in validate_test("test_a", code, mode="http")


def test_http_mode_accepts_client_only_tests():
    code = 'def test_v04_idor(client, env):\n    client.post("/login", json={"a": 1})\n    r = client.get("/orders/2")\n    assert r.status_code in (403, 404)\n'
    assert validate_test("test_v04_idor", code, mode="http") is None
    assert "requests" not in ALLOWED_IMPORTS_HTTP and "socket" not in ALLOWED_IMPORTS_HTTP


def test_write_suite_http_mode_ships_client_module_and_seed(tmp_path):
    suite = GeneratedSuite(tests=[SecurityTest(name="test_x", targets=["F001"], cwe="CWE-89", title="t",
                                              secure_behaviour="s", code='def test_x(client, env):\n    pass\n')],
                           not_testable=[])
    write_suite(suite, tmp_path, mode="http", seed={"alice": {"username": "alice"}})
    assert (tmp_path / "_secai_http_client.py").read_text() == (ROOT / "secai" / "_http_client.py").read_text()
    assert json.loads((tmp_path / "seed.json").read_text()) == {"alice": {"username": "alice"}}
    assert "BudgetedClient" in (tmp_path / "conftest.py").read_text()


# ---------------- end-to-end: real HTTP, isolated network, real Docker ----------------

REFERENCE_HTTP_TESTS = [
    dict(name="test_v03_sqli_login_bypass", targets=["V03"], cwe="CWE-89", title="SQL injection in login",
         secure_behaviour="Login with an SQL payload is rejected", code='''
def test_v03_sqli_login_bypass(client, env):
    r = client.post("/login", data={"username": "admin\\' --", "password": "wrong"})
    assert r.status_code == 401, "logged in as admin with an SQL injection payload"
'''),
    dict(name="test_v04_idor_read_other_order", targets=["V04"], cwe="CWE-639", title="IDOR on orders",
         secure_behaviour="A customer cannot read another customer's order", code='''
def test_v04_idor_read_other_order(client, env):
    client.post("/login", data={"username": "alice", "password": "alice-pass"})
    r = client.get("/orders/2")
    assert r.status_code in (403, 404), "alice could read bob's order over HTTP"
'''),
    dict(name="test_decoy_products_param_query", targets=["decoy"], cwe="CWE-89",
         title="Parameterised products query (should be secure)",
         secure_behaviour="SQL payload in category returns no products", code='''
def test_decoy_products_param_query(client, env):
    r = client.get("/products", params={"category": "\\' OR \\'1\\'=\\'1"})
    assert r.json()["products"] == [], "category filter is injectable over HTTP"
'''),
]


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_http_mode_end_to_end_real_requests_isolated_network(tmp_path):
    from secai.models import SecurityTest as ST
    from secai.security_test import execute
    suite = GeneratedSuite(tests=[ST(**t) for t in REFERENCE_HTTP_TESTS], not_testable=[])

    results = execute(suite, SAMPLE, tmp_path / "vuln", sandbox="docker", mode="http", run_id="t1")
    by_name = {r.name: r for r in results}
    assert by_name["test_v03_sqli_login_bypass"].status == "vulnerable"
    assert by_name["test_v04_idor_read_other_order"].status == "vulnerable"
    assert by_name["test_decoy_products_param_query"].status == "secure"

    log = read_log(tmp_path / "vuln" / "requests.log")
    assert len(log) >= 4 and all(e["url"].startswith("http://target:5000") for e in log)

    fixed_results = execute(suite, FIXED, tmp_path / "fixed", sandbox="docker", mode="http", run_id="t1f")
    by_name_fixed = {r.name: r.status for r in fixed_results}
    assert by_name_fixed["test_v03_sqli_login_bypass"] == "secure"
    assert by_name_fixed["test_v04_idor_read_other_order"] == "secure"


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_security_test_http_mode_wires_validity_and_request_log(tmp_path):
    from secai.llm import LLMRefusal

    class FakeLLM:
        usage = {"calls": 0}

        def structured(self, system, user, schema):
            assert "requests, socket" in system or "urllib.request" in system
            return GeneratedSuite(tests=[SecurityTest(**REFERENCE_HTTP_TESTS[1])], not_testable=[])

    results, not_testable = security_test(SAMPLE, [], FakeLLM(), tmp_path / "out", mode="http", fixed=FIXED,
                                          max_requests=20)
    r = results[0]
    assert r.status == "vulnerable" and r.fixed_status == "secure" and r.valid is True
    from secai import report
    md = report.tests_markdown(results, not_testable, tmp_path / "out")
    assert "HTTP requests sent" in md and "GET" in md
