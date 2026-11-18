"""Stage 3 - AI-generated security tests, executed against the target.

Two modes:
- "inprocess" (default): tests use the target's Flask test client (secai_harness.py) - no real
  network, exercises the app in the same process as the sandbox.
- "http": the target's OWN application is started in a container on an isolated `--internal` Docker
  network (no route to the internet) and the generated tests send REAL HTTP requests to it through a
  budgeted, logged client (secai/_http_client.py) - nothing else is reachable from that network. This
  needs a secai_target.yaml manifest (see samples/vuln_shop/secai_target.yaml).

In both modes:
1. Claude receives the source code, the code-review findings (and design threats) plus the target's
   harness/manifest description, and writes one pytest test per dynamically testable weakness. Each
   test asserts the SECURE behaviour, so it FAILS on a vulnerable build (vulnerability confirmed) and
   PASSES once fixed - the suite doubles as a security regression suite. Tests are generated only for
   findings/threats the review already surfaced: this stays confirmation testing, not open-ended
   autonomous discovery or exploit chaining against arbitrary targets.
2. Generated code is statically checked (AST allow-list) before it is run. This is a screen for mistakes and obvious abuse, NOT
   a security boundary (Python cannot be sandboxed from inside Python); the boundary is item 3.
3. Tests run in a throw-away Docker container: no host mounts (code is copied in), dropped capabilities and resource limits.
   Both modes run as a non-root user (the request log in http mode is written to the world-writable /tmp, so dropping root
   does not block it). http mode can reach only the one target container, on a network with no egress to anything else.
   `sandbox=none` runs generated code on the host with a minimal environment and is for trusted code only.
4. In HTTP mode a verdict needs execution evidence: the request log must show a request made BY THAT TEST (see parse_junit) -
   the client is session-scoped (one budget, one log, for the whole suite), so each logged request is tagged with the test
   that made it; otherwise an early test's real request would count as evidence for every later test too.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

from .paths import DATA_ROOT
from .code_scan import HARNESS_FILE, MAX_FILE_CHARS, iter_source_files
from .http_target import TargetError, TargetManifest, load_manifest, running_target
from .llm import UNTRUSTED_NOTE, LLMRefusal, StructuredLLM, wrap_artifact
from .models import Finding, GeneratedSuite, NotTestable, SecurityTestResult, ThreatModel

RUNNER_IMAGE = "secai-runner"
DOCKERFILE = DATA_ROOT / "docker" / "runner.Dockerfile"
HTTP_CLIENT_MODULE = Path(__file__).resolve().parent / "_http_client.py"
RUN_TIMEOUT = 300
DEFAULT_MAX_REQUESTS = 200

ALLOWED_IMPORTS = {"os", "json", "pickle", "base64", "pathlib", "re", "hashlib", "time",
                   "sqlite3", "io", "urllib.parse", "pytest", "html", "string"}
# HTTP mode: no filesystem/process access to the target is possible (it is a separate container), and all
# traffic MUST go through the injected `client` fixture, so requests/socket/urllib.request/http.client stay
# forbidden - a generated test cannot open any connection the budgeted, logged client did not make.
ALLOWED_IMPORTS_HTTP = {"json", "re", "time", "urllib.parse", "html", "string", "base64"}
FORBIDDEN_CALLS = {"rmtree", "remove", "unlink", "rmdir", "kill", "system", "popen", "exec", "eval",
                   "__import__", "socket", "urlopen"}
# The AST check is a screen for mistakes and obvious abuse, NOT a security boundary: Python cannot be sandboxed from inside Python
# (an audit of 2026-11-03 got past the first version with string-built names, `getattr` and already-loaded modules). The boundary is the
# container: no docker.sock, an internal network with only the target on it, dropped capabilities, resource limits. These
# lists close the tricks that audit found.
FORBIDDEN_NAMES = {"__builtins__", "__import__", "getattr", "setattr", "delattr", "vars", "globals", "locals", "compile", "breakpoint",
                   "type", "super", "memoryview", "input", "exec", "eval"}
FORBIDDEN_NAMES_HTTP = FORBIDDEN_NAMES | {"open"}      # an HTTP test has no files to read, and `open` could rewrite the request log
FORBIDDEN_ATTRS = {"execv", "execve", "execvp", "execl", "execlp", "spawnl", "spawnv", "fork", "forkpty", "_exit",
                                     "environ", "getenv", "putenv", "sys", "modules", "enum", "builtins", "request"}

COMMON_RULES = f"""- It asserts the SECURE behaviour. On the current (vulnerable) code it must fail
  with an AssertionError whose message states what was exploited; after a correct
  fix it must pass. Never assert that the attack succeeds.
- One weakness per test; name tests test_<target_id_lowercased>_<short_slug>. targets
  lists the finding/threat ids this test verifies.
- If a weakness cannot be verified this way (e.g. a hard-coded secret is only visible
  in source, infrastructure-level threats), list it in not_testable instead of guessing.

{UNTRUSTED_NOTE}"""

SYSTEM_INPROCESS = f"""You are a security test engineer. Write pytest security tests that
verify, by actually exercising the running application, the weaknesses found in
the code review and design review.

Rules for every test:
{COMMON_RULES}
- Signature: def test_xxx(client, env) or (client, env, app_module) - only those
  fixtures exist. Use only the harness seed data described below.
- Put imports inside the function. Allowed modules: {", ".join(sorted(ALLOWED_IMPORTS))}.
- Payloads must be harmless proofs: for command injection or deserialisation,
  create a marker file inside env["marker_dir"] (e.g. with `touch`) and assert it
  does NOT exist; for path traversal, try to read env["secret_file"]. Never delete
  files, open network connections, or touch paths outside the env directories.
- Only send requests through `client`. You may inspect app_module when that is
  meaningful (e.g. a hard-coded value); never call anything from it."""

SYSTEM_HTTP = f"""You are a security test engineer. Write pytest security tests that send REAL HTTP
requests, through the provided `client` fixture only, to the user's own application running in an
isolated sandbox with no route to the internet, to confirm the weaknesses found in the code review and
design review.

Rules for every test:
{COMMON_RULES}
- Signature: def test_xxx(client, env) - only those fixtures exist. `client` has get/post/put/patch/
  delete/head/options(path, **requests-kwargs), each returning a `requests.Response`; paths are relative
  to the target's base URL (e.g. client.get("/orders/2")). `env` is the seed data from the manifest
  below (accounts, ids). Every call is counted against a request budget and logged - keep each test to a
  handful of calls and do not write busy-wait loops.
- Put imports inside the function. Allowed modules: {", ".join(sorted(ALLOWED_IMPORTS_HTTP))}. Never
  import requests, socket, http.client or urllib.request - all traffic must go through `client`.
- You cannot inspect the target's filesystem or process, only HTTP responses (status, headers, body,
  timing). Verify access-control, injection and logic weaknesses by the response they produce (status
  code, returned data, a reflected value); do not attempt out-of-band or blind proofs.
- Payloads must be harmless: never attempt to delete data, modify other users' data destructively, or
  send a volume of requests large enough to be a denial of service."""


# --------------------------------------------------------------------------
# Generation
# --------------------------------------------------------------------------

def harness_description(target: Path) -> str:
    path = target / HARNESS_FILE
    if not path.exists():
        raise FileNotFoundError(f"{path} not found - the target must provide a test harness (see samples/vuln_shop)")
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "DESCRIPTION" for t in node.targets):
            return ast.literal_eval(node.value)
    raise ValueError(f"{path} has no DESCRIPTION string")


def generate_tests(target: Path, findings: list[Finding], llm: StructuredLLM,
                   threats: ThreatModel | None = None, mode: str = "inprocess",
                   manifest: TargetManifest | None = None) -> GeneratedSuite:
    target = target.resolve()
    active = [f for f in findings if f.reported]
    items = [{"id": f.id, "file": f.file, "line": f.line, "cwe": f.cwe, "severity": f.severity,
              "issue": f.message, "analysis": f.rationale} for f in active]
    if threats:
        items += [{"id": t.id, "stride": t.stride, "component": t.component, "issue": t.title,
                   "analysis": t.description} for t in threats.threats]
    sources = []
    for p in iter_source_files(target):
        text = p.read_text(encoding="utf-8", errors="replace")
        if len(text) <= MAX_FILE_CHARS:
            numbered = "\n".join(f"{i:4d} | {l}" for i, l in enumerate(text.splitlines(), 1))
            sources.append(wrap_artifact(str(p.relative_to(target)), numbered))
    if mode == "http":
        system, manifest = SYSTEM_HTTP, manifest or load_manifest(target)
        harness_section = f"# Target manifest\n{manifest.description}\n\nSeed data (the `env` fixture):\n{json.dumps(manifest.seed, indent=2)}"
    else:
        system = SYSTEM_INPROCESS
        harness_section = f"# Test harness\n{harness_description(target)}"
    code = "\n\n".join(sources)

    def ask(batch: list[dict]) -> GeneratedSuite:
        user = f"{harness_section}\n\n# Weaknesses to verify\n{json.dumps(batch, indent=2)}\n\n# Source code\n{code}"
        return llm.structured(system, user, GeneratedSuite)

    try:
        return ask(items)
    except LLMRefusal as first:
        if len(items) <= 1:
            return GeneratedSuite(tests=[], not_testable=[NotTestable(
                target=items[0]["id"] if items else "all", reason=str(first))])
    # The model declined the batch: retry each weakness alone so one refusal does not lose the rest.
    merged = GeneratedSuite(tests=[], not_testable=[])
    for item in items:
        try:
            part = ask([item])
        except LLMRefusal as e:
            merged.not_testable.append(NotTestable(target=item["id"], reason=str(e)))
            continue
        merged.tests += part.tests
        merged.not_testable += part.not_testable
    return merged


def validate_test(name: str, code: str, mode: str = "inprocess") -> str | None:
    """Return a rejection reason, or None if the generated test may be run."""
    allowed_imports = ALLOWED_IMPORTS_HTTP if mode == "http" else ALLOWED_IMPORTS
    allowed_fixtures = {"client", "env"} if mode == "http" else {"client", "env", "app_module"}
    if not name.startswith("test_") or not name.isidentifier():
        return f"invalid test name {name!r}"
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return f"syntax error: {e}"
    funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    if len(tree.body) != 1 or len(funcs) != 1 or funcs[0].name != name:
        return "code must be exactly one function named like the test"
    if not {a.arg for a in funcs[0].args.args} <= allowed_fixtures:
        return "unknown fixture in signature"
    banned_names = FORBIDDEN_NAMES_HTTP if mode == "http" else FORBIDDEN_NAMES
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            mods = [node.module or ""]
            wrong = [a.name for a in node.names if a.name == "*" or a.name in FORBIDDEN_ATTRS or a.name in FORBIDDEN_CALLS or a.name.startswith("_")]
            if wrong:
                return f"import not allowed: {', '.join(wrong)} (from {node.module})"
        else:
            mods = []
        bad = [m for m in mods if m not in allowed_imports]
        if bad:
            return f"import not allowed: {', '.join(bad)}"
        if isinstance(node, ast.Call):
            fn = node.func
            called = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            if called in FORBIDDEN_CALLS:
                return f"call not allowed: {called}()"
        if isinstance(node, ast.Name) and node.id in banned_names:
            return f"name not allowed: {node.id}"
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                return f"attribute not allowed: {node.attr} (names starting with an underscore are internals)"
            if node.attr in FORBIDDEN_ATTRS:
                return f"attribute not allowed: {node.attr}"
            if isinstance(node.ctx, ast.Store) and isinstance(node.value, ast.Name) and node.value.id == "client":
                return "the client fixture may not be modified (its request budget and log are enforced by it)"
            if node.attr == "loads" and isinstance(node.value, ast.Name) and node.value.id == "pickle":
                return "pickle.loads is not allowed: build the payload, send it, and assert on the response or the marker"
    return None


# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------

CONFTEST_INPROCESS = '''"""Generated by secai - fixtures backed by the target's secai_harness.py."""
import os
import sys

import pytest

sys.path.insert(0, os.environ["SECAI_TARGET"])
import secai_harness  # noqa: E402


@pytest.fixture
def _harness(tmp_path):
    return secai_harness.setup(tmp_path)


@pytest.fixture
def client(_harness):
    return _harness[0]


@pytest.fixture
def env(_harness):
    return _harness[1]


@pytest.fixture
def app_module(_harness):
    return secai_harness.app_module
'''

CONFTEST_HTTP = '''"""Generated by secai - HTTP mode: client is a budgeted, logged wrapper around the
target's base URL (see secai/_http_client.py); env is the manifest's seed data."""
import json
import os

import pytest

from _secai_http_client import BudgetedClient


@pytest.fixture(scope="session")
def client():
    return BudgetedClient(os.environ["SECAI_BASE_URL"], int(os.environ.get("SECAI_MAX_REQUESTS", "200")),
                          os.path.join(os.environ.get("SECAI_OUT_DIR", "/tmp"), "requests.log"))


@pytest.fixture(scope="session")
def env():
    with open(os.path.join(os.environ.get("SECAI_TESTS_DIR", "/tests"), "seed.json")) as fh:
        return json.load(fh)


@pytest.fixture(autouse=True)
def _secai_tag_requests(request, client):
    """client is session-scoped (one budget, one log for the whole suite) - tag each logged request with
    the test that made it, so the log shows which test actually sent something, not just whether anything
    in the suite has sent anything yet."""
    client.current_test = request.node.name
    yield
    client.current_test = None
'''


def write_suite(suite: GeneratedSuite, out_dir: Path, mode: str = "inprocess",
                seed: dict | None = None) -> list[SecurityTestResult]:
    """Write accepted tests to out_dir; return results pre-filled for rejected ones."""
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    if mode == "http":
        (out_dir / "conftest.py").write_text(CONFTEST_HTTP, encoding="utf-8")
        (out_dir / "_secai_http_client.py").write_text(HTTP_CLIENT_MODULE.read_text(encoding="utf-8"), encoding="utf-8")
        (out_dir / "seed.json").write_text(json.dumps(seed or {}), encoding="utf-8")
    else:
        (out_dir / "conftest.py").write_text(CONFTEST_INPROCESS, encoding="utf-8")
    results, accepted, seen = [], [], set()
    for t in suite.tests:
        reason = validate_test(t.name, t.code, mode) or ("duplicate test name" if t.name in seen else None)
        seen.add(t.name)
        results.append(SecurityTestResult(name=t.name, targets=t.targets, cwe=t.cwe, title=t.title,
                                          status="rejected" if reason else "error", detail=reason or ""))
        if not reason:
            header = f"# {t.title} | targets: {', '.join(t.targets)} | {t.cwe}\n# Secure behaviour: {t.secure_behaviour}\n"
            accepted.append(header + t.code.strip() + "\n")
    (out_dir / "test_security.py").write_text(
        '"""Security tests generated by secai. A FAILING test means the weakness is present."""\n\n\n'
        + "\n\n".join(accepted), encoding="utf-8")
    return results


def _ensure_image() -> None:
    if subprocess.run(["docker", "image", "inspect", RUNNER_IMAGE], capture_output=True).returncode == 0:
        return
    print(f"[test] building sandbox image {RUNNER_IMAGE} (first run only)...", file=sys.stderr)
    subprocess.run(["docker", "build", "-q", "-t", RUNNER_IMAGE, "-f", str(DOCKERFILE), str(DOCKERFILE.parent)],
                   check=True)


def _run_in_container(create_cmd: list[str], tests_dir: Path, target: Path | None, junit: Path,
                      extra_copy_back: tuple[str, ...] = ()) -> str:
    """Create+copy+start+collect for one already-built `docker create` command; always removes the
    container. `extra_copy_back`: further /tmp/<name> container paths to copy back to tests_dir/<name>."""
    create = subprocess.run(create_cmd, capture_output=True, text=True)
    if create.returncode != 0:
        raise TargetError(f"failed to create the test-runner container:\n{create.stderr[-1000:]}")
    cid = create.stdout.strip()
    try:
        if target is not None:
            subprocess.run(["docker", "cp", f"{target}/.", f"{cid}:/target"], capture_output=True, check=True)
        subprocess.run(["docker", "cp", f"{tests_dir}/.", f"{cid}:/tests"], capture_output=True, check=True)
        try:
            proc = subprocess.run(["docker", "start", "-a", cid], capture_output=True, text=True, timeout=RUN_TIMEOUT)
            output = proc.stdout + proc.stderr
        except subprocess.TimeoutExpired:
            output = f"test run exceeded {RUN_TIMEOUT}s and was killed"
        subprocess.run(["docker", "cp", f"{cid}:/tmp/results.xml", str(junit)], capture_output=True)
        subprocess.run(["docker", "cp", f"{cid}:/tmp/requests.log", str(tests_dir / "requests.log")], capture_output=True)
        for name in extra_copy_back:
            subprocess.run(["docker", "cp", f"{cid}:/tmp/{name}", str(tests_dir / name)], capture_output=True)
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    return output


KEPT_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "VIRTUAL_ENV", "SYSTEMROOT")


def minimal_env() -> dict[str, str]:
    """The environment a test or probe runner gets when it runs on the host (`sandbox=none`): what Python needs to start, and
    nothing else. The full environment holds API keys, which code an AI wrote could read and put in a report."""
    return {k: os.environ[k] for k in KEPT_ENV if k in os.environ}


def run_suite(tests_dir: Path, target: Path, sandbox: str = "docker", mode: str = "inprocess",
             manifest: TargetManifest | None = None, max_requests: int = DEFAULT_MAX_REQUESTS,
             run_id: str | None = None) -> tuple[Path, str]:
    """Run pytest on tests_dir; returns (junit xml path, combined output)."""
    tests_dir, target = tests_dir.resolve(), target.resolve()
    junit = tests_dir / "results.xml"
    junit.unlink(missing_ok=True)
    (tests_dir / "requests.log").unlink(missing_ok=True)
    pytest_args = ["-q", "-p", "no:cacheprovider", "-o", "addopts=", "--junitxml"]

    if sandbox == "none":
        if os.environ.get("SECAI_ALLOW_HOST_EXEC") != "1":
            raise RuntimeError("--sandbox none runs the tests an AI wrote directly on this machine, without a container. "
                               "The AST screen is not a security boundary. Use the default docker sandbox, or pass "
                               "--allow-host-exec (or set SECAI_ALLOW_HOST_EXEC=1) if the code under test and the model are trusted.")
        env = minimal_env() | {"SECAI_TARGET": str(target), "PYTHONDONTWRITEBYTECODE": "1"}
        if mode == "http":
            manifest = manifest or load_manifest(target)
            with running_target(target, manifest, run_id or uuid.uuid4().hex[:10]) as (_net, port):
                env |= {"SECAI_BASE_URL": f"http://127.0.0.1:{port}", "SECAI_MAX_REQUESTS": str(max_requests),
                        "SECAI_TESTS_DIR": str(tests_dir), "SECAI_OUT_DIR": str(tests_dir)}
                proc = subprocess.run([sys.executable, "-m", "pytest", *pytest_args, str(junit), str(tests_dir)],
                                      capture_output=True, text=True, timeout=RUN_TIMEOUT, env=env, cwd=tests_dir)
            return junit, proc.stdout + proc.stderr
        proc = subprocess.run([sys.executable, "-m", "pytest", *pytest_args, str(junit), str(tests_dir)],
                              capture_output=True, text=True, timeout=RUN_TIMEOUT, env=env, cwd=tests_dir)
        return junit, proc.stdout + proc.stderr

    # Docker: nothing from the host is mounted. Code is copied in, the junit file copied out.
    _ensure_image()
    if mode == "http":
        manifest = manifest or load_manifest(target)
        with running_target(target, manifest, run_id or uuid.uuid4().hex[:10]) as (net, port):
            create_cmd = ["docker", "create", "--network", net, "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges", "--memory", "512m", "--cpus", "1",
                         "--pids-limit", "256", "--user", "65534:65534", "-e", f"SECAI_BASE_URL=http://target:{port}",
                         "-e", f"SECAI_MAX_REQUESTS={max_requests}", "-e", "PYTHONDONTWRITEBYTECODE=1",
                         "-w", "/tests", RUNNER_IMAGE, "python", "-m", "pytest", *pytest_args,
                         "/tmp/results.xml", "/tests"]
            output = _run_in_container(create_cmd, tests_dir, None, junit)
        return junit, output

    create_cmd = ["docker", "create", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                 "--memory", "512m", "--cpus", "1", "--pids-limit", "128", "--user", "65534:65534",
                 "-e", "SECAI_TARGET=/target", "-e", "PYTHONDONTWRITEBYTECODE=1", "-w", "/tests",
                 RUNNER_IMAGE, "python", "-m", "pytest", *pytest_args, "/tmp/results.xml", "/tests"]
    output = _run_in_container(create_cmd, tests_dir, target, junit)
    return junit, output


MAX_JUNIT_BYTES = 5_000_000


def parse_junit(junit: Path, results: list[SecurityTestResult], output: str, mode: str = "inprocess") -> list[SecurityTestResult]:
    """In HTTP mode a verdict needs execution evidence: the request log must show at least one request, so a test that only
    raises AssertionError('IDOR confirmed') (or one that wipes the log) is an error, not a finding."""
    if not junit.exists():
        for r in results:
            if r.status != "rejected":
                r.detail = "test run produced no results: " + output[-500:]
        return results
    raw = junit.read_bytes()
    # The report is written inside the sandbox by code an AI wrote, so it is not trusted: bound its size and refuse any
    # DTD (entity declarations are how XML "bombs" are built); pytest's own reports never contain one.
    if len(raw) > MAX_JUNIT_BYTES or b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        for r in results:
            if r.status != "rejected":
                r.status, r.detail = "error", "the test report was too large or contained a DTD and was not read"
        return results
    cases = {c.get("name"): c for c in ET.fromstring(raw).iter("testcase")}  # nosec B314 - size-bounded, DTD refused above
    for r in results:
        if r.status == "rejected":
            continue
        case = cases.get(r.name)
        if case is None:
            r.detail = "test was not collected"
            continue
        failure, error, skipped = case.find("failure"), case.find("error"), case.find("skipped")
        if mode == "http" and failure is not None and not _requests_made(junit, r.name):
            r.status, r.detail = "error", "no request from this test reached the target (the request log has none tagged with it): a verdict needs execution evidence"
        elif failure is not None and "AssertionError" in (failure.get("message", "") + (failure.text or "")):
            r.status, r.detail = "vulnerable", failure.get("message", "")[:400]
        elif failure is not None or error is not None:
            node = failure if failure is not None else error
            r.status, r.detail = "error", (node.get("message", "") or "")[:400]
        elif skipped is not None:
            r.status, r.detail = "error", "skipped: " + skipped.get("message", "")
        elif mode == "http" and not _requests_made(junit, r.name):
            r.status, r.detail = "error", "the test passed without sending a request, so it shows nothing about the target"
        else:
            r.status, r.detail = "secure", "secure behaviour observed - weakness not reproduced"
    return results


def _requests_made(junit: Path, name: str) -> bool:
    """Whether THIS test (by name) logged a request - not whether the shared, session-wide log has anything
    in it at all, which would make one early test's real request count as evidence for every later test too."""
    from ._http_client import read_log
    try:
        return any(e.get("test") == name for e in read_log(junit.parent / "requests.log"))
    except (OSError, ValueError):
        return False


def execute(suite: GeneratedSuite, target: Path, out_dir: Path, sandbox: str, mode: str = "inprocess",
           manifest: TargetManifest | None = None, max_requests: int = DEFAULT_MAX_REQUESTS,
           run_id: str | None = None) -> list[SecurityTestResult]:
    results = write_suite(suite, out_dir, mode, seed=manifest.seed if manifest else None)
    if any(r.status != "rejected" for r in results):
        junit, output = run_suite(out_dir, target, sandbox, mode, manifest, max_requests, run_id)
        parse_junit(junit, results, output, mode)
    return results


def finding_outcomes(ids: list[str], results: list[SecurityTestResult], not_testable: list[NotTestable]) -> dict[str, str]:
    """What module 5 established about each finding from module 4 - the loop Codex Security closes by validating
    a suspected issue in a sandbox before reporting it:
      reproduced       a test for it failed on the target (and, if a fixed build was given, passed there)
      test_unreliable  it failed on the target but ALSO on the fixed build: the test, not the code, is suspect
      not_reproduced   its tests ran and passed: the weakness was not reproduced (finding or test may be wrong)
      test_error       every test for it errored or was rejected
      not_testable     the generator said it cannot be tested at runtime
      no_test          nothing was generated for it"""
    out = {}
    refused = {n.target for n in not_testable}
    for i in ids:
        mine = [r for r in results if i in r.targets]
        if any(r.status == "vulnerable" and r.valid is not False for r in mine):
            out[i] = "reproduced"
        elif any(r.status == "vulnerable" for r in mine):
            out[i] = "test_unreliable"
        elif any(r.status == "secure" for r in mine):
            out[i] = "not_reproduced"
        elif mine:
            out[i] = "test_error"
        else:
            out[i] = "not_testable" if i in refused else "no_test"
    return out


def security_test(target: Path, findings: list[Finding], llm: StructuredLLM, out_dir: Path,
                  threats: ThreatModel | None = None, sandbox: str = "docker", fixed: Path | None = None,
                  mode: str = "inprocess", max_requests: int = DEFAULT_MAX_REQUESTS
                  ) -> tuple[list[SecurityTestResult], list[NotTestable]]:
    """Generate and run tests on target; with `fixed`, re-run the same suite on the
    fixed build to check each test really detects the weakness (test validity).

    mode="http": target (and fixed, if given) must provide secai_target.yaml - the app is started in a
    container on an isolated network with no route to the internet, and tests talk to it over real HTTP
    through a request-budgeted, logged client. mode="inprocess" (default) uses secai_harness.py and the
    Flask test client, as before."""
    manifest = load_manifest(target) if mode == "http" else None
    suite = generate_tests(target, findings, llm, threats, mode, manifest)
    run_id = uuid.uuid4().hex[:10]
    results = execute(suite, target, out_dir, sandbox, mode, manifest, max_requests, run_id)
    if fixed is not None:
        fixed_manifest = load_manifest(fixed) if mode == "http" else None
        on_fixed = {r.name: r.status for r in execute(suite, fixed, out_dir.with_name(out_dir.name + "_fixed"),
                                                      sandbox, mode, fixed_manifest, max_requests, run_id + "f")}
        for r in results:
            r.fixed_status = on_fixed.get(r.name)
    return results, suite.not_testable
