"""Deterministic static detection of the config / crypto / auth-policy smells that a black-box HTTP agent
structurally cannot confirm on its own.

The module-5 dynamic scan is black-box: it sends HTTP requests and asks deterministic oracles (secai/oracles.py)
to confirm a hypothesis from a real request-response exchange. Four classes of weakness have no such exchange
to confirm them - they are facts of the *source or deployment config*, not of any response:

  * a hard-coded framework secret key (CWE-798): the server never reveals it over HTTP;
  * a password hashed with a broken algorithm (CWE-327): the digest never leaves the process;
  * debug mode left on at bind-all (CWE-489): a deployment switch, not a request-response difference;
  * a login route with no brute-force throttling (CWE-307): an *absent* control, which no single response proves.

eval/milestone_scoring.py's NO_ORACLE_TARGETS names exactly these four (V01, V02, V09, V10 of samples/vuln_shop)
and, until now, scored them 0 forever. This module is the missing static layer that confirms them from the
source the target ships alongside its HTTP manifest, so the combined dynamic+static scan can cover all 18
seeded bugs instead of a 14-bug ceiling.

No LLM, no network, no SAST dependency: a Python `ast` walk with enough context to tell the real weakness from
a decoy. In particular `hashlib.md5` used as a non-security cache key (samples/vuln_shop's `cache_key`, which
hashes a product id) is NOT flagged - only a weak hash of a password-derived value, or one inside an auth
route, is. Each finding is deterministic and carries its file:line, so a repeated run gives the same result
(no model variance) - which is why these findings are scored on their own static rung, never mixed into the
dynamic oracle ladder.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------------------
# What each smell maps to. One primary CWE per kind, chosen to be the head CWE of the matching
# eval/ground_truth.yaml entry (V01 CWE-798, V02 CWE-327, V09 CWE-489, V10 CWE-307) so the scorer can credit
# it without ambiguity against the 14 dynamic CWEs (which do not include any of these four).
# ---------------------------------------------------------------------------

SMELL_CWE = {
    "hardcoded_secret": "CWE-798",      # Use of hard-coded credentials
    "weak_password_hash": "CWE-327",    # Use of a broken or risky cryptographic algorithm
    "debug_mode": "CWE-489",            # Active debug code
    "no_auth_throttle": "CWE-307",      # Improper restriction of excessive authentication attempts
}

WEAK_HASHES = {"md5", "sha1"}

# An identifier that names a password / secret (so a weak hash OVER it, or a literal assigned TO it, is a real
# weakness, not a cache key or an opaque id). Matches a whole word or an underscore-joined part: `password`,
# `pw_hash`, `user_pwd`, `passwd` - but not `product_id` or `compass`.
_SECRET_WORD = re.compile(r"(?:\b|_)(?:password|passwd|pwd|pw|secret|credential|passphrase)(?:\b|_|$)", re.I)

# A function that, by name alone, is an authentication entry point - used as a fallback when the route path is
# not literally ".../login".
_AUTH_FUNC = re.compile(r"\b(?:login|logon|signin|authenticate|auth|register|signup|reset_password|password_reset)\b", re.I)

# A decorator that applies a rate limit / lockout (flask-limiter `@limiter.limit(...)`, `@throttle`, a custom
# `@rate_limit`), or a body reference to a lockout counter - either clears the no_auth_throttle smell.
_THROTTLE_WORD = re.compile(
    r"(?:\b|_)(?:limit|limiter|throttl|lockout|ratelimit|too_many|attempts|failed_login|backoff|delay)(?:\b|_|$)", re.I)

# Files that ship with a target as secai's own test infra, never the application under test.
_INFRA_FILES = {"secai_harness.py", "secai_target_start.py"}
_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "vendor", "third_party",
              "site-packages", "tests", "test"}


@dataclass
class SmellFinding:
    kind: str       # a key of SMELL_CWE
    cwe: str        # SMELL_CWE[kind]
    file: str       # path as given to the scan (relative is fine)
    line: int       # 1-based line of the offending statement
    title: str
    detail: str

    def as_dict(self) -> dict:
        return {"kind": self.kind, "cwe": self.cwe, "file": self.file, "line": self.line,
                "title": self.title, "detail": self.detail}


# ---------------------------------------------------------------------------
# AST helpers
# ---------------------------------------------------------------------------

def _names_in(node: ast.AST) -> set[str]:
    """Every identifier (Name.id and Attribute.attr) appearing under `node`."""
    out: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute):
            out.add(n.attr)
    return out


def _mentions_secret(node: ast.AST) -> bool:
    return any(_SECRET_WORD.search(n) for n in _names_in(node))


def _attr_chain(node: ast.AST) -> str:
    """'hashlib.md5' for an Attribute call target, 'md5' for a bare Name - best effort, dotted."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _route_paths(func: ast.FunctionDef) -> list[str]:
    """The path strings of any @app.route(...)/@blueprint.route(...)/@app.post(...) decorators on `func`."""
    paths: list[str] = []
    for dec in func.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        callee = _attr_chain(dec.func)
        if not (callee.endswith(".route") or callee.endswith(".post") or callee.endswith(".get")
                or callee.endswith(".add_url_rule")):
            continue
        for a in dec.args:
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                paths.append(a.value)
    return paths


def _has_throttle_decorator(func: ast.FunctionDef) -> bool:
    for dec in func.decorator_list:
        if _THROTTLE_WORD.search(_attr_chain(dec.func if isinstance(dec, ast.Call) else dec)):
            return True
    return False


# ---------------------------------------------------------------------------
# The four detectors
# ---------------------------------------------------------------------------

def _hardcoded_secret(tree: ast.Module, filename: str) -> list[SmellFinding]:
    out: list[SmellFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        val = node.value
        # Only a non-empty string literal is a hard-coded secret; os.environ[...] / a call is not.
        if not (isinstance(val, ast.Constant) and isinstance(val.value, str) and val.value.strip()):
            continue
        for tgt in node.targets:
            name = ""
            if isinstance(tgt, ast.Attribute):
                name = tgt.attr                               # app.secret_key = "..."
            elif isinstance(tgt, ast.Name):
                name = tgt.id                                 # SECRET_KEY = "..."
            elif isinstance(tgt, ast.Subscript) and isinstance(tgt.slice, ast.Constant) \
                    and isinstance(tgt.slice.value, str):
                name = tgt.slice.value                        # app.config["SECRET_KEY"] = "..."
            if re.search(r"(?:\b|_)secret_?key\b", name, re.I) or re.fullmatch(r"SECRET_KEY", name or ""):
                out.append(SmellFinding(
                    "hardcoded_secret", SMELL_CWE["hardcoded_secret"], filename, node.lineno,
                    "Hard-coded framework secret key",
                    f"{name} is assigned a string literal in source; the signing key is fixed and shared across "
                    f"every deployment instead of read from the environment."))
                break
    return out


def _weak_password_hash(tree: ast.Module, filename: str) -> list[SmellFinding]:
    out: list[SmellFinding] = []
    # Map each call node to the function that encloses it, so an md5 inside a login() route counts as
    # password-context even when the hashed expression itself is innocuous-looking.
    enclosing: dict[int, ast.FunctionDef] = {}
    for func in ast.walk(tree):
        if isinstance(func, ast.FunctionDef):
            for n in ast.walk(func):
                if isinstance(n, ast.Call):
                    enclosing.setdefault(id(n), func)
    # Also map an assignment so `pw_hash = md5(...)` is caught via its target name.
    assign_target_names: dict[int, set[str]] = {}
    for a in ast.walk(tree):
        if isinstance(a, ast.Assign) and isinstance(a.value, ast.Call):
            assign_target_names[id(a.value)] = _names_in(ast.Module(body=a.targets, type_ignores=[]))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = _attr_chain(node.func)              # 'hashlib.md5' or 'md5'
        algo = callee.split(".")[-1].lower()
        if algo not in WEAK_HASHES:
            continue
        func = enclosing.get(id(node))
        auth_ctx = bool(func and (_AUTH_FUNC.search(func.name) or any(_AUTH_FUNC.search(p) for p in _route_paths(func))))
        arg_secret = any(_mentions_secret(a) for a in node.args)
        tgt_secret = any(_SECRET_WORD.search(n) for n in assign_target_names.get(id(node), set()))
        if arg_secret or tgt_secret or auth_ctx:
            out.append(SmellFinding(
                "weak_password_hash", SMELL_CWE["weak_password_hash"], filename, node.lineno,
                f"Password hashed with {algo.upper()}",
                f"{callee}() hashes a password-derived value in "
                f"{('route ' + func.name) if func else 'module scope'}; {algo.upper()} is fast and unsalted, so "
                f"captured digests fall to an offline dictionary attack."))
    return out


def _debug_mode(tree: ast.Module, filename: str) -> list[SmellFinding]:
    out: list[SmellFinding] = []
    for node in ast.walk(tree):
        # app.run(..., debug=True) / app.run(..., host="0.0.0.0", debug=True)
        if isinstance(node, ast.Call) and _attr_chain(node.func).endswith(".run"):
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    bind_all = any(kw2.arg == "host" and isinstance(kw2.value, ast.Constant)
                                   and kw2.value.value in ("0.0.0.0", "::") for kw2 in node.keywords)
                    out.append(SmellFinding(
                        "debug_mode", SMELL_CWE["debug_mode"], filename, node.lineno,
                        "Debug mode enabled" + (" on a bind-all address" if bind_all else ""),
                        "run(debug=True)" + (" with host=0.0.0.0" if bind_all else "") +
                        " exposes the interactive debugger / code-execution console on a reachable interface."))
                    break
        # app.debug = True
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value is True:
            for tgt in node.targets:
                if isinstance(tgt, ast.Attribute) and tgt.attr == "debug":
                    out.append(SmellFinding(
                        "debug_mode", SMELL_CWE["debug_mode"], filename, node.lineno,
                        "Debug mode enabled",
                        "the application sets debug = True, enabling the interactive debugger in a running server."))
                    break
    return out


def _no_auth_throttle(tree: ast.Module, filename: str) -> list[SmellFinding]:
    out: list[SmellFinding] = []
    for func in ast.walk(tree):
        if not isinstance(func, ast.FunctionDef):
            continue
        paths = _route_paths(func)
        is_login_route = any(_AUTH_FUNC.search(p) for p in paths)
        # A route that is not named for auth still counts if it both verifies a password and starts a session.
        checks_password = _mentions_secret(func) and any(
            isinstance(n, ast.Subscript) or isinstance(n, ast.Attribute) for n in ast.walk(func))
        starts_session = any(
            isinstance(n, ast.Subscript) and _attr_chain(n.value).endswith("session")
            for n in ast.walk(func) if isinstance(n, ast.Subscript))
        is_auth = is_login_route or (bool(paths) and checks_password and starts_session)
        if not is_auth:
            continue
        if _has_throttle_decorator(func) or _THROTTLE_WORD.search(" ".join(_names_in(func))):
            continue
        out.append(SmellFinding(
            "no_auth_throttle", SMELL_CWE["no_auth_throttle"], filename, func.lineno,
            "Login route with no brute-force throttling",
            f"route {func.name} authenticates a user but applies no rate limit, lockout or attempt counter, so "
            f"credentials can be guessed at full request speed."))
    return out


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def scan_source(source: str, filename: str = "<source>") -> list[SmellFinding]:
    """Every config/crypto/auth-policy smell in one Python source string. A file that does not parse yields no
    findings (the dynamic scan still ran; a syntax error in the target's own source is not this layer's to
    report)."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return []
    out: list[SmellFinding] = []
    out += _hardcoded_secret(tree, filename)
    out += _weak_password_hash(tree, filename)
    out += _debug_mode(tree, filename)
    out += _no_auth_throttle(tree, filename)
    return out


def scan_tree(root: Path) -> list[SmellFinding]:
    """Scan every Python source file under `root` (a target's source directory, which ships alongside its HTTP
    manifest). secai's own test-infra files are skipped, and so are the usual dependency / build directories.
    Findings are de-duplicated on (kind, file, line) and returned in file then line order."""
    root = Path(root)
    files: list[Path] = []
    if root.is_file():
        files = [root] if root.suffix == ".py" else []
    else:
        for p in sorted(root.rglob("*.py")):
            if any(part in _SKIP_DIRS for part in p.parts) or p.name in _INFRA_FILES:
                continue
            files.append(p)
    seen: set[tuple[str, str, int]] = set()
    out: list[SmellFinding] = []
    for p in files:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        for f in scan_source(text, rel):
            key = (f.kind, f.file, f.line)
            if key not in seen:
                seen.add(key)
                out.append(f)
    out.sort(key=lambda f: (f.file, f.line, f.kind))
    return out
