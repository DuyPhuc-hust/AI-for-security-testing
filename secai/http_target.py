"""Lifecycle of an HTTP-mode target: the user's own app, built into a container and started on an
`--internal` Docker network (no route to the internet, nothing published to the host). The test-runner
container joins the SAME network and can reach only that one target - nothing else.

This is still confirmation testing, not open-ended discovery: generated tests are grounded in findings
from the code review (secai/security_test.py), the request count is capped, and every request is logged.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from .paths import DATA_ROOT

TARGET_MANIFEST = "secai_target.yaml"
TARGET_DOCKERFILE_TEMPLATE = DATA_ROOT / "docker" / "target.Dockerfile.tmpl"
START_TIMEOUT = 60
HEALTH_POLL_SECONDS = 1.0
HEALTH_EXEC_TIMEOUT = 15


class TargetError(RuntimeError):
    pass


@dataclass
class TargetManifest:
    start: list[str]
    port: int
    health_path: str = "/"
    description: str = ""
    requirements_file: str = "requirements.txt"
    env: dict[str, str] = field(default_factory=dict)
    seed: dict = field(default_factory=dict)  # plain data (accounts, ids) exposed to tests as the `env` fixture
    # An app that ships its own Dockerfile (the XBOW validation benchmarks do) is built from that file instead of secai's template.
    dockerfile: str = ""                                          # path inside the target; empty = secai's template and `start`
    build_context: str = "."                                      # directory (inside the target) used as the build context for `dockerfile`
    build_args: dict[str, str] = field(default_factory=dict)      # --build-arg KEY=VALUE (the benchmarks inject their flag this way)
    read_only: bool = True                                        # False for an app that must write to its own filesystem
    cap_add: list[str] = field(default_factory=list)              # only from ALLOWED_CAPS: a web server that drops privileges needs some


ALLOWED_CAPS = {"CHOWN", "DAC_OVERRIDE", "FOWNER", "NET_BIND_SERVICE", "SETGID", "SETUID"}   # never NET_ADMIN / NET_RAW / SYS_PTRACE (Strix and PentAGI add those)
_DOCKERFILE_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")


def load_manifest(target: Path) -> TargetManifest:
    path = target / TARGET_MANIFEST
    if not path.exists():
        raise TargetError(
            f"{path} not found - HTTP-mode testing needs a {TARGET_MANIFEST} at the root of the target "
            "(start command, port, health check path; see samples/vuln_shop/secai_target.yaml)")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if data.get("dockerfile"):
        data.setdefault("start", [])                             # the image's own CMD starts the app
    try:
        manifest = TargetManifest(**{k: v for k, v in data.items() if k in TargetManifest.__dataclass_fields__})
    except TypeError as e:
        raise TargetError(f"{path} is malformed: {e}") from e
    if manifest.dockerfile:
        if not isinstance(manifest.dockerfile, str) or not _DOCKERFILE_PATH.fullmatch(manifest.dockerfile) or ".." in manifest.dockerfile.split("/"):
            raise TargetError(f"{path}: 'dockerfile' must be a plain relative path inside the target (got {manifest.dockerfile!r})")
        if manifest.build_context != "." and (not _DOCKERFILE_PATH.fullmatch(str(manifest.build_context)) or ".." in str(manifest.build_context).split("/")):
            raise TargetError(f"{path}: 'build_context' must be '.' or a plain relative path inside the target")
        manifest.start = manifest.start or []                    # the image's own CMD starts the app
    elif not manifest.start or not isinstance(manifest.start, list):
        raise TargetError(f"{path}: 'start' must be a non-empty list, e.g. [python, secai_target_start.py]")
    if not isinstance(manifest.build_args, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in manifest.build_args.items()):
        raise TargetError(f"{path}: 'build_args' must be a flat mapping of string to string")
    bad_caps = [c for c in manifest.cap_add if c not in ALLOWED_CAPS]
    if not isinstance(manifest.cap_add, list) or bad_caps:
        raise TargetError(f"{path}: 'cap_add' may only hold {sorted(ALLOWED_CAPS)} (got {bad_caps or manifest.cap_add!r})")
    if not isinstance(manifest.port, int) or not (0 < manifest.port < 65536):
        raise TargetError(f"{path}: 'port' must be a valid TCP port number")
    if not isinstance(manifest.env, dict) or not all(isinstance(v, str) for v in manifest.env.values()):
        raise TargetError(f"{path}: 'env' must be a flat mapping of string to string")
    rf = manifest.requirements_file
    if not isinstance(rf, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", rf) or ".." in rf.split("/"):
        raise TargetError(f"{path}: 'requirements_file' must be a plain relative path inside the target (got {rf!r})")
    if not all(isinstance(a, str) for a in manifest.start):
        raise TargetError(f"{path}: every item of 'start' must be a string")
    # health_path is interpolated into a single-quoted Python string literal inside the health-check script run via
    # `docker exec ... python3 -c` - unlike every other manifest field touched here, it had no validation (found by
    # review, 2026-11-17), so a quote/backslash could break the probe's syntax or inject code into that script
    hp = manifest.health_path
    if not isinstance(hp, str) or not hp.startswith("/") or any(c in hp for c in "'\"\\\r\n"):
        raise TargetError(f"{path}: 'health_path' must be a plain path starting with '/', with no quote, "
                          f"backslash or newline characters (got {hp!r})")
    return manifest


def new_run_id(prefix: str = "run") -> str:
    """A fresh id for each run: a fixed default would make two runs at once (or a run after a crash) collide on the
    container and network names."""
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def build_image(target: Path, manifest: TargetManifest, tag: str) -> None:
    build_args = [a for k, v in manifest.build_args.items() for a in ("--build-arg", f"{k}={v}")]
    if manifest.dockerfile:                      # the app's own Dockerfile, built with the context at the target root
        proc = _run(["docker", "build", "-q", "-t", tag, "-f", str(target / manifest.dockerfile), *build_args, str(target / manifest.build_context)])
        if proc.returncode != 0:
            raise TargetError(f"failed to build the target image:\n{proc.stderr[-1500:]}")
        return
    req = target / manifest.requirements_file
    dockerfile = TARGET_DOCKERFILE_TEMPLATE.read_text(encoding="utf-8").format(
        requirements_file=manifest.requirements_file if req.exists() else "",
        pip_install=f"RUN pip install --no-cache-dir -r {manifest.requirements_file}" if req.exists() else "RUN true",
        start_cmd=json.dumps(manifest.start))
    tmp = target / f".secai_target.Dockerfile.{uuid.uuid4().hex[:8]}"
    tmp.write_text(dockerfile, encoding="utf-8")
    try:
        proc = _run(["docker", "build", "-q", "-t", tag, "-f", str(tmp), *build_args, str(target)])
        if proc.returncode != 0:
            raise TargetError(f"failed to build the target image:\n{proc.stderr[-1500:]}")
    finally:
        tmp.unlink(missing_ok=True)


def _wait_healthy_over_network(net: str, manifest: TargetManifest, deadline: float) -> None:
    """Health-check a target whose own image carries no interpreter or shell (a distroless/Node image such as
    Juice Shop), where `docker exec <target> python` cannot run. Instead of exec-ing into the target, this probes
    it over HTTP from a short-lived helper container (the secai runner image, which has Python) joined to the same
    internal network; the target answers at its network alias `target` (set by running_target). Any HTTP answer
    below 500 means the app is up. No interpreter is ever assumed inside the target."""
    from .security_test import RUNNER_IMAGE, _ensure_image  # deferred: security_test imports this module
    _ensure_image()
    probe = ("import sys\n"
             "from urllib.request import urlopen\n"
             "from urllib.error import HTTPError\n"
             "try:\n"
             f"    urlopen('http://target:{manifest.port}{manifest.health_path}', timeout=2)\n"
             "    sys.exit(0)\n"
             "except HTTPError as e:\n"
             "    sys.exit(0 if e.code < 500 else 1)\n"
             "except Exception:\n"
             "    sys.exit(1)\n")
    last_err = ""
    while time.time() < deadline:
        proc = _run(["docker", "run", "--rm", "--network", net, "--cap-drop", "ALL",
                     "--security-opt", "no-new-privileges", "--entrypoint", "python3",
                     RUNNER_IMAGE, "-c", probe], timeout=HEALTH_EXEC_TIMEOUT)
        if proc.returncode == 0:
            return
        last_err = (proc.stderr or proc.stdout).strip()[-200:]
        time.sleep(HEALTH_POLL_SECONDS)
    raise TargetError(f"target did not become healthy within {START_TIMEOUT}s on {manifest.health_path!r} "
                      f"(HTTP-probed from a helper container because the target image has no interpreter): {last_err}")


def _wait_healthy(container: str, net: str, manifest: TargetManifest, deadline: float) -> None:
    # any HTTP answer below 500 means the app is up (a 400/401/403/404 on the health path is an answer; `urlopen` raises on them).
    # The probe imports work on BOTH Python 3 (urllib.request) and Python 2 (urllib2), and the exec tries `python3` then
    # `python`, so a target whose own image is Python 2 (e.g. an old Flask app) is health-checked too, not just Python 3 ones.
    probe = ("try:\n"
             "    from urllib.request import urlopen\n"
             "    from urllib.error import HTTPError\n"
             "except ImportError:\n"
             "    from urllib2 import urlopen, HTTPError\n"
             "try:\n"
             f"    urlopen('http://127.0.0.1:{manifest.port}{manifest.health_path}', timeout=2)\n"
             "except HTTPError as e:\n"
             "    raise SystemExit(0 if e.code < 500 else 1)\n")
    last_err = ""
    interpreter = None                                   # settled to the one the container has, after the first success
    while time.time() < deadline:
        try:
            tried = [interpreter] if interpreter else ["python3", "python"]
            proc = None
            all_absent = True
            for interp in tried:
                proc = _run(["docker", "exec", container, interp, "-c", probe], timeout=HEALTH_EXEC_TIMEOUT)
                # A missing interpreter surfaces as `docker exec` rc 126/127 (shell "command not found"), sometimes with the
                # "executable file not found" text on stderr but sometimes with empty stderr - in either case it is the
                # interpreter that is absent, not a health failure, so try the next one rather than counting it.
                absent = proc.returncode in (126, 127) or "executable file not found" in (proc.stderr or "")
                if not absent:
                    interpreter = interp
                    all_absent = False
                    break
            # The target image ships no Python at all (a distroless/Node image like Juice Shop): we cannot exec a probe
            # into it, so health-check it over HTTP from a helper container on the same network instead.
            if interpreter is None and all_absent:
                _wait_healthy_over_network(net, manifest, deadline)
                return
        except subprocess.TimeoutExpired:
            last_err = "health check command timed out"
            time.sleep(HEALTH_POLL_SECONDS)
            continue
        if proc.returncode == 0:
            return
        last_err = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or [""]
        last_err = last_err[0]
        if _run(["docker", "inspect", "-f", "{{.State.Running}}", container]).stdout.strip() != "true":
            raise TargetError(f"target container exited before becoming healthy. Logs:\n{_run(['docker', 'logs', container]).stdout[-1500:]}")
        time.sleep(HEALTH_POLL_SECONDS)
    raise TargetError(f"target did not become healthy within {START_TIMEOUT}s on {manifest.health_path!r}: {last_err}")


@contextmanager
def running_target(target: Path, manifest: TargetManifest, run_id: str):
    """Build (if needed), start the target on an isolated internal network, yield the network name, and
    always tear both down. The network has `--internal` set: no gateway, no route to the internet.
    Yields (network name, port)."""
    target = target.resolve()
    tag = f"secai-target-{run_id}"
    net = f"secai-net-{run_id}"
    container = f"secai-target-{run_id}"
    build_image(target, manifest, tag)
    made = _run(["docker", "network", "create", "--internal", net])
    if made.returncode != 0:
        raise TargetError(f"failed to create the isolated network {net!r} (a leftover from an earlier run with the "
                          f"same run id?):\n{made.stderr[-500:]}")
    env_args = [a for k, v in manifest.env.items() for a in ("-e", f"{k}={v}")]
    create = _run(["docker", "run", "-d", "--name", container, "--network", net, "--network-alias", "target",
                  "--cap-drop", "ALL", *[a for c in manifest.cap_add for a in ("--cap-add", c)],
                  "--security-opt", "no-new-privileges", *(["--read-only"] if manifest.read_only else []), "--tmpfs", "/tmp",
                  "--memory", "512m", "--cpus", "1", "--pids-limit", "256", *env_args, tag])
    if create.returncode != 0:
        _run(["docker", "network", "rm", net])
        raise TargetError(f"failed to start the target container:\n{create.stderr[-1000:]}")
    try:
        _wait_healthy(container, net, manifest, time.time() + START_TIMEOUT)
        yield net, manifest.port
    finally:
        _run(["docker", "rm", "-f", container])
        _run(["docker", "network", "rm", net])


def print_progress(message: str) -> None:
    print(f"[test] {message}", file=sys.stderr)
