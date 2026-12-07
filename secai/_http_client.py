"""Budgeted, logged HTTP client injected into generated tests in HTTP mode.

Shipped into the sandbox alongside the generated tests (not just a string template) so it is a real,
independently testable unit: every security test talks to the target ONLY through this wrapper, never
through a raw `requests`/`socket`/`urllib` import (those stay on the AST forbidden-import list for HTTP
mode), so every outbound call is counted and logged here, with no way around it from generated code.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


class RequestBudgetExceeded(RuntimeError):
    pass


class BudgetedClient:
    """Wraps requests.Session: enforces a hard cap on outbound requests and appends one JSON line per
    request to `log_path`, so every HTTP call a generated test made is reproducible from the report."""

    def __init__(self, base_url: str, budget: int, log_path: Path, timeout: float = 10.0):
        import requests  # only needed inside the sandbox container that actually sends requests; the
        # rest of secai (e.g. report.py, which reads logs written by this class) must not require it.
        self.base_url = base_url.rstrip("/")
        self.budget = budget
        self.timeout = timeout
        self._shared = {"count": 0}      # one request budget for this client and every sibling() of it
        self.current_test: str | None = None  # set by the conftest's autouse fixture before each test; tags every
        # logged request with the test that made it, so "did a request happen" can be asked per test, not just
        # for the whole (session-scoped, shared) run
        self._session = requests.Session()
        self._requests = requests
        self._log_path = Path(log_path)

    def _request(self, method: str, path: str, **kwargs):
        if self.count >= self.budget:
            raise RequestBudgetExceeded(
                f"request budget of {self.budget} exceeded - the test tried to send another {method.upper()} "
                f"request to {path!r}. Narrow the test or raise --max-requests.")
        if not path.startswith("/") or path.startswith("//") or "://" in path or "@" in path.split("?")[0] \
                or any(c in path for c in "\r\n "):
            raise ValueError(f"path must be a path on the target only, starting with a single '/' (got {path!r})")
        self.count += 1
        url = self.base_url + path
        kwargs["allow_redirects"] = False      # a redirect could lead to another host; the test sees the 3xx and may ask for the Location path
        kwargs.setdefault("timeout", self.timeout)
        started = time.time()
        try:
            response = self._session.request(method, url, **kwargs)
            self._log({"n": self.count, "method": method.upper(), "url": url, "status": response.status_code,
                      "elapsed_ms": round((time.time() - started) * 1000)})
            return response
        except self._requests.RequestException as e:
            self._log({"n": self.count, "method": method.upper(), "url": url, "error": str(e)[:200]})
            raise

    @property
    def count(self) -> int:
        return self._shared["count"]

    @count.setter
    def count(self, value: int) -> None:
        self._shared["count"] = value

    def sibling(self) -> "BudgetedClient":
        """A client with its OWN cookie session but the SAME request budget and log - one per identity, so
        logging in as bob cannot overwrite the session alice's later steps are sent with."""
        twin = object.__new__(BudgetedClient)
        twin.__dict__.update(self.__dict__)
        twin._session = self._requests.Session()
        return twin

    def _log(self, entry: dict) -> None:
        with open(self._log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({**entry, "test": self.current_test}) + "\n")

    def __getattr__(self, name: str):
        if name in METHODS:
            return lambda path, **kw: self._request(name, path, **kw)
        raise AttributeError(name)


def read_log(log_path: Path) -> list[dict]:
    if not Path(log_path).exists():
        return []
    return [json.loads(line) for line in Path(log_path).read_text(encoding="utf-8").splitlines() if line.strip()]
