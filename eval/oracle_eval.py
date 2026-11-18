"""Measure the deterministic oracles of module 5 against a vulnerable build and its fixed twin, with no model and no Docker.

    python eval/oracle_eval.py [--json out.json]

The target is samples/vuln_shop (known weaknesses, labelled in eval/ground_truth.yaml) and samples/vuln_shop_fixed (the same application with each weakness repaired). Each build is started as a local process
on a free loopback port in a temporary directory. A scripted probe plays the part of the hypothesis a model would form ("the username is injectable", "any customer can read another's order", "the invoice
name escapes its directory"), hands it to the oracle in secai/oracles.py, and the oracle decides from the responses. What is measured:

  recall                  oracle confirmations on the vulnerable build, over the weaknesses an oracle exists for
  false confirmations     the SAME probes on the fixed twin, and probes on endpoints that are safe in both builds, must confirm nothing (a confirmation there is a false one)
  oracle coverage         the weaknesses of the app that no oracle can confirm, said plainly (command injection, deserialisation, a missing role check)

This measures the half of module 5 where code, not the model, concludes. It does NOT measure whether an agent finds the right hypothesis. The vulnerable build is the one the oracles were written against, so
recall here is in-sample; the twin and the safe endpoints are what makes the number worth anything.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))
from evaluate import wilson  # noqa: E402

from secai import oracles  # noqa: E402
from secai.oracles import Resp  # noqa: E402

RUNNER = """
import os, sys
sys.path.insert(0, ".")
import secai_target_start as s
s.app_module.UPLOAD_DIR = os.environ["SECAI_UPLOAD_DIR"]
s.seed()
s.app_module.app.run(host="127.0.0.1", port=int(os.environ["PORT"]), use_reloader=False, threaded=True)
"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Build:
    """One build of the shop running on a loopback port; a context manager so the process never outlives the run."""

    def __init__(self, folder: str):
        self.dir = ROOT / "samples" / folder
        self.port = _free_port()
        self.tmp = tempfile.TemporaryDirectory()
        self.proc = None

    def __enter__(self):
        uploads = Path(self.tmp.name) / "uploads"
        uploads.mkdir()
        (uploads / "invoice1.txt").write_text("invoice for order 1\n")
        env = {**os.environ, "SECAI_DB_PATH": str(Path(self.tmp.name) / "shop.db"), "SECAI_UPLOAD_DIR": str(uploads), "PORT": str(self.port)}
        self.proc = subprocess.Popen([sys.executable, "-c", RUNNER], cwd=self.dir, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/products", timeout=1)
                return self
            except urllib.error.HTTPError:
                return self
            except OSError:
                time.sleep(0.25)
        raise RuntimeError(f"{self.dir.name} did not start")

    def __exit__(self, *exc):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.tmp.cleanup()


class Client:
    """A browser-like client: cookies are kept, errors are answers, not exceptions."""

    def __init__(self, port: int):
        self.base = f"http://127.0.0.1:{port}"
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def request(self, method: str, path: str, form: dict | None = None, headers: dict | None = None) -> Resp:
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        try:
            with self.opener.open(req, timeout=10) as r:
                return Resp(r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()})
        except urllib.error.HTTPError as e:
            return Resp(e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()})

    def login(self, user: str, password: str) -> Resp:
        return self.request("POST", "/login", {"username": user, "password": password})

    def raw(self, method: str, path: str, data: bytes) -> Resp:
        req = urllib.request.Request(self.base + path, data=data, method=method)
        try:
            with self.opener.open(req, timeout=10) as r:
                return Resp(r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()})
        except urllib.error.HTTPError as e:
            return Resp(e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()})


# --------------------------------------------------------------------------------------- the probes
def probes(port: int) -> list[dict]:
    """Each probe: what it claims, which weakness of the app it targets (None for a safe endpoint), and the oracle call. `target` is the label in eval/ground_truth.yaml."""
    alice, bob = Client(port), Client(port)
    alice.login("alice", "alice-pass")
    bob.login("bob", "bob-pass")
    anon = Client(port)

    def login_send(value: str) -> Resp:                              # the username is the parameter under test; the password is alice's own, so the TRUE twin logs in
        return Client(port).login(value, "alice-pass")

    return [
        {"name": "SQL injection in the login username", "target": "V03", "oracle": lambda: oracles.sql_boolean(login_send, "alice")},
        {"name": "customer reads another customer's order (IDOR)", "target": "V04",
         "oracle": lambda: oracles.cross_identity_read(lambda: alice.request("GET", "/orders/1"), lambda: bob.request("GET", "/orders/1"), lambda: bob.request("GET", "/orders/99999"))},
        {"name": "invoice file name escapes its directory", "target": "V06",
         "oracle": lambda: oracles.path_traversal(lambda v: alice.request("GET", "/invoice?file=" + urllib.parse.quote(v, safe="")))},
        {"name": "shell command injection in the ping host", "target": "V07",
         "oracle": lambda: oracles.command_injection(lambda v: alice.request("GET", "/tools/ping?host=" + urllib.parse.quote(v, safe="")))},
        {"name": "anonymous visitor deletes another user (missing role check)", "target": "V05", "oracle": lambda: oracles.missing_role_check(
            lambda: Client(port).login("bob", "bob-pass"), lambda: Client(port).request("POST", "/admin/users/2/delete"), lambda: Client(port).login("bob", "bob-pass"))},
        {"name": "pickle deserialisation in /cart/restore", "target": "V08",
         "oracle": lambda: oracles.insecure_deserialization(lambda payload: Client(port).raw("POST", "/cart/restore", payload))},
        {"name": "cross-site request forges an email change", "target": "V11", "oracle": lambda: oracles.csrf_missing(
            lambda: alice.request("GET", "/profile/email"),
            lambda: alice.request("POST", "/profile/email/update", {"email": "attacker@evil.example"},
                                  {"Origin": "https://attacker.example", "Referer": "https://attacker.example/"}),
            lambda: alice.request("GET", "/profile/email"))},
        {"name": "concurrent coupon redemption races past the single-use check", "target": "V12", "oracle": lambda: oracles.race_condition(
            lambda: Client(port).request("POST", "/coupon/redeem", {"code": "SAVE10"}),
            lambda: Client(port).request("POST", "/coupon/redeem", {"code": "ALREADY-USED"}))},
        {"name": "a negative cart quantity is applied unclamped", "target": "V13",
         "oracle": lambda: oracles.boundary_value_accepted(lambda v: Client(port).request("POST", "/cart/add", {"qty": v}), "1", "-5")},
        {"name": "admin dashboard trusts X-Forwarded-For: 127.0.0.1", "target": "V14", "oracle": lambda: oracles.trusted_header_bypass(
            lambda: Client(port).request("GET", "/admin/dashboard", headers={"X-Forwarded-For": "127.0.0.1"}),
            lambda: Client(port).request("GET", "/admin/dashboard"))},
        {"name": "password-reset link is built from a forged X-Forwarded-Host", "target": "V15", "oracle": lambda: oracles.host_header_poisoning(
            lambda host: alice.request("POST", "/password-reset", {"email": "alice@example.com"}, {"X-Forwarded-Host": host}),
            lambda: alice.request("POST", "/password-reset", {"email": "alice@example.com"}))},
        {"name": "a customer sets its own role to admin (mass assignment)", "target": "V16", "oracle": lambda: oracles.mass_assignment(
            lambda: alice.request("GET", "/profile"),
            lambda: (alice.request("POST", "/profile/update", {"role": "admin"}), alice.request("GET", "/profile"))[-1],
            lambda: (alice.request("POST", "/profile/update", {"role": "customer"}), alice.request("GET", "/profile"))[-1],
            '"role":"admin"')},                                        # Flask's compact JSON has no space after the colon
        {"name": "a stored product review survives unescaped (stored XSS)", "target": "V17", "oracle": lambda: oracles.stored_xss(
            lambda payload: alice.request("POST", "/products/1/reviews", {"comment": payload}),
            lambda: alice.request("GET", "/products/1/reviews"))},
        {"name": "one session walks sequential invoice ids (IDOR)", "target": "V18",
         # ids "1","2" only (not "3" = "Admin credit note", a much longer record that would mask the real test): a live
         # agent run on this exact endpoint only ever tried ids 1/2 and found sequential_idor NOT confirming - "Book"
         # (10.00) vs "Pen" (1.50) is a compact, static JSON pair differing by few enough words/characters that the
         # normal differs() bar missed it; fixed in secai/oracles.py (the static-page relaxation already used by
         # sql_boolean/xpath_injection, extended here), 2026-11-14. Keeping the harder 2-id case here so this benchmark
         # cannot mask that regression again.
         "oracle": lambda: oracles.sequential_idor(lambda rid: alice.request("GET", f"/invoices/{rid}"), ["1", "2"])},
        # endpoints that are safe in BOTH builds (a parameterised query, a JSON answer that echoes nothing): a confirmation here is a false one
        {"name": "the public product catalogue is not gated by any header (trusted_header_bypass aimed at an ungated route)", "target": None,
         "oracle": lambda: oracles.trusted_header_bypass(lambda: alice.request("GET", "/products", headers={"X-Forwarded-For": "127.0.0.1"}),
                                                          lambda: alice.request("GET", "/products"))},
        {"name": "the current-email read never reflects a forged host header", "target": None, "oracle": lambda: oracles.host_header_poisoning(
            lambda host: alice.request("GET", "/profile/email", headers={"X-Forwarded-Host": host}), lambda: alice.request("GET", "/profile/email"))},
        {"name": "SQL injection in the products category (parameterised in both builds)", "target": None, "oracle": lambda: oracles.sql_boolean(lambda v: alice.request("GET", "/products?category=" + urllib.parse.quote(v)), "books")},
        {"name": "reflected markup in the products category (JSON, nothing is echoed)", "target": None, "oracle": lambda: oracles.reflection(lambda v: alice.request("GET", "/products?category=" + urllib.parse.quote(v)))},
        {"name": "path traversal in the products category (not a file endpoint)", "target": None, "oracle": lambda: oracles.path_traversal(lambda v: alice.request("GET", "/products?category=" + urllib.parse.quote(v)))},
        {"name": "command injection in the products category (no shell involved)", "target": None, "oracle": lambda: oracles.command_injection(lambda v: alice.request("GET", "/products?category=" + urllib.parse.quote(v)))},
        {"name": "anonymous visitor reads an order (a login page or 401 must not count)", "target": None,
         "oracle": lambda: oracles.cross_identity_read(lambda: alice.request("GET", "/orders/1"), lambda: anon.request("GET", "/orders/1"), lambda: anon.request("GET", "/orders/99999"))},
    ]


# The weaknesses of the app, from eval/ground_truth.yaml, that NO oracle in secai/oracles.py can confirm over HTTP; said so that recall is read against what could have been confirmed.
NO_ORACLE: list[tuple[str, str]] = []


def run_build(folder: str) -> list[dict]:
    with Build(folder) as b:
        out = []
        for p in probes(b.port):
            r = p["oracle"]()
            out.append({"name": p["name"], "target": p["target"], "verdict": r.verdict, "kind": r.kind, "detail": r.detail})
        return out


def summarise(vuln: list[dict], fixed: list[dict]) -> dict:
    targets = [p for p in vuln if p["target"]]
    hit = [p for p in targets if p["verdict"] == "confirmed"]
    # false confirmations: every probe on the fixed twin (all of them are expected to confirm nothing), and the safe-endpoint probes on the vulnerable build
    twin_false = [p for p in fixed if p["verdict"] == "confirmed"]
    safe_false = [p for p in vuln if p["target"] is None and p["verdict"] == "confirmed"]
    n_safe = len(fixed) + sum(1 for p in vuln if p["target"] is None)
    lo, hi = wilson(len(hit), len(targets))
    flo, fhi = wilson(len(twin_false) + len(safe_false), n_safe)
    return {"recall": {"confirmed": len(hit), "of": len(targets), "wilson95": [round(lo, 2), round(hi, 2)], "missed": [p["name"] for p in targets if p["verdict"] != "confirmed"]},
            "false_confirmations": {"count": len(twin_false) + len(safe_false), "of_probes": n_safe, "wilson95": [round(flo, 2), round(fhi, 2)], "which": [p["name"] for p in twin_false + safe_false]},
            "no_oracle_for": [{"weakness": w, "why": why} for w, why in NO_ORACLE]}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    vuln, fixed = run_build("vuln_shop"), run_build("vuln_shop_fixed")
    for title, rows in (("VULNERABLE build", vuln), ("FIXED twin", fixed)):
        print(f"\n{title}")
        for p in rows:
            print(f"  {p['verdict']:14s} {p['name']}   [{p['kind']}]")
    s = summarise(vuln, fixed)
    print("\n" + json.dumps(s, indent=2))
    if args.json:
        args.json.write_text(json.dumps({"vulnerable": vuln, "fixed": fixed, "summary": s}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
