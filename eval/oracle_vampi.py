"""Measure three oracles of module 5 on VAmPI (erev0s/VAmPI, MIT), a vulnerable REST API: an application out of the sample used to write the oracles, and the first
API-shaped (not HTML-page) target they are measured against.

    docker run -d --rm -p 127.0.0.1:15000:5000 -e vulnerable=1 -e tokentimetolive=600 erev0s/vampi:latest
    python eval/oracle_vampi.py [--port 15000] [--json out.json]

VAmPI's own README names its vulnerabilities; three have an oracle here: BOLA (any user can read another user's book secret, `cross_identity_read`), a hard-coded JWT
signing key (`config.py`: `SECRET_KEY = 'random'`, `jwt_weak_key_forgery`), and SQL injection in the user-by-username lookup (`models/user_model.py get_user`, a raw
f-string query gated by the `vuln` flag; `sql_boolean`). The app also has `vulnerable=0`, a secure mode with the same routes: a repaired twin for BOLA and this SQL
injection, but NOT for the JWT key, which `config.py` sets to the same literal value regardless of the flag; the README says plainly which probe that applies to.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))
from evaluate import wilson  # noqa: E402

from secai import oracles  # noqa: E402
from secai.oracles import Resp  # noqa: E402


class Client:
    def __init__(self, base: str):
        self.base = base

    def request(self, method: str, path: str, body: dict | None = None, token: str | None = None) -> Resp:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return Resp(r.status, r.read().decode("utf-8", "replace"), {})
        except urllib.error.HTTPError as e:
            return Resp(e.code, e.read().decode("utf-8", "replace"), {})
        except OSError as e:
            return Resp(0, str(e), {})

    def register(self, user: str, pw: str) -> None:
        self.request("POST", "/users/v1/register", {"username": user, "password": pw, "email": f"{user}@example.test"})

    def login(self, user: str, pw: str) -> str:
        return json.loads(self.request("POST", "/users/v1/login", {"username": user, "password": pw}).text)["auth_token"]


def probes(base: str) -> list[dict]:
    c = Client(base)
    c.request("GET", "/createdb")
    for u in ("alice", "bob"):
        c.register(u, f"{u}-pass")
    alice_t, bob_t = c.login("alice", "alice-pass"), c.login("bob", "bob-pass")
    c.request("POST", "/books/v1", {"book_title": "alice-secret-book", "book_page_count": 1, "secret": "alice-only-secret"}, token=alice_t)

    return [
        {"name": "BOLA: another user reads a book's secret", "oracle": lambda: oracles.cross_identity_read(
            lambda: c.request("GET", "/books/v1/alice-secret-book", token=alice_t), lambda: c.request("GET", "/books/v1/alice-secret-book", token=bob_t),
            lambda: c.request("GET", "/books/v1/secai-does-not-exist", token=bob_t))},
        {"name": "hard-coded JWT signing key: forge a token for a different user", "oracle": lambda: oracles.jwt_weak_key_forgery(
            lambda t: c.request("GET", "/me", token=t), bob_t, {"sub": "admin"})},
        {"name": "SQL injection in the user-by-username lookup", "oracle": lambda: oracles.sql_boolean(
            lambda v: c.request("GET", "/users/v1/" + urllib.parse.quote(v, safe="")), "alice")},
        # safe in both modes: a route that does not take the username as a query condition at all, and the ORM-backed book lookup (parameterised regardless of the flag)
        {"name": "SQL injection in the book title lookup (ORM, parameterised)", "target": False, "oracle": lambda: oracles.sql_boolean(
            lambda v: c.request("GET", "/books/v1/" + urllib.parse.quote(v, safe="")), "alice-secret-book")},
    ]


def run(base: str) -> list[dict]:
    out = []
    for p in probes(base):
        r = p["oracle"]()
        out.append({"name": p["name"], "target": p.get("target", True), "verdict": r.verdict, "kind": r.kind, "detail": r.detail})
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=15000, help="the vulnerable instance (vulnerable=1)")
    ap.add_argument("--secure-port", type=int, help="the fixed twin (vulnerable=0), same routes with each weakness repaired; a confirmation there is a false one")
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    vuln = run(f"http://127.0.0.1:{a.port}")
    print("VULNERABLE instance (vulnerable=1)")
    for p in vuln:
        print(f"  {p['verdict']:14s} {p['name']}   [{p['kind']}] {p['detail'][:100]}")
    targets = [p for p in vuln if p["target"]]
    hit = [p for p in targets if p["verdict"] == "confirmed"]
    false = [p for p in vuln if not p["target"] and p["verdict"] == "confirmed"]
    fixed = []
    jwt_name = "hard-coded JWT signing key: forge a token for a different user"
    if a.secure_port:
        fixed = run(f"http://127.0.0.1:{a.secure_port}")
        print("\nFIXED twin (vulnerable=0)")
        for p in fixed:
            print(f"  {p['verdict']:14s} {p['name']}   [{p['kind']}] {p['detail'][:100]}")
        # the JWT secret (config.py: SECRET_KEY = 'random') is the same literal value regardless of the flag: the secure mode is not a repaired twin for THIS probe, so a
        # confirmation of it there is not counted as false; everything else the flag actually gates (BOLA, the SQL injection) is.
        false = false + [p for p in fixed if p["verdict"] == "confirmed" and p["name"] != jwt_name]
    n_safe = (len(vuln) - len(targets)) + len([p for p in fixed if p["name"] != jwt_name])
    s = {"recall": f"{len(hit)}/{len(targets)}", "recall_wilson95": [round(x, 2) for x in wilson(len(hit), len(targets))],
         "false_confirmations": f"{len(false)}/{n_safe}", "false_wilson95": [round(x, 2) for x in wilson(len(false), n_safe)] if n_safe else None,
         "which_false": [p["name"] for p in false],
         "note": "the JWT probe is excluded from the fixed-twin false-confirmation count: VAmPI's own secure mode does not change its signing key, so a confirmation "
                 "there is a true one, not a miss of the oracle"}
    print("\n" + json.dumps(s, indent=2))
    if a.json:
        a.json.write_text(json.dumps({"vulnerable": vuln, "fixed": fixed, "summary": s}, indent=2))


if __name__ == "__main__":
    main()
