"""Measure the oracles of module 5 on DVWA, an application they were NOT written against (out of sample).

    docker run -d --rm -p 127.0.0.1:18088:80 vulnerables/web-dvwa
    python eval/oracle_dvwa.py [--port 18088] [--json out.json]

DVWA ships its own fixed twin: the security level. "low" is vulnerable, "impossible" is the repaired code of the same pages. The same probes run on both. A confirmation on "impossible" is a false one.
Weaknesses with an oracle here: SQL injection (sqli), reflected XSS (xss_r), file inclusion (fi). No oracle exists for command injection (exec), file upload, CSRF or weak session ids; said plainly in the output.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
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


class Client:
    def __init__(self, base: str):
        self.base = base
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def request(self, method: str, path: str, form: dict | None = None) -> Resp:
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        try:
            with self.opener.open(req, timeout=15) as r:
                return Resp(r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()})
        except urllib.error.HTTPError as e:
            return Resp(e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()})

    def token(self, path: str) -> str:
        m = re.search(r"name=['\"]user_token['\"] value=['\"]([0-9a-f]+)", self.request("GET", path).text)
        return m.group(1) if m else ""


def session(base: str, level: str) -> Client:
    c = Client(base)
    c.request("POST", "/setup.php", {"create_db": "Create / Reset Database", "user_token": c.token("/setup.php")})
    c.request("POST", "/login.php", {"username": "admin", "password": "password", "Login": "Login", "user_token": c.token("/login.php")})
    c.request("POST", "/security.php", {"security": level, "seclev_submit": "Submit", "user_token": c.token("/security.php")})
    return c


def probes(c: Client) -> list[dict]:
    q = urllib.parse.quote

    def sqli(v: str) -> Resp:                      # impossible level needs the page token; low does not
        return c.request("GET", "/vulnerabilities/sqli/?Submit=Submit&id=" + q(v))

    def xss(v: str) -> Resp:
        return c.request("GET", "/vulnerabilities/xss_r/?name=" + q(v))

    def fi(v: str) -> Resp:
        return c.request("GET", "/vulnerabilities/fi/?page=" + q(v))

    return [
        {"name": "SQL injection in sqli id", "target": True, "oracle": lambda: oracles.sql_boolean(sqli, "1")},
        {"name": "reflected XSS in xss_r name", "target": True, "oracle": lambda: oracles.reflection(xss)},
        {"name": "file inclusion in fi page", "target": True, "oracle": lambda: oracles.path_traversal(fi)},
        {"name": "SQL injection on a page that has no query (xss_r name)", "target": False, "oracle": lambda: oracles.sql_boolean(xss, "x")},
        {"name": "path traversal on a page that includes nothing (sqli id)", "target": False, "oracle": lambda: oracles.path_traversal(sqli)},
    ]


def run(base: str, level: str) -> list[dict]:
    c = session(base, level)
    out = []
    for p in probes(c):
        r = p["oracle"]()
        out.append({"name": p["name"], "target": p["target"], "verdict": r.verdict, "kind": r.kind, "detail": r.detail})
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=18088)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    base = f"http://127.0.0.1:{a.port}"
    low, imp = run(base, "low"), run(base, "impossible")
    for t, rows in (("DVWA low (vulnerable)", low), ("DVWA impossible (fixed twin)", imp)):
        print("\n" + t)
        for p in rows:
            print(f"  {p['verdict']:14s} {p['name']}   [{p['kind']}] {p['detail'][:90]}")
    hit = [p for p in low if p["target"] and p["verdict"] == "confirmed"]
    nt = sum(1 for p in low if p["target"])
    false = [p for p in imp if p["verdict"] == "confirmed"] + [p for p in low if not p["target"] and p["verdict"] == "confirmed"]
    n_safe = len(imp) + sum(1 for p in low if not p["target"])
    s = {"recall": f"{len(hit)}/{nt}", "recall_wilson95": [round(x, 2) for x in wilson(len(hit), nt)], "false_confirmations": f"{len(false)}/{n_safe}",
         "false_wilson95": [round(x, 2) for x in wilson(len(false), n_safe)], "no_oracle_for": ["command injection (exec)", "file upload", "CSRF", "weak session ids", "brute force"]}
    print("\n" + json.dumps(s, indent=2))
    if a.json:
        a.json.write_text(json.dumps({"low": low, "impossible": imp, "summary": s}, indent=2))


if __name__ == "__main__":
    main()
