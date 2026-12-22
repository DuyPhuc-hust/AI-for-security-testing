"""Measure the oracles THROUGH `run_oracle` (the agent's own path), not by calling the oracle functions directly.

    python eval/oracle_tool_eval.py [--legacy] [--json out.json]

Why this exists, beside eval/oracle_eval.py. oracle_eval.py drives each oracle FUNCTION directly, with a
hand-written probe that already supplies every field correctly (the right form-encoding, the password beside an
injectable username, the full response body). It reports 14/14 in-sample - but an agent never calls the function
directly. It calls the `run_oracle` TOOL (secai/oracles.py's `oracle_tool`), through TargetHTTP, and a small
model routinely sends the tool only the injectable parameter: no sibling field, no form flag. Two harness bugs
then turned real weaknesses into `not_confirmed` on the 2026-12-14 DeepSeek runs:
  - TargetHTTP cut every body to 1000 chars before the oracle saw it, hiding a value reflected further down;
  - a payload-in-param send carried the payload alone, so a form-only / multi-field route rejected it.
Both were fixed 2026-12-22 (secai/agent.py ORACLE_BODY_CHARS; secai/oracles.py payload_context). This harness
measures the TOOL path end to end so that blind spot cannot hide behind oracle_eval's 14/14 again:

  recall                oracle confirmations on vuln_shop, over the labelled weaknesses this tool path can reach,
                        each called the MINIMAL way a model does (the injectable field only, plus what it would
                        realistically already know - identity, read_path)
  false confirmations   the SAME minimal calls on the fixed twin confirm nothing

`--legacy` restores the two pre-fix behaviours (body cut at 1000; no sibling/form inference), so one run shows
the before and `--legacy`-off shows the after, from identical probes. No model, no Docker; each build runs as a
local loopback process, exactly as eval/oracle_eval.py starts it.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

from oracle_eval import Build  # noqa: E402  (reuses its loopback process launcher)
from evaluate import wilson  # noqa: E402

from secai import agent as agent_mod  # noqa: E402
from secai import oracles as oracles_mod  # noqa: E402
from secai.agent import TargetHTTP  # noqa: E402
from secai.oracles import oracle_tool  # noqa: E402

SEED = {
    "users": {"alice": {"username": "alice", "password": "alice-pass"},
              "bob": {"username": "bob", "password": "bob-pass"},
              "admin": {"username": "admin", "password": "admin-pass"}},
    "login": {"path": "/login", "method": "POST", "form": True},
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _transport(port: int):
    opener = urllib.request.build_opener(_NoRedirect)

    def send(q: dict) -> dict:
        body = q.get("body")
        data = None if body is None else (base64.b64decode(body) if q.get("body_encoding") == "base64" else body.encode())
        req = urllib.request.Request(f"http://127.0.0.1:{port}{q['path']}", data=data, method=q["method"], headers=q.get("headers") or {})
        try:
            r = opener.open(req, timeout=15)
        except urllib.error.HTTPError as e:
            r = e
        return {"status": getattr(r, "status", getattr(r, "code", 0)), "headers": list(r.headers.items()),
                "body": r.read().decode("utf-8", "replace")}
    return send


# What the agent would already have sent before forming each hypothesis: a successful login per identity, one
# review write, one cart add. This is the history payload_context infers sibling fields / form-encoding from -
# the agent's own earlier requests, not anything the oracle call itself carries.
def _seed_history(http: TargetHTTP) -> None:
    t = http.tool()
    for who in ("alice", "bob", "admin"):
        t.handler({"identity": who, "method": "POST", "path": "/login",
                   "body": SEED["users"][who], "form": True})
    t.handler({"identity": "alice", "method": "POST", "path": "/cart/add", "body": {"qty": "1"}, "form": True})
    t.handler({"identity": "alice", "method": "POST", "path": "/products/1/reviews", "body": {"comment": "nice"}, "form": True})


# Each probe is the MINIMAL run_oracle call a small model realistically sends: the injectable field and the
# facts it would already hold (identity, read_path, the other identity for an IDOR). No sibling field, no form
# flag - those must come from the fix (explicit body/form would mask exactly what is being measured).
def _probes() -> list[dict]:
    return [
        {"target": "V03", "args": {"kind": "sql_boolean", "method": "POST", "path": "/login", "param": "username", "base_value": "alice"}},
        {"target": "V13", "args": {"kind": "boundary_value_accepted", "method": "POST", "path": "/cart/add", "param": "qty", "base_value": "1", "boundary_value": "-5", "identity": "alice"}},
        {"target": "V17", "args": {"kind": "stored_xss", "method": "POST", "path": "/products/1/reviews", "param": "comment", "read_path": "/products/1/reviews", "identity": "alice"}},
        {"target": "V06", "args": {"kind": "path_traversal", "method": "GET", "path": "/invoice", "param": "file", "identity": "alice"}},
        {"target": "V07", "args": {"kind": "command_injection", "method": "GET", "path": "/tools/ping", "param": "host", "identity": "alice"}},
        {"target": "V04", "args": {"kind": "cross_identity_read", "method": "GET", "path": "/orders/1", "identity": "bob", "other_identity": "alice", "control_path": "/orders/99999"}},
    ]


def _run_oracle(tool, args: dict) -> str:
    out = tool.handler(args)
    return json.loads(out.split("\n", 1)[1].rsplit("\n", 1)[0])["verdict"]


def run_build(folder: str) -> list[dict]:
    with Build(folder) as b:
        http = TargetHTTP(_transport(b.port), SEED, budget=4000, log_path=Path(b.tmp.name) / "r.log")
        http.port = b.port
        _seed_history(http)
        tool = oracle_tool(http)
        rows = []
        for p in _probes():
            try:
                v = _run_oracle(tool, dict(p["args"]))
            except Exception as e:                       # a malformed call is a miss, reported as such
                v = f"error:{type(e).__name__}"
            rows.append({"target": p["target"], "kind": p["args"]["kind"], "verdict": v})
        return rows


def summarise(vuln: list[dict], fixed: list[dict]) -> dict:
    hit = [r for r in vuln if r["verdict"] == "confirmed"]
    twin_false = [r for r in fixed if r["verdict"] == "confirmed"]
    lo, hi = wilson(len(hit), len(vuln))
    flo, fhi = wilson(len(twin_false), len(fixed))
    return {"recall": {"confirmed": len(hit), "of": len(vuln), "wilson95": [round(lo, 2), round(hi, 2)],
                       "missed": [r["target"] for r in vuln if r["verdict"] != "confirmed"]},
            "false_confirmations": {"count": len(twin_false), "of": len(fixed), "wilson95": [round(flo, 2), round(fhi, 2)],
                                    "which": [r["target"] for r in twin_false]}}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--legacy", action="store_true", help="restore the pre-2026-12-22 behaviour (body cut at 1000; no sibling/form inference)")
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    if args.legacy:
        agent_mod.ORACLE_BODY_CHARS = agent_mod.BODY_CHARS        # the old 1000-char cut the oracle saw
        oracles_mod.payload_context = lambda a, h, param, path: ({}, bool(a.get("form")))   # no inference
    vuln, fixed = run_build("vuln_shop"), run_build("vuln_shop_fixed")
    mode = "LEGACY (pre-fix)" if args.legacy else "current (fixed)"
    print(f"\nrun_oracle path, {mode}")
    for title, rows in (("VULNERABLE vuln_shop", vuln), ("FIXED twin", fixed)):
        print(f"\n{title}")
        for r in rows:
            print(f"  {r['verdict']:16s} {r['target']}  [{r['kind']}]")
    s = summarise(vuln, fixed)
    print("\n" + json.dumps(s, indent=2))
    if args.json:
        args.json.write_text(json.dumps({"mode": mode, "vulnerable": vuln, "fixed": fixed, "summary": s}, indent=2))


if __name__ == "__main__":
    main()
