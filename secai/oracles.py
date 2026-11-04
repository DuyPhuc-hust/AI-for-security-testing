"""Deterministic oracles: code, not the model, decides whether a weakness is real, from requests it sends itself.

The model forms a hypothesis ("this parameter is reflected unescaped", "this one is injectable", "any user can read this object") and asks
for the oracle; the oracle sends a payload AND a control that differ in one thing, repeats, and answers from the responses alone. A finding
that cites an oracle's requests is `exploited` because the oracle confirmed it, not because the model said so.

Ideas (nothing copied; rewritten here): pentest-ai (MIT, 0xSteph/pentest-ai `engine/oracles.py`: control twins, an unescaped-reflection check
whose receipt kind says only what was proven, boolean-blind TRUE/FALSE bodies, N/N repeats) and NeuroSploit (MIT, JoasASantos/NeuroSploit
`crates/harness/src/validation.rs`: a baseline/attack pair judged by an error signature, a status change, a length ratio or a delay, reproduced;
IDOR needs two identities and rejects a login page that returns 200). A miss is `not_confirmed`, never "refuted": state changes, filters differ.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Callable

REPEATS = 2
LENGTH_RATIO = 0.10            # a body that differs by at least this share counts as different
SIMILAR = 0.60                 # two bodies at least this alike (token overlap) are "the same content"
ERROR_SIGNATURES = re.compile(
    r"(?:you have an error in your sql syntax|sqlite3?\.(?:operational|programming)error|unrecognized token|unterminated quoted string|"
    r"syntax error at or near|ora-\d{5}|pg_query\(\)|psycopg2?\.\w*error|sqlstate\[|odbc .{0,40}driver|near \"[^\"]*\": syntax error)", re.I)


@dataclass
class Resp:
    status: int
    text: str


@dataclass
class OracleResult:
    verdict: str                                  # confirmed | not_confirmed
    kind: str                                     # what was proven, in the words of the check (never "XSS verified")
    detail: str
    requests: list[str] = field(default_factory=list)        # request ids the oracle used, for the finding to cite

    def as_dict(self) -> dict:
        return {"verdict": self.verdict, "kind": self.kind, "detail": self.detail, "request_ids": self.requests,
                "note": "" if self.verdict == "confirmed" else "not confirmed means this check did not show it, not that it is safe"}


def canary() -> str:
    """A marker minted per call, so one that appears in a response cannot be left over from an earlier test."""
    return "sx" + uuid.uuid4().hex[:10]


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[A-Za-z0-9_]{3,}", text.lower()))


def similarity(a: str, b: str) -> float:
    """Token overlap (Jaccard): 1.0 for the same words, near 0 for unrelated pages."""
    ta, tb = _tokens(a), _tokens(b)
    return len(ta & tb) / len(ta | tb) if ta | tb else 1.0


def differs(a: Resp, b: Resp) -> bool:
    if a.status != b.status:
        return True
    la, lb = len(a.text), len(b.text)
    return abs(la - lb) / max(la, lb, 1) >= LENGTH_RATIO


def reflection(send: Callable[[str], Resp], repeats: int = REPEATS) -> OracleResult:
    """`send(value)` puts `value` in the parameter under test and returns the response. Twin: a raw tag around a fresh canary, and the canary
    alone. Confirmed only if the control shows the value is reflected at all and the tag comes back RAW (not as `&lt;`) every time."""
    for _ in range(repeats):
        c = canary()
        tag, plain = f"<{c}>", c
        a, b = send(tag), send(plain)
        if plain not in b.text:
            return OracleResult("not_confirmed", "unescaped_reflection", "the control value is not reflected in the response at all")
        if tag not in a.text:
            how = "HTML-escaped" if f"&lt;{c}" in a.text else "removed or altered"
            return OracleResult("not_confirmed", "unescaped_reflection", f"the value is reflected but the tag comes back {how}")
    return OracleResult("confirmed", "unescaped_reflection",
                        f"a raw tag around a fresh canary came back unescaped {repeats}/{repeats} times and the control without angle brackets was "
                        "reflected too; this shows the output is not encoded, not that script runs in a browser")


def sql_boolean(send: Callable[[str], Resp], base: str, repeats: int = REPEATS) -> OracleResult:
    """`send(value)`. Baseline `base`; TRUE and FALSE conditions appended in a quoted and in a numeric context. Confirmed if the TRUE answer
    matches the baseline while the FALSE answer differs from it (status or length), every time. An SQL error that appears only under attack
    is the other kind, `sql_error_signature`."""
    base_resp = send(base)
    if ERROR_SIGNATURES.search(base_resp.text):
        return OracleResult("not_confirmed", "boolean_differential", "the baseline itself already shows a database error; no clean comparison")
    for true_v, false_v in ((f"{base}' AND '1'='1", f"{base}' AND '1'='2"), (f"{base} AND 1=1", f"{base} AND 1=2")):
        separated = True
        for _ in range(repeats):
            t, f = send(true_v), send(false_v)
            for r in (t, f):
                m = ERROR_SIGNATURES.search(r.text)
                if m:
                    return OracleResult("confirmed", "sql_error_signature",
                                        f"a database error ({m.group(0)[:60]!r}) appears under the attack value and not in the baseline")
            if differs(base_resp, t) or not differs(t, f):
                separated = False
                break
        if separated:
            return OracleResult("confirmed", "boolean_differential",
                                f"the TRUE condition ({true_v!r}) answers like the baseline and the FALSE one ({false_v!r}) differs from it, "
                                f"{repeats}/{repeats} times")
    return OracleResult("not_confirmed", "boolean_differential", "no TRUE/FALSE pair separated from each other against the baseline")


def cross_identity_read(owner: Callable[[], Resp], other: Callable[[], Resp], control: Callable[[], Resp], repeats: int = REPEATS) -> OracleResult:
    """`owner()` reads the object as the identity it belongs to, `other()` reads the same object as a different identity, `control()` reads an id
    that does not exist as that other identity. Confirmed if the other identity gets a 2xx whose content is like the owner's (not a login page or
    an error shell: the control must differ from it) every time."""
    own = owner()
    if not 200 <= own.status < 300:
        return OracleResult("not_confirmed", "cross_identity_read", f"the owner could not read its own object (status {own.status})")
    for _ in range(repeats):
        o, c = other(), control()
        if not 200 <= o.status < 300:
            return OracleResult("not_confirmed", "cross_identity_read", f"the other identity was refused (status {o.status})")
        if similarity(own.text, o.text) < SIMILAR:
            return OracleResult("not_confirmed", "cross_identity_read", "the other identity got a page unlike the owner's object")
        if similarity(c.text, o.text) >= 0.95 and c.status == o.status:
            return OracleResult("not_confirmed", "cross_identity_read",
                                "a request for an id that does not exist answers the same way: the response does not depend on the object")
    return OracleResult("confirmed", "cross_identity_read",
                        f"a different identity read the owner's object ({repeats}/{repeats} times, content like the owner's, unlike a non-existent id's)")


KINDS = ("reflection", "sql_boolean", "cross_identity_read")


def oracle_tool(http):
    """`run_oracle`: the agent names the hypothesis and the request template; code sends payload and control through the same budgeted, logged,
    scope-fixed transport as `http_request` (each request gets an id the finding can cite). Returns the verdict and the ids."""
    from .agent import Tool, _schema
    from .llm import wrap_artifact

    def call(identity: str, method: str, path: str, params: dict, ids: list[str]) -> Resp:
        http._login(identity)
        query, body = (params, None) if method == "GET" else ({}, params)
        out = http._send(identity, method, path, {}, query, body)
        status, text = out["status"], out["body"]
        ids.append(http.record(out, {"identity": identity, "method": method, "path": path, "headers": {}, "query": query, "body": body}))
        return Resp(status, text)

    def handler(args: dict) -> str:
        kind = str(args.get("kind", ""))
        method = str(args.get("method", "GET")).upper()
        path, param = str(args.get("path", "")), str(args.get("param", ""))
        who = str(args.get("identity", "none"))
        other = str(args.get("other_identity", ""))
        users = ["none", *http.seed.get("users", {})]
        if who not in users or (other and other not in users):
            raise ValueError(f"identity must be one of {users}")
        ids: list[str] = []
        if kind == "reflection":
            res = reflection(lambda v: call(who, method, path, {param: v}, ids))
        elif kind == "sql_boolean":
            res = sql_boolean(lambda v: call(who, method, path, {param: v}, ids), str(args.get("base_value", "1")))
        elif kind == "cross_identity_read":
            ctrl = str(args.get("control_path", ""))
            if not other or not ctrl:
                raise ValueError("cross_identity_read needs other_identity and control_path (the same route with an id that does not exist)")
            res = cross_identity_read(lambda: call(who, "GET", path, {}, ids), lambda: call(other, "GET", path, {}, ids),
                                      lambda: call(other, "GET", ctrl, {}, ids))
        else:
            raise ValueError(f"kind must be one of {list(KINDS)}")
        res.requests = ids
        http.oracle_results.append(res)
        return wrap_artifact("oracle " + kind, json.dumps(res.as_dict()))

    return Tool("run_oracle",
                "Ask CODE to confirm a hypothesis with a payload-and-control test it sends itself (each request is budgeted and gets an id to cite). "
                "kind: reflection (param is reflected unescaped), sql_boolean (param is injectable: TRUE/FALSE differential against base_value), "
                "cross_identity_read (identity owns the object at path, other_identity can read it too; control_path = same route, id that does not exist). "
                "A confirmed result makes a finding that cites its request_ids `exploited`; not_confirmed is not proof of safety. Costs 4 to 20 requests.",
                _schema(kind={"type": "string", "enum": list(KINDS)}, path={"type": "string"}, param={"type": "string", "optional": True},
                        method={"type": "string", "enum": ["GET", "POST"], "optional": True}, base_value={"type": "string", "optional": True},
                        identity={"type": "string", "optional": True}, other_identity={"type": "string", "optional": True},
                        control_path={"type": "string", "optional": True}), handler)
