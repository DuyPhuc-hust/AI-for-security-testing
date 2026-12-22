"""run_oracle input fixes (2026-12-22): the oracle reads the WHOLE response body (not the 1000 chars the model
sees), and a payload-in-param send carries the sibling fields and form-encoding the route needs - supplied
explicitly, or inferred from this scan's own earlier successful request to the same route.

Why these exist: on the 2026-12-14 DeepSeek runs, run_oracle read `not_confirmed` on genuinely vulnerable
endpoints for two avoidable reasons - a reflected/stored value sat past the model's 1000-char body cut (DSVW
reflects `?v=` at ~char 1173), and a login-SQLi / cart-boundary / stored-XSS probe sent the injectable field
alone, so the request 400'd for a missing sibling or wrong encoding and the oracle saw nothing. Both are the
harness losing a real finding, not the model's judgement; these tests pin the fixes against regression.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from secai.agent import BODY_CHARS, TargetHTTP
from secai.oracles import oracle_tool, payload_context


class _App(BaseHTTPRequestHandler):
    """A tiny target with two quirks the real fixes address.

    GET /late?v=  : reflects v RAW, but only after >BODY_CHARS of padding, so a body cut at 1000 hides it.
    POST /store   : form-encoded ONLY, and needs BOTH `token` and `comment`; anything else 400s and stores
                    nothing. GET /show renders every stored comment RAW. So a stored_xss probe naming only
                    `comment` confirms iff the token sibling and form-encoding are carried.
    """

    _stored: list[str] = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/late":
            body = ("x" * (BODY_CHARS + 500)) + "<" + q.get("v", "") + ">"
        elif u.path == "/show":
            body = "comments: " + " ".join(self._stored)
        else:
            body = "ok"
        self._reply(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode()
        ctype = self.headers.get("Content-Type", "")
        if self.path == "/store":
            if "application/x-www-form-urlencoded" not in ctype:
                return self._reply("form only", 400)
            form = {k: v[0] for k, v in parse_qs(raw).items()}
            if not form.get("token") or "comment" not in form:
                return self._reply("missing token or comment", 400)
            self._stored.append(form["comment"])            # stored RAW, rendered RAW by /show
            return self._reply("stored")
        self._reply("ok")

    def _reply(self, body: str, code: int = 200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


def _run(tool, **a) -> dict:
    return json.loads(tool.handler(a).split("\n", 1)[1].rsplit("\n", 1)[0])


@pytest.fixture
def target(tmp_path):
    from test_agent import _local_transport
    _App._stored = []
    srv = HTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    http = TargetHTTP(_local_transport(f"http://127.0.0.1:{srv.server_port}"), {}, budget=200, log_path=tmp_path / "r.log")
    try:
        yield http
    finally:
        srv.shutdown()


def test_oracle_reads_past_the_model_body_cut(target):
    """reflection confirms a tag reflected past BODY_CHARS, and the model's own view of that response stays cut."""
    tool = oracle_tool(target)
    assert _run(tool, kind="reflection", path="/late", param="v")["verdict"] == "confirmed"
    # every response the model could quote is still truncated to BODY_CHARS: the full body is the oracle's alone
    assert target.texts, "the oracle's requests were recorded"
    assert all(len(t) <= BODY_CHARS + 500 for t in target.texts.values())   # headers json + <=BODY_CHARS body
    assert all("x" * (BODY_CHARS + 100) not in t for t in target.texts.values())


def test_stored_xss_needs_a_sibling_and_form_and_gets_them_from_history(target):
    """A stored_xss probe naming only `comment` confirms because the token sibling and form-encoding are
    inferred from the scan's own earlier successful POST to the same route."""
    tool = oracle_tool(target)
    # with no history, the minimal probe cannot store (the write 400s) and the oracle sees nothing
    assert _run(tool, kind="stored_xss", method="POST", path="/store", param="comment",
                read_path="/show")["verdict"] == "not_confirmed"
    # the agent's own earlier successful write records the token sibling + form encoding this route needs
    target.tool().handler({"method": "POST", "path": "/store", "body": {"token": "t", "comment": "hi"}, "form": True})
    assert _run(tool, kind="stored_xss", method="POST", path="/store", param="comment",
                read_path="/show")["verdict"] == "confirmed"


def test_explicit_body_and_form_still_win_over_history(target):
    """An explicit body/form on the call is used as-is; history is only the fallback."""
    tool = oracle_tool(target)
    assert _run(tool, kind="stored_xss", method="POST", path="/store", param="comment", read_path="/show",
                body={"token": "t"}, form=True)["verdict"] == "confirmed"


def test_payload_context_prefers_the_richest_prior_request():
    """The full request (username+password) is reused over the single-field stub this repairs."""
    class _HTTP:
        specs = {
            "R01": {"path": "/login", "body": {"username": "x' OR 1=1"}, "as_form": False},        # the stub
            "R02": {"path": "/login", "body": {"username": "alice", "password": "p"}, "as_form": True},
        }
    sib, form = payload_context({"kind": "sql_boolean", "param": "username"}, _HTTP(), "username", "/login")
    assert sib == {"password": "p"} and form is True


def test_payload_context_leaves_a_param_only_get_untouched():
    """A GET endpoint whose prior sends carry no dict body gets no siblings and the call's own form flag."""
    class _HTTP:
        specs = {"R01": {"path": "/x", "body": None, "query": {"v": "a"}}}
    assert payload_context({"kind": "reflection", "param": "v"}, _HTTP(), "v", "/x") == ({}, False)
