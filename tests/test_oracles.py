"""Oracles decide from requests code sends itself: payload and control, repeated. Fake `send` functions stand in for vulnerable and safe apps."""
import html
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secai.oracles import Resp, cross_identity_read, oracle_tool, reflection, sql_boolean


def test_reflection_needs_the_raw_tag_and_a_reflected_control():
    raw = lambda v: Resp(200, f"<p>you searched {v}</p>")
    escaped = lambda v: Resp(200, f"<p>you searched {html.escape(v)}</p>")
    silent = lambda v: Resp(200, "<p>nothing</p>")
    got = reflection(raw)
    assert got.verdict == "confirmed" and got.kind == "unescaped_reflection" and "not that script runs" in got.detail
    bad = reflection(escaped)
    assert bad.verdict == "not_confirmed" and "HTML-escaped" in bad.detail
    assert reflection(silent).verdict == "not_confirmed"


def test_sql_boolean_separates_true_from_false_against_the_baseline():
    rows = {"a": "x" * 400}

    def vuln(v):                                   # quoted context: the condition decides whether the row is returned
        if v == "a":
            return Resp(200, "row:" + rows["a"])
        return Resp(200, "row:" + rows["a"]) if v.endswith("'1'='1") else Resp(200, "no rows")
    got = sql_boolean(vuln, "a")
    assert got.verdict == "confirmed" and got.kind == "boolean_differential"
    assert sql_boolean(lambda v: Resp(200, "same page"), "a").verdict == "not_confirmed"       # input ignored: TRUE and FALSE look alike
    err = lambda v: Resp(500, "You have an error in your SQL syntax near ''") if "'" in v else Resp(200, "ok")
    assert sql_boolean(err, "a").kind == "sql_error_signature"
    assert sql_boolean(lambda v: Resp(500, "sqlite3.OperationalError: x"), "a").verdict == "not_confirmed"   # the baseline already errors


def test_cross_identity_read_rejects_a_login_page_and_an_object_independent_answer():
    order = "Order 7 for alice: 3 items, total 99.50, shipping to 12 Main Street"
    ok = cross_identity_read(lambda: Resp(200, order), lambda: Resp(200, order), lambda: Resp(404, "not found"))
    assert ok.verdict == "confirmed"
    refused = cross_identity_read(lambda: Resp(200, order), lambda: Resp(403, "forbidden"), lambda: Resp(404, "nf"))
    assert refused.verdict == "not_confirmed" and "refused" in refused.detail
    shell = "Welcome back please sign in to continue to your account dashboard"
    assert cross_identity_read(lambda: Resp(200, order), lambda: Resp(200, shell), lambda: Resp(200, shell)).verdict == "not_confirmed"
    same = cross_identity_read(lambda: Resp(200, order), lambda: Resp(200, order), lambda: Resp(200, order))
    assert same.verdict == "not_confirmed" and "does not depend on the object" in same.detail


class _Vuln(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        v = (q.get("q") or [""])[0]
        body = f"<p>results for {v}</p>" if self.path.startswith("/raw") else f"<p>results for {html.escape(v)}</p>"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body.encode())


def test_the_tool_sends_through_the_budgeted_transport_and_records_citable_ids(tmp_path):
    from secai.agent import TargetHTTP
    srv = HTTPServer(("127.0.0.1", 0), _Vuln)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    import urllib.request

    def transport(req):
        r = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}" + req["path"], headers=req["headers"], method=req["method"])
        resp = urllib.request.urlopen(r, timeout=5)
        return {"status": resp.status, "headers": resp.headers.items(), "body": resp.read().decode()}
    try:
        http = TargetHTTP(transport, {}, budget=12, log_path=tmp_path / "r.log")
        tool = oracle_tool(http)
        out = json.loads(tool.handler({"kind": "reflection", "path": "/raw", "param": "q"}).split("\n", 1)[1].rsplit("\n", 1)[0])
        assert out["verdict"] == "confirmed" and out["request_ids"] and all(i in http.texts for i in out["request_ids"])
        safe = json.loads(tool.handler({"kind": "reflection", "path": "/enc", "param": "q"}).split("\n", 1)[1].rsplit("\n", 1)[0])
        assert safe["verdict"] == "not_confirmed" and "not that" in safe["note"] or "not confirmed" in safe["note"]
        assert [r.verdict for r in http.oracle_results] == ["confirmed", "not_confirmed"]
        with pytest.raises(ValueError):
            tool.handler({"kind": "nope", "path": "/x"})
    finally:
        srv.shutdown()
