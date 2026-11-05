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


def test_template_injection_needs_the_product_for_the_expression_and_not_for_the_control():
    import re
    from secai.oracles import template_injection

    def engine(v):                               # a toy template engine: {{a*b}} is evaluated, everything else is echoed
        m = re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", v)
        return Resp(200, f"hello {int(m.group(1)) * int(m.group(2))}" if m else f"hello {v}")
    got = template_injection(engine)
    assert got.verdict == "confirmed" and got.kind == "template_expression_evaluated"
    assert template_injection(lambda v: Resp(200, f"you said {v}")).verdict == "not_confirmed"          # an echo shows the factors, never the product


def test_open_redirect_reads_the_location_header_of_a_redirect_that_is_not_followed():
    from secai.oracles import open_redirect
    assert open_redirect(lambda v: Resp(302, "", {"location": v})).verdict == "confirmed"
    assert open_redirect(lambda v: Resp(302, "", {"location": "/home"})).verdict == "not_confirmed"           # redirects, but not where the request says
    assert open_redirect(lambda v: Resp(200, "ok", {"location": v})).verdict == "not_confirmed"              # not a 3xx
    assert open_redirect(lambda v: Resp(302, "", {"location": "https://evil.example/"})).verdict == "not_confirmed"


def test_path_traversal_needs_system_file_content_and_a_clean_control():
    from secai.oracles import path_traversal
    passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    assert path_traversal(lambda v: Resp(200, passwd) if v.endswith("etc/passwd") else Resp(404, "not found")).verdict == "confirmed"
    assert path_traversal(lambda v: Resp(404, "not found")).verdict == "not_confirmed"
    assert path_traversal(lambda v: Resp(200, passwd)).verdict == "not_confirmed"                           # every name returns it: the baseline and the control already show it


class _Vulnerable(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        import re
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == "/redir":
            self.send_response(302)
            self.send_header("Location", q.get("next", "/"))
            self.end_headers()
            return
        if u.path == "/tmpl":
            body = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), q.get("q", ""))
        elif u.path == "/file":
            body = "root:x:0:0:root:/root:/bin/bash\n" if q.get("name", "").endswith("etc/passwd") else "no such file"
        else:
            body = "ok"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body.encode())


def test_the_new_oracles_work_through_the_budgeted_transport_with_redirects_not_followed(tmp_path):
    from secai.agent import TargetHTTP
    from test_agent import _local_transport
    srv = HTTPServer(("127.0.0.1", 0), _Vulnerable)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        http = TargetHTTP(_local_transport(f"http://127.0.0.1:{srv.server_port}"), {}, budget=80, log_path=tmp_path / "r.log")
        tool = oracle_tool(http)
        run = lambda **a: json.loads(tool.handler(a).split("\n", 1)[1].rsplit("\n", 1)[0])             # noqa: E731
        assert run(kind="open_redirect", path="/redir", param="next")["verdict"] == "confirmed"
        assert run(kind="template_injection", path="/tmpl", param="q")["verdict"] == "confirmed"
        assert run(kind="path_traversal", path="/file", param="name")["verdict"] == "confirmed"
        assert run(kind="open_redirect", path="/none", param="next")["verdict"] == "not_confirmed"
        assert [r.verdict for r in http.oracle_results] == ["confirmed", "confirmed", "confirmed", "not_confirmed"]
    finally:
        srv.shutdown()
