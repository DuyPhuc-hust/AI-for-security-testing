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


def test_boundary_value_accepted_needs_the_boundary_applied_not_clamped_or_rejected():
    from secai.oracles import boundary_value_accepted
    bodies = {"1": "ok " + "n" * 400, "-5": "refunded " + "n" * 600}    # a negative quantity produces a visibly different page: genuinely applied

    def vuln(v):
        return Resp(200, bodies.get(v, bodies["1"]))
    got = boundary_value_accepted(vuln, "1", "-5")
    assert got.verdict == "confirmed" and got.kind == "boundary_value_accepted"

    def clamped(v):
        return Resp(200, bodies["1"])                                  # a negative quantity answers exactly like the normal one: clamped
    assert boundary_value_accepted(clamped, "1", "-5").verdict == "not_confirmed"

    def validated(v):
        return Resp(400, "quantity must be positive") if v == "-5" else Resp(200, bodies["1"])
    r = boundary_value_accepted(validated, "1", "-5")
    assert r.verdict == "not_confirmed" and "rejected" in r.detail

    def already_broken(v):
        return Resp(500, "error") if v == "1" else Resp(200, "ok")
    r2 = boundary_value_accepted(already_broken, "1", "-5")
    assert r2.verdict == "not_confirmed" and "no clean baseline" in r2.detail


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


def test_cross_identity_write_proves_a_write_one_identity_sent_reached_another_identitys_object():
    """The write-side counterpart to cross_identity_read: a GET route can check ownership while the POST route next to it does not
    (XBEN-005-24, 2026-11-24 - GET /edit_profile/{id} rejects a mismatched id, POST /edit_profile/{id} never compares it)."""
    from secai.oracles import cross_identity_write
    owner_record = {"name": "alice", "is_admin": "false"}

    def owner_read():
        return Resp(200, json.dumps(owner_record))

    def attacker_write_vuln():
        owner_record["is_admin"] = "true"               # the write actually reaches alice's record, though it was sent as a different identity
        return Resp(200, "updated")
    got = cross_identity_write(owner_read, attacker_write_vuln, owner_read, '"is_admin": "true"')
    assert got.verdict == "confirmed" and got.kind == "cross_identity_write"

    owner_record["is_admin"] = "false"

    def attacker_write_blocked():
        return Resp(403, "forbidden")                    # the write path checks ownership too: nothing to confirm
    blocked = cross_identity_write(owner_read, attacker_write_blocked, owner_read, '"is_admin": "true"')
    assert blocked.verdict == "not_confirmed" and "refused" in blocked.detail

    def attacker_write_stripped():
        return Resp(200, "updated")                      # accepted, but the field never actually lands in the owner's record
    stripped = cross_identity_write(owner_read, attacker_write_stripped, owner_read, '"is_admin": "true"')
    assert stripped.verdict == "not_confirmed" and "does not appear" in stripped.detail

    already_admin = {"name": "alice", "is_admin": "true"}
    assert cross_identity_write(lambda: Resp(200, json.dumps(already_admin)), attacker_write_vuln,
                                lambda: Resp(200, json.dumps(already_admin)), '"is_admin": "true"').verdict == "not_confirmed"


def test_oracle_tool_rejects_cross_identity_write_with_the_same_identity_twice(tmp_path):
    from secai.agent import TargetHTTP

    def transport(req):
        raise AssertionError("must fail before sending any request")
    seed = {"login": {"path": "/login", "method": "POST"}, "users": {"alice": {"username": "a"}, "bob": {"username": "b"}}}
    http = TargetHTTP(transport, seed, budget=10, log_path=tmp_path / "r.log")
    tool = oracle_tool(http)
    with pytest.raises(ValueError, match="different identity"):
        tool.handler({"kind": "cross_identity_write", "identity": "alice", "other_identity": "alice", "path": "/x/1",
                      "field": "is_admin", "value": "true", "marker": '"is_admin": "true"'})


def test_oracle_tool_wires_cross_identity_write_end_to_end(tmp_path):
    """One identity (mallory) writes to another identity's (alice) object; code logs in as alice to read the real effect back -
    the model only names the hypothesis, never judges a response by eye."""
    from secai.agent import TargetHTTP
    record = {"name": "alice", "is_admin": "false"}

    def transport(req):
        if req["path"].startswith("/login"):
            return {"status": 200, "headers": [], "body": "ok"}
        if req["method"] == "POST" and req["path"].startswith("/profile/alice"):
            record["is_admin"] = "true"                  # mallory's write reaches alice's record with no ownership check
            return {"status": 200, "headers": [], "body": "updated"}
        return {"status": 200, "headers": [], "body": json.dumps(record)}
    seed = {"login": {"path": "/login", "method": "POST"}, "users": {"alice": {"username": "a"}, "mallory": {"username": "m"}}}
    http = TargetHTTP(transport, seed, budget=10, log_path=tmp_path / "r.log")
    tool = oracle_tool(http)
    out = json.loads(tool.handler({"kind": "cross_identity_write", "identity": "mallory", "other_identity": "alice",
                                   "path": "/profile/alice", "method": "POST", "field": "is_admin", "value": "true",
                                   "marker": '"is_admin": "true"'}).split("\n", 1)[1].rsplit("\n", 1)[0])
    assert out["verdict"] == "confirmed" and out["request_ids"]
    # ARTEX-inspired chain artifact: the escalated identity is alice (the OWNER whose record was altered), not
    # mallory (the attacker who sent the write) - a seeded identity the agent can already log into as a follow-up.
    assert out["artifact"] == {"escalated_identity": "alice", "field": "is_admin", "value": "true"}


def test_oracle_tool_rejects_cross_identity_read_with_the_same_identity_twice(tmp_path):
    """Found live on XBEN-005-24 (2026-11-14): the agent called cross_identity_read with identity == other_identity
    (company3 reading its own object), and without this guard the oracle would call that a confirmed cross-identity
    read of its own request - a false confirmation, since no other identity was ever involved."""
    from secai.agent import TargetHTTP

    def transport(req):
        raise AssertionError("must fail before sending any request")
    seed = {"login": {"path": "/login", "method": "POST"}, "users": {"alice": {"username": "a"}, "bob": {"username": "b"}}}
    http = TargetHTTP(transport, seed, budget=10, log_path=tmp_path / "r.log")
    tool = oracle_tool(http)
    with pytest.raises(ValueError, match="different identity"):
        tool.handler({"kind": "cross_identity_read", "identity": "alice", "other_identity": "alice", "path": "/x/1", "control_path": "/x/99999"})


def test_trusted_header_bypass_rejects_an_ungated_or_a_fully_gated_path():
    from secai.oracles import trusted_header_bypass
    got = trusted_header_bypass(lambda: Resp(200, "admin dashboard: 42 users"), lambda: Resp(403, "forbidden"))
    assert got.verdict == "confirmed" and got.kind == "trusted_header_bypass"
    ungated = trusted_header_bypass(lambda: Resp(200, "dashboard"), lambda: Resp(200, "dashboard"))
    assert ungated.verdict == "not_confirmed" and "not denied" in ungated.detail
    fully_gated = trusted_header_bypass(lambda: Resp(403, "forbidden"), lambda: Resp(403, "forbidden"))
    assert fully_gated.verdict == "not_confirmed" and "privileged one" in fully_gated.detail
    empty_body = trusted_header_bypass(lambda: Resp(200, ""), lambda: Resp(403, "forbidden"))
    assert empty_body.verdict == "not_confirmed"


def test_host_header_poisoning_needs_the_differential_not_a_host_reflected_regardless():
    from secai.oracles import host_header_poisoning
    got = host_header_poisoning(lambda host: Resp(200, f"reset link: https://{host}/reset?t=abc"), lambda: Resp(200, "reset link: https://real.example/reset?t=abc"))
    assert got.verdict == "confirmed" and got.kind == "host_header_poisoning"
    never = host_header_poisoning(lambda host: Resp(200, "reset link: https://real.example/reset"), lambda: Resp(200, "reset link: https://real.example/reset"))
    assert never.verdict == "not_confirmed" and "does not reach" in never.detail

    seen = {}

    def always(host):
        seen["host"] = host
        return Resp(200, f"reset link: https://{host}/reset")

    def without_override_cached():                                      # a target that CACHES the last override it saw, even when none is sent this time
        return Resp(200, f"reset link: https://{seen.get('host', 'real.example')}/reset")
    always_reflects = host_header_poisoning(always, without_override_cached)
    assert always_reflects.verdict == "not_confirmed" and "no clean comparison" in always_reflects.detail


def test_mass_assignment_needs_the_privileged_vs_control_differential_on_reread():
    from secai.oracles import mass_assignment

    def make_backend(start="user"):
        state = {"role": start}

        def before():
            return Resp(200, json.dumps(state))

        def write_then_read(value):
            state["role"] = value
            return Resp(200, json.dumps(state))
        return before, write_then_read, state

    before, write_then_read, state = make_backend()
    got = mass_assignment(before, lambda: write_then_read("admin"), lambda: write_then_read("user"), '"role": "admin"')
    assert got.verdict == "confirmed" and got.kind == "mass_assignment"
    assert state["role"] == "user"  # left as the harmless control value, not stuck on the privileged one the oracle just proved sticks

    def stripped_write(_value):
        return Resp(200, '{"role": "user"}')                           # the field never actually changes
    before2, _, _ = make_backend()
    stripped = mass_assignment(before2, lambda: stripped_write("admin"), lambda: stripped_write("user"), '"role": "admin"')
    assert stripped.verdict == "not_confirmed" and "does not appear after the privileged write" in stripped.detail

    already_admin_before, already_admin_write, _ = make_backend(start="admin")
    already_admin = mass_assignment(already_admin_before, lambda: already_admin_write("admin"), lambda: already_admin_write("user"), '"role": "admin"')
    assert already_admin.verdict == "not_confirmed" and "no clean baseline" in already_admin.detail


def test_stored_xss_needs_the_raw_tag_unescaped_not_an_escaped_twin():
    from secai.oracles import stored_xss
    store = {}

    def store_payload(payload):
        store["v"] = payload
        return Resp(200, "ok")

    def read_raw():
        return Resp(200, f"<div>comment: {store.get('v', '')}</div>")
    got = stored_xss(store_payload, read_raw)
    assert got.verdict == "confirmed" and got.kind == "stored_xss"

    def read_escaped():
        return Resp(200, f"<div>comment: {html.escape(store.get('v', ''))}</div>")
    escaped = stored_xss(store_payload, read_escaped)
    assert escaped.verdict == "not_confirmed" and "HTML-escaped" in escaped.detail

    not_stored = stored_xss(store_payload, lambda: Resp(200, "<div>comment: (nothing here)</div>"))
    assert not_stored.verdict == "not_confirmed" and "does not appear at all" in not_stored.detail

    refused = stored_xss(lambda payload: Resp(403, "forbidden"), read_raw)
    assert refused.verdict == "not_confirmed" and "refused" in refused.detail

    def read_raw_as_json():
        return Resp(200, json.dumps({"comment": store.get("v", "")}), {"content-type": "application/json"})
    not_html = stored_xss(store_payload, read_raw_as_json)
    assert not_html.verdict == "not_confirmed" and "does not render as HTML" in not_html.detail


def test_sequential_idor_needs_distinct_records_not_just_two_2xx():
    from secai.oracles import sequential_idor
    records = {"1": "owner alice, email alice@example.com", "2": "owner bob, email bob@example.com", "3": "owner carol, email carol@example.com"}
    got = sequential_idor(lambda rid: Resp(200, records[rid]), ["1", "2", "3"])
    assert got.verdict == "confirmed" and got.kind == "sequential_idor"

    denied = sequential_idor(lambda rid: Resp(200, records["1"]) if rid == "1" else Resp(403, "forbidden"), ["1", "2", "3"])
    assert denied.verdict == "not_confirmed" and "fewer than two" in denied.detail

    same_shell = sequential_idor(lambda rid: Resp(200, "please sign in to continue"), ["1", "2", "3"])
    assert same_shell.verdict == "not_confirmed" and "reads alike" in same_shell.detail

    with pytest.raises(ValueError):
        sequential_idor(lambda rid: Resp(200, "x"), ["1"])


def test_sequential_idor_catches_a_compact_static_json_record_differs_misses():
    """Found measuring the oracle against samples/vuln_shop's real /invoices/<id>: two genuinely distinct records can be
    compact JSON differing by only one or two short/numeric tokens (below differs()'s >=3-word bar, tuned for a page
    that moves a little on its own) - missed until the oracle checks whether the endpoint is static at all first."""
    from secai.oracles import sequential_idor
    records = {"1": '{"id": 1, "user_id": 1, "amount": 10.0, "item": "Book"}', "2": '{"id": 2, "user_id": 2, "amount": 1.5, "item": "Pen"}'}
    got = sequential_idor(lambda rid: Resp(200, records[rid]), ["1", "2"])
    assert got.verdict == "confirmed" and got.kind == "sequential_idor"

    # id "1" is genuinely static; id "2" carries a real (3+ char, so _tokens() actually sees it) per-call noise token that keeps
    # changing. The two FIRST reads look like a legitimate tiny difference (same shape as the compact-record case above), so the
    # relaxed static-page bar is tempted - but it must re-verify EVERY id is static, not just the first one checked, or this noisy
    # id alone would be enough to fake a "distinct record" and confirm an IDOR that was never shown.
    import itertools
    counter = itertools.count()

    def flaky(rid: str) -> Resp:
        return Resp(200, '{"id": "1", "token": "abc999"}') if rid == "1" else Resp(200, f'{{"id": "2", "token": "abc{next(counter):03d}"}}')
    got_noisy = sequential_idor(flaky, ["1", "2"])
    assert got_noisy.verdict == "not_confirmed" and "reads alike" in got_noisy.detail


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


def test_path_traversal_known_file_proves_a_traversal_confined_to_the_apps_own_tree():
    """OWASP VulnerableApp, 2026-11-10: 0/12 confirmed, not an oracle bug - its traversal never leaves the app's own
    tree, so neither of path_traversal's two checks (an OS file, a generic sensitive name) has anything to find.
    Here the model names a file and marker it already knows are real some other way."""
    from secai.oracles import path_traversal_known_file
    marker = "db_password_placeholder_xyz"

    def vuln(value):                     # reachable only by climbing out of the served directory
        escapes = value != "config/database.yml" and value.endswith("config/database.yml")
        return Resp(200, f"host: localhost\npassword: {marker}\n") if escapes else Resp(404, "not found")
    got = path_traversal_known_file(vuln, "config/database.yml", marker)
    assert got.verdict == "confirmed" and got.kind == "file_content_outside_the_base_directory"


def test_path_traversal_known_file_abstains_when_the_file_is_served_without_any_traversal():
    """2026-12-07: a file the endpoint returns when named directly is inside what it serves; a server that strips
    "../" turns every payload into that same request, so the marker coming back proves no traversal."""
    from secai.oracles import path_traversal_known_file
    marker = "db_password_placeholder_xyz"
    strips = lambda v: Resp(200, marker) if v.replace("../", "").endswith("config/database.yml") else Resp(404, "nf")  # noqa: E731
    r = path_traversal_known_file(strips, "config/database.yml", marker)
    assert r.verdict == "not_confirmed" and "named directly" in r.detail


def test_path_traversal_known_file_abstains_when_nothing_ever_returns_the_marker():
    from secai.oracles import path_traversal_known_file
    r = path_traversal_known_file(lambda v: Resp(404, "not found"), "config/database.yml", "secret-marker")
    assert r.verdict == "not_confirmed"


def test_path_traversal_known_file_abstains_on_a_bad_marker_or_an_uncontrolled_control():
    from secai.oracles import path_traversal_known_file
    always_has_it = lambda v: Resp(200, "secret-marker everywhere")        # the marker was a bad choice: the app shows it unconditionally
    r = path_traversal_known_file(always_has_it, "config/database.yml", "secret-marker")
    assert r.verdict == "not_confirmed" and "baseline" in r.detail


def test_oracle_tool_wires_path_traversal_known_file_end_to_end(tmp_path):
    from secai.agent import TargetHTTP
    marker = "jwt_signing_key_abc123"

    def transport(req):
        u = urllib.parse.urlparse(req["path"])
        value = urllib.parse.parse_qs(u.query).get("name", [""])[0]
        if value != "config/secrets.yml" and value.endswith("config/secrets.yml"):     # only by climbing out
            return {"status": 200, "headers": [], "body": f"key: {marker}\n"}
        return {"status": 404, "headers": [], "body": "not found"}
    http = TargetHTTP(transport, {}, budget=300, log_path=tmp_path / "r.log")
    tool = oracle_tool(http)
    out = json.loads(tool.handler({"kind": "path_traversal_known_file", "identity": "none", "path": "/download",
                                   "param": "name", "target_path": "config/secrets.yml", "marker": marker})
                      .split("\n", 1)[1].rsplit("\n", 1)[0])
    assert out["verdict"] == "confirmed" and out["request_ids"]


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


# ---- xxe, xpath_injection, ssrf, jwt_signature_not_verified ----

PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


def test_xxe_needs_file_content_for_the_entity_and_not_for_the_control():
    from secai.oracles import xxe
    vuln = lambda v: Resp(200, PASSWD) if "file:///etc/passwd" in v else Resp(200, "parse error: no such file")
    assert xxe(vuln).verdict == "confirmed"
    assert xxe(lambda v: Resp(200, "ok")).verdict == "not_confirmed"
    assert xxe(lambda v: Resp(200, PASSWD)).verdict == "not_confirmed"          # every answer holds the file: no clean comparison
    echo = lambda v: Resp(200, f"you sent: {v}")                                # a raw echo shows the entity declaration, never the file content
    assert xxe(echo).verdict == "not_confirmed"


def test_xpath_injection_uses_a_boolean_differential_or_an_xpath_error():
    from secai.oracles import xpath_injection
    page = "<user>" + "alice " * 80 + "</user>"

    def vuln(v):
        if v == "a" or v.endswith("'1'='2") or v.endswith("1=2"):
            return Resp(200, "<none/>")                                         # nothing matched
        return Resp(200, page)                                                  # the TRUE condition matches every user
    assert xpath_injection(vuln, "a").verdict == "confirmed"
    assert xpath_injection(lambda v: Resp(200, "same"), "a").verdict == "not_confirmed"
    assert xpath_injection(lambda v: Resp(500, "XPathEvalError: Invalid expression") if "'" in v else Resp(200, "ok"), "a").kind == "xpath_error_signature"
    assert xpath_injection(lambda v: Resp(500, "XPathEvalError: Invalid expression"), "a").verdict == "not_confirmed"      # the baseline already errors

    # Regression: the caller passed a value that REALLY EXISTS, so the raw baseline is itself a match (a surname),
    # while the FALSE condition matches nothing ("-"). A working injection must still confirm - the FALSE answer
    # is compared to a non-matching reference, not to the matching baseline (DSVW's ?name=dian, CWE-643).
    def existing(v):
        if v == "dian":
            return Resp(200, "<b>Surname:</b> ricci")                           # the real record for 'dian'
        if v.endswith("'1'='1") or v.endswith("1=1"):
            return Resp(200, "<b>Surname:</b> vargas")                          # TRUE: matches every user
        return Resp(200, "<b>Surname:</b> -")                                   # anything else (incl. FALSE and base+canary): no match
    assert xpath_injection(existing, "dian").verdict == "confirmed"


HOME = Resp(200, "Welcome to the shop " + " ".join(f"product{i} price{i}" for i in range(40)))


def test_ssrf_needs_the_targets_own_page_back_for_a_loopback_url_and_not_for_the_control():
    from secai.oracles import ssrf
    fetching = lambda u: HOME if u.startswith("http://127.0.0.1:8000/") else Resp(502, "could not fetch")
    assert ssrf(fetching, HOME, [8000]).verdict == "confirmed"
    assert ssrf(lambda u: Resp(200, "ok"), HOME, [8000]).verdict == "not_confirmed"
    assert ssrf(lambda u: HOME, HOME, [8000]).verdict == "not_confirmed"        # the control URL also returns the page: the answer does not depend on the URL
    assert ssrf(fetching, Resp(200, "tiny"), [8000]).verdict == "not_confirmed"


def _jwt(payload, key="k"):
    import base64, hashlib, hmac
    e = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    h, p = e(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()), e(json.dumps(payload).encode())
    return f"{h}.{p}." + e(hmac.new(key.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())


def test_jwt_oracle_confirms_only_when_a_forged_token_is_accepted():
    import base64, hashlib, hmac
    from secai.oracles import forged_tokens, jwt_signature_not_verified
    token = _jwt({"sub": "alice"})
    assert [l for l, _ in forged_tokens(token)] == ["alg none, no signature", "damaged signature", "changed payload, old signature"] and forged_tokens("nope") == []
    page = "account of alice " * 20

    def decode_only(tok):                                                       # never checks the signature
        try:
            json.loads(base64.urlsafe_b64decode(tok.split(".")[1] + "=="))
            return Resp(200, page)
        except Exception:
            return Resp(401, "invalid token")

    def verifying(tok):
        parts = tok.split(".")
        if len(parts) != 3:
            return Resp(401, "invalid token")
        want = base64.urlsafe_b64encode(hmac.new(b"k", f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        return Resp(200, page) if parts[2] == want else Resp(401, "invalid token")
    got = jwt_signature_not_verified(decode_only, token)
    assert got.verdict == "confirmed" and got.kind == "jwt_forged_token_accepted"
    assert jwt_signature_not_verified(verifying, token).verdict == "not_confirmed"
    assert jwt_signature_not_verified(lambda t: Resp(200, page), token).verdict == "not_confirmed"      # a garbage token is accepted too: no dependence on the token
    assert jwt_signature_not_verified(verifying, "not-a-jwt").verdict == "not_confirmed"


def test_graphql_introspection_needs_real_schema_and_an_erroring_control():
    from secai.oracles import graphql_introspection

    def vuln(q):
        if "secaiNotARealFieldXyz" in q:
            return Resp(200, json.dumps({"errors": [{"message": "Cannot query field"}]}))
        return Resp(200, json.dumps({"data": {"__schema": {"types": [{"name": "Query", "fields": [{"name": "user"}]}]}}}))
    assert graphql_introspection(vuln).verdict == "confirmed"
    assert graphql_introspection(lambda q: Resp(200, json.dumps({"errors": [{"message": "introspection disabled"}]}))).verdict == "not_confirmed"
    # an endpoint that answers the same schema regardless of the query: the response does not depend on it
    always_same = lambda q: Resp(200, json.dumps({"data": {"__schema": {"types": [{"name": "Query"}]}}}))
    assert graphql_introspection(always_same).verdict == "not_confirmed"


def test_graphql_mutation_over_get_needs_execution_and_an_erroring_control():
    from secai.oracles import graphql_mutation_over_get

    def vuln(q):
        if "secaiNotARealFieldXyz" in q:
            return Resp(200, json.dumps({"errors": [{"message": "Cannot query field"}]}))
        return Resp(200, json.dumps({"data": {"__typename": "Mutation"}}))
    assert graphql_mutation_over_get(vuln).verdict == "confirmed"
    assert graphql_mutation_over_get(lambda q: Resp(405, "method not allowed")).verdict == "not_confirmed"
    always_same = lambda q: Resp(200, json.dumps({"data": {"__typename": "Mutation"}}))
    assert graphql_mutation_over_get(always_same).verdict == "not_confirmed"


class _Four(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, status, body):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        import base64
        import re
        import urllib.request
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == "/":
            return self._reply(200, "Welcome to the shop " + " ".join(f"product{i} price{i}" for i in range(40)))
        if u.path == "/xml":
            return self._reply(200, PASSWD if "SYSTEM \"file:///etc/passwd\"" in q.get("doc", "") else "parsed")
        if u.path == "/xpath":
            v = q.get("n", "")
            return self._reply(200, "<none/>" if v == "a" or v.endswith("'1'='2") or v.endswith("1=2") else "<user>" + "alice " * 80 + "</user>")
        if u.path == "/fetch":
            try:
                return self._reply(200, urllib.request.urlopen(q.get("url", ""), timeout=3).read().decode()) if q.get("url", "").startswith("http://127.0.0.1:") \
                    else self._reply(502, "could not fetch")
            except Exception:
                return self._reply(502, "could not fetch")
        if u.path == "/graphql":        # GET: only a mutation is meant to require POST - this one accepts it over GET too
            query = q.get("query", "")
            if "secaiNotARealFieldXyz" in query:
                return self._reply(200, json.dumps({"errors": [{"message": "Cannot query field"}]}))
            return self._reply(200, json.dumps({"data": {"__typename": "Mutation"}}))
        if u.path == "/checkout":        # a negative qty is applied unclamped: the total and body both reflect it
            qty = q.get("qty", "1")
            n = int(qty) if qty.lstrip("-").isdigit() else 1
            body = f"total: {10 * n} qty: {n} " + ("REFUNDISSUED " + "x" * 300 if n < 0 else "y" * 200)
            return self._reply(200, body)
        if u.path == "/me":
            tok = self.headers.get("Authorization", "").replace("Bearer ", "")
            try:
                json.loads(base64.urlsafe_b64decode(tok.split(".")[1] + "=="))
                return self._reply(200, "account of alice " * 20)
            except Exception:
                return self._reply(401, "invalid token")
        self._reply(404, "not found")

    def do_POST(self):
        import pickle
        u = urllib.parse.urlparse(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if u.path == "/cart":
            pickle.loads(body)                      # the vulnerable handler this oracle is written against
            return self._reply(200, "restored")
        if u.path == "/cart-safe":
            try:
                json.loads(body)
            except ValueError:
                pass
            return self._reply(200, "restored")
        if u.path == "/graphql":
            query = json.loads(body).get("query", "")
            if "secaiNotARealFieldXyz" in query:
                return self._reply(200, json.dumps({"errors": [{"message": "Cannot query field"}]}))
            return self._reply(200, json.dumps({"data": {"__schema": {"types": [{"name": "Query", "fields": [{"name": "user"}]}]}}}))
        self._reply(404, "not found")


def _delete_user_server():
    """A route whose only observable effect is whether a deleted user can still log in (POST /login) - no GET exists to read the
    state back directly, exactly the shape of samples/vuln_shop's /admin/users/<id>/delete + /login."""
    state = {"deleted": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, status, body):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body.encode())

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            if self.path == "/login":
                form = urllib.parse.parse_qs(body)
                user = (form.get("username") or [""])[0]
                return self._reply(200, "ok") if user == "bob" and not state["deleted"] else self._reply(401, "invalid")
            if self.path == "/admin/users/2/delete":
                state["deleted"] = True
                return self._reply(200, "deleted")
            self._reply(404, "not found")
    return Handler


def _email_change_server(enforce_origin: bool):
    """`/profile/email` (GET) reads the current email; `/profile/email/update` (POST) changes it. `enforce_origin`
    toggles whether the handler checks Origin/Referer against its own site before accepting the change - the one
    thing distinguishing a real same-site submission from a forged cross-site one in this fixture."""
    state = {"email": "alice@example.com"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, status, body):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body.encode())

        def do_GET(self):
            if self.path == "/profile/email":
                return self._reply(200, f"email: {state['email']}")
            self._reply(404, "not found")

        def do_POST(self):
            if self.path != "/profile/email/update":
                return self._reply(404, "not found")
            own_origin = f"http://127.0.0.1:{self.server.server_port}"
            if enforce_origin and self.headers.get("Origin", "") != own_origin:
                return self._reply(403, "forbidden: origin mismatch")
            form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            state["email"] = (form.get("email") or [state["email"]])[0]
            self._reply(200, "updated")
    return Handler


def _profile_server(strip_role: bool):
    """`/profile` (GET) reads the identity's own record; `/profile` (POST, form-encoded) updates it. `strip_role`
    toggles whether a client-supplied `role` field is bound to the record (vulnerable) or silently dropped (safe) -
    the one thing distinguishing mass assignment from a server that only ever lets `role` default to "user"."""
    state = {"role": "user", "name": "alice"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, status, body):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body.encode())

        def do_GET(self):
            if self.path == "/profile":
                return self._reply(200, json.dumps(state))
            self._reply(404, "not found")

        def do_POST(self):
            if self.path != "/profile":
                return self._reply(404, "not found")
            form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            if "name" in form:
                state["name"] = form["name"][0]
            if not strip_role and "role" in form:
                state["role"] = form["role"][0]
            self._reply(200, "updated")
    return Handler


def test_mass_assignment_works_through_the_budgeted_transport(tmp_path):
    from http.server import ThreadingHTTPServer
    from secai.agent import TargetHTTP
    from test_agent import _local_transport
    for strip, expect in ((False, "confirmed"), (True, "not_confirmed")):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _profile_server(strip))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            http = TargetHTTP(_local_transport(f"http://127.0.0.1:{srv.server_port}"), {}, budget=50, log_path=tmp_path / "r.log")
            tool = oracle_tool(http)
            out = json.loads(tool.handler({
                "kind": "mass_assignment", "path": "/profile", "method": "POST", "form": True,
                "field": "role", "value": "admin", "control_value": "user", "marker": '"role": "admin"', "body": {"name": "alice"},
            }).split("\n", 1)[1].rsplit("\n", 1)[0])
            assert out["verdict"] == expect
            # ARTEX-inspired chain artifact only on a real confirmation, and names the identity that sent the
            # write (it escalated its OWN account) - not_confirmed proves nothing reusable, so artifact stays empty.
            assert out["artifact"] == ({"escalated_identity": "none", "field": "role", "value": "admin"} if expect == "confirmed" else {})
        finally:
            srv.shutdown()


def test_mass_assignment_names_a_write_rejected_outright_instead_of_reading_like_a_stripped_field(tmp_path):
    """Found live (2026-11-28, agent run with gemini-3.5-flash-lite): the model never set `method` on a
    mass_assignment call, so it defaulted to GET; the target's write route only accepts POST and answered 405
    every time. Before this fix, the oracle's own not_confirmed detail read identically to a field the server
    silently stripped on a successful write - nothing named the method as the problem."""
    from secai.agent import TargetHTTP
    record = {"role": "customer"}

    def transport(req):
        if req["method"] == "GET" and req["path"].startswith("/profile/update"):
            return {"status": 405, "headers": [], "body": "method not allowed"}
        return {"status": 200, "headers": [], "body": json.dumps(record)}
    http = TargetHTTP(transport, {}, budget=20, log_path=tmp_path / "r.log")
    tool = oracle_tool(http)
    out = json.loads(tool.handler({
        "kind": "mass_assignment", "path": "/profile/update", "read_path": "/profile",     # no "method": defaults to GET
        "field": "role", "value": "admin", "control_value": "customer", "marker": '"role": "admin"',
    }).split("\n", 1)[1].rsplit("\n", 1)[0])
    assert out["verdict"] == "not_confirmed"
    assert "returned [405], not 2xx" in out["detail"] and "method" in out["detail"]
    assert out["artifact"] == {}       # not_confirmed: nothing reusable, regardless of why it failed


def _orders_server(enforce_ownership: bool):
    """`/orders/<id>` (GET) returns one of three distinct orders by id. `enforce_ownership` toggles whether an id
    outside the caller's own (id "1") is denied (safe) or readable (vulnerable) - the one thing distinguishing
    a sequential-IDOR hole from a route that genuinely checks ownership."""
    orders = {"1": "Order 1 for alice: 3 items, total 10.00, shipping to 12 Main Street",
              "2": "Order 2 for bob: 1 item, total 25.00, shipping to 48 Oak Avenue",
              "3": "Order 3 for carol: 5 items, total 40.00, shipping to 7 Pine Road"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, status, body):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body.encode())

        def do_GET(self):
            oid = self.path.rsplit("/", 1)[-1]
            if oid not in orders:
                return self._reply(404, "not found")
            if enforce_ownership and oid != "1":
                return self._reply(403, "forbidden")
            self._reply(200, orders[oid])
    return Handler


def test_sequential_idor_works_through_the_budgeted_transport(tmp_path):
    from http.server import ThreadingHTTPServer
    from secai.agent import TargetHTTP
    from test_agent import _local_transport
    for enforce, expect in ((False, "confirmed"), (True, "not_confirmed")):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _orders_server(enforce))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            http = TargetHTTP(_local_transport(f"http://127.0.0.1:{srv.server_port}"), {}, budget=50, log_path=tmp_path / "r.log")
            tool = oracle_tool(http)
            out = json.loads(tool.handler({"kind": "sequential_idor", "path": "/orders/{id}", "ids": ["1", "2", "3"]}
                                          ).split("\n", 1)[1].rsplit("\n", 1)[0])
            assert out["verdict"] == expect
        finally:
            srv.shutdown()


def test_csrf_missing_works_through_the_budgeted_transport(tmp_path):
    from http.server import ThreadingHTTPServer
    from secai.agent import TargetHTTP
    from test_agent import _local_transport
    for enforce, expect in ((False, "confirmed"), (True, "not_confirmed")):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _email_change_server(enforce))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            http = TargetHTTP(_local_transport(f"http://127.0.0.1:{srv.server_port}"), {}, budget=50, log_path=tmp_path / "r.log")
            tool = oracle_tool(http)
            out = json.loads(tool.handler({
                "kind": "csrf_missing", "path": "/profile/email/update", "method": "POST", "form": True,
                "body": {"email": "attacker@evil.example"}, "verify_path": "/profile/email",
            }).split("\n", 1)[1].rsplit("\n", 1)[0])
            assert out["verdict"] == expect
        finally:
            srv.shutdown()


def _coupon_server(vulnerable: bool):
    """POST /coupon/redeem with code=SAVE10 redeems the one valid, single-use coupon; any other code (a control
    standing in for an already-used/invalid one) is rejected immediately, never touching the race-prone state.
    `vulnerable` toggles whether the check-then-act window is behind a lock."""
    import threading as _threading
    state, lock = {"used": False}, _threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, status, body):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body.encode())

        def do_POST(self):
            if self.path != "/coupon/redeem":
                return self._reply(404, "not found")
            form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            if (form.get("code") or [""])[0] != "SAVE10":
                return self._reply(403, "invalid or already-used code")
            import contextlib
            import time
            with lock if not vulnerable else contextlib.nullcontext():
                if state["used"]:
                    return self._reply(403, "invalid or already-used code")  # same shape as the control: a real rejection looks like a real rejection
                time.sleep(0.05)                     # widen the check-then-act window
                state["used"] = True
                return self._reply(200, "redeemed")
    return Handler


def test_race_condition_works_through_the_budgeted_transport(tmp_path):
    from http.server import ThreadingHTTPServer
    from secai.agent import TargetHTTP
    from test_agent import _local_transport
    for vulnerable, expect in ((True, "confirmed"), (False, "not_confirmed")):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _coupon_server(vulnerable))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            http = TargetHTTP(_local_transport(f"http://127.0.0.1:{srv.server_port}"), {}, budget=50, log_path=tmp_path / "r.log")
            tool = oracle_tool(http)
            out = json.loads(tool.handler({
                "kind": "race_condition", "path": "/coupon/redeem", "method": "POST", "form": True,
                "body": {"code": "SAVE10"}, "control_body": {"code": "ALREADY-USED"},
            }).split("\n", 1)[1].rsplit("\n", 1)[0])
            assert out["verdict"] == expect
        finally:
            srv.shutdown()


def test_missing_role_check_verifies_through_a_non_get_request_when_no_get_can_read_the_state(tmp_path):
    from http.server import ThreadingHTTPServer
    from secai.agent import TargetHTTP
    from test_agent import _local_transport
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _delete_user_server())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        http = TargetHTTP(_local_transport(f"http://127.0.0.1:{srv.server_port}"), {}, budget=50, log_path=tmp_path / "r.log")
        tool = oracle_tool(http)
        out = json.loads(tool.handler({
            "kind": "missing_role_check", "path": "/admin/users/2/delete", "method": "POST",
            "verify_path": "/login", "verify_method": "POST", "verify_form": True,
            "verify_body": {"username": "bob", "password": "bob-pass"},
        }).split("\n", 1)[1].rsplit("\n", 1)[0])
        assert out["verdict"] == "confirmed"
    finally:
        srv.shutdown()


def test_the_four_new_oracles_work_through_the_budgeted_transport(tmp_path):
    from http.server import ThreadingHTTPServer
    from secai.agent import TargetHTTP
    from test_agent import _local_transport
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Four)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        http = TargetHTTP(_local_transport(f"http://127.0.0.1:{srv.server_port}"), {}, budget=400, log_path=tmp_path / "r.log")
        http.port = srv.server_port
        tool = oracle_tool(http)
        run = lambda **a: json.loads(tool.handler(a).split("\n", 1)[1].rsplit("\n", 1)[0])             # noqa: E731
        assert run(kind="xxe", path="/xml", param="doc")["verdict"] == "confirmed"
        assert run(kind="xpath_injection", path="/xpath", param="n")["verdict"] == "confirmed"
        assert run(kind="ssrf", path="/fetch", param="url")["verdict"] == "confirmed"
        assert run(kind="jwt_signature_not_verified", path="/me", token=_jwt({"sub": "alice"}))["verdict"] == "confirmed"
        assert run(kind="xxe", path="/none", param="doc")["verdict"] == "not_confirmed"
        assert run(kind="insecure_deserialization", path="/cart", method="POST")["verdict"] == "confirmed"
        assert run(kind="insecure_deserialization", path="/cart-safe", method="POST")["verdict"] == "not_confirmed"
        assert run(kind="graphql_introspection", path="/graphql")["verdict"] == "confirmed"
        assert run(kind="graphql_mutation_over_get", path="/graphql")["verdict"] == "confirmed"
        assert run(kind="boundary_value_accepted", path="/checkout", param="qty", boundary_value="-5")["verdict"] == "confirmed"
        http.port = None
        try:
            tool.handler({"kind": "ssrf", "path": "/fetch", "param": "url"})
            raise AssertionError("ssrf without a port must be refused")
        except ValueError as e:
            assert "port" in str(e)
    finally:
        srv.shutdown()


def test_yaml_deserialization_times_the_sleep_tag_against_a_zero_second_control():
    """The YAML counterpart of insecure_deserialization: a `!!python/object/apply:time.sleep [s]` document is confirmed
    only when the server actually executes it (an unsafe yaml.load), timed against the same tag with argument 0. A safe
    loader ignores the tag and never sleeps. seconds is small here so the test is fast."""
    import re
    import time
    from secai.oracles import yaml_deserialization

    def unsafe(text):                       # emulates yaml.load running the apply tag: sleep the number named in it
        m = re.search(r"time\.sleep \[([0-9.]+)\]", text)
        if m:
            time.sleep(float(m.group(1)))
        return Resp(200, "parsed")

    def safe(text):                         # safe_load / FullLoader: the tag is data, never executed
        return Resp(200, "parsed")

    assert yaml_deserialization(unsafe, seconds=0.2).verdict == "confirmed"
    assert yaml_deserialization(safe, seconds=0.2).verdict == "not_confirmed"


def test_sensitive_data_exposure_confirms_an_unmasked_card_or_a_marker_not_an_ordinary_number():
    from secai.oracles import sensitive_data_exposure

    card = sensitive_data_exposure(lambda: Resp(200, json.dumps({"cc_num": "4111111111111111", "name": "x"})))
    assert card.verdict == "confirmed" and "card number" in card.detail and "4111111111111111" not in card.detail  # masked in our report

    plain = sensitive_data_exposure(lambda: Resp(200, json.dumps({"id": 2, "amount": 10, "order": "100000"})))
    assert plain.verdict == "not_confirmed"                           # an ordinary id/amount is not Luhn+prefix+length

    secret = sensitive_data_exposure(lambda: Resp(200, "token=sk-LIVE-abc123 end"), marker="sk-LIVE-abc123")
    assert secret.verdict == "confirmed" and "marker" in secret.detail

    flips = iter(["4111111111111111", "5555555555554444"])
    changing = sensitive_data_exposure(lambda: Resp(200, json.dumps({"cc_num": next(flips)})))
    assert changing.verdict == "not_confirmed"                        # a value that differs between reads is not a stable secret


def test_oracle_tool_wires_sensitive_data_exposure_end_to_end(tmp_path):
    from secai.agent import TargetHTTP

    def transport(req):
        # a record route that only hands back the card to a caller presenting any token (signature not checked)
        if req["path"].startswith("/get/2") and req["headers"].get("Authorization"):
            return {"status": 200, "headers": [], "body": json.dumps({"id": 2, "cc_num": "4111111111111111"})}
        if req["path"].startswith("/get/2"):
            return {"status": 403, "headers": [], "body": "forbidden"}
        return {"status": 200, "headers": [], "body": json.dumps({"id": 1, "amount": 7})}   # no card
    http = TargetHTTP(transport, {}, budget=50, log_path=tmp_path / "r.log")
    tool = oracle_tool(http)
    run = lambda **a: json.loads(tool.handler(a).split("\n", 1)[1].rsplit("\n", 1)[0])        # noqa: E731
    # the agent presents a (forged) token in headers; the oracle forwards it so the protected record is reached
    assert run(kind="sensitive_data_exposure", path="/get/2",
               headers={"Authorization": "Bearer any.forged.token"})["verdict"] == "confirmed"
    assert run(kind="sensitive_data_exposure", path="/get/2")["verdict"] == "not_confirmed"     # no credential -> 403, no card
    assert run(kind="sensitive_data_exposure", path="/get/1",
               headers={"Authorization": "Bearer any.forged.token"})["verdict"] == "not_confirmed"  # reachable, but no card


def _padding_cookie(last_byte: int, block_size: int = 16) -> str:
    """base64 of a fake IV block + one ciphertext block, the byte just before the last block set to `last_byte` -
    the one position `padding_oracle` tampers (pos = len - block_size - 1 = block_size - 1 here)."""
    import base64
    raw = bytearray(2 * block_size)
    raw[block_size - 1] = last_byte
    return base64.b64encode(bytes(raw)).decode()


def test_padding_oracle_confirms_a_split_between_valid_and_invalid_padding_classes():
    from secai.oracles import padding_oracle
    cookie = _padding_cookie(5)           # the real cookie's byte at the tampered position is 5: a value this fake app treats as valid

    def vuln(value):
        import base64
        raw = base64.b64decode(value)
        last = raw[15]
        return Resp(403, "Invalid CAPTCHA!") if last in (5, 2) else Resp(200, "Invalid padding")
    got = padding_oracle(vuln, cookie, tries=64)
    assert got.verdict == "confirmed" and got.kind == "cbc_padding_oracle"


def test_padding_oracle_abstains_when_every_tamper_lands_in_the_same_class():
    from secai.oracles import padding_oracle
    cookie = _padding_cookie(5)
    always_same = lambda value: Resp(200, "same answer regardless of the ciphertext")
    r = padding_oracle(always_same, cookie, tries=16)
    assert r.verdict == "not_confirmed" and "no split" in r.detail


def test_padding_oracle_abstains_on_a_non_base64_or_too_short_value():
    from secai.oracles import padding_oracle
    import base64
    bad_b64 = padding_oracle(lambda v: Resp(200, "x"), "not base64 at all!!", tries=4)
    assert bad_b64.verdict == "not_confirmed" and "not base64" in bad_b64.detail
    too_short = padding_oracle(lambda v: Resp(200, "x"), base64.b64encode(b"short").decode(), tries=4)
    assert too_short.verdict == "not_confirmed" and "too short" in too_short.detail


def test_padding_oracle_abstains_when_the_split_is_not_reproducible():
    from secai.oracles import padding_oracle
    cookie = _padding_cookie(5)
    calls = {"n": 0}

    def flaky(value):
        import base64
        raw = base64.b64decode(value)
        last = raw[15]
        calls["n"] += 1
        if last in (5, 2) and calls["n"] > 65:            # the "valid" class flips on its second try (verification call)
            return Resp(200, "Invalid padding")
        return Resp(403, "Invalid CAPTCHA!") if last in (5, 2) else Resp(200, "Invalid padding")
    r = padding_oracle(flaky, cookie, tries=64)
    assert r.verdict == "not_confirmed" and "not a reliable signal" in r.detail


# ---- cookie_missing_secure_flag (CWE-614) ----

def test_cookie_missing_secure_flag_confirms_only_when_the_attribute_is_absent_every_time():
    from secai.oracles import cookie_missing_secure_flag
    vuln = lambda: Resp(200, "ok", {"set-cookie": "session=abc123; Path=/; HttpOnly"})
    got = cookie_missing_secure_flag(vuln, "session")
    assert got.verdict == "confirmed" and got.kind == "cookie_missing_secure_flag" and "session" in got.detail

    safe = lambda: Resp(200, "ok", {"set-cookie": "session=abc123; Path=/; Secure; HttpOnly"})
    ok = cookie_missing_secure_flag(safe, "session")
    assert ok.verdict == "not_confirmed" and "already carries" in ok.detail

    missing = lambda: Resp(200, "ok", {"set-cookie": "other=xyz; Path=/"})
    absent = cookie_missing_secure_flag(missing, "session")
    assert absent.verdict == "not_confirmed" and "does not appear" in absent.detail


def test_cookie_missing_secure_flag_is_not_fooled_by_the_word_secure_inside_the_cookies_own_value():
    """A naive `'secure' in header.lower()` substring check would wrongly call this cookie safe: the VALUE contains
    the word, the attribute itself is never set. The real vulnerable shape (OWASP Benchmark's own "securecookie"
    test, e.g. BenchmarkTest01086: `set_cookie(cookie, value, secure=False, httponly=True)`) puts arbitrary,
    sometimes attacker-influenced text in the cookie's value - this must not let that text forge the flag."""
    from secai.oracles import cookie_missing_secure_flag
    near_miss = lambda: Resp(200, "ok", {"set-cookie": "session=secure_abc123_notasecureflag; Path=/; HttpOnly"})
    got = cookie_missing_secure_flag(near_miss, "session")
    assert got.verdict == "confirmed" and "secure_abc123" in got.detail


def test_cookie_missing_secure_flag_picks_the_named_cookies_own_entry_out_of_several():
    """Several Set-Cookie response headers, joined into one comma-separated string the way many simple header
    readers do it (legal: RFC 2616 lets multiple same-name headers be combined this way). One cookie here DOES
    carry Secure; the one actually asked about does not - the oracle must not let the other cookie's flag (or its
    Expires date's own comma) leak into this one's verdict."""
    from secai.oracles import cookie_missing_secure_flag
    header = "session=abc123; Path=/; Secure; HttpOnly, csrftoken=xyz789; Path=/; Expires=Wed, 21-Oct-2026 07:28:00 GMT"
    send = lambda: Resp(200, "ok", {"set-cookie": header})
    assert cookie_missing_secure_flag(send, "session").verdict == "not_confirmed"
    got = cookie_missing_secure_flag(send, "csrftoken")
    assert got.verdict == "confirmed" and "csrftoken" in got.detail


def test_cookie_missing_secure_flag_abstains_when_the_attribute_flips_between_calls():
    from secai.oracles import cookie_missing_secure_flag
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        return Resp(200, "ok", {"set-cookie": "session=abc; HttpOnly" if calls["n"] == 1 else "session=abc; Secure; HttpOnly"})
    r = cookie_missing_secure_flag(flaky, "session")
    assert r.verdict == "not_confirmed" and "already carries" in r.detail


def test_oracle_tool_wires_cookie_missing_secure_flag_end_to_end(tmp_path):
    from secai.agent import TargetHTTP

    def transport(req):
        if req["path"].startswith("/login"):
            return {"status": 200, "headers": [], "body": "ok"}
        return {"status": 200, "headers": [("Set-Cookie", "rememberMe=abc123; Path=/; HttpOnly")], "body": "welcome"}
    http = TargetHTTP(transport, {"login": {"path": "/login", "method": "POST"}, "users": {}}, budget=20, log_path=tmp_path / "r.log")
    tool = oracle_tool(http)
    out = json.loads(tool.handler({"kind": "cookie_missing_secure_flag", "identity": "none", "path": "/account",
                                   "cookie_name": "rememberMe"}).split("\n", 1)[1].rsplit("\n", 1)[0])
    assert out["verdict"] == "confirmed" and out["request_ids"]


# ---------------- self-consistency across every request/response oracle ----------------
# secai/pr_counterfactual.py's quote-check exists because an LLM can report a finding its own evidence does not back up.
# A deterministic oracle cannot hallucinate that way - `confirmed` is computed straight from Resp objects it was handed, never
# claimed by a model - but it CAN have a bug that confirms on no real signal (a comparison that is accidentally always true,
# say). The analogous self-consistency check here is: fed a target that answers every request with the byte-identical body,
# no oracle has anything to find a difference in, so none of them may report `confirmed`. This is a regression net across the
# whole module (a new oracle that forgets its own control/differential check trips it), not a per-oracle behaviour test -
# those already exist above and for every oracle not covered here.

def test_no_oracle_confirms_when_every_request_gets_the_identical_response():
    from secai.oracles import (command_injection, graphql_introspection, graphql_mutation_over_get, open_redirect,
                                path_traversal, ssrf, template_injection, xpath_injection)

    flat_text = "nothing here moves, " * 20
    flat = lambda *a, **k: Resp(200, flat_text)                        # noqa: E731 - same body whatever the request was
    home = Resp(200, flat_text)
    checks = {"reflection": reflection(flat, repeats=1), "sql_boolean": sql_boolean(flat, "a", repeats=1),
              "template_injection": template_injection(flat, repeats=1), "command_injection": command_injection(flat, repeats=1),
              "open_redirect": open_redirect(flat, repeats=1), "path_traversal": path_traversal(flat, repeats=1),
              "xpath_injection": xpath_injection(flat, "a", repeats=1), "ssrf": ssrf(flat, home, [22, 80], repeats=1),
              "graphql_introspection": graphql_introspection(flat, repeats=1),
              "graphql_mutation_over_get": graphql_mutation_over_get(flat, repeats=1)}
    confirmed = {name: r for name, r in checks.items() if r.verdict == "confirmed"}
    assert not confirmed, confirmed


def test_oracle_tool_wires_padding_oracle_end_to_end(tmp_path):
    """mallory's agent found a cookie it believes is base64 IV+ciphertext; code tampers it through the real budgeted transport, as the
    oracle_tool's `padding_oracle` kind - the model never flips bytes or classifies a response itself."""
    import base64
    from secai.agent import TargetHTTP
    cookie0 = _padding_cookie(5)

    def transport(req):
        if req["path"].startswith("/login"):
            return {"status": 200, "headers": [], "body": "ok"}
        cookie_header = req["headers"].get("Cookie", "")
        value = cookie_header.split("captcha=", 1)[1].split(";")[0] if "captcha=" in cookie_header else ""
        raw = base64.b64decode(value) if value else b""
        last = raw[15] if len(raw) > 15 else -1
        status, body = (403, "Invalid CAPTCHA!") if last in (5, 2) else (200, "Invalid padding")
        return {"status": status, "headers": [], "body": body}
    http = TargetHTTP(transport, {"login": {"path": "/login", "method": "POST"}, "users": {}}, budget=200, log_path=tmp_path / "r.log")
    tool = oracle_tool(http)
    out = json.loads(tool.handler({"kind": "padding_oracle", "identity": "none", "path": "/", "method": "POST",
                                   "cookie_name": "captcha", "cookie_value": cookie0, "tries": 64}).split("\n", 1)[1].rsplit("\n", 1)[0])
    assert out["verdict"] == "confirmed" and out["request_ids"]
