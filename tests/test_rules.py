"""Local Semgrep rules: the always-on set, the opt-in high-recall candidate set, and Bandit's eval/exec CWE fix."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

import secai.code_scan as cs
from secai.code_scan import CANDIDATE_RULES, LOCAL_RULES, parse_bandit, run_semgrep, scan_code

needs_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")


def _semgrep(config, source, tmp_path):
    (tmp_path / "app.py").write_text(source)
    proc = subprocess.run(["semgrep", "scan", "--config", str(config), "--no-git-ignore", "--json", "--quiet",
                           "--metrics=off", str(tmp_path)], capture_output=True, text=True)
    return sorted((r["check_id"].split(".")[-1], r["start"]["line"]) for r in json.loads(proc.stdout)["results"])


@needs_semgrep
@pytest.mark.parametrize("directory", [LOCAL_RULES, CANDIDATE_RULES])
def test_rule_sets_are_valid_semgrep_config(directory):
    proc = subprocess.run(["semgrep", "scan", "--config", str(directory), "--validate", "--metrics=off"],
                          capture_output=True, text=True)
    assert "0 configuration error" in proc.stdout + proc.stderr


@needs_semgrep
def test_cookie_rule_flags_missing_or_false_secure_only(tmp_path):
    src = ("def a(r):\n    r.set_cookie('k', 'v')\n"
           "def b(r):\n    r.set_cookie('k', 'v', secure=False)\n"
           "def c(r):\n    r.set_cookie('k', 'v', secure=True, httponly=True)\n")
    assert _semgrep(LOCAL_RULES, src, tmp_path) == [("flask-cookie-without-secure-flag", 2),
                                                    ("flask-cookie-without-secure-flag", 4)]


@needs_semgrep
def test_taint_candidates_follow_request_data_through_assignments_containers_and_sanitizers(tmp_path):
    src = ("import configparser\nfrom flask import request, redirect\n"
           "def direct():\n    eval(request.form.get('x'))\n"                        # line 4: found
           "def concat():\n    p = request.args.get('x')\n    s = 'a'\n    s += p\n    exec(f'{s}')\n"   # line 9: found
           "def container():\n    p = request.form.get('x')\n    c = configparser.ConfigParser()\n"
           "    c.set('s', 'k', p)\n    eval(c.get('s', 'k'))\n"                       # line 14: found via a propagator
           "def clean():\n    p = request.args.get('x')\n    eval('1 + 1')\n"          # constant: not found
           "def escaped(escape):\n    return escape(request.args.get('q'))\n"                 # XSS sanitizer: not found
           "def redirected(escape):\n    return redirect(escape(request.args.get('next')))\n")    # HTML escaping does not make a redirect safe
    found = _semgrep(CANDIDATE_RULES, src, tmp_path)
    assert found == [("flask-code-injection", 4), ("flask-code-injection", 9), ("flask-code-injection", 14),
                     ("flask-open-redirect", 21)]


def test_candidate_rules_are_a_separate_directory_the_default_never_loads():
    assert LOCAL_RULES != CANDIDATE_RULES and not (CANDIDATE_RULES / "python-security.yaml").exists()
    assert not any(p.parent == LOCAL_RULES for p in CANDIDATE_RULES.glob("*.yaml"))
    assert "HIGH RECALL AND LOW PRECISION" in (CANDIDATE_RULES / "python-taint.yaml").read_text()


def test_run_semgrep_loads_candidates_only_when_asked_and_never_over_a_custom_config(monkeypatch):
    seen = []

    class Done:
        stdout, stderr, returncode = json.dumps({"results": []}), "", 0

    monkeypatch.setattr(cs.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or Done())
    root = Path(".").resolve()
    run_semgrep(root, None)
    run_semgrep(root, None, candidates=True)
    run_semgrep(root, "p/python", candidates=True)
    configs = [[cmd[i + 1] for i, a in enumerate(cmd) if a == "--config"] for cmd in seen]
    assert configs == [[str(LOCAL_RULES)], [str(LOCAL_RULES), str(CANDIDATE_RULES)], ["p/python"]]


def test_scan_code_turns_candidates_on_with_an_llm_and_off_without(monkeypatch, tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    calls = []
    monkeypatch.setattr(cs, "run_semgrep", lambda root, cfg, candidates=False: calls.append(candidates) or ([], None))

    class Llm:
        def structured(self, system, user, schema):
            return schema(entry_points=[], verdicts=[], new_issues=[])

    scan_code(tmp_path, use_bandit=False, use_secrets=False)                                  # SAST only
    scan_code(tmp_path, llm=Llm(), use_bandit=False, use_secrets=False)                       # an LLM filters the results
    scan_code(tmp_path, use_bandit=False, use_secrets=False, candidate_rules=True)            # forced on
    scan_code(tmp_path, llm=Llm(), use_bandit=False, use_secrets=False, candidate_rules=False)
    assert calls == [False, True, True, False]


def test_bandit_eval_and_exec_are_code_injection_not_os_command_injection(tmp_path):
    (tmp_path / "a.py").write_text("eval(x)\nexec(y)\nh = md5(z)\n")
    def result(test_id, name, line, cwe):
        return {"filename": str(tmp_path / "a.py"), "test_id": test_id, "test_name": name, "line_number": line,
                "issue_severity": "MEDIUM", "issue_text": "t", "issue_cwe": {"id": cwe}}
    data = {"results": [result("B307", "blacklist", 1, 78), result("B102", "exec_used", 2, 78),
                        result("B324", "hashlib", 3, 327), result("B602", "subprocess_popen_with_shell_equals_true", 3, 78)]}
    cwes = {f.rule_id.split(":")[0]: f.cwe for f in parse_bandit(data, tmp_path.resolve())}
    assert cwes == {"B307": "CWE-94", "B102": "CWE-94", "B324": "CWE-327", "B602": "CWE-78"}   # real shell calls keep CWE-78


def test_bandit_import_checks_are_not_findings(tmp_path):
    """B404 flags the `import subprocess` line itself; it must not become a CWE-78 finding (B602 etc. report the calls)."""
    (tmp_path / "a.py").write_text("import subprocess\n")
    row = lambda tid, name, line: {"filename": str(tmp_path / "a.py"), "test_id": tid, "test_name": name, "line_number": line,
                                   "issue_severity": "LOW", "issue_text": "t", "issue_cwe": {"id": 78}}
    data = {"results": [row("B404", "blacklist", 1), row("B602", "subprocess_popen_with_shell_equals_true", 3)]}
    assert [f.rule_id.split(":")[0] for f in parse_bandit(data, tmp_path.resolve())] == ["B602"]


@needs_semgrep
def test_jwt_rule_flags_unverified_decodes_only(tmp_path):
    src = ("import jwt\n"
           "def a(t): return jwt.decode(t, verify=False)\n"
           "def b(t): return jwt.decode(t, key, algorithms=['HS256'], options={'verify_signature': False})\n"
           "def c(t): return jwt.decode(t, key, algorithms=['HS256'])\n"
           "def d(t): return jwt.decode(t, key, algorithms=['none'])\n")
    assert _semgrep(LOCAL_RULES, src, tmp_path) == [("jwt-signature-not-verified", 2), ("jwt-signature-not-verified", 3),
                                                    ("jwt-signature-not-verified", 5)]


def test_minified_and_bundled_files_are_recognised(tmp_path):
    from secai.code_scan import is_bundled
    (tmp_path / "jquery.min.js").write_text("x=1")
    (tmp_path / "loader.js").write_text("(function(){" + "a=1;" * 300 + "})()")            # one 1.2 KB line: under the limit
    (tmp_path / "long.js").write_text("(function(){" + "a=1;" * 3000 + "})()\n")            # a 12 KB line
    (tmp_path / "app.js").write_text("const a = 1;\n" * 400)
    (tmp_path / "app.py").write_text("x = 1\n" * 10)
    assert is_bundled(tmp_path / "jquery.min.js") and is_bundled(tmp_path / "long.js")
    assert not is_bundled(tmp_path / "app.js") and not is_bundled(tmp_path / "app.py") and not is_bundled(tmp_path / "loader.js")


@needs_semgrep
def test_findings_in_bundled_files_are_left_out(tmp_path):
    (tmp_path / "vendor_lib.js").write_text("var f=function(x){return eval(x)};" * 200 + "\n")
    (tmp_path / "app.py").write_text("import pickle\ndef f(b): return pickle.loads(b)\n")
    r = scan_code(tmp_path, llm=None, use_bandit=False, use_secrets=False)
    assert {f.file for f in r.findings} == {"app.py"}
    assert any("minified or bundled" in e for e in r.tool_errors)


@needs_semgrep
def test_python_api_misuse_rules_added_after_the_dvpwa_dsvw_round(tmp_path):
    src = ("import lxml.etree, xml.sax, xml.sax.handler\n"
           "from jinja2 import Environment\n"
           "from aiohttp import web\n"
           "def a(): return lxml.etree.XMLParser(load_dtd=True, resolve_entities=True)\n"             # 4  XXE
           "def b(p): p.setFeature(xml.sax.handler.feature_external_ges, True)\n"                    # 5  XXE
           "def c(r, n): return r.xpath(\"//u[n='%s']\" % n)\n"                                      # 6  XPath
           "def d(r, n):\n    q = f\"//u[n='{n}']\"\n    return lxml.etree.XPath(q)\n"               # 8  XPath (variable)
           "def e(r): return r.xpath(\"//u[n='x']\")\n"                                              # 10 fine
           "def f(): return Environment(autoescape=False)\n"                                        # 11 autoescape
           "def g(): return Environment(autoescape=True)\n"                                         # 12 fine
           "def h(): return web.Application(debug=True)\n"                                          # 13 debug
           "def i(t): return render_template_string(t)\n"                                           # 14 SSTI
           "def j(): return render_template_string('<p>hi</p>')\n")                                 # 15 fine
    got = {(r, ln) for r, ln in _semgrep(LOCAL_RULES, src, tmp_path)}
    want = {("xml-external-entities-enabled", 4), ("xml-external-entities-enabled", 5), ("xpath-built-from-string", 6), ("xpath-built-from-string", 8),
            ("jinja2-autoescape-disabled", 11), ("web-framework-debug-true", 13), ("render-template-string-non-literal", 14)}
    assert want <= got and not any(ln in (10, 12, 15) for _, ln in got)


@needs_semgrep
def test_javascript_rules_added_after_the_dvna_round(tmp_path):
    (tmp_path / "app.js").write_text(
        "const libxmljs = require('libxmljs'); const serialize = require('node-serialize'); const session = require('express-session');\n"
        "function a(req, db) { var q = \"SELECT * FROM U WHERE l='\" + req.body.l + \"'\"; return db.sequelize.query(q, {}); }\n"       # 2
        "function b(req) { return libxmljs.parseXmlString(req.body.x, {noent: true}); }\n"                                          # 3
        "function c(req) { return serialize.unserialize(req.body.d); }\n"                                                           # 4
        "app.use(session({ secret: 'keyboard cat', resave: false }));\n"                                                            # 5
        "function d(req, db) { return db.sequelize.query('SELECT 1', {}); }\n"                                                      # 6 fine
        "function e(req) { return libxmljs.parseXmlString(req.body.x, {noent: false}); }\n"                                         # 7 fine
        "app.use(session({ secret: process.env.SECRET }));\n")                                                                      # 8 fine
    proc = subprocess.run(["semgrep", "scan", "--config", str(LOCAL_RULES), "--no-git-ignore", "--json", "--quiet", "--metrics=off", str(tmp_path)],
                          capture_output=True, text=True)
    got = {(r["check_id"].split(".")[-1], r["start"]["line"]) for r in json.loads(proc.stdout)["results"]}
    assert {("js-sql-query-from-built-string", 2), ("js-xml-external-entities-enabled", 3), ("js-unsafe-unserialize", 4),
            ("js-express-session-literal-secret", 5)} <= got
    assert not any(ln in (6, 7, 8) for _, ln in got)


@needs_semgrep
def test_candidate_taint_rules_know_django_aiohttp_fastapi_and_http_server_sources(tmp_path):
    src = ("def django_view(request):\n    return open(request.GET['f']).read()\n"                               # 2
           "async def aio(request):\n    return open(request.query['f']).read()\n"                              # 4
           "@app.get('/run/{name}')\ndef fast(name):\n    return open(name).read()\n"                           # 7
           "class H:\n    def do_GET(self):\n        open(self.path)\n"                                         # 10
           "def safe(request):\n    return open('/etc/hostname').read()\n"                                     # 12 constant
           "@app.get('/x')\ndef other(self, db):\n    return open('/etc/hostname').read()\n")                  # 15 constant
    got = {ln for r, ln in _semgrep(CANDIDATE_RULES, src, tmp_path) if r == "flask-path-traversal"}
    assert {2, 4, 7, 10} <= got and not got & {12, 15}


@needs_semgrep
def test_candidate_taint_rules_for_express(tmp_path):
    (tmp_path / "app.js").write_text(
        "const { exec } = require('child_process');\n"
        "function a(req, res, db) { db.query(\"SELECT * FROM U WHERE l='\" + req.body.l + \"'\"); }\n"                  # 2 SQL
        "function b(req, res) { exec('ping ' + req.body.address); }\n"                                                 # 3 command
        "function c(req, res) { res.redirect(req.query.url); }\n"                                                      # 4 redirect
        "function d(req, res) { res.send('hello ' + req.query.name); }\n"                                              # 5 XSS
        "function e(req, res, db) { db.query('SELECT 1 WHERE id=' + parseInt(req.body.id)); }\n"                       # 6 sanitised
        "function f(req, res) { exec('ls'); }\n")                                                                      # 7 constant
    proc = subprocess.run(["semgrep", "scan", "--config", str(CANDIDATE_RULES / "javascript-taint.yaml"), "--no-git-ignore", "--json", "--quiet", "--metrics=off", str(tmp_path)],
                          capture_output=True, text=True)
    got = {(r["check_id"].split(".")[-1], r["start"]["line"]) for r in json.loads(proc.stdout)["results"]}
    assert {("express-sql-injection", 2), ("express-command-injection", 3), ("express-open-redirect", 4), ("express-xss", 5)} <= got
    assert not any(ln in (6, 7) for _, ln in got)


def _semgrep_java(config, source, tmp_path):
    (tmp_path / "App.java").write_text(source)
    proc = subprocess.run(["semgrep", "scan", "--config", str(config), "--no-git-ignore", "--json", "--quiet",
                           "--metrics=off", str(tmp_path)], capture_output=True, text=True)
    return sorted((r["check_id"].split(".")[-1], r["start"]["line"]) for r in json.loads(proc.stdout)["results"])


@needs_semgrep
def test_java_pattern_rules_flag_weak_algorithms_and_not_strong_ones(tmp_path):
    src = ("class A {\n"
           "  void a() throws Exception { javax.crypto.Cipher.getInstance(\"DES/ECB/PKCS5Padding\"); }\n"
           "  void b() throws Exception { javax.crypto.Cipher.getInstance(\"AES/GCM/NoPadding\"); }\n"
           "  void c() throws Exception { java.security.MessageDigest.getInstance(\"SHA-1\"); }\n"
           "  void d() throws Exception { java.security.MessageDigest.getInstance(\"SHA-256\"); }\n"
           "  void e() { new java.util.Random(); }\n"
           "  void f(javax.servlet.http.Cookie k) { k.setSecure(false); k.setSecure(true); }\n}\n")
    assert _semgrep_java(LOCAL_RULES, src, tmp_path) == [
        ("java-cookie-without-secure", 7), ("java-insecure-random", 6), ("java-weak-cipher", 2), ("java-weak-hash", 4)]


@needs_semgrep
def test_java_sql_injection_concat_flags_direct_and_one_hop_only(tmp_path):
    """java-sql-injection-concat (added after measuring on OWASP BenchmarkJava, see docs/changelog.md): a narrow,
    non-taint sink rule so SQLi is caught without an LLM pass. It must fire on a direct concatenation and on one
    variable hop, but not on a parameterised query or a query built from a constant - those are indistinguishable
    from safe code without real dataflow, which is why the broader version stays in rules-candidates/java-taint.yaml."""
    src = ("import javax.servlet.http.*;\nimport java.sql.*;\nclass A {\n"
           "  void direct(HttpServletRequest r, Statement s) throws Exception {\n"
           "    s.executeQuery(\"SELECT * FROM t WHERE id=\" + r.getParameter(\"id\"));\n  }\n"                 # 5
           "  void onehop(HttpServletRequest r, Statement s) throws Exception {\n"
           "    String id = r.getParameter(\"id\");\n    String sql = \"SELECT * FROM t WHERE id=\" + id;\n"
           "    s.executeQuery(sql);\n  }\n"                                                                    # 10
           "  void prepared(HttpServletRequest r, Connection c) throws Exception {\n"
           "    PreparedStatement ps = c.prepareStatement(\"SELECT * FROM t WHERE id=?\");\n"
           "    ps.setString(1, r.getParameter(\"id\"));\n  }\n"
           "  void constant(Statement s) throws Exception {\n    s.executeQuery(\"SELECT * FROM t WHERE id=1\");\n  }\n}\n")
    assert _semgrep_java(LOCAL_RULES, src, tmp_path) == [("java-sql-injection-concat", 5), ("java-sql-injection-concat", 8)]


@needs_semgrep
def test_java_command_injection_concat_flags_direct_and_one_hop_only(tmp_path):
    src = ("import javax.servlet.http.*;\nclass A {\n"
           "  void direct(HttpServletRequest r, Runtime rt) throws Exception {\n"
           "    rt.exec(\"ping \" + r.getParameter(\"host\"));\n  }\n"                                          # 4
           "  void onehop(HttpServletRequest r, Runtime rt) throws Exception {\n"
           "    String host = r.getParameter(\"host\");\n    String cmd = \"ping \" + host;\n    rt.exec(cmd);\n  }\n"  # 8
           "  void constant(Runtime rt) throws Exception {\n    rt.exec(\"ping -c 1 localhost\");\n  }\n}\n")
    assert _semgrep_java(LOCAL_RULES, src, tmp_path) == [("java-command-injection-concat", 4), ("java-command-injection-concat", 7)]


@needs_semgrep
def test_java_path_traversal_concat_flags_direct_and_one_hop_only(tmp_path):
    src = ("import javax.servlet.http.*;\nimport java.io.*;\nclass A {\n"
           "  void direct(HttpServletRequest r) throws Exception {\n"
           "    File f = new File(\"/var/data/\" + r.getParameter(\"name\"));\n  }\n"                           # 5
           "  void onehop(HttpServletRequest r) throws Exception {\n"
           "    String name = r.getParameter(\"name\");\n    String p = \"/var/data/\" + name;\n    File f = new File(p);\n  }\n"  # 9
           "  void safe(HttpServletRequest r) throws Exception {\n"
           "    File base = new File(\"/var/data/\");\n"
           "    File f = new File(base, new File(r.getParameter(\"name\")).getName());\n  }\n"
           "  void constant() throws Exception {\n    File f = new File(\"/var/data/fixed.txt\");\n  }\n}\n")
    assert _semgrep_java(LOCAL_RULES, src, tmp_path) == [("java-path-traversal-concat", 5), ("java-path-traversal-concat", 8)]


@needs_semgrep
def test_java_sql_and_command_injection_concat_already_ignore_the_idiomatic_safe_forms(tmp_path):
    """Investigated this round whether java-sql-injection-concat/java-command-injection-concat need a pattern-not
    exclusion for PreparedStatement placeholders / ProcessBuilder argument arrays (the real idiomatic Java fixes,
    analogous to shlex.quote in Python). Both rules already get this right by construction, with no change needed:
    they only match when the SQL or command text itself is built by string concatenation, so a PreparedStatement
    with a '?' placeholder (value bound separately via setString) and a ProcessBuilder command list built from
    SEPARATE array elements (never concatenated into one string) are not matched - confirmed here as a regression
    test. Note a PreparedStatement whose own query TEXT is concatenated is still correctly flagged: the class name
    alone is not a sanitizer, so no blanket 'uses PreparedStatement' exclusion was added - that would have hidden
    a real vulnerability."""
    src = ("import javax.servlet.http.*;\nimport java.sql.*;\nimport java.util.*;\nclass A {\n"
           "  void safeSql(Connection c, HttpServletRequest r) throws Exception {\n"
           "    PreparedStatement ps = c.prepareStatement(\"SELECT * FROM users WHERE name = ?\");\n"
           "    ps.setString(1, r.getParameter(\"name\"));\n    ps.executeQuery();\n  }\n"
           "  void unsafePrepared(Connection c, HttpServletRequest r) throws Exception {\n"
           "    PreparedStatement ps = c.prepareStatement(\"SELECT * FROM users WHERE name = '\" + r.getParameter(\"name\") + \"'\");\n"
           "    ps.executeQuery();\n  }\n"
           "  void safeCmd(HttpServletRequest r) throws Exception {\n"
           "    List<String> cmd = new ArrayList<>();\n    cmd.add(\"grep\");\n"
           "    cmd.add(r.getParameter(\"pattern\"));\n    cmd.add(\"/var/log/app.log\");\n"
           "    ProcessBuilder pb = new ProcessBuilder(cmd);\n    pb.start();\n  }\n}\n")
    got = _semgrep_java(LOCAL_RULES, src, tmp_path)
    assert ("java-sql-injection-concat", 11) in got
    assert not any(check == "java-sql-injection-concat" and ln in (6, 7, 8) for check, ln in got)
    assert not any(check == "java-command-injection-concat" for check, ln in got)


@needs_semgrep
def test_java_taint_rules_need_request_data_to_reach_the_sink(tmp_path):
    src = ("import javax.servlet.http.*;\nclass A {\n"
           "  void bad(HttpServletRequest r, java.sql.Statement s) throws Exception {\n"
           "    String id = r.getParameter(\"id\");\n"
           "    s.executeQuery(\"select * from t where id=\" + id);\n  }\n"
           "  void good(HttpServletRequest r, java.sql.Statement s) throws Exception {\n"
           "    s.executeQuery(\"select * from t where id=1\");\n  }\n"
           "  void numeric(HttpServletRequest r, java.sql.Statement s) throws Exception {\n"
           "    int id = Integer.parseInt(r.getParameter(\"id\"));\n"
           "    s.executeQuery(\"select * from t where id=\" + id);\n  }\n}\n")
    assert _semgrep_java(CANDIDATE_RULES, src, tmp_path) == [("java-sql-injection", 5)]


def _semgrep_go(config, source, tmp_path):
    (tmp_path / "app.go").write_text(source)
    proc = subprocess.run(["semgrep", "scan", "--config", str(config), "--no-git-ignore", "--json", "--quiet",
                           "--metrics=off", str(tmp_path)], capture_output=True, text=True)
    return sorted((r["check_id"].split(".")[-1], r["start"]["line"]) for r in json.loads(proc.stdout)["results"])


@needs_semgrep
def test_go_weak_hash_flags_md5_and_sha1_not_sha256(tmp_path):
    src = ("package main\nimport (\n  \"crypto/md5\"\n  \"crypto/sha1\"\n  \"crypto/sha256\"\n)\n"
           "func a() { h := md5.New(); _ = h }\n"                         # 7
           "func b(d []byte) [20]byte { return sha1.Sum(d) }\n"           # 8
           "func c(d []byte) [32]byte { return sha256.Sum256(d) }\n")     # 9 safe
    assert _semgrep_go(LOCAL_RULES, src, tmp_path) == [("go-weak-hash", 7), ("go-weak-hash", 8)]


@needs_semgrep
def test_go_insecure_random_flags_math_rand_not_crypto_rand(tmp_path):
    src = ("package main\nimport (\n  crand \"crypto/rand\"\n  \"math/rand\"\n)\n"
           "func a() int { return rand.Intn(1000000) }\n"                            # 6 insecure
           "func b() []byte { buf := make([]byte, 16); crand.Read(buf); return buf }\n")  # 7 safe (crypto/rand)
    assert _semgrep_go(LOCAL_RULES, src, tmp_path) == [("go-insecure-random", 6)]


@needs_semgrep
def test_go_tls_insecure_skip_verify_flags_literal_true_only(tmp_path):
    src = ("package main\nimport (\n  \"crypto/tls\"\n  \"net/http\"\n)\n"
           "func bad() *http.Transport { return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} }\n"  # 6
           "func good() *http.Transport { return &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}} }\n"  # 7 safe
           "func adversarial(skip bool) *http.Transport { return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: skip}} }\n")  # 8 near-miss: not a literal
    assert _semgrep_go(LOCAL_RULES, src, tmp_path) == [("go-tls-insecure-skip-verify", 6)]


@needs_semgrep
def test_go_sql_injection_concat_flags_sprintf_and_direct_concat_not_placeholders(tmp_path):
    """go-sql-injection-concat (modeled on python-security.yaml's sql-string-formatting): a non-taint, syntactic
    rule - it fires on fmt.Sprintf or "..."+x string construction handed to Query/Exec regardless of where the
    value comes from, and never on a parameterised placeholder ("?") or a query assigned through an intermediate
    variable (left for future taint work, same limitation java-sql-injection-concat documents for Java)."""
    src = ("package main\nimport (\n  \"database/sql\"\n  \"fmt\"\n)\n"
           "func direct(db *sql.DB, id string) (*sql.Rows, error) {\n"
           "  return db.Query(fmt.Sprintf(\"SELECT * FROM users WHERE id = %s\", id))\n}\n"                 # 7 insecure
           "func viaVar(db *sql.DB, name string) (*sql.Rows, error) {\n"
           "  q := \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n  return db.Query(q)\n}\n"        # 11 not flagged: one hop through a variable
           "func concatDirect(db *sql.DB, name string) (*sql.Rows, error) {\n"
           "  return db.Query(\"SELECT * FROM users WHERE name = '\"+name+\"'\", nil)\n}\n"                 # 14 insecure
           "func parameterised(db *sql.DB, id string) (*sql.Rows, error) {\n"
           "  return db.Query(\"SELECT * FROM users WHERE id = ?\", id)\n}\n"                                # 17 safe
           "func constant(db *sql.DB) (*sql.Rows, error) {\n  return db.Query(\"SELECT * FROM users\")\n}\n")  # 19 safe
    assert _semgrep_go(LOCAL_RULES, src, tmp_path) == [("go-sql-injection-concat", 7), ("go-sql-injection-concat", 14)]


@needs_semgrep
def test_go_command_injection_shell_flags_dynamic_shell_string_not_argv_or_constants(tmp_path):
    """go-command-injection-shell (modeled on python-security.yaml's subprocess-shell-true): os/exec never invokes
    a shell on its own, so the risky-by-construction pattern is spelling out "sh"/"bash" -c with a command string
    built by Sprintf/concatenation; passing arguments separately (no shell) or a literal command is not flagged."""
    src = ("package main\nimport (\n  \"fmt\"\n  \"os/exec\"\n)\n"
           "func direct(host string) ([]byte, error) {\n"
           "  cmd := exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"ping -c 1 %s\", host))\n  return cmd.Output()\n}\n"  # 7 insecure
           "func concatDirect(host string) ([]byte, error) {\n"
           "  cmd := exec.Command(\"bash\", \"-c\", \"ping -c 1 \"+host)\n  return cmd.Output()\n}\n"               # 11 insecure
           "func noShell(host string) ([]byte, error) {\n"
           "  cmd := exec.Command(\"ping\", \"-c\", \"1\", host)\n  return cmd.Output()\n}\n"                       # 14 safe: no shell, argv
           "func constantShell() ([]byte, error) {\n"
           "  cmd := exec.Command(\"sh\", \"-c\", \"ping -c 1 localhost\")\n  return cmd.Output()\n}\n")            # 17 safe: literal command
    assert _semgrep_go(LOCAL_RULES, src, tmp_path) == [("go-command-injection-shell", 7), ("go-command-injection-shell", 11)]


@needs_semgrep
def test_go_zip_slip_flags_unstripped_name_not_filepath_base(tmp_path):
    """go-zip-slip (idea from gosec's public G305, CWE-22): a zip entry's Name is attacker-controlled data from
    inside the archive, so joining it straight into a destination path is risky by construction. filepath.Base
    (the idiomatic fix - it strips any directory component) is recognised as a sanitizer and excluded, same as
    this file's new go-decompression-bomb rule recognises io.LimitReader below."""
    src = ("package main\nimport (\n  \"archive/zip\"\n  \"os\"\n  \"path/filepath\"\n)\n"
           "func bad(zr *zip.Reader, dest string) {\n"
           "  for _, f := range zr.File {\n"                                           # 8 insecure (match starts at the for loop)
           "    p := filepath.Join(dest, f.Name)\n"
           "    out, _ := os.Create(p)\n    _ = out\n  }\n}\n"
           "func safe(zr *zip.Reader, dest string) {\n"
           "  for _, f := range zr.File {\n"                                           # 15 safe: stripped with filepath.Base
           "    p := filepath.Join(dest, filepath.Base(f.Name))\n"
           "    out, _ := os.Create(p)\n    _ = out\n  }\n}\n"
           "type user struct{ Name string }\n"
           "func unrelated(u user, base string) string {\n"
           "  return filepath.Join(base, u.Name)\n}\n")                                # 21 safe: not inside a zip.File range loop
    assert _semgrep_go(LOCAL_RULES, src, tmp_path) == [("go-zip-slip", 8)]


@needs_semgrep
def test_go_decompression_bomb_flags_unbounded_copy_not_limit_reader(tmp_path):
    """go-decompression-bomb (idea from gosec's public G110, CWE-409): io.Copy reading straight from a
    gzip.NewReader with no size limit lets a small compressed input expand without bound. One-hop: the reader
    variable is tracked from gzip.NewReader to the next io.Copy call only, same one-assignment-hop limit as
    python-security.yaml's xpath-built-from-string. io.LimitReader around the reader is recognised as the fix."""
    src = ("package main\nimport (\n  \"compress/gzip\"\n  \"io\"\n  \"os\"\n)\n"
           "func bad(r io.Reader) {\n"
           "  gz, err := gzip.NewReader(r)\n  if err != nil { return }\n"              # 8 insecure (match starts at gzip.NewReader)
           "  out, _ := os.Create(\"/tmp/x\")\n"
           "  io.Copy(out, gz)\n}\n"
           "func safe(r io.Reader) {\n"
           "  gz, err := gzip.NewReader(r)\n  if err != nil { return }\n"              # 14 safe: bounded with io.LimitReader
           "  out, _ := os.Create(\"/tmp/x\")\n"
           "  io.Copy(out, io.LimitReader(gz, 10<<20))\n}\n"
           "func unrelated(w io.Writer, r io.Reader) {\n  io.Copy(w, r)\n}\n")          # 19 safe: no gzip.NewReader in sight
    assert _semgrep_go(LOCAL_RULES, src, tmp_path) == [("go-decompression-bomb", 8)]


@needs_semgrep
def test_subprocess_shell_true_does_not_flag_shlex_quote_wrapped_arguments(tmp_path):
    """subprocess-shell-true's pattern-not-regex added this round: the idea (not the code) is Semgrep's own public
    taint-tracking design concept of a sanitizer. shlex.quote(...) wrapping an interpolated piece of a shell=True
    command is the standard, one-hop-detectable fix, so a call containing it is excluded even though the rule
    still fires on every other shell=True call regardless of where the unquoted value comes from."""
    src = ("import shlex\nimport subprocess\n"
           "def a(name): subprocess.call(\"echo \" + name, shell=True)\n"                        # 3 insecure
           "def b(name): subprocess.run(f\"echo {name}\", shell=True)\n"                          # 4 insecure
           "def c(name): subprocess.call(\"echo \" + shlex.quote(name), shell=True)\n"            # 5 safe: quoted
           "def d(name): subprocess.run(\"echo \" + shlex.quote(name), shell=True)\n")            # 6 safe: quoted
    assert _semgrep(LOCAL_RULES, src, tmp_path) == [("subprocess-shell-true", 3), ("subprocess-shell-true", 4)]


@needs_semgrep
def test_js_command_injection_ignores_execfile_spawn_arrays_and_shell_quote(tmp_path):
    """js-command-injection targets exec/execSync (which run the string through a shell); execFile/spawn with an
    argument ARRAY never invoke a shell, so they were never matched by this rule at all - confirmed here rather
    than widened, since that is the real idiomatic Node fix and is already a one-hop-recognisable distinction by
    construction. The one addition this round is a pattern-not-regex for the npm shell-quote package's quote(),
    textually adjacent in the same call, same technique as python-security.yaml's shlex.quote exclusion - Node has
    no stdlib equivalent of shlex, so unlike Python this is a narrower, package-specific idiom, not stdlib-wide."""
    (tmp_path / "app.js").write_text(
        "const { exec, execSync, execFile, spawn } = require('child_process');\n"
        "const { quote } = require('shell-quote');\n"
        "function a(req) { exec('ls ' + req.query.dir); }\n"                              # 3 insecure
        "function b(req) { execSync(`grep ${req.body.pattern} /var/log/app.log`); }\n"    # 4 insecure
        "function c(req) { execFile('ls', ['-la', req.query.dir]); }\n"                   # 5 safe: array, no shell
        "function d(req) { spawn('grep', [req.body.pattern, '/var/log/app.log']); }\n"     # 6 safe: array, no shell
        "function e(req) { exec('ls ' + quote([req.query.dir])); }\n")                     # 7 safe: quoted
    proc = subprocess.run(["semgrep", "scan", "--config", str(LOCAL_RULES), "--no-git-ignore", "--json", "--quiet",
                           "--metrics=off", str(tmp_path)], capture_output=True, text=True)
    got = {(r["check_id"].split(".")[-1], r["start"]["line"]) for r in json.loads(proc.stdout)["results"]}
    assert {("js-command-injection", 3), ("js-command-injection", 4)} <= got
    assert not any(ln in (5, 6, 7) for _, ln in got)

