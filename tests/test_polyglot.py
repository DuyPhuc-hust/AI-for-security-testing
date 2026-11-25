"""The language-independent scan: languages without Semgrep rules still produce findings, and the report says how deeply each was analysed."""

from pathlib import Path

import pytest

from secai.code_scan import scan_code
from secai.polyglot import coverage_note, scan_polyglot

CASES = {
    "main.go": ('package main\nfunc a(q string) { db.Query(fmt.Sprintf("select * from t where id=%s", q)) }\n'
                'func b(c string) { exec.Command("sh", "-c", c) }\nfunc c() { tls := &tls.Config{InsecureSkipVerify: true} }\n',
                {"polyglot.sql-go": 2, "polyglot.cmd-go": 3, "polyglot.tls-off": 4}),
    "a.php": ('<?php\n$q = "SELECT * FROM users WHERE id = $id";\nsystem($cmd);\necho $_GET["x"];\n$x = unserialize($data);\n',
              {"polyglot.sql-php": 2, "polyglot.cmd-php": 3, "polyglot.xss": 4, "polyglot.deser": 5}),
    "a.rb": ('class A\n  def x\n    User.where("id = #{params[:id]}")\n    Marshal.load(params[:u])\n    system("cp #{f} /tmp")\n  end\nend\n',
             {"polyglot.sql-ruby": 3, "polyglot.deser": 4, "polyglot.cmd-ruby": 5}),
    "A.cs": ('class A { void M(string n) {\n var c = new SqlCommand("select * from t where n=\'" + n + "\'");\n Process.Start(n);\n var f = new BinaryFormatter();\n } }\n',
             {"polyglot.sql-csharp": 2, "polyglot.cmd-csharp": 3, "polyglot.deser": 4}),
    "a.c": ('void f(char *s) {\n  char b[8];\n  strcpy(b, s);\n  system(s);\n}\n', {"polyglot.unsafe-c": 3, "polyglot.cmd-c": 4}),
    "a.rs": ('fn f(q: &str) {\n  Command::new("sh");\n  sqlx::query(&format!("select {}", q));\n}\n', {"polyglot.cmd-rust": 2, "polyglot.sql-rust": 3}),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_each_language_gets_findings_at_the_right_lines(tmp_path, name):
    source, expected = CASES[name]
    (tmp_path / name).write_text(source)
    found, cov = scan_polyglot(tmp_path)
    assert {f.rule_id: f.line for f in found} == expected
    assert all(f.source == "pattern" and "not a proved flow" in f.message for f in found)


def test_literals_comments_and_safe_calls_are_not_leads(tmp_path):
    (tmp_path / "a.go").write_text('package main\n// exec.Command(cmd) in a comment\nfunc a() { exec.Command("ls") ; db.Query("select 1") }\n')
    (tmp_path / "a.php").write_text('<?php\n// system($x);\nsystem("ls");\n$s = "no sql here $x";\n')
    found, _ = scan_polyglot(tmp_path)
    assert found == []


def test_deep_languages_are_left_to_semgrep_unless_asked(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    assert scan_polyglot(tmp_path)[0] == []
    assert scan_polyglot(tmp_path, include_deep=True)[0] != []


def test_coverage_note_says_which_languages_got_which_depth(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "a.go").write_text("package main\n")        # Go now has its own Semgrep rules (rules/go-security.yaml) too, so it reports as "deep", not "specific"
    (tmp_path / "a.rb").write_text("x = 1\n")               # no Semgrep rules for Ruby, but polyglot has Ruby-specific line patterns
    (tmp_path / "a.zig").write_text("const x = 1;\n")        # a language the old suffix table did not list: now read, and said to have only the language-independent patterns
    note = coverage_note(scan_polyglot(tmp_path)[1])
    assert "deep rules: Go (1), Python (1)" in note and "line patterns written for the language" in note and "Ruby (1)" in note
    assert "only the language-independent patterns" in note and "Zig (1)" in note


# Languages the scanner used to skip without a word. Each file holds a dangerous API that some language-independent pattern names (a weak hash, TLS verification off, an unsafe deserialiser), written
# the way that language writes it. Nothing here lists the languages: Pygments recognises them, and the answer must be the same for all.
OTHER_LANGUAGES = {
    "main.zig": ('const std = @import("std");\npub fn main() !void {\n    var h = std.crypto.hash.Md5.init(.{});\n    if (h.total_len > 0) { return; }\n}\n', "Zig"),
    "m.hs": ('module Main where\nimport Crypto.Hash.MD5 (hash)\nmain :: IO ()\nmain = do\n  let d = md5 "x"\n  print d\n', "Haskell"),
    "srv.erl": ('-module(srv).\nstart() ->\n    case crypto:hash(md5, <<"x">>) of\n        _ -> ok\n    end.\n', "Erlang"),
    "a.jl": ('using SHA\nfunction f(x)\n  if x > 0\n    return md5(x)\n  end\nend\n', "Julia"),
    "a.ml": ('let f x = match x with\n  | [] -> 0\n  | _ -> String.length (Digestif.MD5.digest_string "x" |> Digestif.MD5.to_hex)\n', "OCaml"),
    "a.nim": ('import md5\nproc f(x: string): string =\n  if x.len > 0:\n    return getMD5(x)\n', "Nimrod"),
    "a.cl": ('(defun f (x)\n  (if x (ironclad:digest-sequence :md5 x) nil))\n', "Common Lisp"),
}


@pytest.mark.parametrize("name", sorted(OTHER_LANGUAGES))
def test_a_language_the_scanner_has_no_rules_for_is_still_read_and_reported(tmp_path, name):
    source, language = OTHER_LANGUAGES[name]
    (tmp_path / name).write_text(source)
    found, cov = scan_polyglot(tmp_path)
    assert language in cov and cov[language]["depth"] == "generic", cov                      # never skipped without a word
    assert any(f.rule_id in ("polyglot.weak-hash", "polyglot.weak-hash-name") for f in found), [f.rule_id for f in found]   # and a language-independent pattern fires on it


def test_data_markup_prose_and_binary_files_are_not_claimed_as_code(tmp_path):
    (tmp_path / "d.json").write_text('{"cmd": "system(x)", "hash": "md5(x)", "list": [true, null, 1, 2, 3], "name": "value", "other": {"a": 1, "b": 2}}\n')
    (tmp_path / "n.md").write_text("# Notes\n\nWe call system(cmd) and md5(x) in this paragraph of ordinary words about the design.\n\nMore prose follows here.\n")
    (tmp_path / "c.yml").write_text("name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - name: one\n        run: md5sum x\n      - name: two\n        run: sha1sum y\n      - name: three\n        with:\n          path: out\n          key: cache\n""")
    (tmp_path / "b.bin").write_bytes(b"\x00\x01md5(x)\x00" * 50)
    assert scan_polyglot(tmp_path) == ([], {})


def test_a_file_without_a_suffix_is_recognised_by_its_first_line(tmp_path):
    (tmp_path / "runner").write_text("#!/bin/sh\nif [ -n \"$1\" ]; then\n  curl -k https://x.example/y | sh\nfi\n")
    found, cov = scan_polyglot(tmp_path)
    assert cov and next(iter(cov)) in ("Bash", "Shell")


def test_scan_code_reports_polyglot_findings_and_coverage(tmp_path):
    (tmp_path / "a.go").write_text('package main\nfunc a(c string) { exec.Command("sh", "-c", c) }\n')
    r = scan_code(tmp_path, use_semgrep=False, use_bandit=False, use_secrets=False)
    assert [f.rule_id for f in r.findings] == ["polyglot.cmd-go"]
    assert any(e.startswith("language coverage") and "Go (1)" in e for e in r.tool_errors)
    off = scan_code(tmp_path, use_semgrep=False, use_bandit=False, use_secrets=False, polyglot=False)
    assert off.findings == []


def test_sink_inventory_and_file_ranking_see_other_languages(tmp_path):
    from secai.file_rank import rank_files
    from secai.sinks import sink_inventory
    (tmp_path / "h.go").write_text('package main\nfunc h(w http.ResponseWriter, r *http.Request) {\n  http.HandleFunc("/x", h)\n  id := r.FormValue("id")\n'
                                   '  db.Query("select * from t where id=" + id)\n  exec.Command("sh", "-c", id)\n}\n')
    (tmp_path / "u.rb").write_text('class U\n  def x\n    User.where("id = #{params[:id]}")\n    system("cp #{f} /tmp")\n    Marshal.load(params[:u])\n  end\nend\n')
    (tmp_path / "a.php").write_text('<?php\n$x = $_GET["x"];\nsetcookie("a", $x);\n$r = unserialize($x);\n')
    kinds = {(s["file"], s["kind"]) for s in sink_inventory(tmp_path)}
    assert {("h.go", "sql"), ("h.go", "command"), ("u.rb", "sql"), ("u.rb", "command"), ("u.rb", "deserialization"),
            ("a.php", "cookie"), ("a.php", "deserialization")} <= kinds
    rows = {r["file"]: r for r in rank_files(tmp_path)}
    assert rows["h.go"]["reach"] == 5 and rows["h.go"]["surface"] >= 2        # a Go handler is an entry point


def test_go_rules_from_the_gosec_rule_list(tmp_path):
    src = ('package main\nimport (\n  "golang.org/x/crypto/md4"\n  _ "net/http/pprof"\n)\nfunc f() {\n'
           '  os.MkdirAll(p, 0755)\n  os.MkdirAll(p, 0750)\n  os.WriteFile(p, d, 0644)\n  os.WriteFile(p, d, 0600)\n'
           '  rsa.GenerateKey(rand.Reader, 1024)\n  rsa.GenerateKey(rand.Reader, 4096)\n'
           '  http.ListenAndServe(":80", nil)\n  ssh.InsecureIgnoreHostKey()\n  c := &tls.Config{MinVersion: tls.VersionTLS10}\n}\n')
    (tmp_path / "m.go").write_text(src)
    found = {(f.rule_id.split(".")[-1], f.line) for f in scan_polyglot(tmp_path)[0]}
    assert found == {("go-blocked-import", 3), ("go-pprof", 4), ("go-dir-perms", 7), ("go-file-perms", 9), ("go-weak-rsa", 11),
                     ("go-http-no-timeouts", 13), ("go-ssh-no-hostkey", 14), ("go-tls-weak", 15)}


def test_a_match_inside_a_quoted_message_or_on_an_object_method_is_not_a_call(tmp_path):
    """Found on a CMS scan: translated labels holding `proc_open()` and `Form::file(...)` were reported as command execution and path traversal. The vetoes read the shape of the line only."""
    from secai.polyglot import inside_text, member_call, scan_polyglot
    (tmp_path / "a.php").write_text("<?php\n"
                                    "'msg' => 'PHP <code>proc_open()</code> is disabled',\n"                  # inside a message
                                    "throw new Exception('system() failed: ' . $e);\n"                         # inside a message
                                    "$x = Form::file($name);\n"                                                 # static method
                                    "$y = $request->file($field);\n"                                            # method
                                    "$ok = system($command);\n"                                                 # a real call
                                    "$h = fopen($path, 'r');\n")                                                # a real call
    got = {f.line: f.rule_id for f in scan_polyglot(tmp_path)[0]}
    assert got == {6: "polyglot.cmd-php", 7: "polyglot.path-php"}
    assert inside_text("throw new Exception('Process and system() are not available');", 33) and not inside_text("$r = system($c);", 5)
    assert inside_text("echo 'system() failed';", 7), "a message that starts with a function name is still a message"
    assert not inside_text("fn f<'a>(x: &'a str) { exec(x) }", 25), "an unterminated quote (a Rust lifetime) is not a reason to hide a finding"
    assert member_call("Form::file($n)", 6) and member_call("$a->copy($b)", 4) and not member_call("$r = system($c);", 5)


def test_inside_text_true_for_a_match_right_after_an_escaped_character():
    """Found by review, 2026-11-17: the backslash-escape branch (`i += 2; continue`) jumped past both the
    backslash and the character right after it without ever checking `pos` against either index, so a call
    written immediately after an escaped character inside a string (e.g. after a literal `\\` in the message)
    was wrongly judged to be outside the string - exactly the kind of message text this veto exists to recognise."""
    from secai.polyglot import inside_text
    line = 'printf("error: \\system(ls) failed");'
    assert inside_text(line, line.index("system("))


def test_php_constructs_added_in_the_research_round(tmp_path):
    """Each construct has a vulnerable and a safe look-alike; the answer is by line only."""
    from secai.polyglot import scan_polyglot
    (tmp_path / "a.php").write_text(
        "<?php\n"
        "$a = unserialize($_POST['d']);\n"                                              # 2 unserialize-request
        "$b = unserialize($s, ['allowed_classes' => false]);\n"                         # 3 safe form
        "$c = $m->orderByRaw($request->sort);\n"                                        # 4 sql-php-builder
        "$d = $m->whereRaw('a = ?', [$x]);\n"                                           # 5 safe
        "$e = $wpdb->get_results($wpdb->prepare('SELECT 1 WHERE id=%d', $id));\n"       # 6 safe
        "User::create($request->all());\n"                                              # 7 mass-assignment-php
        "User::create($request->validated());\n"                                        # 8 safe
        "extract($_POST);\n"                                                            # 9 variable-injection-php
        "$_GET['fn']($x);\n"                                                            # 10 dynamic-call-php
        "header('Location: ' . $_GET['u']);\n"                                          # 11 redirect-php
        "return redirect()->route('home');\n"                                           # 12 safe
        "session_id($_GET['sid']);\n")                                                  # 13 session-fixation-php
    got = {f.line: f.rule_id.removeprefix("polyglot.") for f in scan_polyglot(tmp_path)[0]}
    assert got == {2: "unserialize-request", 4: "sql-php-builder", 7: "mass-assignment-php", 9: "variable-injection-php", 10: "dynamic-call-php", 11: "redirect-php", 13: "session-fixation-php"}


def test_prose_is_not_code_and_context_ranks_a_lead_instead_of_dropping_it(tmp_path):
    """Found by reading a CMS scan: a translated label holding the words 'raw HTML' was cross-site scripting, a sentence holding 'update' plus a concatenation was SQL, fread() takes a handle, and an md5 cache key is not a password hash."""
    from secai.polyglot import scan_polyglot
    (tmp_path / "lang.php").write_text("<?php\nreturn [\n"
                                       "  'full_iframe_code' => 'Full Iframe Code (raw HTML)',\n"                       # 3 prose: no finding
                                       "  'failed' => 'Failed to update user: ' . $e->getMessage(),\n"                    # 4 prose + concatenation: no finding
                                       "];\n")
    assert scan_polyglot(tmp_path)[0] == []
    (tmp_path / "svc.php").write_text("<?php\n"
                                      "$data = fread($handle, 4096);\n"                                                   # 2 a handle, not a path: no finding
                                      "$key = md5($url);\n"                                                               # 3 weak-hash, nothing says secret: low
                                      "$hash = md5($password);\n"                                                         # 4 weak-hash on a password: stays medium
                                      "$f = fopen($path, 'rb');\n")                                                       # 5 no request input in the file: low
    got = {f.line: (f.rule_id.removeprefix("polyglot."), f.severity) for f in scan_polyglot(tmp_path)[0]}
    assert got == {3: ("weak-hash", "low"), 4: ("weak-hash", "medium"), 5: ("path-php", "low")}
    (tmp_path / "ctl.php").write_text("<?php\n$f = fopen($_GET['p'], 'rb');\n$s = \"SELECT * FROM t WHERE id = $id\";\n$h = new HtmlString($x);\n$r = raw($x);\n")
    (tmp_path / "svc.php").unlink()
    (tmp_path / "lang.php").unlink()
    got = {f.line: (f.rule_id.removeprefix("polyglot."), f.severity) for f in scan_polyglot(tmp_path)[0]}
    assert got == {2: ("path-php", "high"), 3: ("sql-php", "high"), 4: ("html-marked-safe", "medium"), 5: ("html-marked-safe", "medium")}      # input is read in this file: severity kept


def test_a_variable_made_a_number_cannot_carry_sql(tmp_path):
    """Read in a CMS controller: `$duration = (int) $request->input('duration'); $duration = min($duration, 300); DB::raw('duration + ' . $duration)` is safe; the same with the raw input is not."""
    from secai.polyglot import numeric_only, scan_polyglot
    safe = ["$duration = (int) $request->input('duration');", "$duration = min($duration, 300);", "$q->update(['d' => DB::raw('duration + ' . $duration)]);"]
    unsafe = ["$d = $request->input('d');", "$q->update(['d' => DB::raw('duration + ' . $d)]);"]
    assert numeric_only(safe, 3, safe[2][safe[2].index('DB::raw'):]) and not numeric_only(unsafe, 2, unsafe[1][unsafe[1].index('DB::raw'):])
    (tmp_path / "a.php").write_text("<?php\n" + "\n".join(safe) + "\n")
    (tmp_path / "b.php").write_text("<?php\n" + "\n".join(unsafe) + "\n")
    got = {(f.file, f.line, f.rule_id.removeprefix("polyglot.")) for f in scan_polyglot(tmp_path)[0]}
    assert got == {("b.php", 3, "sql-php-builder")}


def test_a_variable_assigned_from_a_constant_expression_is_not_attacker_data(tmp_path):
    """Read in a CMS file: `$bootstrapCachePath = base_path('bootstrap/cache'); @unlink($bootstrapCachePath . '/packages.php');` and `$maintenance = __DIR__ . '/x.php'; require $maintenance;`."""
    from secai.polyglot import constant_assigned, scan_polyglot
    (tmp_path / "a.php").write_text("<?php\n"
                                    "$dir = base_path('bootstrap/cache');\n"
                                    "@unlink($dir . '/packages.php');\n"                    # 3 constant-derived: no finding
                                    "$m = __DIR__ . '/m.php';\n"
                                    "require $m;\n"                                         # 5 constant-derived: no finding
                                    "$p = $_GET['p'];\n"
                                    "@unlink($p);\n"                                        # 7 request data: finding
                                    "$q = $dir . $other;\n"
                                    "@unlink($q);\n")                                       # 9 assigned from another variable: not proved constant, finding
    got = {f.line: f.rule_id.removeprefix("polyglot.") for f in scan_polyglot(tmp_path)[0]}
    assert got == {7: "path-php", 9: "path-php"}
    assert constant_assigned(["$d = base_path('x');", "unlink($d);"], 2, "unlink($d);") and not constant_assigned(["$d = $x;", "unlink($d);"], 2, "unlink($d);")


def test_cache_and_lock_keys_are_not_ranked_as_password_hashes(tmp_path):
    from secai.polyglot import scan_polyglot
    (tmp_path / "a.php").write_text("<?php\n$k = 'widget_' . md5($widgetClass . $auth);\n$l = md5(auth()->id());\n$h = md5($password);\n$t = sha1($resetToken);\n")
    got = {f.line: f.severity for f in scan_polyglot(tmp_path)[0]}
    assert got == {2: "low", 3: "low", 4: "medium", 5: "medium"}


def test_a_finding_names_the_call_it_matched_and_says_how_to_fix_it(tmp_path):
    """The Issue column used to be one sentence per rule, identical on every row. Now it names the matched call and the report carries a fix for the family."""
    from secai.polyglot import call_text, fix_for, scan_polyglot
    (tmp_path / "a.php").write_text("<?php\n$p = $_GET['p'];\n$c = @file_get_contents($this->getRealPath($p), false);\n$h = md5($password);\n")
    got = {f.line: f for f in scan_polyglot(tmp_path)[0]}
    assert got[3].detail.startswith("`file_get_contents($this->getRealPath($p), false)`") and "path traversal" in got[3].message
    assert "realpath" in got[3].fix and "password_hash" in got[4].fix and got[4].detail.startswith("`md5($password)`")
    assert call_text("x = system($cmd . ' -l'); y();", 4) == "system($cmd . ' -l')" and call_text("echo $_GET['a'];", 0) == "echo $_GET['a']"
    assert fix_for("cmd-go") and fix_for("path-rust") and fix_for("sql-ruby") and fix_for("tls-off") is None


def test_outbound_requests_and_the_locality_of_request_input(tmp_path):
    """Read in a CMS: `Http::get($url)` after a scheme and IP check was not matched by any rule; and a file call far from any request read is not the same lead as one right under it."""
    from secai.polyglot import scan_polyglot
    (tmp_path / "a.php").write_text("<?php\n"
                                    "function fetch($url) { return Http::get($url); }\n"                              # 2 SSRF through the HTTP client
                                    "function ok() { return Http::get('https://example.com/x'); }\n"                  # 3 literal: no finding
                                    "$wp = wp_remote_get($target);\n"                                                 # 4 WordPress client
                                    "function far() {\n" + "    $a = 1;\n" * 45 + "    return fopen($path, 'rb');\n}\n"   # file call far below any request read
                                    "$in = $_GET['q'];\n"
                                    "$near = file_get_contents($in);\n")                                              # right under the request read
    got = {f.line: (f.rule_id.removeprefix("polyglot."), f.severity) for f in scan_polyglot(tmp_path)[0]}
    assert got[2][0] == "ssrf-php-client" and 3 not in got and got[4][0] == "ssrf-php-client"
    far = [v for k, v in got.items() if v[0] == "path-php" and v[1] == "medium"]
    near = [v for k, v in got.items() if v[0] == "path-php" and v[1] == "high"]
    assert len(far) == 1 and len(near) == 1


def test_prose_and_stylesheet_words_are_not_command_names(tmp_path):
    """Found on a CMS scan: 'a comment system to your website' in a README and `font-family: -apple-system, system-ui` in a stylesheet matched the fallback name `system`."""
    (tmp_path / "README.md").write_text("# Plugin\n\nThis plugin allows you to add a comment system to your website. It is easy to use and to customise, and it works with the system you already have.\n\nMore words follow here about the design.\n")
    (tmp_path / "a.css").write_text("body { font-family: -apple-system, BlinkMacSystemFont, system-ui, sans-serif; color: #222; margin: 0; padding: 0; }\n" * 6)
    found, cov = scan_polyglot(tmp_path)
    assert not [f for f in found if f.rule_id.endswith("cmd-name")] and "Markdown" not in cov


def test_a_constants_file_of_a_real_language_is_still_code_and_a_data_language_is_not(tmp_path):
    """`settings.py` has no keyword at all; the language's other files outvote it. JSON never has one."""
    from secai.languages import classify_files
    (tmp_path / "settings.py").write_text('SECRET_KEY = "x"\nDEBUG = True\nNAME = "n"\n' * 12)
    (tmp_path / "views.py").write_text("def a(x):\n    if x:\n        return 1\n    for i in range(3):\n        pass\n    return 0\n" * 6)
    (tmp_path / "models.py").write_text("class A:\n    def f(self):\n        while True:\n            break\n" * 8)
    (tmp_path / "d.json").write_text('{"a": 1, "b": [true, null, 2, 3, 4, 5], "c": {"d": "e", "f": "g"}}\n' * 6)
    got = {p.name: d.executable for p, d in classify_files(sorted(tmp_path.iterdir())).items()}
    assert got == {"settings.py": True, "views.py": True, "models.py": True, "d.json": False}
