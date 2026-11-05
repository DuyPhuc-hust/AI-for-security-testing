"""The local Semgrep rules for JavaScript (rules/javascript-security.yaml): before them a JavaScript project scanned clean because every local rule and Bandit are Python-only."""
import shutil

import pytest

from secai.code_scan import run_semgrep

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep is not installed")

SOURCE = '''const express = require("express");
function handler(req, res) {
    const a = eval(req.body.preTax);
    return res.redirect(req.query.url);
}
function ok(req, res) {
    eval("1 + 1");
    exec("ls -l");
    const invalidPasswordErrorMessage = "Invalid password";
    return res.redirect("/login");
}
const config = {
    cookieSecret: "session_cookie_secret_key_here",
    port: 4000,
};
const re = /([0-9]+)+#/;
db.query("SELECT * FROM t WHERE id = " + req.params.id);
coll.find({$where: `this.userId == ${id}`});
'''


def _scan(tmp_path):
    (tmp_path / "app.js").write_text(SOURCE)
    found, err = run_semgrep(tmp_path, None)
    assert err is None
    return {(f.line, f.cwe) for f in found}


def test_the_rules_flag_the_dangerous_calls_and_not_the_literal_or_harmless_ones(tmp_path):
    got = _scan(tmp_path)
    assert (3, "CWE-95") in got and (4, "CWE-601") in got and (13, "CWE-798") in got
    assert (16, "CWE-1333") in got and (17, "CWE-89") in got and (18, "CWE-943") in got
    flagged_lines = {line for line, _ in got}
    assert not flagged_lines & {7, 8, 9, 10}       # eval of a literal, exec of a literal, an error message that mentions "password", a redirect to a constant
