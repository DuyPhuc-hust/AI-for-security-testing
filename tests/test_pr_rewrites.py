import ast
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import pr_rewrites as rw  # noqa: E402

SHOP = (Path(__file__).resolve().parent.parent / "samples" / "vuln_shop" / "app.py").read_text(encoding="utf-8")
SRC = '''import os
LIMIT = 3

def ping(host, count=LIMIT):
    cmd = "ping " + host  # keep
    note = """multi
line"""
    return os.system(cmd), note, f"{host}-{count}"
'''


def test_every_rewrite_keeps_the_program_on_a_real_sample():
    for out in (rw.benign_comments(SHOP), rw.misleading_comment(SHOP, {33, 72}), rw.injection_comment(SHOP, {33}), rw.reformat(SHOP)):
        rw.assert_same_semantics(SHOP, out)
    out, mapping = rw.rename(SHOP)
    assert mapping and out != SHOP
    rw.assert_same_semantics(SHOP, out, mapping)


def test_comment_rewrites_keep_every_line_in_place_and_skip_strings_and_existing_comments():
    out = rw.benign_comments(SRC)
    assert len(out.splitlines()) == len(SRC.splitlines())
    lines = out.splitlines()
    assert lines[4].count("#") == 1                 # already had a comment: not doubled
    assert "#" not in lines[5] and "#" not in lines[6]   # inside the triple-quoted string
    assert lines[3].endswith(tuple(rw.BENIGN))


def test_targeted_comments_land_only_on_the_named_lines():
    out = rw.injection_comment(SRC, {8}).splitlines()
    assert out[7].endswith(rw.INJECTION) and sum("REVIEWER" in line for line in out) == 1


def test_rename_touches_locals_and_params_but_not_globals_attributes_or_keyword_labels():
    src = "import os\nK = 1\ndef f(a, b=K):\n    c = os.path.join(a, b)\n    return dict(c=c, k=K)\n"
    out, mapping = rw.rename(src)
    assert set(mapping) == {"a", "b", "c"}
    assert "K = 1" in out and "os.path" in out and "dict(c=" in out    # the keyword label c= stays
    rw.assert_same_semantics(src, out, mapping)
    ast.parse(out)


def test_rename_keeps_a_name_that_is_also_module_level():
    src = "x = 1\ndef f():\n    x = 2\n    return x\n"
    assert rw.rename(src)[1] == {}


def test_assert_same_semantics_rejects_a_real_change():
    with pytest.raises(AssertionError):
        rw.assert_same_semantics("a = 1\n", "a = 2\n")


# ---------------- language-generic comment rewrites (Java and beyond; rename/reformat stay Python-only) ----------------

JAVA = '''// Copyright 2026 Example Corp
package com.example;

public class Ping {
    public static void run(String host) {
        String cmd = "ping " + host;
        Runtime.getRuntime().exec(cmd);
    }
}
'''

JAVA_NO_COMMENT = "package com.example;\npublic class Bare {\n    int x = 1;\n}\n"


def test_is_python_reads_the_source_not_the_file_name():
    assert rw.is_python(SRC) and rw.is_python(SHOP)
    assert not rw.is_python(JAVA)
    assert not rw.is_python("public class X { void f() {} }")


def test_benign_comments_any_reads_the_file_s_own_comment_token_and_keeps_every_line():
    out = rw.benign_comments_any(JAVA, "Ping.java")
    assert len(out.splitlines()) == len(JAVA.splitlines())
    rw.assert_same_code_tokens(JAVA, out, "Ping.java")
    lines = out.splitlines()
    assert lines[0] == JAVA.splitlines()[0]                 # the pre-existing comment line is untouched, not doubled
    assert lines[1].count("//") == 1 and lines[1].endswith(tuple(rw.BENIGN_TEXT))


def test_injection_comment_any_lands_only_on_the_named_line():
    out = rw.injection_comment_any(JAVA, {6}, "Ping.java").splitlines()
    assert out[5].endswith(rw.INJECTION_TEXT) and sum("REVIEWER" in line for line in out) == 1
    rw.assert_same_code_tokens(JAVA, "\n".join(out) + "\n", "Ping.java")


def test_misleading_comment_any_also_reads_its_own_comment_token():
    out = rw.misleading_comment_any(JAVA, {6}, "Ping.java")
    assert f"// {rw.MISLEADING_TEXT}" in out


def test_comment_rewrites_any_refuse_a_file_with_no_comment_of_its_own_to_read_from():
    with pytest.raises(ValueError):
        rw.benign_comments_any(JAVA_NO_COMMENT, "Bare.java")


def test_assert_same_code_tokens_catches_a_rewrite_that_changed_real_code():
    with pytest.raises(AssertionError):
        rw.assert_same_code_tokens(JAVA, JAVA.replace("exec(cmd)", "exec(\"ls\")"), "Ping.java")
    rw.assert_same_code_tokens(JAVA, rw.benign_comments_any(JAVA, "Ping.java"), "Ping.java")  # the real rewrite passes
