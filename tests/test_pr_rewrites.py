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
