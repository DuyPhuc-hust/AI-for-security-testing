"""Constant-flow refutation: a finding is excluded only when every path to the dangerous call gets an attacker-independent argument."""
import pytest

from secai.const_flow import argument_is_constant, refute_constant_sinks
from secai.models import Finding

CASES = {
    "fstring without placeholders, params in a tuple": ("def f(request):\n    sql = f'SELECT 1 WHERE x = ?'\n    cur.execute(sql, (request.args['a'],))\n", 3, True),
    "string built from the request": ("def f(request):\n    p = request.args['a']\n    cur.execute('SELECT ' + p)\n", 3, False),
    "tainted then overwritten by a constant": ("def f(request):\n    p = request.args['a']\n    p = 'safe'\n    os.system(p)\n", 4, True),
    "list pop leaves the tainted item": ("def f(request):\n    p = request.form['a']\n    lst = ['safe', p, 'more']\n    lst.pop(0)\n    bar = lst[0]\n    os.system(bar)\n", 6, False),
    "dict key read is the constant one": ("def f(request):\n    p = request.form['a']\n    m = {}\n    m['A'] = 'a'\n    m['B'] = p\n    bar = m['A']\n    os.system(bar)\n", 7, True),
    "dict key read is the tainted one": ("def f(request):\n    p = request.form['a']\n    m = {}\n    m['A'] = 'a'\n    m['B'] = p\n    bar = m['B']\n    os.system(bar)\n", 7, False),
    "conditional expression decided by constants, safe arm": ("def f(request):\n    p = request.form['a']\n    bar = p if (7*18)+106 < 200 else 'x'\n    eval(bar)\n", 4, True),
    "conditional expression decided by constants, tainted arm": ("def f(request):\n    p = request.form['a']\n    bar = p if (7*18)+106 > 200 else 'x'\n    eval(bar)\n", 4, False),
    "branch on something unknown joins both arms": ("def f(request):\n    p = request.form['a']\n    if foo():\n        bar = 'x'\n    else:\n        bar = p\n    eval(bar)\n", 7, False),
    "a parameter is attacker-dependent": ("def f(cmd):\n    os.system(cmd)\n", 2, False),
    "a loop writes the name read at the top": ("def f(request):\n    bar = 'x'\n    for i in range(3):\n        os.system(bar)\n        bar = request.args['a']\n", 4, False),
    "an async-for target is attacker-dependent, like a plain for target": (
        "async def f(request):\n    x = 'safe'\n    async for x in request.stream():\n        cur.execute(x)\n", 4, False),
    "constant argument list": ("def f(request):\n    a = ['ls', '-l']\n    subprocess.run(a)\n", 3, True),
    "argument list with a tainted item": ("def f(request):\n    a = ['ls', request.args['x']]\n    subprocess.run(a)\n", 3, False),
    "unknown function result": ("def f(request):\n    q = build_query()\n    cur.execute(q)\n", 3, False),
    "string method on a constant": ("def f(request):\n    q = 'select 1'.upper()\n    cur.execute(q)\n", 3, True),
    "a mutation that is not modelled": ("def f(request):\n    a = ['ls']\n    a.extend(request.args.getlist('x'))\n    subprocess.run(a)\n", 4, False),
    "try body may stop anywhere before the overwrite": ("def f(request):\n    bar = request.args['a']\n    try:\n        bar = 'safe'\n        risky()\n    except Exception:\n        os.system(bar)\n", 7, False),
    "return in the unsafe arm ends that path": ("def f(request):\n    p = request.args['a']\n    if not ok():\n        return 'no'\n    os.system('ls')\n", 5, True),
}


@pytest.mark.parametrize("name", list(CASES))
def test_each_case(name):
    src, line, want = CASES[name]
    assert argument_is_constant(src, line)[0] is want, name


def test_a_huge_string_repeat_does_not_crash_the_whole_scan_regardless_of_operand_order():
    """Found by review, 2026-11-19: the DoS guard on str * int only checked that operand order, so int * str
    (e.g. a byte-count variable times a padding string) reached the real multiplication and raised an uncaught
    MemoryError that crashed refute_constant_sinks() for the whole file, not just this one finding."""
    src = "def f():\n    n = 50000000000\n    big = n * 'A'\n    os.system(big)\n"
    assert argument_is_constant(src, 4)[0] is True        # flagged as built from constants, not a crash


def test_nothing_is_claimed_when_there_is_no_dangerous_call_or_no_function():
    assert argument_is_constant("x = 1\n", 1)[0] is False
    assert argument_is_constant("os.system('ls')\n", 1) == (False, "the call is not inside a function")
    assert argument_is_constant("def f(:\n", 1) == (False, "the file does not parse")
    assert argument_is_constant("def f():\n    os.system('ls')\n", 99)[0] is False


def _finding(file, line, cwe, rule="r"):
    return Finding(id="F1", source="bandit", rule_id=rule, file=file, line=line, severity="medium", message="m", cwe=cwe, snippet="s")


def test_only_injection_type_findings_on_a_constant_call_are_excluded(tmp_path):
    (tmp_path / "a.py").write_text("def f():\n    os.system('ls')\n    app.run('0.0.0.0', debug=True)\n")
    inj, debug = _finding("a.py", 2, "CWE-78"), _finding("a.py", 3, "CWE-489")
    got = refute_constant_sinks([inj, debug], tmp_path)
    assert got == {"checked": 1, "refuted": 1}
    assert inj.excluded_by.startswith("constant-flow:") and debug.excluded_by == "" and not inj.reported and debug.reported


def test_scan_code_applies_it_before_any_model_and_reports_it(tmp_path):
    from secai.code_scan import scan_code
    (tmp_path / "a.py").write_text("import subprocess\n\n\ndef f(request):\n    subprocess.run('echo hi', shell=True)\n"
                                   "    subprocess.run(request.args['c'], shell=True)\n")
    scan = scan_code(tmp_path, llm=None, use_semgrep=False, use_bandit=True, use_secrets=False)
    flagged = {f.line: f for f in scan.findings if f.rule_id.startswith("B602") or "B602" in f.rule_id}
    if flagged:                                   # bandit is installed in the test environment; skip the assertions if it is not
        assert flagged[5].excluded_by.startswith("constant-flow") and not flagged[6].excluded_by
        assert scan.const_flow["refuted"] >= 1


def test_a_finding_on_the_line_that_builds_the_query_is_judged_by_the_calls_that_use_it():
    """Bandit B608 reports the line of the SQL string, not of execute(); the calls that take that name decide."""
    safe = "def f(request):\n    sql = f'SELECT a FROM t WHERE p = ?'\n    cur.execute(sql, (request.args['p'],))\n"
    bad = "def f(request):\n    sql = 'SELECT a FROM t WHERE p = ' + request.args['p']\n    cur.execute(sql)\n"
    two = "def f(request):\n    sql = 'SELECT 1'\n    cur.execute(sql)\n    sql = sql + request.args['x']\n    cur.execute(sql)\n"
    unused = "def f(request):\n    sql = 'SELECT 1'\n    print(sql)\n"
    assert argument_is_constant(safe, 2)[0] is True
    assert argument_is_constant(bad, 2)[0] is False
    assert argument_is_constant(two, 2)[0] is False               # the second execute() takes the tainted version
    assert argument_is_constant(unused, 2)[0] is False            # no dangerous call uses it: nothing is claimed


MATCH_SRC = '''from flask import request
def f():
    param = request.form.get("x")
    possible = "ABC"
    guess = possible[{idx}]
    match guess:
        case 'A':
            bar = param
        case 'B':
            bar = 'bob'
        case 'C' | 'D':
            bar = param
        case _:
            bar = 'x'
    eval(bar)
'''


def test_match_with_constant_subject_picks_the_one_case():
    assert argument_is_constant(MATCH_SRC.format(idx=1), 15)[0] is True      # 'B' -> bar = 'bob'


def test_match_case_that_takes_request_data_is_not_refuted():
    assert argument_is_constant(MATCH_SRC.format(idx=2), 15)[0] is False     # 'C' -> bar = param


def test_match_with_unknown_subject_or_missing_default_is_not_refuted():
    assert argument_is_constant(MATCH_SRC.format(idx=1).replace("guess = possible[1]", "guess = param"), 15)[0] is False
    src = 'from flask import request\ndef f():\n    bar = request.args.get("a")\n    match 1:\n        case 2:\n            bar = "k"\n    eval(bar)\n'
    assert argument_is_constant(src, 7)[0] is False                           # case 2 does not match: the tainted value falls through


XXE_SRC = '''import xml.sax, xml.dom.minidom
from flask import request
def f():
    bar = {value}
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    return xml.dom.minidom.parseString(bar, parser)
'''


def test_xxe_configuration_is_refuted_only_when_the_parsed_text_is_constant():
    assert argument_is_constant(XXE_SRC.format(value="'<a/>'"), 6, "CWE-611")[0] is True
    assert argument_is_constant(XXE_SRC.format(value="request.form.get('x')"), 6, "CWE-611")[0] is False


def test_a_bandit_import_finding_is_excluded_only_when_the_line_is_an_import(tmp_path):
    from secai.const_flow import refute_import_only
    (tmp_path / "a.py").write_text("import pickle\nfrom subprocess import run  # c\nx = pickle.loads(data)\nimport os, sys\n")
    imp, frm, call, other = (_finding("a.py", 1, "CWE-502", "B403:blacklist"), _finding("a.py", 2, "CWE-78", "B404:blacklist"),
                             _finding("a.py", 3, "CWE-502", "B403:blacklist"), _finding("a.py", 4, "CWE-78", "B301:pickle"))
    got = refute_import_only([imp, frm, call, other], tmp_path)
    assert got == {"checked": 3, "refuted": 2}
    assert imp.excluded_by.startswith("inert-line:") and frm.excluded_by and not call.excluded_by and not other.excluded_by
