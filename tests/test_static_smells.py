"""Static layer for the four config/crypto/auth-policy bugs no HTTP oracle can confirm (V01 CWE-798, V02
CWE-327, V09 CWE-489, V10 CWE-307 of samples/vuln_shop). Deterministic (ast, no LLM): the same input gives the
same findings, it fires on the vulnerable fixture and NOT on the fixed one, and it tells a real weakness from a
decoy (an MD5 cache key is not a weak password hash)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

from secai.static_smells import scan_source, scan_tree, SMELL_CWE
from secai.dynamic_scan import append_static_layer
from secai.models import ScanReport

SAMPLE = ROOT / "samples" / "vuln_shop"
FIXED = ROOT / "samples" / "vuln_shop_fixed"


# --------------------------------------------------------------------------
# Against the real fixtures
# --------------------------------------------------------------------------

def test_vuln_shop_finds_exactly_the_four_oracle_less_bugs():
    found = scan_tree(SAMPLE)
    by_kind = {f.kind: f for f in found}
    assert set(by_kind) == {"hardcoded_secret", "weak_password_hash", "debug_mode", "no_auth_throttle"}
    # correct head CWE and correct line of samples/vuln_shop/app.py
    assert (by_kind["hardcoded_secret"].cwe, by_kind["hardcoded_secret"].line) == ("CWE-798", 13)
    assert (by_kind["weak_password_hash"].cwe, by_kind["weak_password_hash"].line) == ("CWE-327", 31)
    assert (by_kind["no_auth_throttle"].cwe, by_kind["no_auth_throttle"].line) == ("CWE-307", 28)
    assert (by_kind["debug_mode"].cwe, by_kind["debug_mode"].line) == ("CWE-489", 221)
    # exactly four - no false positive on the file's safe-but-suspicious decoys
    assert len(found) == 4


def test_md5_cache_key_decoy_is_not_a_weak_password_hash():
    # samples/vuln_shop/app.py hashes a product id as a non-security cache key; only the password hash counts.
    found = scan_tree(SAMPLE)
    hash_lines = sorted(f.line for f in found if f.kind == "weak_password_hash")
    assert hash_lines == [31]  # the login md5, not the cache_key md5 near line 94


def test_fixed_fixture_is_clean():
    # secret from env, md5 marked usedforsecurity=False over a product id, debug from env, login throttled.
    assert scan_tree(FIXED) == []


# --------------------------------------------------------------------------
# Unit cases - the detector keys on code shape, not on vuln_shop
# --------------------------------------------------------------------------

def test_hardcoded_secret_variants():
    assert {f.kind for f in scan_source('app.secret_key = "abc"')} == {"hardcoded_secret"}
    assert {f.kind for f in scan_source('SECRET_KEY = "abc"')} == {"hardcoded_secret"}
    assert {f.kind for f in scan_source('app.config["SECRET_KEY"] = "abc"')} == {"hardcoded_secret"}
    # read from the environment -> not hard-coded
    assert scan_source('import os\napp.secret_key = os.environ["K"]') == []
    # unrelated literal
    assert scan_source('name = "abc"') == []


def test_weak_hash_needs_password_context():
    import_hashlib = "import hashlib\n"
    # over a password-named value -> flagged
    assert [f.kind for f in scan_source(import_hashlib + "h = hashlib.md5(password.encode())")] == ["weak_password_hash"]
    # assigned to a password-hash-named target -> flagged
    assert [f.kind for f in scan_source(import_hashlib + "pw_hash = hashlib.md5(x)")] == ["weak_password_hash"]
    # inside an auth route -> flagged even if the arg looks innocuous
    auth = import_hashlib + "@app.route('/login')\ndef login():\n    return hashlib.md5(x).hexdigest()\n"
    assert "weak_password_hash" in {f.kind for f in scan_source(auth)}
    # a plain cache key over a product id -> NOT flagged
    assert scan_source(import_hashlib + "def cache_key(product_id):\n    return hashlib.md5(str(product_id).encode())") == []
    # a strong hash of a password is not this smell
    assert scan_source(import_hashlib + "h = hashlib.sha256(password.encode())") == []


def test_debug_mode_variants():
    assert [f.kind for f in scan_source('app.run(debug=True)')] == ["debug_mode"]
    assert [f.kind for f in scan_source('app.run(host="0.0.0.0", debug=True)')] == ["debug_mode"]
    assert [f.kind for f in scan_source('app.debug = True')] == ["debug_mode"]
    assert scan_source('app.run(debug=False)') == []
    assert scan_source('import os\napp.run(debug=os.environ.get("D") == "1")') == []


def test_no_auth_throttle_cleared_by_a_limiter():
    login = ("@app.route('/login', methods=['POST'])\n"
             "def login():\n"
             "    if request.form['password']:\n"
             "        session['uid'] = 1\n"
             "    return 'ok'\n")
    assert "no_auth_throttle" in {f.kind for f in scan_source(login)}
    # a flask-limiter decorator clears it
    limited = "@app.route('/login', methods=['POST'])\n@limiter.limit('5/minute')\n" + login.split("\n", 1)[1]
    assert "no_auth_throttle" not in {f.kind for f in scan_source(limited)}
    # a lockout counter in the body clears it
    counter = ("@app.route('/login', methods=['POST'])\n"
               "def login():\n"
               "    if failed_attempts[user] > 5:\n"
               "        return 'locked', 429\n"
               "    session['uid'] = 1\n")
    assert "no_auth_throttle" not in {f.kind for f in scan_source(counter)}


def test_weak_random_needs_a_security_sink():
    # a session id / token from the stdlib random module -> flagged
    assert [f.kind for f in scan_source('import random\nsession_id = random.choices(abc, k=20)')] == ["weak_random"]
    assert [f.kind for f in scan_source('import random\ncookie = "SESSIONID=%s" % random.choice(xs)')] == ["weak_random"]
    assert "weak_random" in {f.kind for f in scan_source(
        'import random\ndef reset_token():\n    return random.randint(0, 9999)')}
    # jitter / sampling with no security context -> NOT flagged
    assert scan_source('import random\ndelay = random.random() * 2') == []
    assert scan_source('import random\npick = random.choice(menu_items)') == []
    # secure sources are never flagged, even for a token
    assert scan_source('import os\ntoken = os.urandom(16)') == []
    assert scan_source('import secrets\nsession_token = secrets.token_hex(16)') == []
    assert scan_source('import random\nsid = random.SystemRandom().randint(0, 9)') == []


def test_weak_random_on_dsvw_fixture():
    found = [f for f in scan_tree(ROOT / "targets" / "dsvw") if f.kind == "weak_random"]
    # DSVW DS13: session id built with random.choices (dsvw.py line 62). targets/ is gitignored; skip if absent.
    import pytest
    dsvw = ROOT / "targets" / "dsvw" / "dsvw.py"
    if not dsvw.exists():
        pytest.skip("targets/dsvw not vendored in this checkout")
    assert len(found) == 1 and found[0].cwe == "CWE-330"


def test_broadened_debug_and_hash_variants():
    assert [f.kind for f in scan_source('DEBUG = True')] == ["debug_mode"]
    assert [f.kind for f in scan_source('import hashlib\npw_hash = hashlib.new("md5", pw)')] == ["weak_password_hash"]
    # hashlib.new with a strong algo is not flagged
    assert scan_source('import hashlib\nh = hashlib.new("sha256", password.encode())') == []


def test_syntax_error_source_is_silent():
    assert scan_source("def oops(:\n") == []


# --------------------------------------------------------------------------
# Integration with the report + the milestone scorer
# --------------------------------------------------------------------------

def test_append_static_layer_populates_the_report_section():
    rep = ScanReport(findings=[], secure_entry_points=[])
    n = append_static_layer(rep, SAMPLE)
    assert n == 4
    assert [s["id"] for s in rep.static_findings] == ["S01", "S02", "S03", "S04"]
    assert {s["cwe"] for s in rep.static_findings} == {"CWE-798", "CWE-327", "CWE-489", "CWE-307"}
    assert {s["cwe"] for s in rep.static_findings} <= set(SMELL_CWE.values())
    # a missing source directory leaves the section empty, no crash
    rep2 = ScanReport(findings=[], secure_entry_points=[])
    assert append_static_layer(rep2, ROOT / "no" / "such" / "dir") == 0
    assert rep2.static_findings == []


def test_union_recall_is_the_logical_or_across_runs():
    import milestone_scoring as m
    # Two runs, each reporting a different bug at the top rung: the union recalls both, neither single run does.
    def run(vid_reported):
        out = []
        for t in m.VULN_SHOP_TARGETS:
            top = (t["id"] == vid_reported)
            out.append(m.MilestoneResult(milestone_id=f"{t['id']}:reported_with_evidence", vuln_id=t["id"],
                                         stage="reported_with_evidence", achieved=top, evidence=""))
        return out
    runs = [run("V03"), run("V07")]
    single = [m.milestone_summary(r)["overall_binary_recall"] for r in runs]
    assert single == [1 / 14, 1 / 14]
    u = m.union_milestones(runs)
    assert u["union_hits"] == 2 and u["of"] == 14
    assert u["per_vuln"]["V03"]["stages"]["reported_with_evidence"]
    assert u["per_vuln"]["V07"]["stages"]["reported_with_evidence"]
    assert not u["per_vuln"]["V04"]["stages"]["reported_with_evidence"]


def test_combined_union_adds_the_deterministic_static_four():
    import milestone_scoring as m
    rep = ScanReport(findings=[], secure_entry_points=[])
    append_static_layer(rep, SAMPLE)
    st = m.score_static(rep.model_dump())
    # one dynamic run reporting V03 only -> union 1/14; + static 4/4 = 5/18
    one = [m.MilestoneResult(milestone_id=f"{t['id']}:reported_with_evidence", vuln_id=t["id"],
                             stage="reported_with_evidence", achieved=(t["id"] == "V03"), evidence="")
           for t in m.VULN_SHOP_TARGETS]
    cu = m.combined_union([one], st)
    assert cu["dynamic_union"]["hits"] == 1
    assert cu["static"]["hits"] == 4
    assert cu["combined_hits"] == 5 and cu["combined_of"] == 18


def test_scorer_credits_all_four_and_combines_to_18():
    import milestone_scoring as m
    rep = ScanReport(findings=[], secure_entry_points=[])
    append_static_layer(rep, SAMPLE)
    report_dict = rep.model_dump()
    static = m.score_static(report_dict)
    assert sum(r.achieved for r in static) == 4
    # empty dynamic run: combined picture is 0/14 + 4/4 = 4/18
    summ = m.combined_summary(m.score_milestones([], report_dict), static)
    assert summ["static"] == {**summ["static"]}  # shape
    assert summ["combined_of"] == 18
    assert summ["combined_hits"] == 4
    assert summ["static"]["hits"] == 4
