"""Applicability decided by code first: detect project features, classify policies, call the LLM only for the rest."""

from secai.applicability import Profile, classify, classify_all, detect_profile, effective_level
from secai.models import Policy, PolicySelection, SelectedPolicy
from secai.requirements import recommend_policies


def _p(i, requires=(), types=(), severity="high", level=None, tags=()):
    return Policy(id=i, title=f"title {i}", requirement="Something must hold for the system.", applies_to=["code"],
                  severity=severity, requires_any=list(requires), system_types=list(types), level=level, tags=list(tags))


def test_profile_is_detected_from_every_source_file_with_evidence(tmp_path):
    (tmp_path / "a.py").write_text("from flask import Flask\napp = Flask(__name__)\n")
    (tmp_path / "b.py").write_text("import jwt\nfrom flask import request\ntoken = jwt.encode(payload, key)\n")   # a type needs two files
    for i in range(20):                                           # a feature in the 21st file is still found
        (tmp_path / f"filler{i}.py").write_text("x = 1\n")
    (tmp_path / "z_last.py").write_text("import pickle\nobj = pickle.loads(data)\n")
    pr = detect_profile(None, tmp_path)
    assert {"jwt", "deserialization"} <= set(pr.features) and "web" in pr.system_types
    assert pr.features["deserialization"][0].startswith("z_last.py:")


def test_design_text_counts_too(tmp_path):
    d = tmp_path / "design.md"
    d.write_text("Users upload documents through a multipart form; payments go through a card gateway.")
    pr = detect_profile(d, None)
    assert {"file_upload", "payments"} <= set(pr.features)


def test_classification_applicable_uncertain_excluded():
    pr = Profile(features={"jwt": ["app.py: ...jwt..."]}, system_types={"web"})
    assert classify(_p("A"), pr)[0] == "applicable" and "every project" in classify(_p("A"), pr)[1]
    status, why = classify(_p("B", requires=["jwt", "sessions"]), pr)
    assert status == "applicable" and "jwt" in why and "app.py" in why
    status, why = classify(_p("C", requires=["xml"]), pr)
    assert status == "uncertain" and "xml" in why
    assert classify(_p("D", types=["mobile"]), pr)[0] == "excluded"
    assert classify(_p("E", types=["web", "api"]), pr)[0] == "applicable"
    assert classify(_p("F", types=["mobile"]), Profile())[0] == "applicable"      # nothing detected: do not exclude on type


def test_levels_are_cumulative_and_default_from_severity():
    assert [effective_level(_p("x", severity=s)) for s in ("critical", "high", "medium", "low")] == [1, 1, 2, 3]
    assert effective_level(_p("x", severity="low", tags=("asvs-l2",))) == 2
    assert effective_level(_p("x", severity="low", level=1)) == 1
    pol = [_p("L1", severity="high"), _p("L2", severity="medium"), _p("L3", severity="low")]
    got = classify_all(pol, Profile(), level=2)
    assert [p.id for p, _ in got["applicable"]] == ["L1", "L2"] and [p.id for p, _ in got["excluded"]] == ["L3"]


class Stub:
    def __init__(self, picks):
        self.picks, self.calls, self.user = picks, 0, ""

    def structured(self, system, user, schema):
        assert schema is PolicySelection
        self.calls += 1
        self.user = user
        return PolicySelection(selected=[SelectedPolicy(policy_id=i, reason="model") for i in self.picks])


def test_the_llm_sees_only_the_uncertain_policies_and_cannot_invent_ids():
    lib = [_p("ALWAYS"), _p("HAS_JWT", requires=["jwt"]), _p("NEEDS_XML", requires=["xml"]), _p("MOBILE", types=["mobile"])]
    pr = Profile(features={"jwt": ["a.py: ...jwt..."]}, system_types={"web"})
    llm = Stub(["NEEDS_XML", "INVENTED", "ALWAYS"])
    out = recommend_policies("summary", lib, llm, profile=pr)
    assert llm.calls == 1 and "NEEDS_XML" in llm.user and "HAS_JWT" not in llm.user and "MOBILE" not in llm.user
    assert [s.policy_id for s in out] == ["ALWAYS", "HAS_JWT", "NEEDS_XML"]      # ALWAYS not duplicated; INVENTED dropped
    assert out[1].reason.startswith("Automatic: detected jwt")


def test_no_llm_call_when_nothing_is_uncertain():
    lib = [_p("A"), _p("B", requires=["jwt"])]
    llm = Stub([])
    out = recommend_policies("s", lib, llm, profile=Profile(features={"jwt": ["x"]}))
    assert llm.calls == 0 and [s.policy_id for s in out] == ["A", "B"]


def test_without_a_profile_the_llm_chooses_from_the_whole_library_as_before():
    lib = [_p("A"), _p("B", requires=["jwt"])]
    llm = Stub(["B"])
    out = recommend_policies("s", lib, llm)
    assert llm.calls == 1 and "A" in llm.user and [s.policy_id for s in out] == ["B"]


def test_no_profile_and_no_llm_returns_empty_instead_of_crashing():
    """Found by review, 2026-11-17: the `llm is None` guard only ran inside the `profile is not None` branch, so
    a caller with neither (e.g. an offline/dry-run path) reached llm.structured() a few lines down and crashed
    with AttributeError instead of getting back the empty list a missing profile has nothing automatic to offer."""
    lib = [_p("A"), _p("B", requires=["jwt"])]
    assert recommend_policies("s", lib, None) == []


def test_the_shipped_catalog_declares_applicability_and_loads():
    from pathlib import Path
    from secai.policy import load_policies
    cat = load_policies(Path(__file__).resolve().parent.parent / "policies" / "catalog.yaml")
    assert len(cat) == 61 and sum(1 for p in cat if p.requires_any) >= 30
    from secai.applicability import FEATURES
    assert {f for p in cat for f in p.requires_any} <= set(FEATURES)               # every declared feature is detectable


def test_ambiguous_words_do_not_trigger_features(tmp_path):
    # found on httpie (a command-line tool): each of these used to fire a feature it does not have
    (tmp_path / "t.py").write_text("subprocess.run(['git', 'checkout', branch])\njson.dump(people, fh)\n"
                                   "# keep the order they are listed in\nuser_prompt = 'Enter value'\n"
                                   "print('<html> docs')\n")
    pr = detect_profile(None, tmp_path)
    assert not {"payments", "backup", "business_logic", "llm", "web_forms"} & set(pr.features)
    assert "web" not in pr.system_types
    (tmp_path / "shop.py").write_text("def refund(payment): ...\nrun_backup()\nimport openai\n")
    assert {"payments", "backup", "llm"} <= set(detect_profile(None, tmp_path).features)


def test_negated_mentions_do_not_trigger_features(tmp_path):
    # found on the sample designs: a design that says it has NO login / cookies / secrets was given those policies
    d = tmp_path / "d.md"
    d.write_text("The tool has no users, no login and no network access. It does not create or read any secrets.\n"
                 "It does not use cookies; every call carries a header. The service stores no credentials.\n")
    from secai.applicability import detect_profile
    assert detect_profile(d, None).features == {}


def test_a_present_feature_after_a_negated_one_is_still_found(tmp_path):
    d = tmp_path / "d.md"
    d.write_text("There is no admin console. Users log in with a password and receive a session cookie.\n")
    from secai.applicability import detect_profile
    f = detect_profile(d, None).features
    assert "admin" not in f and {"login", "passwords", "cookies", "sessions"} <= set(f)


def test_negation_does_not_reach_across_sentences(tmp_path):
    d = tmp_path / "d.md"
    d.write_text("There is nothing special here. Login is required for every page.\n")
    from secai.applicability import detect_profile
    assert "login" in detect_profile(d, None).features


def test_one_mention_is_weak_evidence_but_two_files_count(tmp_path):
    from secai.applicability import classify, detect_profile
    (tmp_path / "a.py").write_text("NOTE = 'maybe add a webhook later'\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text("def test_webhook(): pass\n")          # tests are not the product
    pr = detect_profile(None, tmp_path)
    assert pr.present("webhook" if False else "webhooks", 1) and not pr.present("webhooks", 2)
    pol = _p("W", requires=["webhooks"])
    assert classify(pol, pr)[0] == "uncertain" and classify(pol, pr, min_files=1)[0] == "applicable"
    (tmp_path / "b.py").write_text("def handle_webhook(req): return verify_hmac(req)\n")
    assert classify(pol, detect_profile(None, tmp_path))[0] == "applicable"


def test_third_party_code_is_not_the_project(tmp_path):
    from secai.applicability import detect_profile
    (tmp_path / "vendor" / "faker").mkdir(parents=True)
    (tmp_path / "vendor" / "faker" / "names.php").write_text("$names = ['Kafka', 'Llama'];\nPayment provider mysqldump\n")
    (tmp_path / "app.py").write_text("print('hello')\n")
    assert detect_profile(None, tmp_path).features == {}


def test_removing_a_feature_from_a_design_never_adds_policies_and_drops_its_own(tmp_path):
    """Metamorphic check on the sample designs: delete every sentence that mentions one feature. Selection must be
    monotone (nothing new becomes applicable) and a policy that needs only that feature must stop being applicable."""
    import re
    from pathlib import Path
    from secai.applicability import PROSE_FEATURES as FEATURES, classify_all, detect_profile
    from secai.policy import load_policies
    root = Path(__file__).resolve().parent.parent
    cat = load_policies(root / "policies" / "catalog.yaml")
    checked = 0
    for design in sorted((root / "eval" / "design_samples").glob("*.md")):
        text = design.read_text(encoding="utf-8")
        before = {p.id for p, _ in classify_all(cat, detect_profile(design, None))["applicable"]}
        for feature in detect_profile(design, None).features:
            sentences = re.split(r"(?<=[.!?\n])\s+", text)
            kept = [s for s in sentences if not re.search(FEATURES[feature], s, re.I)
                    and not re.search(FEATURES[feature], s.replace("_", " "), re.I)]
            mutant = tmp_path / "m.md"
            mutant.write_text(" ".join(kept))
            after = {p.id for p, _ in classify_all(cat, detect_profile(mutant, None))["applicable"]}
            assert after <= before, f"{design.stem} -{feature}: gained {sorted(after - before)}"
            only = {p.id for p in cat if p.requires_any and set(p.requires_any) == {feature}}
            assert not (only & before & after), f"{design.stem} -{feature}: {sorted(only & before & after)} stayed applicable"
            checked += 1
    assert checked >= 10


def test_comments_are_not_evidence(tmp_path):
    from secai.applicability import detect_profile
    (tmp_path / "a.py").write_text("# TODO add jwt and webhooks later\nx = 1  # maybe use pickle\n")
    (tmp_path / "b.js").write_text("// TODO: jwt login\n/* webhook handler goes here */\nvar a = 1;\n")
    (tmp_path / "c.php").write_text("<?php\n# todo xml upload\n$a = 1;\n")
    assert detect_profile(None, tmp_path).features == {}


def test_code_and_string_literals_still_count_after_comment_stripping(tmp_path):
    from secai.applicability import detect_profile
    (tmp_path / "a.py").write_text("import jwt\nq = 'SELECT name FROM users WHERE id = %s'\n")
    (tmp_path / "b.py").write_text("import jwt  # tokens\ndef f(t): return jwt.decode(t)\n")
    f = detect_profile(None, tmp_path)
    assert f.present("jwt", 2) and "database" in f.features


def test_a_python_file_that_does_not_tokenize_falls_back_to_dropping_comment_lines(tmp_path):
    from secai.applicability import detect_profile
    (tmp_path / "a.py").write_text("def broken(:\n# jwt only in a comment\n  pickle.loads(data)\n")
    assert "jwt" not in detect_profile(None, tmp_path).features


def test_python_code_patterns_survive_comment_stripping(tmp_path):
    # regression: stripping comments once rebuilt the file from tokens ("os . system ( cmd )") and broke these patterns
    from secai.applicability import detect_profile
    (tmp_path / "a.py").write_text("import os, yaml, requests\nos.system(cmd)  # run\ndata = yaml.load(f)\nr = requests.get(url)\n")
    (tmp_path / "b.py").write_text("import subprocess\nsubprocess.run(c, shell=True)\nrequests.post(u)\nyaml.load(g)\n")
    pr = detect_profile(None, tmp_path)
    assert pr.present("os_commands", 2) and pr.present("deserialization", 2) and pr.present("http_client", 2)


def test_design_review_preset_is_every_design_policy_and_each_has_criteria():
    from secai.library import load_catalog, select_by_preset
    chosen = select_by_preset("design-review")
    assert chosen and all("design" in p.applies_to for p in chosen)
    assert {p.id for p in chosen} == {p.id for p in load_catalog() if "design" in p.applies_to}
    assert all(p.compliance_criteria for p in chosen)            # the pack is judged by criteria, not by a one-line requirement


# ---- system types from direct evidence ---------------------------------------------------------------------------

def test_one_flask_file_next_to_an_android_client_is_a_web_system(tmp_path):
    (tmp_path / "server").mkdir()
    (tmp_path / "server" / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n")
    (tmp_path / "client").mkdir()
    for name in ("A.java", "B.java", "C.java"):
        (tmp_path / "client" / name).write_text("import android.app.Activity;\nclass X extends Activity {}\n")
    assert detect_profile(None, tmp_path).system_types == {"web", "mobile"}


def test_a_browser_sniffing_string_does_not_make_a_system_mobile(tmp_path):
    for name in ("a.js", "b.js"):
        (tmp_path / name).write_text('var ua = "Android Browser"; exports.isAndroid = ua.indexOf("Android") >= 0;\n')
    assert "mobile" not in detect_profile(None, tmp_path).system_types


def test_minified_bundles_are_not_read_as_the_project(tmp_path):
    (tmp_path / "lib.min.js").write_text("import android.x; from flask import Flask; " * 3)
    (tmp_path / "wide.js").write_text("var a=1;" * 1000)        # one 8000-character line: minified
    assert detect_profile(None, tmp_path).system_types == set()


def test_a_single_page_application_is_a_web_system(tmp_path):
    from secai.applicability import detect_profile
    d = tmp_path / "d.md"
    d.write_text("Staff use a single-page application backed by a REST API to read reports.")
    assert {"web", "api"} <= set(detect_profile(design=d).type_files)


def test_an_unlisted_web_framework_is_not_mistaken_for_a_cli_tool(tmp_path):
    from secai.applicability import detect_profile
    (tmp_path / "app.py").write_text("import argparse\nfrom aiohttp import web\napp = web.Application()\n")
    (tmp_path / "run.py").write_text("import argparse\n")
    assert "web" in detect_profile(source=tmp_path).system_types


# ---- audit of 2026-11-02: a prose mention of a type must not exclude policies of a system that has logins ----------------

def _excluded_ids(tmp_path, text):
    from secai.applicability import classify_all, detect_profile
    from secai.library import load_catalog
    f = tmp_path / "d.md"
    f.write_text(text)
    profile = detect_profile(f, None)
    out = classify_all([p for p in load_catalog() if "design" in p.applies_to], profile)
    return {p.id for p, _ in out["excluded"]}, profile


def test_a_design_with_logins_is_not_cut_down_by_a_prose_mention_of_a_scheduled_job_or_a_mobile_client(tmp_path):
    for text in ("Customers use the portal and place orders. A nightly scheduled job exports reports. Customers sign in with a password.",
                 "Mobile clients (Android) talk to our servers; server is Go with login and sessions."):
        excluded, profile = _excluded_ids(tmp_path, text)
        assert "login" in profile.features
        assert not {"POL-12", "POL-30"} & excluded, text                    # brute-force protection and password reset stay in


def test_a_tool_that_says_it_has_no_login_still_has_the_web_policies_excluded(tmp_path):
    excluded, profile = _excluded_ids(tmp_path, "A command-line tool run by cron converts CSV files. It has no users, no login and no network access.")
    assert "login" not in profile.features and {"POL-12", "POL-30"} <= excluded
