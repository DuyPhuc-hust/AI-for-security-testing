"""Specialist hunters (one pass per attack class) built on Cloudflare's hunting guidance (secai/guides.py)."""

import pytest

from secai.code_scan import scan_code
from secai.guides import ATTACK_CLASSES, DEFAULT_HUNT, DOMAINS, attack_class_text, core_discipline, detect_domains
from secai.hunters import HUNT_SYSTEM, HuntBatch, hunt_system, parse_classes
from secai.llm import NOISE_RULES
from secai.models import NewIssue, TriageBatch
from secai.service import validate_options

APP = ("import jwt\n"
       "def get_order(order_id):\n"
       "    return db.execute('SELECT * FROM orders WHERE id=' + order_id)\n"
       "def secret():\n"
       "    return jwt.encode({}, 'hunter2')\n")


def test_all_guides_parse():
    for key, heading in ATTACK_CLASSES.items():
        assert len(attack_class_text(key)) > 300, key
    assert "untrusted input" in attack_class_text("injection").lower()
    assert "permission" in attack_class_text("access-control").lower()
    for domain in DOMAINS:
        assert len(core_discipline(domain)) > 500, domain
    assert detect_domains("jwt session cookie, and an llm agent with tool calls") == ["web-auth", "ai-llm"]
    assert detect_domains("a plain calculator") == [] and "chained" not in DEFAULT_HUNT


def test_hunter_prompt_has_the_class_the_noise_bar_and_only_the_relevant_domains():
    p = hunt_system("injection", APP)
    assert attack_class_text("injection")[:80] in p and NOISE_RULES in p and "exactly ONE class" in p
    assert core_discipline("web-auth")[:60] in p and core_discipline("cloud")[:60] not in p      # jwt in the source
    assert "Extra rules" not in hunt_system("injection", "x = 1")
    assert HUNT_SYSTEM.count("{") == HUNT_SYSTEM.count("}")


def test_parse_classes():
    assert parse_classes(None) == parse_classes("all") == DEFAULT_HUNT
    assert parse_classes("injection,access-control,injection") == ["injection", "access-control"]
    with pytest.raises(ValueError, match="unknown attack class"):
        parse_classes("injection,sql")


def test_parse_classes_tolerates_a_space_after_the_comma():
    """A natural way to type the list - `--hunt "injection, access-control"` - used to raise 'unknown attack
    class' for the valid ' access-control' because it was never stripped."""
    assert parse_classes("injection, access-control") == ["injection", "access-control"]
    assert parse_classes(" injection ") == ["injection"]


class FakeLLM:
    def __init__(self):
        self.hunts = []

    def structured(self, system, user, schema):
        if schema is TriageBatch:
            return TriageBatch(entry_points=[], verdicts=[], new_issues=[])
        assert schema is HuntBatch
        label = next(l for l in ATTACK_CLASSES.values() if f"This pass is for: {l}." in system)
        self.hunts.append(label)
        if label == "Injection":
            return HuntBatch(issues=[NewIssue(
                title="SQL injection in get_order", file="app.py", line=9, cwe="89", severity="high", rationale="r",
                fix="f", evidence="return db.execute('SELECT * FROM orders WHERE id=' + order_id)")])
        if label == "Cryptography and secrets":
            return HuntBatch(issues=[
                NewIssue(title="Hard-coded JWT key", file="app.py", line=5, cwe="CWE-798", severity="high",
                         rationale="r", fix="f", evidence="return jwt.encode({}, 'hunter2')"),
                NewIssue(title="SQL injection in get_order", file="app.py", line=3, cwe="CWE-89", severity="high",
                         rationale="dup of the injection hunter", fix="f", evidence="whatever")])
        return HuntBatch(issues=[])


def test_each_class_runs_once_per_file_and_findings_are_grounded_and_deduplicated(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    llm = FakeLLM()
    scan = scan_code(tmp_path, llm=llm, use_semgrep=False, use_bandit=False, use_secrets=False,
                     hunt=["injection", "crypto-and-secrets", "business-logic"])
    assert sorted(llm.hunts) == ["Business logic", "Cryptography and secrets", "Injection"]   # one call per class
    hunted = [f for f in scan.findings if f.source.startswith("llm-hunt:")]
    assert [(f.id, f.source, f.cwe, f.line) for f in hunted] == [
        ("H001", "llm-hunt:injection", "CWE-89", 3),           # line 9 corrected to 3 by the evidence check
        ("H002", "llm-hunt:crypto-and-secrets", "CWE-798", 5)]  # the second hunter's duplicate SQLi was dropped
    assert all(f.evidence_verified for f in hunted) and "line corrected" in hunted[0].rationale


def test_without_hunt_there_are_no_extra_calls(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    llm = FakeLLM()
    scan_code(tmp_path, llm=llm, use_semgrep=False, use_bandit=False, use_secrets=False)
    assert llm.hunts == []


def test_service_validates_the_hunt_option():
    assert validate_options("review", {"hunt": True}) is None
    assert validate_options("review", {"hunt": "injection,business-logic"}) is None
    assert "unknown attack class" in validate_options("review", {"hunt": "sql"})


def test_design_review_can_add_domain_rules_for_what_the_design_touches(tmp_path):
    from secai.design_review import domain_rules_block, review_design
    from secai.models import DesignReview

    assert "## web-auth" in domain_rules_block("Users log in with JWT and a session cookie")
    assert domain_rules_block("A calculator.") == ""
    design = tmp_path / "d.md"
    design.write_text("The assistant is an LLM agent that calls tools; users sign in with OAuth.")
    seen = []

    class Fake:
        def structured(self, system, user, schema):
            seen.append(user)
            return DesignReview(summary="s", flaws=[], checklist=[])

    review_design(design, Fake(), [])
    review_design(design, Fake(), [], guides=True)
    assert "Domain rules" not in seen[0] and "## ai-llm" in seen[1] and "## web-auth" in seen[1]
