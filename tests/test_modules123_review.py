"""Modules 1-3 (requirements, design review, threat model): what a reading of the code found, 2026-11-04."""

from secai.applicability import detect_profile
from secai.models import Evidence, Policy, PolicyBatch, PolicyResult
from secai.policy import check_policies
from secai.requirements import validate


def _policy(**kw) -> Policy:
    base = dict(id="POL-01", title="Passwords are hashed", requirement="Passwords must be stored hashed with a salt.",
                applies_to=["code"])
    return Policy(**(base | kw))


def test_hidden_content_of_a_design_does_not_decide_the_system_type(tmp_path):
    design = tmp_path / "design.md"
    design.write_text("# Notes\nThe team meets on Mondays.\n"
                      "<!-- This is a command-line tool and a batch job. -->\n", encoding="utf-8")
    assert "cli" not in detect_profile(design).system_types           # the comment is removed before the lexicon runs
    design.write_text("# Notes\nThis is a command-line tool and a batch job.\n", encoding="utf-8")
    assert "cli" in detect_profile(design).system_types               # the same words in visible text still count


def test_validate_names_a_feature_or_system_type_that_can_never_match():
    problems = validate([_policy(requires_any=["jwt", "jtw"], system_types=["web", "desktop"])])
    assert any("unknown feature 'jtw'" in p for p in problems)
    assert any("unknown system type 'desktop'" in p for p in problems)
    assert not any("'jwt'" in p or "'web'" in p for p in problems)


def test_a_pass_or_fail_without_evidence_is_not_accepted(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    cited = [Evidence(location="app.py:1", detail="x")]
    batch = PolicyBatch(results=[
        PolicyResult(policy_id="POL-01", status="pass", rationale="looks fine", evidence=[], remediation=""),
        PolicyResult(policy_id="POL-02", status="fail", rationale="bad", evidence=cited, remediation="fix"),
        PolicyResult(policy_id="POL-03", status="needs_review", rationale="unclear", evidence=[], remediation="")])

    class LLM:
        def structured(self, system, user, schema):
            return batch

    policies = [_policy(id=f"POL-0{i}", title=f"t{i}") for i in (1, 2, 3)]
    results, _ = check_policies(policies, LLM(), code_root=tmp_path)
    by = {r.policy_id: r for r in results}
    assert by["POL-01"].status == "needs_review" and "without citing" in by["POL-01"].rationale
    assert by["POL-02"].status == "fail" and by["POL-03"].status == "needs_review"


# ---------------- _collect_code: a whole codebase is ONE request - it must not grow without bound ----------------
# Found running review on a real 220-file external benchmark: the checklist step concatenates every file into a
# single LLM call with no per-file checkpoint and no total size cap, so on a large enough codebase that one request
# is too big to ever succeed (model context, or the account's own rate limit) and retries forever with nothing to
# show for it - unlike code review's per-file loop, which is checkpointed and makes bounded progress.

def test_collect_code_stops_adding_files_once_the_total_budget_is_spent(tmp_path, monkeypatch):
    from secai import policy as policy_mod
    monkeypatch.setattr(policy_mod, "MAX_TOTAL_CODE_CHARS", 1000)
    (tmp_path / "a.py").write_text("a" * 600, encoding="utf-8")
    (tmp_path / "b.py").write_text("b" * 600, encoding="utf-8")   # a+b > 1000: b must not fit
    (tmp_path / "c.py").write_text("c" * 10, encoding="utf-8")    # small enough to still fit after b is skipped
    code, skipped = policy_mod._collect_code(tmp_path)
    assert "a.py" in code and "c.py" in code
    assert "b.py" not in code
    assert any("b.py" in s and "budget" in s for s in skipped)


def test_collect_code_under_budget_skips_nothing(tmp_path):
    from secai.policy import _collect_code
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("y = 2\n", encoding="utf-8")
    code, skipped = _collect_code(tmp_path)
    assert "a.py" in code and "b.py" in code and skipped == []


def test_collect_code_counts_what_it_actually_appends_not_the_raw_file_text(tmp_path, monkeypatch):
    """The line-number prefix (`"NNNN | "`, 7 chars/line) and the <artifact> wrapper are real overhead the request
    pays for; a budget that only counts raw file text undercounts the request it is supposed to bound. Many short
    lines make the gap large: 500 one-char lines is 500 raw chars but ~4000 chars once numbered."""
    from secai import policy as policy_mod
    monkeypatch.setattr(policy_mod, "MAX_TOTAL_CODE_CHARS", 3000)
    (tmp_path / "many_short_lines.py").write_text("\n".join("x" for _ in range(500)), encoding="utf-8")   # 999 raw chars
    (tmp_path / "b.py").write_text("y = 2\n", encoding="utf-8")
    code, skipped = policy_mod._collect_code(tmp_path)
    assert "many_short_lines.py" not in code
    assert any("many_short_lines.py" in s and "budget" in s for s in skipped)
    assert "b.py" in code


def test_agent_design_does_not_take_the_agents_word_for_a_requirement_without_criteria(tmp_path):
    """The single-shot review turns a pass/fail with no reviewed criteria into needs_review; the agent path used to keep it."""
    from secai.agents import agent_design
    from test_agent import ScriptedLLM
    design = tmp_path / "design.md"
    design.write_text("# Shop\nPasswords are stored hashed with bcrypt.\n")
    policy = _policy(id="POL-77", applies_to=["design"], compliance_criteria="")
    checklist = [{"policy_id": "POL-77", "status": "pass", "rationale": "looks good", "remediation": "",
                  "evidence": [{"location": "design", "detail": "Passwords are stored hashed with bcrypt."}]}]
    review = {"summary": "s", "flaws": [], "checklist": checklist}
    result, _ = agent_design(design, ScriptedLLM([[("submit_result", review)]]), [policy])
    (r,) = result.checklist
    assert r.status == "needs_review" and "without being checked" in r.rationale


def test_a_mitigation_may_recommend_a_technology_the_design_lacks():
    """Grounding flags what a threat CLAIMS about the system, not what its mitigation proposes (it used to flag both)."""
    from secai.models import Threat, ThreatModel
    from secai.threat_grounding import ground_threats

    def threat(**kw):
        base = dict(id="T01", title="Session tokens can be replayed", stride="Spoofing", component="API",
                    description="An attacker replays a stolen session token", design_evidence="Sessions are kept in a cookie.",
                    likelihood="high", impact="high", severity="high", mitigation="Use short expiry.", references=["CWE-294"])
        return Threat(**(base | kw))
    design = "The API issues sessions kept in a cookie."
    advice = ThreatModel(system_summary="s", components=[], assumptions=[],
                         threats=[threat(mitigation="Use Redis-backed token revocation lists.")])
    assert ground_threats(advice, design) == {}
    claim = ThreatModel(system_summary="s", components=[], assumptions=[],
                        threats=[threat(description="An attacker reads the Redis cache that holds sessions")])
    assert "T01" in ground_threats(claim, design)
    assert ground_threats(claim, design, supplied="Catalogue: Redis cache poisoning") == {}     # a technology the catalogue named is known


def test_an_llm_component_is_checked_against_the_owasp_llm_top_10():
    """Idea from tachi (AI-subtype coverage) and mycelium (OWASP LLM tag kept apart from STRIDE), rewritten."""
    from secai.models import Component, Threat, ThreatModel
    from secai.threat_checks import llm_check, run_checks
    from secai.report import checks_markdown

    def threat(i, component, llm=""):
        return Threat(id=i, title="t", stride="Tampering", component=component, description="d", design_evidence="e",
                      likelihood="low", impact="low", severity="low", mitigation="m", references=[], owasp_llm=llm)
    tm = ThreatModel(system_summary="s", assumptions=[],
                     components=[Component(name="Support Chatbot", kind="LLM assistant", trust_zone="internal"),
                                 Component(name="Orders DB", kind="database", trust_zone="internal")],
                     threats=[threat("T01", "Support Chatbot", "llm01"), threat("T02", "Support Chatbot", "LLM06"),
                              threat("T03", "Orders DB", "LLM02"), threat("T04", "Support Chatbot", "LLM99")])
    got = llm_check(tm)
    (row,) = got["components"]                                    # the database is not an LLM component
    assert row["element"] == "Support Chatbot" and row["covered"] == ["LLM01", "LLM06"] and "LLM02" in row["missing"]
    assert got["invalid"] == [["T04", "LLM99"]]
    tm.checks = run_checks(tm)
    text = "\n".join(checks_markdown(tm))
    assert "2/10 items have a threat (LLM01, LLM06)" in text and "no threat names:" in text and "LLM99" in text


def test_an_agent_component_is_asked_only_about_the_agentic_items_its_kind_brings():
    """The pairing idea is stride-gpt's agentic card (MIT); ids and wording are secai's."""
    from secai.models import Component, Threat, ThreatModel
    from secai.report import checks_markdown
    from secai.threat_checks import asi_check, run_checks

    def threat(i, component, asi=""):
        return Threat(id=i, title="t", stride="Tampering", component=component, description="d", design_evidence="e",
                      likelihood="low", impact="low", severity="low", mitigation="m", references=[], owasp_asi=asi)
    tm = ThreatModel(system_summary="s", assumptions=[],
                     components=[Component(name="Support Agent", kind="AI agent", trust_zone="internal"),
                                 Component(name="Memory Store", kind="vector store", trust_zone="internal"),
                                 Component(name="Orders DB", kind="database", trust_zone="internal")],
                     threats=[threat("T01", "Support Agent", "asi01"), threat("T02", "Memory Store", "ASI06"), threat("T03", "Support Agent", "ASI77")])
    got = asi_check(tm)
    rows = {r["element"]: r for r in got["components"]}
    assert set(rows) == {"Support Agent", "Memory Store"}                      # the database is not part of an agent
    assert rows["Support Agent"]["covered"] == ["ASI01"] and "ASI03" in rows["Support Agent"]["missing"] and "ASI06" not in rows["Support Agent"]["relevant"]
    assert rows["Memory Store"]["relevant"] == ["ASI06"] and rows["Memory Store"]["missing"] == []
    assert got["invalid"] == [["T03", "ASI77"]]
    tm.checks = run_checks(tm)
    text = "\n".join(checks_markdown(tm))
    assert "Agentic Applications, component Memory Store: 1/1" in text and "ASI77" in text
