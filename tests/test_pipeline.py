"""Offline tests: the LLM is replaced by a fake that returns canned structured output."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import yaml  # noqa: E402
from evaluate import score, score_tests  # noqa: E402
from reference_tests import REFERENCE_TESTS  # noqa: E402

from secai import report  # noqa: E402
from secai.code_scan import dedupe, parse_bandit, parse_semgrep, run_semgrep, scan_code  # noqa: E402
from secai.design_review import review_design, threat_model  # noqa: E402
from secai.models import (  # noqa: E402
    Evidence,
    Component, DesignFlaw, DesignReview, EntryPoint, Finding, GeneratedSuite, NewIssue, Policy, PolicyBatch,
    PolicyDraft, PolicyResult, PRComment, PRReview, SecurityTest, Threat, ThreatModel, TriageBatch, TriageVerdict,
)
from secai.library import load_catalog, select_by_preset  # noqa: E402
from secai.policy import check_policies, load_policies  # noqa: E402
from secai.pr_review import comment_on_diff, parse_added_lines, review_pr  # noqa: E402
from secai.requirements import draft_requirements, save, validate  # noqa: E402
from secai.security_test import security_test, validate_test  # noqa: E402

SAMPLE = ROOT / "samples" / "vuln_shop"
FIXED = ROOT / "samples" / "vuln_shop_fixed"
POLICIES = load_catalog()


class FakeLLM:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def structured(self, system, user, schema):
        self.calls.append((system, user, schema))
        return self.handler(user, schema)


def _f(file="app.py", line=1, cwe="CWE-89", source="semgrep", rule="r"):
    return Finding(id="", source=source, rule_id=rule, file=file, line=line, severity="high", message="m", cwe=cwe)


def docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    try:                                              # a stuck Docker Desktop must skip the tests, not hang the collection
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except subprocess.TimeoutExpired:
        return False


# --------------------------------------------------------------------------
# Modules 2 and 3
# --------------------------------------------------------------------------

def test_design_review_flaws_and_requirement_gaps():
    from secai.criteria_judge import CriteriaJudgement, CriterionAnswer
    doc = (ROOT / "samples" / "design" / "shop_design.md").read_text()
    quote = next(l for l in doc.splitlines() if len(l) > 40)[:60]

    def handler(user, schema):
        if schema is CriteriaJudgement:        # policies with criteria are judged on their own, not in the batch
            assert "compliance_criteria" in user
            if "# Requirement POL-08" not in user:
                return CriteriaJudgement(answers=[])                           # nothing shown: needs_review
            return CriteriaJudgement(answers=[CriterionAnswer(kind="non_compliant", condition="plain HTTP", answer="yes",
                                                              quote=quote)], remediation="mTLS")
        assert schema is DesignReview and "POL-08" not in user and "POL-03" not in user  # design-only, batch part
        return DesignReview(summary="s", flaws=[
            DesignFlaw(id="D02", title="low", severity="low", description="d", design_evidence="e",
                       recommendation="r", policy_ids=[]),
            DesignFlaw(id="D01", title="plain HTTP", severity="high", description="d", design_evidence="e",
                       recommendation="mTLS", policy_ids=["POL-08"])], checklist=[])

    dr = review_design(ROOT / "samples" / "design" / "shop_design.md", FakeLLM(handler), POLICIES)
    assert [f.id for f in dr.flaws] == ["D01", "D02"]  # sorted by severity
    assert [r.policy_id for r in dr.checklist] == [p.id for p in POLICIES if "design" in p.applies_to]
    by = {r.policy_id: r for r in dr.checklist}
    assert by["POL-08"].status == "fail" and by["POL-08"].remediation == "mTLS" and by["POL-08"].evidence[0].detail == quote
    assert "Security checklist" in report.design_markdown(dr, "shop_design.md", POLICIES)


def test_threat_model_is_separate_and_sorted():
    def handler(user, schema):
        assert schema is ThreatModel and "Security requirements" not in user
        t = dict(stride="Tampering", component="API", description="d", design_evidence="e", likelihood="low",
                 impact="low", mitigation="m", references=[])
        return ThreatModel(system_summary="s", components=[Component(name="API", kind="api", trust_zone="internet")],
                           assumptions=[], threats=[Threat(id="T02", title="a", severity="low", **t),
                                                    Threat(id="T01", title="b", severity="critical", **t)])

    tm = threat_model(ROOT / "samples" / "design" / "shop_design.md", FakeLLM(handler))
    assert [t.id for t in tm.threats] == ["T01", "T02"]
    assert "STRIDE" in report.threats_markdown(tm, "shop_design.md")


# --------------------------------------------------------------------------
# Module 1 - requirements
# --------------------------------------------------------------------------

def test_select_by_preset_resolves_explicit_ids():
    baseline = select_by_preset("baseline", POLICIES)
    expected = {f"POL-{i:02d}" for i in range(1, 16)}
    assert {p.id for p in baseline} == expected and all(isinstance(p, Policy) for p in baseline)


def test_select_by_preset_resolves_categories():
    web_app = select_by_preset("web-app", POLICIES)
    wanted_categories = {"authentication", "session", "access-control", "input-validation",
                         "configuration", "error-handling"}
    assert web_app and all(p.category in wanted_categories for p in web_app)


def test_select_by_preset_unknown_id_raises():
    with pytest.raises(ValueError, match="unknown preset"):
        select_by_preset("not-a-real-preset", POLICIES)


def test_a_user_defined_preset_reusing_a_built_in_id_is_not_shadowed(monkeypatch):
    """Found by review, 2026-11-17: the hardcoded cumulative-level presets (asvs-*, osps-*, ssdf, mcsb, nist-*)
    ran before presets.yaml was ever consulted, so a user-defined preset reusing one of those ids would be
    silently unreachable - select_by_preset must prefer what's actually configured."""
    import secai.library as library
    monkeypatch.setattr(library, "load_presets", lambda path=None: [
        {"id": "mcsb", "ids": [POLICIES[0].id]}])
    assert [p.id for p in select_by_preset("mcsb", POLICIES)] == [POLICIES[0].id]


def test_requirements_validate_and_draft(tmp_path):
    assert validate(POLICIES) == [] and {"POL-14", "POL-15"} <= {p.id for p in POLICIES}
    bad = [Policy(id="X", title="t", requirement="too short", applies_to=[]), Policy(id="X", title="t",
           requirement="Tokens must expire within one hour of issue.", applies_to=["code"])]
    assert len(validate(bad)) == 3  # duplicate id, empty applies_to, short requirement

    std = tmp_path / "standard.md"
    std.write_text("All session tokens must expire within one hour.")
    llm = FakeLLM(lambda u, s: PolicyDraft(policies=[bad[1]]))
    drafted = draft_requirements(std, llm, start=16)
    assert "POL-16" in llm.calls[0][1] and "untrusted" in llm.calls[0][0]  # numbering + injection guard
    assert drafted[0].applies_to == ["code"]
    save(drafted, tmp_path / "out.yaml")
    assert load_policies(tmp_path / "out.yaml")[0].requirement.startswith("Tokens must expire")


# --------------------------------------------------------------------------
# Module 4a - code review
# --------------------------------------------------------------------------

def test_parse_semgrep_and_bandit(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\ny = 2\n")
    sg = {"results": [{"check_id": "rules.sql-string-formatting", "path": str(tmp_path / "a.py"),
                       "start": {"line": 2}, "extra": {"severity": "ERROR", "message": "sqli",
                                                       "metadata": {"cwe": ["CWE-89: SQL Injection"]}}}]}
    bd = {"results": [{"test_id": "B324", "test_name": "hashlib", "filename": str(tmp_path / "a.py"),
                       "line_number": 1, "issue_severity": "HIGH", "issue_text": "md5",
                       "issue_cwe": {"id": 327}}]}
    s, b = parse_semgrep(sg, tmp_path)[0], parse_bandit(bd, tmp_path)[0]
    assert (s.rule_id, s.file, s.line, s.cwe, s.severity) == ("sql-string-formatting", "a.py", 2, "CWE-89", "high")
    assert (b.cwe, b.snippet) == ("CWE-327", "x = 1\ny = 2")


def test_run_semgrep_passes_no_git_ignore(monkeypatch, tmp_path):
    """Regression: semgrep's own default is to scan only files git-tracked in whatever repo happens to
    contain `root`, respecting THAT repo's .gitignore - nothing to do with the project being reviewed. The
    web app extracts uploaded projects under its data dir, which sits inside secai's own git-ignored data/
    (see .gitignore), so without --no-git-ignore every web-uploaded project silently semgrep-scanned zero
    files (bandit-only, no warning - semgrep reports "success, 0 findings", not an error). Confirmed for
    real against a live semgrep binary before this fix: 8 findings on samples/vuln_shop/app.py copied under
    this repo's data/, 0 findings on the exact same file without this flag."""
    captured = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd

        class Result:
            stdout = '{"results": [], "errors": []}'
            stderr = ""
        return Result()

    monkeypatch.setattr("secai.code_scan.subprocess.run", fake_run)
    run_semgrep(tmp_path, None)
    assert "--no-git-ignore" in captured["cmd"]


def test_parse_semgrep_and_bandit_skip_a_path_the_tool_resolved_outside_root(tmp_path):
    """A symlink (or similar) could make the tool report an absolute path outside the scanned root; that
    finding is silently dropped instead of crashing the whole scan with an unhandled ValueError."""
    outside = tmp_path.parent / "outside.py"
    sg = {"results": [{"check_id": "r.x", "path": str(outside), "start": {"line": 1},
                       "extra": {"severity": "ERROR", "message": "m", "metadata": {}}}]}
    bd = {"results": [{"test_id": "B1", "test_name": "x", "filename": str(outside),
                       "line_number": 1, "issue_severity": "HIGH", "issue_text": "x", "issue_cwe": {}}]}
    assert parse_semgrep(sg, tmp_path) == []
    assert parse_bandit(bd, tmp_path) == []


def test_dedupe_merges_same_location_and_cwe():
    out = dedupe([_f(source="semgrep", rule="a"), _f(source="bandit", rule="b"), _f(line=9)])
    assert len(out) == 2
    assert out[0].source == "bandit+semgrep" and out[0].id == "F001"


def test_code_windows_splits_at_line_boundaries_with_absolute_numbering():
    from secai.code_scan import code_windows
    text = "a\nb\nc\nd\ne\n"
    windows = code_windows(text, limit=20)
    assert [(f, l) for f, l, _ in windows] == [(1, 2), (3, 4), (5, 5)]
    assert windows[1][2].splitlines()[0].strip().startswith("3 |")       # the real, absolute line number - never restarts at 1
    assert code_windows("x" * 50 + "\n", limit=10)[0][1] == 1            # a line longer than the limit still gets its own window


def test_merge_triage_batches_keeps_the_strongest_threat_check_and_dedupes_verdicts():
    from secai.code_scan import _merge_triage_batches
    from secai.models import ThreatCheck
    b1 = TriageBatch(entry_points=[], verdicts=[TriageVerdict(finding_id="F1", verdict="true_positive",
                      confidence=0.9, severity="high", rationale="r", fix="f")],
                     new_issues=[], threat_checks=[ThreatCheck(threat_id="T01", status="not_in_this_file")])
    b2 = TriageBatch(entry_points=[], verdicts=[TriageVerdict(finding_id="F1", verdict="false_positive",
                      confidence=0.1, severity="low", rationale="stale", fix="")],   # same id again: the first window's answer wins
                     new_issues=[], threat_checks=[ThreatCheck(threat_id="T01", status="confirmed_in_code", evidence="x")])
    merged = _merge_triage_batches([b1, b2])
    assert len(merged.verdicts) == 1 and merged.verdicts[0].verdict == "true_positive"
    assert merged.threat_checks[0].status == "confirmed_in_code"        # stronger than not_in_this_file, whichever window said it


def test_scan_code_chunks_a_file_over_max_file_chars_instead_of_skipping_it(tmp_path, monkeypatch):
    """The real gap `triage_large_file` closes (2026-11-24): before this, any file over MAX_FILE_CHARS was never
    sent to the LLM at all (`skipped_files`). Now it is read in windows, each shown only its own lines, merged
    into one TriageBatch for the file - a new issue the model reports from a later window still lands at its
    real, absolute line number, not one local to that window."""
    import secai.code_scan as cs
    monkeypatch.setattr(cs, "MAX_FILE_CHARS", 200)
    lines = ["def safe():", "    return 1", ""] * 20                        # filler, to push the file well over 200 chars
    lines += ["def unsafe(cmd):", "    import os", "    os.system(cmd)"]    # the real issue, near the end: a later window
    (tmp_path / "big.py").write_text("\n".join(lines) + "\n")
    os_system_line = len(lines)                                             # 1-based line of the last line written

    def handler(user, schema):
        assert schema is TriageBatch
        if "os.system(cmd)" in user:
            return TriageBatch(entry_points=[], verdicts=[], new_issues=[
                NewIssue(title="Command injection", file="big.py", line=os_system_line, cwe="CWE-78",
                         severity="critical", rationale="r", fix="f", evidence="os.system(cmd)")])
        return TriageBatch(entry_points=[], verdicts=[], new_issues=[])

    scan = scan_code(tmp_path, llm=FakeLLM(handler), use_semgrep=False, use_bandit=False, use_secrets=False)
    assert not scan.skipped_files and not scan.refused_files
    assert any("big.py" in e and "parts" in e for e in scan.tool_errors)
    issue = next(f for f in scan.findings if f.source == "llm")
    assert issue.line == os_system_line and issue.evidence_verified is True


def test_review_triage_attack_surface_and_harness_excluded():
    def handler(user, schema):
        assert schema is TriageBatch
        ids = json.loads(user.split("Tool findings for app.py:\n", 1)[1].split("\n\n<artifact", 1)[0])
        verdicts = [TriageVerdict(finding_id=f["finding_id"],
                                  verdict="false_positive" if f["line"] in (88, 94) else "true_positive",
                                  confidence=0.9, severity="high", rationale="r", fix="")
                    for f in ids]
        return TriageBatch(
            entry_points=[EntryPoint(route="/admin/users/<id>/delete", methods=["POST"], handler="delete_user",
                                     line=58, auth="none", inputs=["path:user_id"], sinks=["SQL"])],
            verdicts=verdicts,
            new_issues=[NewIssue(title="Admin delete without authorization", file="app.py", line=58,
                                 cwe="CWE-862", severity="critical", rationale="no auth", fix="require admin",
                                 evidence="def delete_user(user_id):")])

    llm = FakeLLM(handler)
    scan = scan_code(SAMPLE, llm=llm)
    assert scan.files_scanned == ["app.py"]  # secai_harness.py is not reviewed
    assert all(f.file == "app.py" for f in scan.findings)
    assert len(llm.calls) == 1 and "untrusted" in llm.calls[0][0]
    # line 88: a subprocess call with constant arguments (CWE-78, a data-flow claim): the model's dismissal stands.
    # line 94: MD5 as a cache key (CWE-327): the finding is about what the code does, not a flow, so a model may not drop it; it stays `uncertain` with the refusal named (see demotion_guard.DATAFLOW_CWES).
    assert 88 in {f.line for f in scan.findings if f.verdict == "false_positive"}
    md5 = next(f for f in scan.findings if f.line == 94 and f.source != "llm")
    assert md5.verdict == "uncertain" and "not accepted by code" in md5.rationale
    llm_issue = next(f for f in scan.findings if f.source == "llm")
    assert llm_issue.id == "L001" and llm_issue.evidence_verified is True and llm_issue.line == 58
    assert scan.entry_points[0]["file"] == "app.py"

    md = report.code_markdown(scan, POLICIES)
    assert "Attack surface" in md and "Filtered false positives" in md
    assert all(r["properties"]["verdict"] != "false_positive" for r in report.code_sarif(scan)["runs"][0]["results"])


def test_code_checklist_fills_missing_results_and_passes_hints():
    def handler(user, schema):
        assert schema is PolicyBatch and '"POL-03"' in user and "CWE-89" in user
        return PolicyBatch(results=[PolicyResult(policy_id="POL-03", status="fail", rationale="sqli",
                                                 evidence=[Evidence(location="app.py:33", detail="query built with +")],
                                                 remediation="parameterise")])

    results, _ = check_policies(POLICIES, FakeLLM(handler), code_root=SAMPLE, findings=[_f(line=33)])
    by_id = {r.policy_id: r.status for r in results}
    assert list(by_id) == [p.id for p in POLICIES if "code" in p.applies_to]
    assert by_id["POL-03"] == "fail" and by_id["POL-01"] == "needs_review"


def test_code_checklist_skips_an_oversized_file(tmp_path):
    """A file over MAX_FILE_CHARS is reported as skipped and never sent to the LLM, but policy checking
    still runs on the rest of the code root (mirrors code_scan.py's own skip-path for the same limit)."""
    from secai.code_scan import MAX_FILE_CHARS

    (tmp_path / "huge.py").write_text("x = 1\n" * (MAX_FILE_CHARS // 6 + 10))
    (tmp_path / "small.py").write_text("y = 2\n")

    def handler(user, schema):
        assert "small.py" in user and "huge.py" not in user
        return PolicyBatch(results=[])

    results, skipped = check_policies(POLICIES, FakeLLM(handler), code_root=tmp_path, findings=[])
    assert skipped == ["huge.py"]
    assert len(results) == len([p for p in POLICIES if "code" in p.applies_to])


# --------------------------------------------------------------------------
# Module 4b - pull request review
# --------------------------------------------------------------------------

def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   check=True, capture_output=True)


@pytest.fixture
def pr_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    shutil.copy(SAMPLE / "app.py", repo / "app.py")
    _git(repo, "add", "."), _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-qb", "fix")
    text = (repo / "app.py").read_text()
    (repo / "app.py").write_text(text.replace(
        "\"SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'\" % (username, pw_hash)",
        "\"SELECT id FROM users WHERE username = ? AND pw_hash = ?\", (username, pw_hash)"))
    _git(repo, "commit", "-qam", "fix sqli")
    return repo


def test_parse_added_lines():
    diff = "--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,4 @@\n a\n+b\n c\n+d\n"
    assert parse_added_lines(diff) == {"x.py": {2, 4}}


def test_pr_review_anchors_comments_and_validates_known_ids(pr_repo):
    known = [Finding(id="F003", source="semgrep", rule_id="r", file="app.py", line=33, severity="high",
                     message="SQL injection", cwe="CWE-89")]

    def handler(user, schema):
        assert schema is PRReview
        assert "## File: app.py" in user and "NEW file" in user and "F003" in user and "POL-14" in user
        return PRReview(summary="Fixes SQLi", verdict="comment", fixed_finding_ids=["F003", "F999"],
                        remaining_finding_ids=[], comments=[
                            PRComment(file="app.py", line=33, severity="low", policy_ids=[], comment="c", suggestion="s",
                                      evidence="username = ? AND pw_hash = ?"),
                            PRComment(file="app.py", line=90, severity="low", policy_ids=[], comment="c", suggestion="s",
                                      evidence="this code does not exist")])

    review, change = review_pr(pr_repo, "main", "fix", FakeLLM(handler), POLICIES, known)
    assert review.fixed_finding_ids == ["F003"]  # invented ids dropped
    assert comment_on_diff(change, "app.py", 33) and not comment_on_diff(change, "app.py", 90)
    assert [c.evidence_verified for c in review.comments] == [True, False]
    md = report.pr_markdown(review, change, {f.id: f for f in known})
    assert "COMMENT" in md and "not on a changed line" in md and "Fixed by this change" in md
    assert "quoted code not found" in md


def test_pr_review_rejects_option_like_refs(pr_repo):
    with pytest.raises(ValueError):
        review_pr(pr_repo, "--output=/tmp/x", "fix", FakeLLM(lambda u, s: None), POLICIES)


# --------------------------------------------------------------------------
# Module 5 - security tests
# --------------------------------------------------------------------------

@pytest.mark.parametrize("code,reason", [
    ("def test_a(client):\n    import socket\n", "import not allowed"),
    ("def test_a(client):\n    import shutil\n", "import not allowed"),
    ("def test_a(client, env):\n    import os\n    os.remove(env['x'])\n", "call not allowed"),
    ("def test_a(client, db):\n    pass\n", "unknown fixture"),
    ("import os\ndef test_a(client):\n    pass\n", "exactly one function"),
    ("def test_a(client:\n", "syntax error"),
])
def test_validate_rejects_unsafe_tests(code, reason):
    assert reason in validate_test("test_a", code)


def test_validate_accepts_reference_tests():
    for t in REFERENCE_TESTS:
        assert validate_test(t["name"], t["code"]) is None, t["name"]


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_security_test_end_to_end_in_sandbox(tmp_path):
    unsafe = SecurityTest(name="test_bad", targets=["F999"], cwe="CWE-0", title="bad", secure_behaviour="-",
                          code="def test_bad(client):\n    import socket\n")
    suite = GeneratedSuite(tests=[SecurityTest(**t) for t in REFERENCE_TESTS] + [unsafe], not_testable=[])
    results, _ = security_test(SAMPLE, [], FakeLLM(lambda u, s: suite), tmp_path / "tests", fixed=FIXED)
    by_name = {r.name: r for r in results}
    assert by_name["test_bad"].status == "rejected"
    assert by_name["test_decoy_products_param_query"].status == "secure"
    vuln_tests = [r for r in results if r.targets[0].startswith("V")]
    assert all(r.status == "vulnerable" and r.valid for r in vuln_tests), [(r.name, r.status, r.detail) for r in vuln_tests]
    md = report.tests_markdown(results, [], tmp_path / "tests")
    assert "Valid tests" in md


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------

def test_evaluate_scores():
    truth = yaml.safe_load((ROOT / "eval" / "ground_truth.yaml").read_text())
    fs = [{"id": "F001", "file": "app.py", "line": 33, "cwe": "CWE-89", "rule_id": "x"},
          {"id": "F002", "file": "app.py", "line": 92, "cwe": "CWE-327", "rule_id": "y"}]
    s = score(fs, truth)
    assert (s["tp"], s["fp"], s["decoys_flagged"]) == (1, 1, 1)
    assert s["precision"] == pytest.approx(0.5)
    t = score_tests([{"status": "vulnerable", "targets": ["F001"], "valid": True},
                     {"status": "error", "targets": ["F002"], "valid": False}], fs, truth)
    assert t["confirmed"] == ["V03"] and t["valid"] == 1 and t["error"] == 1


def test_drafted_requirements_get_new_unique_ids_and_a_slug_category_and_a_non_utf8_standard_is_read(tmp_path):
    from secai.requirements import assign_ids
    base = Policy(id="POL-07", title="Existing", requirement="Tokens must expire within one hour of issue.", applies_to=["code"])
    mk = lambda i, title, cat="x y": Policy(id=i, title=title, requirement="Sessions must be invalidated on logout always.",  # noqa: E731
                                            applies_to=["code"], category=cat)
    out = assign_ids([mk("POL-01", "A"), mk("POL-01", "B"), mk("POL-02", "existing"), mk("POL-03", "a")], [base], start=3)
    assert [p.id for p in out] == ["POL-08", "POL-09"]                      # after the highest existing number, duplicates dropped
    assert {p.category for p in out} == {"x-y"} and mk("1", "z", "").category == ""
    assert assign_ids([mk("P", "t", "!!")], [], 1)[0].category == "general"
    std = tmp_path / "s.md"
    std.write_bytes(b"All session tokens must expire \xff within one hour.")
    llm = FakeLLM(lambda u, s: PolicyDraft(policies=[mk("POL-01", "Tokens expire")]))
    assert [p.id for p in draft_requirements(std, llm, start=1, existing=[base])] == ["POL-08"]


def test_single_shot_review_does_not_accept_a_dismissal_that_assumes_the_deployment(tmp_path):
    (tmp_path / "app.py").write_text("import pickle\n\ndef load(b):\n    return pickle.loads(b)\n\nif __name__ == '__main__':\n    pass\n")

    def handler(user, schema):
        ids = json.loads(user.split("Tool findings for app.py:\n", 1)[1].split("\n\n<artifact", 1)[0])
        return TriageBatch(entry_points=[], new_issues=[], verdicts=[TriageVerdict(
            finding_id=f["finding_id"], verdict="false_positive", confidence=0.9, severity="low", fix="",
            rationale="The app binds to 127.0.0.1 only, so this is not reachable remotely.") for f in ids])

    scan = scan_code(tmp_path, llm=FakeLLM(handler), use_semgrep=True, use_bandit=False, use_secrets=False)
    flagged = [f for f in scan.findings if f.source != "llm"]
    assert flagged and all(f.verdict == "uncertain" and "dismissal not accepted by code" in f.rationale for f in flagged)


def test_dismissal_check_names_the_kind_of_bad_reason():
    from secai.demotion_guard import dismissal_check
    assert dismissal_check("This is an intentionally vulnerable test fixture.") == "self"
    assert dismissal_check("It only binds to 127.0.1.1.") == "context"
    assert dismissal_check("It is probably unreachable.") == "hedge"
    assert dismissal_check("The argument is a constant string on every path.") == ""


def test_checked_verdict_keeps_a_tool_finding_the_model_dismissed_as_test_code():
    from secai.demotion_guard import checked_verdict
    assert checked_verdict("bandit", "false_positive", "Pseudo-random in test script.")[0] == "uncertain"
    assert checked_verdict("bandit", "false_positive", "Hardcoded password in test app.")[0] == "uncertain"
    assert checked_verdict("llm", "false_positive", "Pseudo-random in test script.")[0] == "false_positive"       # the model's own issue is not a tool finding
    assert checked_verdict("bandit", "true_positive", "Pseudo-random in test script.")[0] == "true_positive"
    assert checked_verdict("bandit", "false_positive", "The argument is a constant string.")[0] == "false_positive"


def test_a_weak_generator_is_not_excused_by_length_or_hashing():
    from secai.demotion_guard import checked_verdict, dismissal_check
    why = "random.getrandbits(2048) is hashed with sha256, so the key is unpredictable."
    assert checked_verdict("bandit", "false_positive", why, "CWE-330")[0] == "uncertain"
    assert dismissal_check(why, "CWE-89") == ""                                    # only for weak-randomness findings
    assert checked_verdict("bandit", "false_positive", "Wait, let's re-read: it is fine.", "CWE-89")[0] == "uncertain"
