"""Static rules inside `secai pr`: which findings become comments, and what they may do to the verdict."""

import subprocess

import pytest

from secai import code_scan, pr_sast
from secai.allowlist import settle_verdict
from secai.models import Finding, PRComment, PRReview
from secai.pr_review import enforce_verdict, load_change, review_pr
from secai.pr_sast import MAX_SAST_COMMENTS, add_sast_comments, sast_findings
from secai.report import pr_markdown

BASE = "import hashlib\n\n\ndef old(p):\n    return hashlib.md5(p).hexdigest()\n"
HEAD = BASE + "\n\ndef new(p):\n    return hashlib.md5(p).hexdigest()\n"
NEW_LINE = 9


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True, capture_output=True)


@pytest.fixture
def make_change(tmp_path):
    def make(base: dict, head: dict):
        repo = tmp_path / "repo"
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        for files, msg in ((base, "base"), (head, "head")):
            for name, text in files.items():
                (repo / name).parent.mkdir(parents=True, exist_ok=True)
                (repo / name).write_text(text, encoding="utf-8")
            git(repo, "add", "-A")
            git(repo, "commit", "-qm", msg, "--allow-empty")
            if msg == "base":
                git(repo, "checkout", "-qb", "pr")
        git(repo, "checkout", "-q", "main")          # head is NOT the checked-out ref
        return load_change(repo, "main", "pr")
    return make


def review(*comments, verdict="approve", dropped=()):
    return PRReview(summary="s", verdict=verdict, comments=list(comments), fixed_finding_ids=[], remaining_finding_ids=[],
                    dropped_comments=list(dropped))


def comment(line=NEW_LINE, cwe="CWE-327", severity="high", file="app.py", **kw):
    return PRComment(file=file, line=line, severity=severity, cwe=cwe, policy_ids=[], comment="weak hash", suggestion="x",
                     evidence="return hashlib.md5(p).hexdigest()", **kw)


def fake(monkeypatch, *findings, errors=()):
    monkeypatch.setattr(pr_sast, "scan_code", lambda root, **kw: code_scan.ScanResult(str(root), list(findings), [], tool_errors=list(errors)))


def finding(line=NEW_LINE, cwe="CWE-327", severity="high", file="app.py"):
    return Finding(id="F1", source="bandit", rule_id="B324:hashlib", file=file, line=line, severity=severity, message="weak MD5", cwe=cwe)


def test_real_tools_report_the_added_line_only_and_read_head_not_the_working_tree(make_change):
    found, failed = sast_findings(make_change({"app.py": BASE}, {"app.py": HEAD}))
    assert failed == []
    assert found and {f.line for f in found} == {NEW_LINE}       # the same call at line 5 was there before


def test_a_nosec_comment_of_the_pr_author_is_not_obeyed(make_change):
    head = HEAD.rstrip("\n") + "  # nosec # nosemgrep\n"
    found, _ = sast_findings(make_change({"app.py": BASE}, {"app.py": head}))
    assert NEW_LINE in {f.line for f in found}


def test_a_rule_finding_alone_turns_approve_into_comment_but_does_not_block(make_change, monkeypatch):
    change = make_change({"app.py": BASE}, {"app.py": HEAD})
    fake(monkeypatch, finding())
    r = review()
    assert add_sast_comments(r, change)["added"] == 1
    c = r.comments[0]
    assert (r.verdict, c.source, c.evidence, c.evidence_verified) == ("comment", "sast", "return hashlib.md5(p).hexdigest()", True)
    assert "not reviewed by the model" in pr_markdown(r, change, {}) and "B324" in pr_markdown(r, change, {})


def test_the_same_weakness_is_not_reported_twice_and_the_models_comment_still_blocks(make_change, monkeypatch):
    change = make_change({"app.py": BASE}, {"app.py": HEAD})
    fake(monkeypatch, finding(line=NEW_LINE))
    r = review(comment(line=NEW_LINE - 1))
    assert add_sast_comments(r, change) == {"added": 0, "agreed": 1, "not_listed": 0, "failed_tools": 0}
    assert [c.source for c in r.comments] == ["llm+sast"] and r.verdict == "request_changes"


def test_a_different_weakness_on_the_same_line_is_kept(make_change, monkeypatch):
    change = make_change({"app.py": BASE}, {"app.py": HEAD})
    fake(monkeypatch, finding(cwe="CWE-798"), finding(cwe=None))
    r = review(comment())
    assert add_sast_comments(r, change)["added"] == 2


def test_a_finding_the_verifier_dropped_comes_back_with_the_reason(make_change, monkeypatch):
    change = make_change({"app.py": BASE}, {"app.py": HEAD})
    fake(monkeypatch, finding())
    r = review(dropped=[comment(verification="rejected", verification_reason="no attacker input")])
    add_sast_comments(r, change)
    assert "no attacker input" in r.comments[0].comment and len(r.dropped_comments) == 1


def test_a_failed_tool_is_stated_in_the_review(make_change, monkeypatch):
    change = make_change({"app.py": BASE}, {"app.py": HEAD})
    fake(monkeypatch, errors=["semgrep not installed", "infrastructure files read: 1 x"])
    r = review()
    assert add_sast_comments(r, change)["failed_tools"] == 1
    assert "static analysis incomplete: semgrep not installed" in r.summary and "infrastructure" not in r.summary


def test_the_cap_is_counted_not_silent(make_change, monkeypatch):
    change = make_change({"app.py": BASE}, {"app.py": HEAD})
    fake(monkeypatch, *[finding(cwe=f"CWE-{n}", severity="low") for n in range(1, MAX_SAST_COMMENTS + 1)], finding(cwe="CWE-999", severity="high"))
    r = review()
    add_sast_comments(r, change)
    assert len(r.comments) == MAX_SAST_COMMENTS and r.comments[0].cwe == "CWE-999" and "1 more static-analysis" in r.summary


def test_a_model_cannot_exempt_its_own_comment_from_the_verdict(make_change):
    change = make_change({"app.py": BASE}, {"app.py": HEAD})
    change_repo = None

    class LLM:
        def structured(self, system, user, schema, **kw):
            return review(comment(severity="critical", source="sast"))
    # review_pr resets the field, so the verdict still follows the comment
    import secai.pr_review as m
    orig, m.load_change = m.load_change, lambda *a: change
    try:
        r, _ = review_pr(change_repo, "main", "pr", LLM(), [])
    finally:
        m.load_change = orig
    assert r.comments[0].source == "llm" and r.verdict == "request_changes"


def test_settling_after_an_allowlist_does_not_let_a_rule_finding_block(make_change):
    r = review(comment(source="sast"), verdict="request_changes")
    settle_verdict(r)
    enforce_verdict(r, make_change({"app.py": BASE}, {"app.py": HEAD}))
    assert r.verdict == "comment"
