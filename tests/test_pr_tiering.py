"""PR review: risk tiering, specialist reviewers and the deterministic consolidation."""

import subprocess
from pathlib import Path

from secai import report
from secai.models import PRComment, PRReview
from secai.pr_review import SPECIALISTS, TIERS, Change, classify_risk, merge_reviews, review_pr


def _change(files, added_per_file):
    return Change("main", "pr", "", {f: "x" for f in files}, {f: set(range(1, added_per_file + 1)) for f in files})


def test_risk_tiers():
    assert classify_risk(_change(["README.md"], 3)) == "trivial"
    assert classify_risk(_change(["a.py", "b.py"], 30)) == "lite"
    assert classify_risk(_change([f"m{i}.py" for i in range(25)], 2)) == "full"      # many files
    assert classify_risk(_change(["big.py"], 150)) == "full"                         # big change
    assert classify_risk(_change(["src/auth/login.py"], 1)) == "full"                # one line in auth is not trivial
    assert classify_risk(_change(["app/db_queries.py"], 1)) == "full"
    assert TIERS["trivial"] == [] and set(TIERS["full"]) == set(SPECIALISTS)


def _c(file="a.py", line=3, sev="medium", cwe="CWE-89", text="c"):
    return PRComment(file=file, line=line, severity=sev, cwe=cwe, policy_ids=[], comment=text, suggestion="s",
                     evidence="e")


def _r(comments, verdict="comment", fixed=()):
    return PRReview(summary="sum", verdict=verdict, comments=comments, fixed_finding_ids=list(fixed),
                    remaining_finding_ids=[])


def test_merge_dedupes_keeps_worst_severity_and_recomputes_verdict():
    general = _r([_c(sev="medium"), _c(file="b.py", sev="low", cwe="CWE-79")], fixed=["F001"])
    injection = _r([_c(sev="critical"), _c(line=9, sev="low", cwe="CWE-22")], verdict="request_changes", fixed=["F777"])
    merged = merge_reviews([general, injection])
    by_key = {(c.file, c.line, c.cwe): c.severity for c in merged.comments}
    assert by_key == {("a.py", 3, "CWE-89"): "critical", ("b.py", 3, "CWE-79"): "low", ("a.py", 9, "CWE-22"): "low"}
    assert merged.comments[0].severity == "critical"          # sorted worst first
    assert merged.verdict == "request_changes"
    assert merged.fixed_finding_ids == ["F001"]                # bookkeeping only from the general reviewer


def test_merge_verdicts():
    assert merge_reviews([_r([], "approve"), _r([])]).verdict == "approve"
    assert merge_reviews([_r([], "approve"), _r([_c(sev="low")])]).verdict == "comment"
    assert merge_reviews([_r([], "approve"), _r([_c(sev="high")])]).verdict == "request_changes"
    assert merge_reviews([_r([], "request_changes"), _r([])]).verdict == "request_changes"  # incomplete known fix


class FakeLLM:
    def __init__(self):
        self.systems = []

    def structured(self, system, user, schema):
        self.systems.append(system)
        spec = [n for n in SPECIALISTS if SPECIALISTS[n] in system]
        return _r([_c(line=3 + len(self.systems), cwe=f"CWE-{len(self.systems)}", text=spec[0] if spec else "general")],
                  verdict="comment")


def _repo(tmp_path, path="a.py", body="import os\nos.system(input())\n"):
    def git(*a):
        subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True,
                       env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                            "GIT_COMMITTER_EMAIL": "t@t", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"})
    git("init", "-q", "-b", "main")
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text("x = 1\n")
    git("add", "."), git("commit", "-qm", "base")
    git("checkout", "-qb", "pr")
    (tmp_path / path).write_text(body)
    git("commit", "-qam", "pr")


def test_tiered_review_runs_the_specialists_for_the_tier(tmp_path):
    _repo(tmp_path)  # a small change in a.py -> trivial: general reviewer only
    llm = FakeLLM()
    review, change = review_pr(tmp_path, "main", "pr", llm, [], tiered=True)
    assert change.tier == "trivial" and len(llm.systems) == 1


def test_sensitive_path_gets_all_specialists_and_merged_comments(tmp_path):
    _repo(tmp_path, path="src/auth/login.py")
    llm = FakeLLM()
    review, change = review_pr(tmp_path, "main", "pr", llm, [], tiered=True)
    assert change.tier == "full" and len(llm.systems) == 1 + len(SPECIALISTS)
    assert {c.comment for c in review.comments} == {"general", *SPECIALISTS}   # every reviewer's finding survived
    md = report.pr_markdown(review, change, {})
    assert "Risk tier: **full**" in md


def test_untiered_review_is_unchanged(tmp_path):
    _repo(tmp_path, path="src/auth/login.py")
    llm = FakeLLM()
    review, change = review_pr(tmp_path, "main", "pr", llm, [])
    assert len(llm.systems) == 1 and change.tier is None


# ---------------- big changes are split by file instead of refused ----------------

def _big_repo(tmp_path, sizes):
    def git(*a):
        subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True,
                       env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                            "GIT_COMMITTER_EMAIL": "t@t", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"})
    git("init", "-q", "-b", "main")
    (tmp_path / "keep.py").write_text("x = 1\n")
    git("add", "."), git("commit", "-qm", "base")
    git("checkout", "-qb", "pr")
    for name, n in sizes.items():
        (tmp_path / name).write_text("".join(f"value_{i} = {i}\n" for i in range(n)))
    git("add", "."), git("commit", "-qm", "pr")


class BatchLLM:
    def __init__(self):
        self.users = []

    def structured(self, system, user, schema):
        self.users.append(user)
        files = sorted(set(__import__("re").findall(r'<artifact name="([a-z_0-9]+\.py)">', user)) - {"diff"})
        return _r([_c(file=f, line=1, cwe=f"CWE-{len(self.users)}", text=f) for f in files[:1]],
                  verdict="comment", fixed=["F001"] if len(self.users) == 1 else [])


def test_split_diff_per_file():
    from secai.pr_review import split_diff
    diff = "diff --git a/a.py b/a.py\n+x\ndiff --git a/dir/b.py b/dir/b.py\n+y\n"
    assert list(split_diff(diff)) == ["a.py", "dir/b.py"] and "+y" in split_diff(diff)["dir/b.py"]


def test_a_change_over_the_limit_is_reviewed_in_batches_and_merged(tmp_path, monkeypatch):
    import secai.pr_review as pr
    _big_repo(tmp_path, {"f1.py": 40, "f2.py": 40, "f3.py": 40, "f4.py": 40})
    llm = BatchLLM()
    monkeypatch.setattr(pr, "MAX_DIFF_CHARS", 2500)            # each file costs ~1.3k chars -> about 2 files per batch
    from secai.models import Finding
    known = [Finding(id="F001", source="x", rule_id="r", file="f1.py", line=1, severity="high", message="m")]
    review, change = review_pr(tmp_path, "main", "pr", llm, [], known)
    assert len(llm.users) >= 2                                   # it was split, not refused
    assert review.summary.startswith("[reviewed in ") and len(review.comments) >= 2
    assert review.fixed_finding_ids == ["F001"]                  # bookkeeping carried across batches
    assert all(f"{f}.py" in "".join(llm.users) for f in ("f1", "f2", "f3", "f4"))
    seen = [set(__import__("re").findall(r'<artifact name="(f\d\.py)">', u)) for u in llm.users]
    assert all(a.isdisjoint(b) for i, a in enumerate(seen) for b in seen[i + 1:])   # no file is reviewed twice


def test_a_single_file_too_big_to_review_whole_is_reported_not_truncated(tmp_path, monkeypatch):
    import secai.pr_review as pr
    _big_repo(tmp_path, {"small.py": 3, "huge.py": 400})
    monkeypatch.setattr(pr, "MAX_DIFF_CHARS", 1500)
    llm = BatchLLM()
    review, change = review_pr(tmp_path, "main", "pr", llm, [])
    assert any(s.startswith("huge.py") for s in change.skipped)
    sent = "".join(llm.users)
    assert 'artifact name="huge.py"' not in sent and "NOT shown here" in sent          # never sent, never truncated, but named
    assert sent.count("huge.py") == 1
    monkeypatch.setattr(pr, "MAX_DIFF_CHARS", 100)
    import pytest
    with pytest.raises(ValueError, match="every changed file is larger"):
        review_pr(tmp_path, "main", "pr", BatchLLM(), [])
