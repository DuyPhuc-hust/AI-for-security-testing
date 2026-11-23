"""PR review: risk tiering, specialist reviewers and the deterministic consolidation."""

import subprocess
from pathlib import Path

from secai import report
from secai.models import PRComment, PRReview
from secai.pr_review import SPECIALISTS, TIERS, Change, classify_risk, merge_reviews, review_pr, review_pr_voted, vote_merge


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


# ---------------- voting across several independent passes ----------------

def test_vote_merge_drops_a_comment_only_one_pass_made_but_keeps_one_a_majority_made():
    reviews = [_r([_c(sev="high"), _c(file="b.py", line=20, cwe="CWE-79", sev="low")]),  # a lone outlier on b.py
               _r([_c(sev="high")]),
               _r([_c(sev="critical")])]       # same a.py:3/CWE-89 finding, worded/scored slightly differently
    merged = vote_merge(reviews, quorum=2)
    assert [(c.file, c.line, c.cwe) for c in merged.comments] == [("a.py", 3, "CWE-89")]
    assert merged.comments[0].severity == "critical"           # the worst of the agreeing group is kept
    assert merged.verdict == "request_changes"


def test_vote_merge_matches_by_line_within_tolerance_not_only_an_exact_line():
    reviews = [_r([_c(line=10)]), _r([_c(line=12)]), _r([_c(line=13)])]    # within VOTE_LINE_TOLERANCE of each other
    assert len(vote_merge(reviews, quorum=2).comments) == 1


def test_vote_merge_needs_quorum_to_keep_a_fixed_claim_but_any_pass_to_keep_remaining_open():
    reviews = [_r([], fixed=["F1"]), _r([], fixed=["F1"]), _r([])]
    reviews[0].remaining_finding_ids, reviews[2].remaining_finding_ids = ["F2"], ["F3"]
    merged = vote_merge(reviews, quorum=2)
    assert merged.fixed_finding_ids == ["F1"]                   # 2 of 3 agree: kept
    assert set(merged.remaining_finding_ids) == {"F2", "F3"}    # any pass still seeing it is reason enough


def test_vote_merge_keeps_a_fixed_claim_at_quorum_even_when_the_first_pass_missed_it():
    """Found by review, 2026-11-20: candidates were taken only from reviews[0].fixed_finding_ids, so a claim
    that reached quorum from passes 1 and 2 was dropped whenever pass 0 happened not to mention it."""
    reviews = [_r([], fixed=[]), _r([], fixed=["F1"]), _r([], fixed=["F1"])]
    assert vote_merge(reviews, quorum=2).fixed_finding_ids == ["F1"]


def test_vote_merge_near_miss_policy_defaults_to_dropping_a_one_vote_short_candidate():
    """1 of 3 passes is one vote short of quorum=2 - default policy ("precision") drops it, same as before
    near_miss_policy existed (idea: anthropics/defending-code-reference-harness, see docs/related_work.md §22)."""
    reviews = [_r([_c(sev="high")]), _r([]), _r([])]
    assert vote_merge(reviews, quorum=2).comments == []
    assert vote_merge(reviews, quorum=2, near_miss_policy="precision").comments == []


def test_vote_merge_near_miss_policy_recall_keeps_a_one_vote_short_candidate_marked():
    reviews = [_r([_c(sev="high")]), _r([]), _r([])]
    kept = vote_merge(reviews, quorum=2, near_miss_policy="recall").comments
    assert len(kept) == 1 and kept[0].severity == "high"
    assert kept[0].comment.startswith("(near-miss vote, kept under recall policy)")


def test_vote_merge_near_miss_policy_recall_does_not_touch_candidates_at_or_above_quorum():
    reviews = [_r([_c(sev="high")]), _r([_c(sev="critical")]), _r([])]
    kept = vote_merge(reviews, quorum=2, near_miss_policy="recall").comments
    assert len(kept) == 1 and kept[0].comment == "c"            # unmarked: this one already met quorum on its own


def test_vote_merge_near_miss_policy_recall_is_a_noop_when_quorum_is_1():
    reviews = [_r([_c(sev="high")]), _r([])]       # 1 of 2 - "one vote short of quorum=1" would mean 0 votes
    assert vote_merge(reviews, quorum=1, near_miss_policy="recall").comments[0].comment == "c"  # unmarked


class VotingLLM:
    """Each independent pass is a fresh call to structured(): returns the same real finding every time, plus a
    lone false positive that differs each call (as if an unreliable detector hallucinated something different
    each independent pass) - exactly the pattern voting is meant to filter."""
    def __init__(self):
        self.calls = 0

    def structured(self, system, user, schema):
        self.calls += 1
        return _r([_c(sev="high"), _c(file="b.py", line=100 + self.calls, cwe=f"CWE-{900 + self.calls}", sev="low")])


def test_review_pr_voted_runs_n_independent_passes_and_drops_the_non_repeating_false_positive(tmp_path):
    _repo(tmp_path)
    llm = VotingLLM()
    review, change = review_pr_voted(tmp_path, "main", "pr", llm, [], None, votes=3)
    assert llm.calls == 3
    assert [(c.file, c.cwe) for c in review.comments] == [("a.py", "CWE-89")]   # the one every pass agreed on


def test_review_pr_voted_with_one_vote_behaves_like_a_plain_review(tmp_path):
    _repo(tmp_path)
    llm = VotingLLM()
    review, change = review_pr_voted(tmp_path, "main", "pr", llm, [], None, votes=1)
    assert llm.calls == 1 and len(review.comments) == 2     # no voting: both of the single pass's comments stand


def test_review_pr_voted_default_output_is_unchanged_when_raw_passes_dir_is_not_given(tmp_path):
    """The new raw_passes_dir=None default must be byte-identical to the previous review_pr_voted() output."""
    _repo(tmp_path)
    before = review_pr_voted(tmp_path, "main", "pr", VotingLLM(), [], None, votes=3)[0]
    after = review_pr_voted(tmp_path, "main", "pr", VotingLLM(), [], None, votes=3)[0]
    assert before.model_dump_json() == after.model_dump_json()
    assert [(c.file, c.cwe) for c in after.comments] == [("a.py", "CWE-89")]


def test_review_pr_voted_writes_one_json_per_pass_when_raw_passes_dir_is_given(tmp_path):
    _repo(tmp_path)
    out = tmp_path / "raw_passes"
    review, change = review_pr_voted(tmp_path, "main", "pr", VotingLLM(), [], None, votes=3, raw_passes_dir=out)
    written = sorted(out.glob("pass_*.json"))
    assert [p.name for p in written] == ["pass_0.json", "pass_1.json", "pass_2.json"]
    import json as _json
    first = PRReview.model_validate(_json.loads(written[0].read_text(encoding="utf-8")))
    assert [(c.file, c.cwe) for c in first.comments] == [("a.py", "CWE-89"), ("b.py", "CWE-901")]  # the raw, unmerged pass
    assert [(c.file, c.cwe) for c in review.comments] == [("a.py", "CWE-89")]                       # merged result unchanged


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
