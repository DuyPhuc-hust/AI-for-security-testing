"""Finding state across PR review runs (secai/pr_state.py, derived from PR-Agent's review_finding_state)."""

import json
import subprocess

import pytest

from secai import pr_state
from secai.cli import main
from secai.models import PRComment, PRReview


def c(file="app.py", line=10, cwe="CWE-89", evidence="db.execute('SELECT ' + q)", text="SQL injection via q", sev="high"):
    return PRComment(file=file, line=line, severity=sev, cwe=cwe, policy_ids=[], comment=text, suggestion="s",
                     evidence=evidence)


def test_finding_id_survives_rewording_and_line_moves_but_not_a_different_bug():
    base = pr_state.finding_id("app.py", "CWE-89", "db.execute('SELECT ' + q)", "SQL injection via q")
    assert len(base) == 12
    assert base == pr_state.finding_id("app.py", "cwe-89", "  db.execute('SELECT '   + q) ", "Totally different words")
    assert base == pr_state.normalize(c(line=99, text="reworded"))["finding_id"]               # line moved, text changed
    assert base != pr_state.finding_id("app.py", "CWE-89", "db.execute('SELECT ' + other)", "x")   # different code
    assert base != pr_state.finding_id("other.py", "CWE-89", "db.execute('SELECT ' + q)", "x")
    assert base != pr_state.finding_id("app.py", "CWE-78", "db.execute('SELECT ' + q)", "x")
    assert pr_state.finding_id("a.py", None, "", "No evidence quoted") == pr_state.finding_id("a.py", None, "", "no  evidence quoted")


def test_state_round_trips_and_a_quoted_comment_terminator_cannot_break_it():
    rec = pr_state.reconcile(None, [c(evidence="x = '--> <!-- secai-review-state:v1'  --!>'")], complete=True,
                             head_sha="aaa", timestamp="2026-01-01T00:00:00Z")
    marker = pr_state.serialize_state(rec.state)
    assert marker.count("-->") == 1 and marker.endswith("-->")           # only our own terminator
    parsed = pr_state.parse_state("review text\n\n" + marker)
    assert parsed.valid and parsed.state == rec.state
    assert parsed.state["last_run"] == {"head_sha": "aaa", "complete": True, "kind": "full"}


def test_missing_or_malformed_markers_are_told_apart():
    assert pr_state.parse_state("no marker here") == pr_state.ParsedState(None, present=False, valid=True)
    good = pr_state.serialize_state(pr_state.reconcile(None, [c()], complete=True, head_sha="a").state)
    for bad in (good + "\n" + good,                                                       # two markers
                good.replace('"schema_version":1', '"schema_version":2'),                  # unknown version
                good.replace('"state":"ACTIVE"', '"state":"MAYBE"'),
                "<!-- secai-review-state:v1\n{not json\n-->",
                "<!-- secai-review-state:v1\n[]\n-->"):
        p = pr_state.parse_state(bad)
        assert p.present and not p.valid and p.state is None, bad[:60]
    with pytest.raises(ValueError):
        pr_state.serialize_state({"schema_version": 1, "findings": "nope", "last_run": {}})


def test_reconcile_new_still_open_resolved_and_reopened():
    first = pr_state.reconcile(None, [c(), c(file="b.py", cwe="CWE-22", evidence="open(p)")], complete=True,
                               head_sha="h1", timestamp="t1")
    assert len(first.new_ids) == 2 and not first.resolved_ids
    sql = pr_state.normalize(c())["finding_id"]
    path = pr_state.normalize(c(file="b.py", cwe="CWE-22", evidence="open(p)"))["finding_id"]

    second = pr_state.reconcile(first.state, [c(line=40), c(file="n.py", cwe="CWE-79", evidence="render(x)")],
                                complete=True, head_sha="h2", timestamp="t2")
    assert second.still_open_ids == (sql,) and second.resolved_ids == (path,) and len(second.new_ids) == 1
    by_id = {f["finding_id"]: f for f in second.state["findings"]}
    assert by_id[sql]["line"] == 40 and by_id[sql]["first_seen"] == "t1" and by_id[sql]["last_seen"] == "t2"
    assert by_id[path]["state"] == "RESOLVED" and by_id[path]["resolved_head_sha"] == "h2"

    third = pr_state.reconcile(second.state, [c(file="b.py", cwe="CWE-22", evidence="open(p)")], complete=True,
                               head_sha="h3", timestamp="t3")
    assert third.reopened_ids == (path,) and {f["finding_id"]: f for f in third.state["findings"]}[path]["reopened_count"] == 1


def test_resolution_is_conservative():
    prev = pr_state.reconcile(None, [c()], complete=True, head_sha="h1").state
    sql = pr_state.normalize(c())["finding_id"]
    def state_of(rec):
        return {f["finding_id"]: f["state"] for f in rec.state["findings"]}
    # same commit re-run: absence proves nothing
    assert state_of(pr_state.reconcile(prev, [], complete=True, head_sha="h1"))[sql] == "ACTIVE"
    # a partial review (a file was skipped) must not declare anything resolved
    assert state_of(pr_state.reconcile(prev, [], complete=False, head_sha="h2"))[sql] == "ACTIVE"
    # an unknown commit on either side: no resolution
    assert state_of(pr_state.reconcile(prev, [], complete=True, head_sha=""))[sql] == "ACTIVE"
    assert state_of(pr_state.reconcile(None, [c()], complete=True, head_sha=""))[sql] == "ACTIVE"
    assert state_of(pr_state.reconcile(prev, [], complete=True, head_sha="h2"))[sql] == "RESOLVED"


def test_only_the_newest_resolved_findings_are_remembered():
    state = None
    for i in range(6):
        state = pr_state.reconcile(state, [c(evidence=f"call_{i}()")], complete=True, head_sha=f"h{i}",
                                   timestamp=f"t{i}", max_resolved=2).state
    states = [f["state"] for f in state["findings"]]
    assert states.count("ACTIVE") == 1 and states.count("RESOLVED") == 2


def test_markdown_has_a_status_section_and_exactly_one_marker():
    first = pr_state.reconcile(None, [c()], complete=True, head_sha="h1")
    md1 = pr_state.with_state("# Review\n", first, previous_present=False)
    assert "## Since the last review" not in md1 and md1.count("<!-- secai-review-state") == 1
    second = pr_state.reconcile(first.state, [], complete=True, head_sha="h2")
    md2 = pr_state.with_state(md1, second, previous_present=True)               # old marker is replaced, not stacked
    assert md2.count("<!-- secai-review-state") == 1
    assert "resolved by this push: **1**" in md2 and "✅" in md2 and "SQL injection via q" in md2


# ---------------- end to end through the CLI ----------------

class Fake:
    provider, model = "fake", "fake"
    usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}

    def __init__(self, comments):
        self.comments = comments

    def structured(self, system, user, schema):
        return PRReview(summary="s", verdict="comment", comments=self.comments, fixed_finding_ids=[],
                        remaining_finding_ids=[])


def _git(repo, *a):
    subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"})


def test_cli_pr_run_carries_state_between_pushes(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text("x = 1\n")
    _git(repo, "add", "."), _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-qb", "pr")
    (repo / "app.py").write_text("x = 1\nq = input()\ndb.execute('SELECT ' + q)\n")
    _git(repo, "commit", "-qam", "push 1")

    import secai.cli as cli
    comment = c(file="app.py", line=3, evidence="db.execute('SELECT ' + q)")
    monkeypatch.setattr(cli.Settings, "make_llm", lambda self, effort=None: Fake([comment]))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    out1 = tmp_path / "r1"
    assert main(["--out", str(out1), "pr", str(repo), "--base", "main", "--head", "pr"]) == 0
    review1 = (out1 / "pr_review.md").read_text()
    assert review1.count("<!-- secai-review-state") == 1 and "Since the last review" not in review1

    (repo / "app.py").write_text("x = 1\nq = input()\ndb.execute('SELECT ?', (q,))\n")        # the push fixes it
    _git(repo, "commit", "-qam", "push 2")
    monkeypatch.setattr(cli.Settings, "make_llm", lambda self, effort=None: Fake([]))
    prev = tmp_path / "previous.md"
    prev.write_text(review1)
    out2 = tmp_path / "r2"
    assert main(["--out", str(out2), "pr", str(repo), "--base", "main", "--head", "pr", "--previous", str(prev)]) == 0
    review2 = (out2 / "pr_review.md").read_text()
    assert "resolved by this push: **1**" in review2 and review2.count("<!-- secai-review-state") == 1
    data = json.loads((out2 / "pr_review.json").read_text())
    assert [f["state"] for f in data["review_state"]["findings"]] == ["RESOLVED"]


def test_a_finding_the_reviewer_missed_or_the_verifier_dropped_is_not_resolved():
    first = pr_state.reconcile(None, [c(evidence="os.system(cmd)")], complete=True, head_sha="a")
    fid = first.state["findings"][0]["finding_id"]
    path = first.state["findings"][0]["path"]
    # the same code is still in the file, the reviewer simply did not report it this time
    missed = pr_state.reconcile(first.state, [], complete=True, head_sha="b", files={path: "x = 1\nos.system(cmd)\n"})
    assert missed.resolved_ids == () and missed.still_open_ids == (fid,)
    # the verifier removed the comment: dropped, not fixed
    dropped = pr_state.reconcile(first.state, [], complete=True, head_sha="b", dropped=[c(evidence="os.system(cmd)")])
    assert dropped.resolved_ids == ()
    # the quoted code is gone from the file: now it is resolved
    fixed = pr_state.reconcile(first.state, [], complete=True, head_sha="b", files={path: "x = 1\nsafe(cmd)\n"})
    assert fixed.resolved_ids == (fid,)


def test_a_finding_in_a_file_this_runs_diff_never_touches_is_not_resolved():
    """Found by review, 2026-11-17: `files` (change.files, the real caller's argument) holds only the files THIS
    PR's diff touches - a finding from an EARLIER, unrelated PR, in a file the current PR never touches, is
    absent from `files` the same way a file this run merely forgot to pass would be. That used to be treated
    exactly like 'the file was reviewed and the code is confirmed gone', so old findings in untouched files got
    silently resolved on every later PR - the opposite of the module's own documented conservative rule."""
    first = pr_state.reconcile(None, [c(file="auth.py", evidence="os.system(cmd)")], complete=True, head_sha="a")
    fid = first.state["findings"][0]["finding_id"]
    # this PR's diff only touches a different file - auth.py (and its finding) is simply absent from `files`
    second = pr_state.reconcile(first.state, [], complete=True, head_sha="b", files={"unrelated.py": "y = 2\n"})
    assert second.resolved_ids == () and second.still_open_ids == (fid,)


def test_a_quoted_unterminated_marker_in_the_review_text_cannot_reset_the_state():
    rec = pr_state.reconcile(None, [c()], complete=True, head_sha="a")
    md = pr_state.with_state("# Review\n\nThe diff adds `<!-- secai-review-state:v1 {` which is odd.\n", rec, previous_present=False)
    parsed = pr_state.parse_state(md)
    assert parsed.present and parsed.valid and parsed.state is not None
