"""The diff as the model reads it: new hunks with absolute line numbers (secai/diff_view.py)."""

import re
import subprocess

import pytest

import secai.pr_review as pr
from secai.diff_view import deleted_files, numbered_hunks
from secai.models import PRComment, PRReview
from secai.pr_review import Change, file_cost, load_change, review_pr, split_diff

DIFF = """diff --git a/a.py b/a.py
index 1..2 100644
--- a/a.py
+++ b/a.py
@@ -10,5 +10,6 @@ def f():
     x = 1
-    check(user)
+    y = 2
+    z = 3
     return x
 tail
@@ -40 +41,2 @@
 keep
+new
\\ No newline at end of file
"""


def test_the_new_side_is_numbered_from_the_hunk_header_and_deletions_stay_out_of_the_numbering():
    out = numbered_hunks(DIFF, "a.py")
    assert out.startswith("## File: a.py\n@@ -10,5 +10,6 @@ def f():")
    rows = {int(m.group(1)): m.group(2) for m in re.finditer(r"^\s*(\d+) ([ +].*)$", out, re.MULTILINE)}
    # a row is "<marker><original line>": marker ' ' for context, '+' for a line this change added
    assert rows[10] == " " + "    x = 1" and rows[11] == "+" + "    y = 2" and rows[12] == "+" + "    z = 3"
    assert rows[13] == " " + "    return x" and rows[14] == " tail"             # numbering skips the deleted line
    assert rows[41] == " keep" and rows[42] == "+new"                           # a header without a count (`-40`) works
    assert "Removed by this change:\n      -    check(user)" in out
    assert "No newline" not in out


def test_deletion_only_hunks_are_kept_because_removing_a_check_is_the_vulnerability():
    d = "@@ -5,3 +5,2 @@\n ctx\n-    if not current_user.is_admin: abort(403)\n tail\n"
    out = numbered_hunks(d, "views.py")
    assert "is_admin" in out and "Removed by this change" in out and re.search(r"^\s*5  ctx$", out, re.MULTILINE)


def test_a_sql_comment_deletion_is_not_mistaken_for_a_file_header():
    d = "@@ -1,2 +1,1 @@\n--- drop old table\n keep\n"          # the removed line is `-- drop old table`
    assert "-- drop old table" in numbered_hunks(d, "q.sql")


def test_no_hunks_no_output_and_deleted_files_are_found():
    assert numbered_hunks("diff --git a/x b/x\nold mode 100644\nnew mode 100755\n", "x") == ""
    diff = "diff --git a/auth.py b/auth.py\ndeleted file mode 100644\n--- a/auth.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-b\n" + \
           "diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-x\n+y\n"
    assert deleted_files(split_diff(diff)) == ["auth.py"]


# ---------------- inside the PR review ----------------

def _git(repo, *a):
    subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"})


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "app.py").write_text("".join(f"line_{i} = {i}\n" for i in range(1, 31)))
    (tmp_path / "auth.py").write_text("def check():\n    return True\n")
    _git(tmp_path, "add", "."), _git(tmp_path, "commit", "-qm", "base")
    _git(tmp_path, "checkout", "-qb", "pr")
    text = (tmp_path / "app.py").read_text().replace("line_20 = 20", "line_20 = os.system(input())")
    (tmp_path / "app.py").write_text(text)
    (tmp_path / "auth.py").unlink()
    _git(tmp_path, "add", "-A"), _git(tmp_path, "commit", "-qm", "pr")
    return tmp_path


class Spy:
    provider, model, usage = "f", "f", {"input_tokens": 0, "output_tokens": 0, "calls": 0}

    def __init__(self):
        self.users = []

    def structured(self, system, user, schema):
        self.users.append(user)
        return PRReview(summary="s", verdict="approve", comments=[], fixed_finding_ids=[], remaining_finding_ids=[])


def test_the_prompt_carries_numbered_hunks_and_a_note_for_deleted_files(repo):
    spy = Spy()
    review_pr(repo, "main", "pr", spy, [])
    user = spy.users[0]
    assert "## File: app.py" in user and re.search(r"^\s*20 \+line_20 = os\.system\(input\(\)\)$", user, re.MULTILINE)
    assert "File 'auth.py' was DELETED by this change" in user
    assert "diff --git" not in user                                           # the raw diff is no longer sent


def test_a_file_too_big_to_send_whole_is_reviewed_from_its_hunks_not_skipped(repo, monkeypatch):
    monkeypatch.setattr(pr, "MAX_FILE_CHARS", 100)                            # app.py (~400 chars) is now "large"
    change = load_change(repo, "main", "pr")
    assert change.large == {"app.py"} and "app.py" in change.files and not change.skipped
    spy = Spy()
    review, change = review_pr(repo, "main", "pr", spy, [])
    user = spy.users[0]
    assert "too large to send" in user and "line_3 = 3" not in user           # the whole-file text was not sent...
    assert re.search(r"^\s*20 \+line_20", user, re.MULTILINE)                 # ...but the changed hunk was
    assert not change.skipped


def test_cost_of_a_large_file_is_its_hunks_only(repo, monkeypatch):
    monkeypatch.setattr(pr, "MAX_FILE_CHARS", 100)
    change = load_change(repo, "main", "pr")
    per_file = split_diff(change.diff)
    big = file_cost(change, "app.py", per_file)
    change.large.clear()
    assert big < file_cost(change, "app.py", per_file)


def test_comment_lines_on_a_large_file_are_still_verified_locally(repo, monkeypatch):
    monkeypatch.setattr(pr, "MAX_FILE_CHARS", 100)

    class Commenter(Spy):
        def structured(self, system, user, schema):
            return PRReview(summary="s", verdict="comment", fixed_finding_ids=[], remaining_finding_ids=[], comments=[
                PRComment(file="app.py", line=3, severity="high", cwe="CWE-78", policy_ids=[], comment="c",
                          suggestion="s", evidence="line_20 = os.system(input())")])

    review, _ = review_pr(repo, "main", "pr", Commenter(), [])
    assert review.comments[0].evidence_verified and review.comments[0].line == 20     # corrected from the quoted line


def test_the_report_names_files_reviewed_from_hunks_only():
    from secai import report
    change = Change("main", "pr", "", {}, {})
    change.large = {"big.py"}
    md = report.pr_markdown(PRReview(summary="s", verdict="approve", comments=[], fixed_finding_ids=[],
                                     remaining_finding_ids=[]), change, {})
    assert "Reviewed from the changed hunks only" in md and "big.py" in md


def test_the_agent_reads_numbered_hunks_per_file_and_is_not_refused_for_a_big_diff(repo, monkeypatch):
    from secai.agents import agent_pr
    from test_agent import ScriptedLLM

    monkeypatch.setattr(pr, "MAX_DIFF_CHARS", 50)                             # used to raise "review a smaller change"
    out = {"summary": "s", "verdict": "approve", "comments": [], "fixed_finding_ids": [], "remaining_finding_ids": []}
    llm = ScriptedLLM([[("get_diff", {"path": "app.py"})], [("get_diff", {})], [("get_diff", {"path": "nope.py"})],
                       [("read_file", {"path": "app.py"})], [("submit_result", out)]])
    review, change, run = agent_pr(repo, "main", "pr", llm, [])
    one, everything, missing = (s.output for s in run.trace[:3])
    assert re.search(r"^\s*20 \+line_20 = os\.system", one, re.MULTILINE) and "auth.py" not in one
    assert "## File: app.py" in everything and "File 'auth.py' was DELETED" in everything
    assert run.trace[2].error and "not a changed file" in missing
