"""What reaches the PR reviewer: every changed file is reviewed or listed, line numbers follow git, hostile text cannot shift them."""

import subprocess

from secai.evidence import split_lines, verify_evidence
from secai.pr_review import comment_on_diff, load_change, parse_added_lines


def _git(d, *a):
    subprocess.run(["git", "-C", str(d), *a], check=True, capture_output=True)


def _repo(tmp_path, files):
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "config", "user.email", "a@b")
    _git(tmp_path, "config", "user.name", "a")
    for name, data in files.items():
        (tmp_path / name).write_bytes(data if isinstance(data, bytes) else data.encode())
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    _git(tmp_path, "checkout", "-qb", "pr")
    return tmp_path


def _commit(d):
    _git(d, "add", ".")
    _git(d, "commit", "-qm", "change")


def test_a_renamed_and_edited_file_is_reviewed(tmp_path):
    d = _repo(tmp_path, {"r1.py": "import os\n" + "x = 1\n" * 20})
    _git(d, "mv", "r1.py", "r2.py")
    with open(d / "r2.py", "a") as f:
        f.write("def g(c): os.system(c)\n")
    _commit(d)
    change = load_change(d, "main", "pr")
    assert list(change.files) == ["r2.py"] and 22 in change.added_lines["r2.py"]


def test_non_ascii_file_names_are_reviewed_and_keep_their_name(tmp_path):
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / "café.py").write_text("import os\nos.system('x')\n")
    _commit(d)
    change = load_change(d, "main", "pr")
    assert "café.py" in change.files and "café.py" in change.added_lines


def test_a_file_that_is_not_utf8_does_not_stop_the_review(tmp_path):
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / "b.py").write_bytes(b"# \xff\nimport os\nos.system('x')\n")
    _commit(d)
    assert "b.py" in load_change(d, "main", "pr").files


def test_changed_files_that_are_not_reviewed_are_listed(tmp_path):
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / "main.zig").write_text("int main(){return 0;}\n")
    (d / "README.md").write_text("hi\n")
    _commit(d)
    change = load_change(d, "main", "pr")
    assert sorted(change.not_reviewed) == ["README.md", "main.zig"]
    assert any("no changed file of a reviewed type" in s for s in change.skipped)      # nothing was reviewed: said so


def test_line_numbers_follow_git_even_with_a_form_feed_in_the_file(tmp_path):
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / "a.py").write_text("def a():\n    return 1\n\x0c\ndef b(c):\n    eval(c)\n")
    _commit(d)
    change = load_change(d, "main", "pr")
    lines = split_lines(change.files["a.py"])
    assert lines[4].strip() == "eval(c)" and 5 in change.added_lines["a.py"]           # git's line 5
    assert verify_evidence(lines, 5, "eval(c)") == (True, 5)
    assert comment_on_diff(change, "a.py", 5)


def test_an_added_line_that_looks_like_a_file_header_is_not_a_new_file():
    diff = ("diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -0,0 +1,3 @@\n+a = 1\n+++ b/zzz.py\n+b = 2\n")
    assert parse_added_lines(diff) == {"x.py": {1, 2, 3}}


def test_hunks_are_read_by_their_counts_across_several_files_and_a_missing_newline():
    diff = ("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n x = 1\n-y = 2\n+y = 3\n\\ No newline at end of file\n"
            "diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -5,0 +6,2 @@\n+p = 1\n+q = 2\n")
    assert parse_added_lines(diff) == {"a.py": {2}, "b.py": {6, 7}}


def test_evidence_must_be_the_code_not_a_short_string_a_comment_or_an_invented_second_line():
    src = [f"line {i}" for i in range(1, 400)]
    src[10] = "os.system(cmd)"
    src[398] = "# check if (x)"
    assert verify_evidence(src, 5, "if (")[0] is False                                 # four characters match anything
    assert verify_evidence(src, 400, "if (x)")[0] is False                             # a comment is not the code
    assert verify_evidence(["a = 1"], 1, "a = 1\nINVENTED os.system(q)")[0] is False   # every quoted line must exist
    assert verify_evidence(["a = 1", "", "b = os.system(q)"], 1, "a = 1\nb = os.system(q)") == (True, 1)
    assert verify_evidence(["same line here", "x", "same line here"], 60, "same line here")[0] is False   # repeated and far
    assert verify_evidence(["same line here", "x", "same line here"], 2, "same line here") == (True, 1)


def test_a_file_the_model_names_outside_the_project_is_not_read(tmp_path):
    from secai.agents import _inside
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("x = 1\n")
    (tmp_path / "secret.py").write_text('PASSWORD = "hunter2hunter2"\n')
    assert _inside(proj, "app.py") and not _inside(proj, "../secret.py") and not _inside(proj, "missing.py")


def test_invisible_characters_on_an_added_line_are_reported_by_code_and_shown_to_the_model(tmp_path):
    from secai.llm import wrap_artifact
    from secai.models import PRReview
    from secai.pr_review import add_hidden_character_comments
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / "a.py").write_text("a = 1\nrole = 'user'" + chr(0x202e) + " # admin'\nok = 2\n")
    _commit(d)
    change = load_change(d, "main", "pr")
    review = PRReview(summary="s", verdict="approve", comments=[], fixed_finding_ids=[], remaining_finding_ids=[])
    add_hidden_character_comments(review, change)
    assert review.verdict == "comment" and [(c.file, c.line, c.cwe) for c in review.comments] == [("a.py", 2, "CWE-1007")]
    assert "U+202E" in review.comments[0].comment and "<U+202E>" in review.comments[0].evidence
    shown = wrap_artifact("a.py", change.files["a.py"])
    assert chr(0x202e) not in shown and "<U+202E>" in shown                               # the model sees it, as text
    clean = PRReview(summary="s", verdict="approve", comments=[], fixed_finding_ids=[], remaining_finding_ids=[])
    (d / "a.py").write_text("a = 1\nok = 2\n")
    _commit(d)
    add_hidden_character_comments(clean, load_change(d, "main", "pr"))
    assert clean.comments == [] and clean.verdict == "approve"


def test_secret_scan_reads_a_file_with_a_stray_byte_and_says_which_files_it_did_not_scan(tmp_path):
    from secai import secrets
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    (tmp_path / "b.py").write_bytes(b"# \xff\nKEY = '" + key.encode() + b"'\n")
    (tmp_path / "c.py").write_text("# " + "#" * (secrets.MAX_FILE_BYTES + 10) + f"\nKEY = '{key}'\n")
    findings, notes = secrets.scan_secrets(tmp_path)
    assert any(f.file == "b.py" for f in findings)
    assert any("not scanned for secrets" in n and "c.py" in n for n in notes)


def test_hidden_characters_are_graded_and_honest_emoji_are_left_alone(tmp_path):
    from secai.hidden_chars import find_hidden, has_bidi_control
    from secai.models import PRReview
    from secai.pr_review import add_hidden_character_comments
    assert find_hidden("thumbs " + chr(0xfe0f) + " up") == []                          # emoji presentation selector: not flagged
    assert find_hidden("x" + chr(0x61c)) == ["U+061C"] and has_bidi_control("x" + chr(0x61c))
    assert {"U+2028", "U+FE01", "U+034F"} <= set(find_hidden(chr(0x2028) + chr(0xfe01) + chr(0x34f)))
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / "a.py").write_text("a = 1\nname = 'x" + chr(0x200b) + "y'\nrole = 'u" + chr(0x2066) + "'\n")
    _commit(d)
    review = PRReview(summary="s", verdict="approve", comments=[], fixed_finding_ids=[], remaining_finding_ids=[])
    add_hidden_character_comments(review, load_change(d, "main", "pr"))
    assert {(c.line, c.severity) for c in review.comments} == {(2, "medium"), (3, "high")}


class _NoModel:
    def structured(self, *a, **k):
        raise AssertionError("the model must not be called when nothing is reviewable")


def test_a_pr_with_nothing_reviewable_is_not_approved_and_the_model_is_not_asked(tmp_path):
    from secai.pr_review import review_pr
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / "main.zig").write_text("int main(){return 0;}\n")
    _commit(d)
    review, change = review_pr(d, "main", "pr", _NoModel(), [])
    assert review.verdict == "comment" and "main.zig" in review.summary and change.not_reviewed == ["main.zig"]


def test_the_model_is_told_which_changed_files_it_does_not_see(tmp_path):
    from secai.models import PRReview
    from secai.pr_review import review_pr

    class Seen:
        prompts = []

        def structured(self, system, user, schema):
            self.prompts.append(user)
            return PRReview(summary="s", verdict="approve", comments=[], fixed_finding_ids=[], remaining_finding_ids=[])
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / "a.py").write_text("a = 2\n")
    (d / "main.zig").write_text("int main(){return 0;}\n")
    _commit(d)
    llm = Seen()
    review_pr(d, "main", "pr", llm, [])
    assert "NOT shown here" in llm.prompts[0] and "main.zig" in llm.prompts[0]


def test_agent_review_with_nothing_reviewable_does_not_start_the_agent(tmp_path):
    from secai.agents import agent_pr
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / "main.zig").write_text("int main(){return 0;}\n")
    _commit(d)

    class Never:
        def agent_turn(self, *a, **k):
            raise AssertionError("no agent turn when nothing is reviewable")
    review, change, run = agent_pr(d, "main", "pr", Never(), [])
    assert review.verdict == "comment" and run.stopped == "nothing_to_review"


def test_c_style_path_quoting_is_undone_like_git_prints_it():
    from secai.pr_review import unquote_c_style
    assert unquote_c_style("plain.py") == "plain.py"
    assert unquote_c_style('"caf\\303\\251.py"') == "café.py"
    assert unquote_c_style('"we\\"ird\\\\name\\t.py"') == 'we"ird\\name\t.py'
    assert unquote_c_style('"bad\\377byte.py"') == "bad�byte.py"          # not UTF-8: replaced, never a crash
    assert unquote_c_style('"short\\3"') == "short3"                          # a truncated octal escape keeps its digits, no error


def test_a_path_with_a_quote_or_backslash_is_read_under_its_real_name(tmp_path):
    d = _repo(tmp_path, {"a.py": "a = 1\n"})
    (d / 'we"ird.py').write_text("import os\nos.system('x')\n")
    _commit(d)
    change = load_change(d, "main", "pr")
    assert 'we"ird.py' in change.files and 'we"ird.py' in change.added_lines


def test_a_diff_the_parser_cannot_follow_raises_instead_of_returning_a_wrong_map():
    import pytest
    with pytest.raises(ValueError, match="could not read the diff"):
        parse_added_lines("diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,3 +1,3 @@\n x = 1\n+y = 2\n")
