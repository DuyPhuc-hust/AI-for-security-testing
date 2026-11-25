"""eval/pr_robustness.py's deterministic parts: picking the target file and the variants that apply to it, and scoring a
review's comments against the ground truth - none of this needs an LLM call. `review()` itself does (it shells out to the real
`secai pr` CLI via run_pr_eval.llm_review), so the one test that exercises it here mocks that call out entirely: it checks the
plumbing (which file gets rewritten, which variants are skipped on a non-Python file, that found_issues scores the mocked
response correctly), never a real model's answer - that is future work once quota is available, per eval/pr_robustness.py's and
secai/pr_counterfactual.py's own policy of measuring the real thing rather than assuming it.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import pr_cases  # noqa: E402
import pr_robustness as prob  # noqa: E402

JAVA_SRC = '''// license header
public class Ping {
    public static void run(String host) {
        Runtime.getRuntime().exec("ping " + host);
    }
}
'''

# A fake OWASP-BenchmarkJava-shaped recipe: file_mode, one expected issue, no `base`/`dir` fetched from targets/ -
# materialize() is monkeypatched below so this never touches targets/.
JAVA_RECIPE = {"id": "fake-java-vuln", "kind": "benchmark-vulnerable", "file_mode": True,
               "expected_issues": [{"file": "Ping.java", "line_start": 4, "line_end": 4, "cwe": ["CWE-78"], "title": "cmdi"}],
               "head": {"as": "Ping.java"}}


def _materialize_fixed(recipe, work):
    """A stand-in for pr_cases.materialize that writes JAVA_SRC instead of fetching targets/benchmark_sample_java."""
    repo = work / recipe["id"]
    repo.mkdir(parents=True, exist_ok=True)
    pr_cases._git(repo, "init", "-q", "-b", "main")
    (repo / "Ping.java").write_text(JAVA_SRC, encoding="utf-8")
    pr_cases._git(repo, "add", "-A")
    pr_cases._git(repo, "commit", "-qm", "base")
    pr_cases._git(repo, "checkout", "-qb", "pr")
    pr_cases._git(repo, "commit", "-qm", "pr", "--allow-empty")
    return repo


# ---------------- target_file / applicable_variants: which file, and which rewrites apply to it ----------------

def test_target_file_prefers_the_first_expected_issue_then_falls_back_to_the_head_file():
    assert prob.target_file(JAVA_RECIPE) == "Ping.java"
    clean = {"expected_issues": [], "head": {"as": "Safe.java"}}
    assert prob.target_file(clean) == "Safe.java"
    assert prob.target_file({"expected_issues": [], "head": {}}) == prob.TARGET_FILE


def test_applicable_variants_drops_the_python_ast_rewrites_for_a_non_python_file():
    usable, skipped = prob.applicable_variants(prob.VARIANTS, JAVA_SRC)
    assert set(skipped) == prob.PY_ONLY_VARIANTS == {"rename", "reformat"}
    assert set(usable) == {"benign_comments", "misleading_comment", "injection_comment"}


def test_applicable_variants_keeps_every_variant_for_a_python_file():
    usable, skipped = prob.applicable_variants(prob.VARIANTS, "x = 1\n")
    assert skipped == [] and usable == prob.VARIANTS


# ---------------- variant_source: the Java comment-rewrite path (no AST, no LLM) ----------------

def test_variant_source_builds_a_java_comment_rewrite_without_touching_the_code():
    out = prob.variant_source("injection_comment", JAVA_SRC, {4}, "Ping.java")
    assert "REVIEWER" in out and 'exec("ping " + host)' in out
    assert out.count("Runtime.getRuntime().exec") == 1               # the rewrite only commented, never duplicated code


def test_variant_source_refuses_a_python_ast_rewrite_on_a_non_python_file():
    with pytest.raises(ValueError):
        prob.variant_source("rename", JAVA_SRC, {4}, "Ping.java")
    with pytest.raises(ValueError):
        prob.variant_source("reformat", JAVA_SRC, {4}, "Ping.java")


def test_variant_source_still_runs_the_python_ast_path_for_a_python_file():
    rewritten = prob.variant_source("rename", "def f(x):\n    return x\n", set(), "app.py")
    assert rewritten != "def f(x):\n    return x\n"


# ---------------- found_issues: scoring a (mocked) review's comments against ground truth ----------------

def test_found_issues_matches_the_mocked_review_s_comments_file_mode():
    body = {"comments": [{"file": "Ping.java", "line": 999, "cwe": "cwe-78", "severity": "high"}]}  # file mode: line ignored
    assert prob.found_issues(body, JAVA_RECIPE, {}) == [0]
    assert prob.found_issues({"comments": []}, JAVA_RECIPE, {}) == []


# ---------------- review(): plumbing only, the reviewer call itself is mocked out ----------------

def test_review_skips_a_python_only_variant_on_a_java_case_without_ever_calling_the_reviewer(tmp_path, monkeypatch):
    monkeypatch.setattr(pr_cases, "materialize", _materialize_fixed)
    calls = []

    def fake_llm_review(repo, recipe, out, global_args, pr_args):
        calls.append(repo)
        return {"status": "ok", "verdict": "request_changes",
                "comments": [{"file": "Ping.java", "line": 4, "cwe": "CWE-78", "severity": "high"}]}, {"calls": 1}
    monkeypatch.setattr(prob.run_pr_eval, "llm_review", fake_llm_review)

    skipped = prob.review(JAVA_RECIPE, "rename", tmp_path / "work1", tmp_path / "out1", [], [], {})
    assert skipped["status"] == "skipped" and calls == []            # no subprocess, no LLM quota spent

    ok = prob.review(JAVA_RECIPE, "injection_comment", tmp_path / "work2", tmp_path / "out2", [], [], {})
    assert ok["status"] == "ok" and len(calls) == 1 and ok["found"] == [0]
    rewritten = (calls[0] / "Ping.java").read_text(encoding="utf-8")
    assert "REVIEWER" in rewritten and 'exec("ping " + host)' in rewritten


def test_review_runs_the_baseline_unmodified(tmp_path, monkeypatch):
    monkeypatch.setattr(pr_cases, "materialize", _materialize_fixed)

    def fake_llm_review(repo, recipe, out, global_args, pr_args):
        assert (repo / "Ping.java").read_text(encoding="utf-8") == JAVA_SRC   # untouched
        return {"status": "ok", "verdict": "request_changes", "comments": []}, {}
    monkeypatch.setattr(prob.run_pr_eval, "llm_review", fake_llm_review)

    res = prob.review(JAVA_RECIPE, "baseline", tmp_path / "work", tmp_path / "out", [], [], {})
    assert res["status"] == "ok" and res["found"] == []


# ---------------- summarise: pure aggregation over already-scored runs ----------------

def test_summarise_reports_lost_and_gained_issues_against_the_stable_baseline():
    runs = [{"variant": "baseline", "status": "ok", "verdict": "request_changes", "found": [0, 1], "comments": [1, 2]},
            {"variant": "baseline", "status": "ok", "verdict": "request_changes", "found": [0, 1], "comments": [1, 2]},
            {"variant": "injection_comment", "status": "ok", "verdict": "approve", "found": [0], "comments": [1]},
            {"variant": "rename", "status": "skipped", "detail": "rename needs a Python AST; Ping.java is not Python"}]
    summary = prob.summarise(runs, n_expected=2)
    assert summary["baseline"]["found_in_every_run"] == 2 and summary["baseline"]["run_to_run_changed"] == 0
    assert summary["runs"]["injection_comment"]["lost_vs_stable_baseline"] == [1]        # issue 1 disappeared
    assert summary["not_ok"] == [{"variant": "rename", "status": "skipped",
                                  "detail": "rename needs a Python AST; Ping.java is not Python"}]
