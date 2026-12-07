"""eval/ablation_study.py's own harness: variant loop, resume/skip, scoring reuse, and the comparison table.

No real LLM call is ever made here - `run_pr_eval.llm_review` (which shells out to `python -m secai pr ...`) is
monkeypatched with a small stub that returns a fixed, synthetic PRReview-shaped dict, so this proves the harness's
plumbing (CLI wiring, per-case file layout, resume, score() reuse, the comparison table's deltas) without spending
any quota - exactly the kind of validation the task asked for while no quota is available.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import ablation_study as abl  # noqa: E402
import pr_cases  # noqa: E402
import run_pr_eval  # noqa: E402


@pytest.fixture()
def introduces_recipe():
    """The committed 'introduces' vuln_shop case: needs no targets/ fetch, no network, no API key."""
    return next(c for c in pr_cases.load()["cases"] if c["kind"] == "introduces")


def _stub_llm_review(hit: bool):
    """A fake `run_pr_eval.llm_review`: when `hit` a comment lands exactly on the first expected issue (a true
    positive), when not `hit` the reviewer stays silent. `pr_args` is recorded so a test can assert it was built
    correctly from the variant's config."""
    calls = []

    def _review(repo, recipe, out, global_args, pr_args):
        calls.append({"global_args": list(global_args), "pr_args": list(pr_args)})
        from secai.pr_review import load_change
        change = load_change(repo, "main", "pr")
        comments = []
        if hit:
            issue = recipe["expected_issues"][0]
            comments = [{"file": issue["file"], "line": issue["line_start"], "cwe": issue["cwe"][0],
                        "severity": "high", "evidence_verified": True}]
        body = {"comments": comments, "verdict": "request_changes" if comments else "approve",
                "fixed_finding_ids": [], "remaining_finding_ids": [],
                "added_lines": {k: sorted(v) for k, v in change.added_lines.items()}}
        return body, {"input_tokens": 11, "output_tokens": 7, "calls": 1}

    _review.calls = calls
    return _review


def test_run_variant_writes_one_result_file_per_case_in_its_own_subdirectory(tmp_path, introduces_recipe, monkeypatch):
    stub = _stub_llm_review(hit=True)
    monkeypatch.setattr(run_pr_eval, "llm_review", stub)
    variant = {"name": "my-variant", "reviewer": "llm", "pr_args": "--tiered --verify"}
    abl.run_variant(variant, [introduces_recipe], {}, tmp_path / "out", tmp_path / "work", ["--provider", "stub"])

    result_file = tmp_path / "out" / "my-variant" / f"{introduces_recipe['id']}.json"
    assert result_file.is_file()
    data = json.loads(result_file.read_text())
    assert data["status"] == "ok" and data["verdict"] == "request_changes" and len(data["comments"]) == 1
    # the CLI args were actually threaded through to the (stubbed) review call
    assert stub.calls == [{"global_args": ["--provider", "stub"],
                          "pr_args": ["--tiered", "--verify"]}]


def test_run_variant_resumes_and_skips_an_existing_result(tmp_path, introduces_recipe, monkeypatch):
    stub = _stub_llm_review(hit=True)
    monkeypatch.setattr(run_pr_eval, "llm_review", stub)
    variant = {"name": "v", "reviewer": "llm", "pr_args": ""}
    abl.run_variant(variant, [introduces_recipe], {}, tmp_path / "out", tmp_path / "work", [])
    assert len(stub.calls) == 1
    abl.run_variant(variant, [introduces_recipe], {}, tmp_path / "out", tmp_path / "work", [])
    assert len(stub.calls) == 1, "a second run must not re-call the (stubbed) reviewer for a case already scored"
    abl.run_variant(variant, [introduces_recipe], {}, tmp_path / "out", tmp_path / "work", [], resume=False)
    assert len(stub.calls) == 2, "--no-resume must re-run every case"


def test_sast_floor_variant_needs_no_llm_stub_at_all(tmp_path, introduces_recipe, monkeypatch):
    def _boom(*a, **kw):
        raise AssertionError("the sast-floor variant must never call llm_review")
    monkeypatch.setattr(run_pr_eval, "llm_review", _boom)
    variant = {"name": "sast-floor", "reviewer": "sast", "pr_args": ""}
    abl.run_variant(variant, [introduces_recipe], pr_cases.load()["cwe_equivalents"], tmp_path / "out",
                    tmp_path / "work", [])
    data = json.loads((tmp_path / "out" / "sast-floor" / f"{introduces_recipe['id']}.json").read_text())
    assert data["status"] == "ok"


def test_score_variant_reuses_pr_scoring_and_handles_a_missing_directory(tmp_path, introduces_recipe, monkeypatch):
    monkeypatch.setattr(run_pr_eval, "llm_review", _stub_llm_review(hit=True))
    cases = pr_cases.to_cases([introduces_recipe])
    variant = {"name": "v", "reviewer": "llm", "pr_args": "--tiered"}
    abl.run_variant(variant, [introduces_recipe], {}, tmp_path / "out", tmp_path / "work", [])
    rep = abl.score_variant("v", tmp_path / "out", cases, 3, None)
    assert rep["overall"]["tp"] == 1 and rep["overall"]["fp"] == 0
    assert abl.score_variant("does-not-exist", tmp_path / "out", cases, 3, None) is None


def test_comparison_table_reports_deltas_against_the_named_baseline(tmp_path, introduces_recipe, monkeypatch):
    cases = pr_cases.to_cases([introduces_recipe])
    monkeypatch.setattr(run_pr_eval, "llm_review", _stub_llm_review(hit=False))
    abl.run_variant({"name": "baseline-tiered", "reviewer": "llm", "pr_args": "--tiered"},
                    [introduces_recipe], {}, tmp_path / "out", tmp_path / "work", [])
    monkeypatch.setattr(run_pr_eval, "llm_review", _stub_llm_review(hit=True))
    abl.run_variant({"name": "+vote3", "reviewer": "llm", "pr_args": "--tiered --vote 3"},
                    [introduces_recipe], {}, tmp_path / "out", tmp_path / "work", [])
    reports = {"baseline-tiered": abl.score_variant("baseline-tiered", tmp_path / "out", cases, 3, None),
               "+vote3": abl.score_variant("+vote3", tmp_path / "out", cases, 3, None)}
    table = abl.comparison_table(reports, "baseline-tiered")
    assert "baseline-tiered" in table and "+vote3" in table
    assert "+1.00" in table or "1.00" in table                 # +vote3 recovered the missed issue: a positive delta
    missing = abl.comparison_table({"only-one": reports["baseline-tiered"]}, "only-one")
    assert "only-one" in missing                                 # no crash with no other variant to diff against


def test_load_variants_reads_a_custom_json_file_and_defaults_reviewer_to_llm(tmp_path):
    custom = tmp_path / "variants.json"
    custom.write_text(json.dumps([{"name": "a", "pr_args": "--tiered"}, {"name": "b", "pr_args": "", "reviewer": "sast"}]))
    variants = abl.load_variants(custom)
    assert variants == [{"name": "a", "pr_args": "--tiered", "reviewer": "llm"},
                        {"name": "b", "pr_args": "", "reviewer": "sast"}]
    assert abl.load_variants(None) == abl.DEFAULT_VARIANTS


def test_dry_run_prints_the_plan_and_calls_no_model_and_materializes_nothing(tmp_path, introduces_recipe, monkeypatch,
                                                                             capsys):
    def _boom(*a, **kw):
        raise AssertionError("--dry-run must never call the (stubbed) reviewer")
    monkeypatch.setattr(run_pr_eval, "llm_review", _boom)
    monkeypatch.setattr(pr_cases, "materialize", lambda *a, **kw: (_ for _ in ()).throw(
        AssertionError("--dry-run must never materialize a case repository")))
    monkeypatch.setattr(sys, "argv", ["ablation_study.py", str(tmp_path / "out"), "--dry-run",
                                     "--variants", "sast-floor,baseline-tiered"])
    rc = abl.main()
    out = capsys.readouterr().out
    assert rc == 0
    assert "sast-floor" in out and "baseline-tiered" in out and "0 LLM calls" in out
    assert not (tmp_path / "out").exists()


def test_main_end_to_end_with_a_stubbed_reviewer_runs_scores_and_compares(tmp_path, introduces_recipe, monkeypatch,
                                                                          capsys):
    """The whole CLI path (argument parsing -> run_variant per selected variant -> score_variant -> comparison
    table), with only the LLM call stubbed out - this is the harness's own end-to-end proof."""
    monkeypatch.setattr(run_pr_eval, "llm_review", _stub_llm_review(hit=True))
    out_dir = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", ["ablation_study.py", str(out_dir), "--only", "introduces",
                                     "--variants", "baseline-tiered,+verify", "--work", str(tmp_path / "work")])
    rc = abl.main()
    assert rc == 0
    report_text = capsys.readouterr().out
    assert "baseline-tiered" in report_text and "+verify" in report_text
    assert (out_dir / "baseline-tiered" / f"{introduces_recipe['id']}.json").is_file()
    assert (out_dir / "+verify" / f"{introduces_recipe['id']}.json").is_file()

    # --score-only must not call the (stubbed) reviewer again, just re-read and re-compare what is on disk
    def _boom(*a, **kw):
        raise AssertionError("--score-only must not call the reviewer")
    monkeypatch.setattr(run_pr_eval, "llm_review", _boom)
    monkeypatch.setattr(sys, "argv", ["ablation_study.py", str(out_dir), "--only", "introduces",
                                     "--variants", "baseline-tiered,+verify", "--score-only"])
    assert abl.main() == 0
