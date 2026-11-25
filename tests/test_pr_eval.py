"""The PR-review benchmark: matcher, scoring rules, regression gate, and the ground truth itself."""

import json
import shutil
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import evaluate_pr  # noqa: E402
import pr_cases  # noqa: E402
import pr_scoring as ps  # noqa: E402
from secai.pr_review import parse_added_lines  # noqa: E402

EQUIV = {"CWE-94": ["CWE-95", "CWE-96"], "CWE-78": ["CWE-77"]}


def E(file="app.py", a=10, b=10, cwe=("CWE-89",), title=""):
    return ps.Expected(file, a, b, list(cwe), title)


def C(file="app.py", line=10, cwe="CWE-89", sev="high", verified=None):
    return ps.Comment(file, line, cwe, sev, verified)


# ---------------- matcher ----------------

def test_match_needs_same_file_a_line_within_tolerance_and_a_compatible_cwe():
    assert ps.match([C()], [E()]) == [(0, 0)]
    assert ps.match([C(line=13)], [E()]) == [(0, 0)]                      # 3 away: inside the default tolerance
    assert ps.match([C(line=14)], [E()]) == []                            # 4 away
    assert ps.match([C(line=14)], [E()], tolerance=4) == [(0, 0)]
    assert ps.match([C(file="other.py")], [E()]) == []
    assert ps.match([C(cwe="CWE-79")], [E()]) == []
    assert ps.match([C(file="./app.py")], [E(file="app.py")]) == [(0, 0)]  # paths are normalised
    assert ps.match([C(line=12)], [E(a=10, b=20)]) == [(0, 0)]            # inside a multi-line range


def test_cwe_equivalence_is_read_both_ways_and_can_be_switched_off():
    assert ps.match([C(cwe="CWE-95")], [E(cwe=("CWE-94",))], equivalents=EQUIV) == [(0, 0)]   # child reported for a parent
    assert ps.match([C(cwe="CWE-94")], [E(cwe=("CWE-95",))], equivalents=EQUIV) == [(0, 0)]   # and the other way round
    assert ps.match([C(cwe="CWE-95")], [E(cwe=("CWE-94",))], equivalents=EQUIV, strict=True) == []
    assert ps.match([C(cwe="cwe-89")], [E()], strict=True) == [(0, 0)]                          # case-insensitive


def test_matching_is_one_to_one_nearest_wins_and_a_second_comment_is_a_duplicate():
    pairs = ps.match([C(line=12), C(line=10)], [E()])
    assert pairs == [(1, 0)]                                              # the exact line wins, the other is left over
    assert ps.match([C(line=10), C(line=10)], [E()]) == [(0, 0)]          # a tie resolves by index, reproducibly
    assert len(ps.match([C(line=10), C(line=30)], [E(a=10, b=10), E(a=30, b=30)])) == 2


def test_file_mode_means_anywhere_in_the_file():
    e = E(file="t.py", a=1, b=100000, cwe=("CWE-22",))
    assert ps.match([C(file="t.py", line=57, cwe="CWE-22")], [e], file_mode=True) == [(0, 0)]
    assert ps.match([C(file="t.py", line=57, cwe="CWE-79")], [e], file_mode=True) == []


# ---------------- scoring ----------------

def case(kind="introduces", **kw):
    return ps.Case(id=kw.pop("id", "c1"), kind=kind, **kw)


def res(case_id="c1", comments=(), verdict="", status="ok", **kw):
    return ps.Result(case_id=case_id, comments=list(comments), verdict=verdict, status=status, **kw)


def test_counts_decoys_clean_prs_changed_lines_evidence_and_verdicts():
    cases = [case(expected=[E(a=10, b=10), E(a=30, b=30)], decoys=[ps.Decoy("app.py", 50)], verdicts=["request_changes"]),
             case(id="clean", kind="clean", verdicts=["approve", "comment"])]
    results = [res(comments=[C(line=10, verified=True), C(line=51, cwe="CWE-1", verified=False), C(line=10)],
                   verdict="request_changes", added_lines={"app.py": [10, 51]}),
               res("clean", comments=[C(line=3)], verdict="request_changes")]
    r = ps.score(cases, results)
    assert (r["overall"]["tp"], r["overall"]["fn"], r["overall"]["fp"]) == (1, 1, 3)    # a duplicate counts against the reviewer
    assert r["decoy_hits"] == 1 and r["clean_cases"] == 1 and r["clean_cases_flagged"] == 1 and r["findings_on_clean_cases"] == 1
    assert r["comments"] == 4 and r["comments_on_changed_lines"] == pytest.approx(3 / 4)
    assert r["evidence_verified_rate"] == pytest.approx(1 / 2)
    assert r["verdict_accuracy"] == pytest.approx(1 / 2) and r["verdict_cases"] == 2


def test_errors_and_refusals_are_never_scored_as_found_nothing():
    cases = [case(id="a", expected=[E()]), case(id="b", expected=[E()]), case(id="c", expected=[E()])]
    results = [res("a", comments=[C()]), res("b", status="error"), res("c", status="refused")]
    r = ps.score(cases, results)
    assert r["scored_cases"] == 1 and r["unscored"] == 2 and r["status"] == {"error": 1, "ok": 1, "refused": 1}
    assert r["overall"]["recall"] == 1.0                                  # the failed cases did not drag recall down
    assert ps.score(cases, results[:1])["missing_results"] == ["b", "c"]  # no result file at all is also reported


def test_zero_denominators_are_n_a_not_zero_or_one():
    r = ps.score([case(id="clean", kind="clean")], [res("clean")])
    assert r["overall"]["recall"] is None and r["overall"]["precision"] is None and r["overall"]["f1"] is None
    assert r["clean_case_fp_rate"] == 0.0 and r["verdict_accuracy"] is None and r["comments_on_changed_lines"] is None


def test_known_finding_tracking_scores_fixed_and_remaining_claims():
    c = case(kind="fixes", known=[{"id": "V1"}, {"id": "V2"}, {"id": "V3"}], expected_fixed=["V1", "V2"], expected_remaining=["V3"])
    r = ps.score([c], [res(fixed_ids=["V1", "V3"], remaining_ids=["V2"])])
    f, rem = r["fixed_tracking"], r["remaining_tracking"]
    assert (f["tp"], f["fp"], f["fn"]) == (1, 1, 1) and (rem["tp"], rem["fp"], rem["fn"]) == (0, 1, 1)


def test_wilson_interval():
    lo, hi = ps.wilson(8, 10)
    assert 0.49 < lo < 0.50 and 0.94 < hi < 0.95
    assert ps.wilson(0, 0) is None and ps.wilson(0, 5)[0] == 0.0 and ps.wilson(5, 5)[1] == 1.0


def test_a_perfect_reviewer_scores_perfectly_and_a_silent_one_scores_zero():
    """The scorer's own sanity check: if it cannot give 1.0 to the answer key it measures nothing."""
    recipes = pr_cases.load()["cases"]
    cases = pr_cases.to_cases(recipes)
    oracle = []
    for c, rc in zip(cases, recipes):
        oracle.append(res(c.id, comments=[C(e.file, e.line_start, e.cwe[0]) for e in c.expected],
                          verdict=(c.verdicts or [""])[0], fixed_ids=list(c.expected_fixed),
                          remaining_ids=list(c.expected_remaining)))
    r = ps.score(cases, oracle, equivalents=EQUIV)
    assert r["overall"]["precision"] == 1.0 and r["overall"]["recall"] == 1.0 and r["clean_cases_flagged"] == 0
    assert r["verdict_accuracy"] == 1.0 and r["fixed_tracking"]["recall"] == 1.0 and r["decoy_hits"] == 0
    silent = ps.score(cases, [res(c.id, verdict="approve") for c in cases])
    assert silent["overall"]["recall"] == 0.0 and silent["overall"]["precision"] is None and silent["clean_cases_flagged"] == 0


# ---------------- regression gate ----------------

def _rep(recall, precision, unscored=0, fp="abc", tol=3):
    return {"fingerprint": fp, "tolerance": tol, "strict_cwe": False, "unscored": unscored,
            "overall": {"recall": recall, "precision": precision}}


def test_gate_passes_small_drops_and_fails_big_ones():
    assert all(ok for _, ok, _ in ps.gate(_rep(0.8, 0.8), _rep(0.76, 0.78)))
    failed = [n for n, ok, _ in ps.gate(_rep(0.8, 0.8), _rep(0.7, 0.8)) if not ok]
    assert failed == ["recall drop"]
    assert [n for n, ok, _ in ps.gate(_rep(0.8, 0.8), _rep(0.8, 0.8, unscored=2)) if not ok] == ["unscored cases"]
    assert [n for n, ok, _ in ps.gate(_rep(0.8, 0.8), _rep(0.8, None)) if not ok] == ["precision drop"]  # silent: no precision


def test_gate_refuses_to_compare_different_datasets():
    checks = ps.gate(_rep(0.8, 0.8), _rep(0.9, 0.9, fp="zzz"))
    assert len(checks) == 2 and checks[0][0] == "same dataset" and not checks[0][1]      # nothing else is even computed
    assert not ps.gate(_rep(0.8, 0.8), _rep(0.8, 0.8, tol=5))[1][1]


# ---------------- the ground truth ----------------

def test_the_committed_ground_truth_matches_a_fresh_build(tmp_path):
    fresh = pr_cases.build(tmp_path)
    assert yaml.safe_load(pr_cases.TRUTH.read_text(encoding="utf-8")) == fresh, "run: python eval/pr_cases.py --write"


def test_every_expected_issue_sits_on_a_line_the_pr_really_changes(tmp_path):
    truth = pr_cases.load()
    intro = next(c for c in truth["cases"] if c["kind"] == "introduces")
    added = pr_cases.added_lines(pr_cases.materialize(intro, tmp_path))
    shop = yaml.safe_load((ROOT / "eval" / "ground_truth.yaml").read_text(encoding="utf-8"))
    assert len(intro["expected_issues"]) == len(shop["vulnerabilities"]) and truth["notes"]["not_in_the_diff"] == []
    for issue in intro["expected_issues"]:
        assert pr_cases._near_added(issue["file"], issue["line_start"], added), issue["title"]
    assert {i["title"] for i in intro["expected_issues"]} == {v["title"] for v in shop["vulnerabilities"]}


def test_the_fixes_case_tells_the_reviewer_every_known_finding_and_expects_it_fixed():
    fixes = next(c for c in pr_cases.load()["cases"] if c["kind"] == "fixes")
    shop = yaml.safe_load((ROOT / "eval" / "ground_truth.yaml").read_text(encoding="utf-8"))
    assert [k["id"] for k in fixes["known_findings"]] == fixes["expected_fixed"] and len(fixes["known_findings"]) == len(shop["vulnerabilities"])
    assert fixes["expected_remaining"] == [] and "expected_issues" not in fixes or not fixes["expected_issues"]


def test_the_two_vuln_shop_prs_are_mirror_images(tmp_path):
    cases = pr_cases.load()["cases"]
    a, b = (pr_cases.materialize(c, tmp_path) for c in cases)
    assert pr_cases._git(a, "rev-parse", "--abbrev-ref", "HEAD").strip() == "pr"
    intro_diff = pr_cases._git(a, "diff", "main...pr")
    fix_diff = pr_cases._git(b, "diff", "main...pr")
    assert "pbkdf2_hmac" in fix_diff and "pbkdf2_hmac" not in "".join(l for l in intro_diff.splitlines() if l.startswith("+"))


def test_benchmark_cases_are_generated_not_committed_and_safe_twins_are_clean_prs():
    committed = len(pr_cases.load()["cases"])
    bench = pr_cases.load(include_benchmark=True)["cases"][committed:]
    assert committed == 2 and len(bench) == 220 and len({c["id"] for c in bench}) == 220
    assert all(c["file_mode"] and c["base"] == {"empty": True} for c in bench)
    safe = [c for c in bench if c["kind"] == "benchmark-safe"]
    assert safe and all(not c["expected_issues"] and c["verdicts"] == ["approve", "comment"] for c in safe)
    vuln = [c for c in bench if c["kind"] == "benchmark-vulnerable"]
    assert vuln and all(c["expected_issues"][0]["cwe"] for c in vuln)
    assert not (ROOT / "eval" / "ground_truth_pr.yaml").read_text().count("BenchmarkTest")      # no Benchmark facts duplicated


def test_a_benchmark_pr_adds_one_file_to_an_otherwise_empty_repo(tmp_path):
    if not (ROOT / "targets" / "benchmark_sample" / "testcode").exists():
        pytest.skip("OWASP Benchmark sample not fetched (scripts/fetch_targets.sh)")
    recipe = pr_cases.load(True)["cases"][2]
    repo = pr_cases.materialize(recipe, tmp_path)
    added = pr_cases.added_lines(repo)
    assert list(added) == [recipe["head"]["as"]] and len(added[recipe["head"]["as"]]) > 10
    assert pr_cases._git(repo, "ls-tree", "-r", "--name-only", "pr").split() == [recipe["head"]["as"]]   # head replaces base
    assert pr_cases._git(repo, "ls-tree", "-r", "--name-only", "main").split() == ["README.md"]


# ---------------- Java benchmark track ----------------
# These never need targets/BenchmarkJava fetched: benchmark_java_cases() reads only the committed
# ground_truth_benchmarkjava.yaml. Only materialize() (which copies the real .java file) needs the source tree,
# and that is covered separately, skipping when it is not fetched - exactly like the Python track above.

def test_java_benchmark_cases_are_generated_not_committed_and_ids_say_java():
    committed = len(pr_cases.load()["cases"])
    bench = pr_cases.load(include_benchmark_java=True)["cases"][committed:]
    assert committed == 2 and len(bench) > 0 and len({c["id"] for c in bench}) == len(bench)
    assert all(c["file_mode"] and c["base"] == {"empty": True} for c in bench)
    assert all("-java-" in c["id"] and c["id"].startswith("bench-") for c in bench)
    assert all(c["id"].endswith("-java-vuln") or c["id"].endswith("-java-safe") for c in bench)
    safe = [c for c in bench if c["kind"] == "benchmark-safe"]
    assert safe and all(not c["expected_issues"] and c["verdicts"] == ["approve", "comment"] for c in safe)
    vuln = [c for c in bench if c["kind"] == "benchmark-vulnerable"]
    assert vuln and all(c["expected_issues"][0]["cwe"] for c in vuln)
    assert not (ROOT / "eval" / "ground_truth_pr.yaml").read_text().count("BenchmarkTest")      # no Benchmark facts duplicated


def test_java_benchmark_ids_never_collide_with_the_python_track():
    py_ids = {c["id"] for c in pr_cases.benchmark_cases()}
    java_ids = {c["id"] for c in pr_cases.benchmark_java_cases()}
    assert py_ids and java_ids and not (py_ids & java_ids)
    # existing Python-only report files (ids like "bench-BenchmarkTest00021-vuln") can never be mistaken for a
    # finished Java case ("bench-BenchmarkTest00021-java-vuln") or vice versa: neither id set contains the other's ids
    assert all(jid not in py_ids for jid in java_ids) and all(pid not in java_ids for pid in py_ids)


def test_the_two_benchmark_flags_are_independent():
    only_py = pr_cases.load(include_benchmark=True)
    only_java = pr_cases.load(include_benchmark_java=True)
    both = pr_cases.load(include_benchmark=True, include_benchmark_java=True)
    neither = pr_cases.load()
    assert all("-java-" not in c["id"] for c in only_py["cases"])
    assert all("-java-" in c["id"] for c in only_java["cases"][len(neither["cases"]):])
    assert len(both["cases"]) == len(only_py["cases"]) + len(only_java["cases"]) - len(neither["cases"])


def test_java_benchmark_case_shape_matches_a_few_real_entries():
    truth = yaml.safe_load((ROOT / "eval" / "ground_truth_benchmarkjava.yaml").read_text(encoding="utf-8"))
    bench = {c["id"]: c for c in pr_cases.benchmark_java_cases()}
    for v in truth["vulnerabilities"][:3]:
        case = bench[f"bench-{v['id']}-java-vuln"]
        assert case["kind"] == "benchmark-vulnerable" and case["head"]["as"] == v["file"]
        assert case["head"]["file"] == f"targets/benchmark_sample_java/{v['file']}"
        assert case["head"]["fetch_hint"] == "java"
        issue = case["expected_issues"][0]
        assert issue["file"] == v["file"] and issue["cwe"] == v["cwe"] and issue["line_start"] == 1
        assert case["verdicts"] == ["request_changes", "comment"]
    for d in truth["decoys"][:3]:
        case = bench[f"bench-{d['id']}-java-safe"]
        assert case["kind"] == "benchmark-safe" and case["expected_issues"] == []
        assert case["verdicts"] == ["approve", "comment"]


def test_a_missing_java_source_tree_raises_a_clear_fetch_hint_instead_of_crashing_load(tmp_path):
    if (ROOT / "targets" / "benchmark_sample_java" / "testcode").exists():
        pytest.skip("targets/benchmark_sample_java is fetched in this environment; nothing to degrade")
    truth = pr_cases.load(include_benchmark_java=True)         # load() itself must not raise
    recipe = next(c for c in truth["cases"] if c["kind"] == "benchmark-vulnerable" and "-java-" in c["id"])
    with pytest.raises(FileNotFoundError, match="fetch_targets.sh java"):
        pr_cases.materialize(recipe, tmp_path)


def test_a_java_benchmark_pr_adds_one_file_to_an_otherwise_empty_repo(tmp_path):
    if not (ROOT / "targets" / "benchmark_sample_java" / "testcode").exists():
        pytest.skip("OWASP BenchmarkJava sample not fetched (scripts/fetch_targets.sh java)")
    recipe = next(c for c in pr_cases.load(include_benchmark_java=True)["cases"] if "-java-" in c["id"])
    repo = pr_cases.materialize(recipe, tmp_path)
    added = pr_cases.added_lines(repo)
    assert list(added) == [recipe["head"]["as"]] and len(added[recipe["head"]["as"]]) > 0
    assert pr_cases._git(repo, "ls-tree", "-r", "--name-only", "pr").split() == [recipe["head"]["as"]]
    assert pr_cases._git(repo, "ls-tree", "-r", "--name-only", "main").split() == ["README.md"]


# ---------------- end to end ----------------

def test_the_sast_baseline_reviewer_runs_and_the_evaluator_reads_its_results(tmp_path):
    if not (shutil.which("bandit") and shutil.which("semgrep")):
        pytest.skip("bandit and semgrep are needed for the SAST baseline reviewer")
    import run_pr_eval
    truth = pr_cases.load()
    out = tmp_path / "out"
    out.mkdir()
    for recipe in truth["cases"]:
        repo = pr_cases.materialize(recipe, tmp_path / "w")
        body = run_pr_eval.sast_review(repo, recipe, truth["cwe_equivalents"])
        (out / f"{recipe['id']}.json").write_text(json.dumps({"case_id": recipe["id"], "status": "ok", **{
            k: v for k, v in body.items()}}), encoding="utf-8")
    results = evaluate_pr.load_results(out)
    rep = ps.score(pr_cases.to_cases(truth["cases"]), results, equivalents=truth["cwe_equivalents"])
    assert rep["scored_cases"] == 2 and rep["overall"]["tp"] >= 5                  # Bandit + local rules catch most of them
    assert rep["comments_on_changed_lines"] == 1.0                                    # the baseline only comments on changed lines
    assert rep["fixed_tracking"]["precision"] == 1.0                                  # and never claims a fix that was not made
    text = evaluate_pr.render(rep)
    assert "recall" in text and "clean PRs flagged" in text and "known findings the PR fixed" in text


# ---------------- stratified sampling for rate-limited or paid runs ----------------

def test_sample_keeps_the_shop_pair_and_balances_vulnerable_and_safe():
    recipes = pr_cases.load(include_benchmark=True)["cases"]
    pick = pr_cases.sample(recipes, 40, seed=42)
    kinds = [r["kind"] for r in pick]
    assert len(pick) == 40 and len({r["id"] for r in pick}) == 40
    assert kinds.count("introduces") == kinds.count("fixes") == 1                  # the known-finding cases always run
    assert kinds.count("benchmark-vulnerable") == kinds.count("benchmark-safe") == 19
    assert [r["id"] for r in pick] == [r["id"] for r in recipes if r["id"] in {p["id"] for p in pick}]   # original order
    assert pick == pr_cases.sample(recipes, 40, seed=42)                              # reproducible
    assert {r["id"] for r in pick} != {r["id"] for r in pr_cases.sample(recipes, 40, seed=7)}
    assert recipes[:40][-1]["kind"] == "benchmark-vulnerable" and not any(r["kind"] == "benchmark-safe" for r in recipes[:40])


def test_sample_handles_small_and_oversized_requests():
    recipes = pr_cases.load(include_benchmark=True)["cases"]
    assert len(pr_cases.sample(recipes, 500)) == len(recipes)
    assert [r["kind"] for r in pr_cases.sample(recipes, 2)] == ["introduces", "fixes"]
    assert len(pr_cases.sample(recipes, 1)) == 1
    odd = pr_cases.sample(recipes, 11)
    assert len(odd) == 11 and abs(sum(r["kind"] == "benchmark-vulnerable" for r in odd) - sum(r["kind"] == "benchmark-safe" for r in odd)) <= 1


def test_cwe_ok_reads_a_bare_number_as_the_same_cwe():
    from pr_scoring import Expected, cwe_ok
    exp = Expected(file="a.py", line_start=1, line_end=1, cwe=["CWE-328"])
    for written in ("328", "CWE-328", "cwe 328", "CWE_328", " cwe-328 "):
        assert cwe_ok(written, exp, None, strict=True), written
    assert not cwe_ok("329", exp, None, strict=True) and not cwe_ok("", exp, None, strict=True) and not cwe_ok("injection", exp, None, strict=True)
