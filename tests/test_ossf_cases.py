"""The OpenSSF CVE Benchmark adapter (eval/ossf_cases.py), on a tiny local git repository: no network, no targets/."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import ossf_cases  # noqa: E402
import pr_cases  # noqa: E402
import pr_scoring as ps  # noqa: E402

_G = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]


def _run(repo, *a):
    return subprocess.run([*_G, "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout.strip()


def _commit(d, msg):
    _run(d, "add", "-A")
    _run(d, "commit", "-qm", msg)
    return _run(d, "rev-parse", "HEAD")


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """CVE-2099-0001: lib.js has a vulnerable eval on line 3 before the patch; the patch swaps it for JSON.parse."""
    monkeypatch.setattr(ossf_cases, "REPOS_DIR", tmp_path / "repos")
    d = tmp_path / "repos" / "CVE-2099-0001"
    d.mkdir(parents=True)
    _run(d, "init", "-q", "-b", "main")
    pad = "\n".join(f"// pad {i}" for i in range(30)) + "\n"
    (d / "lib.js").write_text("function parse(s) {\n  // parse input\n  return eval('(' + s + ')');\n}\n" + pad)
    (d / "dist").mkdir()
    (d / "dist" / "lib.min.js").write_text("x")
    pre = _commit(d, "pre")
    (d / "lib.js").write_text("function parse(s) {\n  // parse input\n  return JSON.parse(s);\n}\n" + pad)
    (d / "dist" / "lib.min.js").write_text("y")
    post = _commit(d, "post")
    return {"CVE": "CVE-2099-0001", "repository": "https://example.invalid/x.git", "CWEs": ["CWE-094", "CWE-95"],
            "prePatch": {"commit": pre, "weaknesses": [{"location": {"file": "lib.js", "line": 3}, "explanation": "eval of input"}]},
            "postPatch": {"commit": post}}


def test_norm_cwe_drops_the_zero_padding():
    assert ossf_cases.norm_cwe("CWE-079") == "CWE-79" and ossf_cases.norm_cwe("cwe-1321") == "CWE-1321" and ossf_cases.norm_cwe("x") == "X"


def test_build_makes_a_vulnerable_pr_and_its_clean_fix_pr_from_the_real_diff(fake):
    truth = ossf_cases.build([fake], {"CVE-2099-0001": "ok"})
    vuln, patched = truth["cases"]
    assert (vuln["id"], vuln["kind"]) == ("ossf-CVE-2099-0001-vuln", "ossf-vulnerable")
    assert (patched["id"], patched["kind"]) == ("ossf-CVE-2099-0001-patched", "ossf-patched")
    assert vuln["expected_issues"] == [{"file": "lib.js", "line_start": 3, "line_end": 3, "cwe": ["CWE-94", "CWE-95"], "title": "eval of input"}]
    assert patched["expected_issues"] == [] and vuln["pair"] == patched["pair"]
    assert vuln["head"]["ossf"]["paths"] == ["lib.js"]                       # dist/lib.min.js is left out of both PRs
    assert vuln["base"]["ossf"]["commit"] == patched["head"]["ossf"]["commit"]   # the pair is mirrored: one PR breaks, the other repairs


def test_build_leaves_out_a_weakness_that_is_not_on_a_changed_line(fake):
    fake["prePatch"]["weaknesses"][0]["location"]["line"] = 30
    truth = ossf_cases.build([fake], {"CVE-2099-0001": "ok"})
    assert truth["cases"] == [] and truth["notes"]["weakness_not_in_the_diff"] == ["CVE-2099-0001"]


def test_build_notes_a_cve_that_could_not_be_fetched(fake):
    truth = ossf_cases.build([fake], {"CVE-2099-0001": "RuntimeError: gone"})
    assert truth["cases"] == [] and "CVE-2099-0001" in truth["notes"]["fetch_failed"]


def test_materialized_pr_has_the_weakness_on_an_added_line_and_the_fix_does_not(fake, tmp_path):
    vuln, patched = ossf_cases.build([fake], {"CVE-2099-0001": "ok"})["cases"]
    repo = pr_cases.materialize(vuln, tmp_path / "w")
    assert 3 in pr_cases.added_lines(repo)["lib.js"] and "eval(" in (repo / "lib.js").read_text()
    repo = pr_cases.materialize(patched, tmp_path / "w")
    assert "eval(" not in (repo / "lib.js").read_text() and not (repo / "dist").exists()


def test_scoring_a_comment_on_the_weakness_matches_and_any_comment_on_the_fix_pr_is_a_false_alarm(fake):
    vuln, patched = ossf_cases.build([fake], {"CVE-2099-0001": "ok"})["cases"]
    cases = pr_cases.to_cases([vuln, patched])
    results = [ps.Result(case_id=vuln["id"], status="ok", verdict="request_changes", comments=[ps.Comment("lib.js", 3, "CWE-95", "high", None)],
                         added_lines={"lib.js": [3]}),
               ps.Result(case_id=patched["id"], status="ok", verdict="comment", comments=[ps.Comment("lib.js", 3, "CWE-20", "low", None)],
                         added_lines={"lib.js": [3]})]
    rep = ps.score(cases, results, 3, ossf_cases.extra_equivalents({}), False)
    assert rep["overall"]["tp"] == 1 and rep["clean_cases"] == 1 and rep["clean_cases_flagged"] == 1


def test_sample_keeps_both_prs_of_each_sampled_cve():
    recipes = [{"id": f"ossf-C{i}-{k}", "kind": f"ossf-{k2}", "pair": f"C{i}"}
               for i in range(10) for k, k2 in (("vuln", "vulnerable"), ("patched", "patched"))]
    picked = pr_cases.sample(recipes, 8, seed=1)
    assert len(picked) == 8
    by_pair = {}
    for r in picked:
        by_pair.setdefault(r["pair"], set()).add(r["kind"])
    assert all(v == {"ossf-vulnerable", "ossf-patched"} for v in by_pair.values())


def test_extra_equivalents_extend_without_mutating_the_python_table():
    base = {"CWE-94": ["CWE-95"]}
    out = ossf_cases.extra_equivalents(base)
    assert "CWE-96" in out["CWE-94"] and "CWE-1321" in out and base == {"CWE-94": ["CWE-95"]}
