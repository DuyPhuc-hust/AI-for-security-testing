"""Coverage ledger (secai/ledger.py), ported from Cloudflare's security-audit-skill ledger design."""

import json

import pytest

from secai import ledger as cov
from secai import report
from secai.code_scan import ScanResult, scan_code
from secai.hunters import HuntBatch
from secai.models import EntryPoint, NewIssue, TriageBatch

from test_agent import ScriptedLLM


def ep(route, file="app.py", methods=("GET",), line=1, inputs=("query:id",), sinks=("SQL",)):
    return {"route": route, "methods": list(methods), "handler": "h", "line": line, "auth": "none",
            "inputs": list(inputs), "sinks": list(sinks), "file": file}


@pytest.fixture
def project(tmp_path):
    (tmp_path / "app.py").write_text("@app.route('/a')\ndef a():\n    return q(request.args['id'])\n\n"
                                     "@app.route('/b')\ndef b():\n    return 'ok'\n")
    (tmp_path / "util.py").write_text("def helper():\n    return 1\n")
    return tmp_path


def test_coverage_ids_are_percent_encoded_and_cannot_collide():
    a, b = cov.coverage_id("app.py#GET /a b", "injection"), cov.coverage_id("app.py#GET /a-b", "injection")
    assert a != b and a.endswith("::injection") and "%20" in a and "%2F" in a      # uppercase %HH, nothing lossy
    assert cov.coverage_id("x::y", "c") != cov.coverage_id("x", "y::c")             # "::" in a ref is encoded away
    assert cov.encode_ref("é/ü") == "%C3%A9%2F%C3%BC" and cov.encode_ref("a-b._~") == "a-b._~"


def test_seed_is_one_planned_unit_per_entry_point_and_class_sorted(project):
    units = cov.seed([ep("/a"), ep("/b", line=5, inputs=(), sinks=()), ep("/a")], project)
    assert len(units) == 2 * len(cov.CLASSES) and [u.coverage_id for u in units] == sorted(u.coverage_id for u in units)
    by = {(u.surface, u.attack_class): u for u in units}
    assert by[("app.py#GET /a", "access-control")].status == "planned"
    assert by[("app.py#GET /a", "resource-and-file")].status == "not_applicable"       # no file/path/URL signal either
    na = by[("app.py#GET /b", "injection")]                                         # nothing user-controlled there
    assert na.status == "not_applicable" and "no user-controlled" in na.unresolved
    assert by[("app.py#GET /b", "resource-and-file")].status == "not_applicable"
    assert by[("app.py#GET /b", "access-control")].status == "planned"
    assert by[("app.py#GET /a", "general")].source_fingerprint == cov.fingerprint((project / "app.py").read_text())


def test_close_marks_covered_or_candidate_and_attributes_findings_to_the_handler(project):
    units = cov.seed([ep("/a", line=1), ep("/b", line=5)], project, classes=["general", "injection"])
    cov.close(units, "app.py", "injection", "hunt", [("H001", 3)])                  # line 3 is inside /a's handler
    by = {(u.surface, u.attack_class): u for u in units}
    assert by[("app.py#GET /a", "injection")].status == "candidate" and by[("app.py#GET /a", "injection")].finding_ids == ["H001"]
    assert by[("app.py#GET /b", "injection")].status == "covered" and by[("app.py#GET /b", "injection")].reviewed_paths == ["app.py"]
    assert by[("app.py#GET /a", "general")].status == "planned"                     # a different class is untouched
    assert cov.validate(units, project) == []


def test_deferred_files_say_why(project):
    units = cov.seed([ep("/a")], project, classes=["general"])
    cov.defer_file(units, "app.py", "file is too large")
    assert units[0].status == "deferred" and units[0].unresolved == "file is too large"
    assert cov.validate(units, project) == []


def test_a_file_deferred_before_any_entry_point_was_found_still_shows_up_in_the_ledger(project):
    """seed() only makes units from entry points the triage pass recorded; a file deferred BEFORE triage ever
    ran on it (too large on the very first run, refused, truncated) has none yet. Without a fallback it would
    be entirely absent from the ledger instead of listed as deferred - found by review, 2026-11-17."""
    units = cov.seed([], project)          # no entry points at all - "util.py" never got triaged
    assert units == []
    cov.defer_file(units, "util.py", "the model declined to analyse this file")
    assert len(units) == 1
    (u,) = units
    assert u.file == "util.py" and u.status == "deferred" and u.unresolved == "the model declined to analyse this file"
    assert cov.validate(units, project) == []
    assert "**Deferred (not reviewed):**" in "\n".join(cov.ledger_markdown(units))


def _unit(**kw):
    base = dict(surface="app.py#GET /a", file="app.py", attack_class="general")
    base |= kw
    return cov.Unit(coverage_id=cov.coverage_id(base["surface"], base["attack_class"]), **base)


def test_the_status_table_is_enforced(project):
    chk = [cov.Check(kind="triage", file="app.py")]
    good = [_unit(), _unit(attack_class="injection", status="not_applicable", unresolved="n/a because"),
            _unit(attack_class="logic", status="deferred", unresolved="too big"),
            _unit(attack_class="a", status="covered", reviewed_paths=["app.py"], checks=chk),
            _unit(attack_class="b", status="candidate", reviewed_paths=["app.py"], checks=chk, finding_ids=["F1"])]
    assert cov.validate(good, project) == []
    bad = {
        "planned with evidence": _unit(reviewed_paths=["app.py"], checks=chk),
        "planned with a reason": _unit(unresolved="why"),
        "n/a without a reason": _unit(status="not_applicable"),
        "deferred with evidence": _unit(status="deferred", unresolved="x", reviewed_paths=["app.py"], checks=chk),
        "covered without evidence": _unit(status="covered"),
        "covered with findings": _unit(status="covered", reviewed_paths=["app.py"], checks=chk, finding_ids=["F1"]),
        "candidate without findings": _unit(status="candidate", reviewed_paths=["app.py"], checks=chk),
        "paths differ from checks": _unit(status="covered", reviewed_paths=["app.py", "util.py"], checks=chk),
        "unsafe path": _unit(status="covered", reviewed_paths=["../x.py"], checks=[cov.Check(kind="triage", file="../x.py")]),
        "missing file": _unit(status="covered", reviewed_paths=["gone.py"], checks=[cov.Check(kind="triage", file="gone.py")]),
        "control chars": _unit(surface="app.py#GET /a\x00"),
    }
    for name, unit in bad.items():
        assert cov.validate([unit], project), name
    assert any("duplicate" in p for p in cov.validate([_unit(), _unit()], project))
    forged = _unit()
    forged.coverage_id = "forged"
    assert any("does not match" in p for p in cov.validate([forged], project))


def test_prior_ledger_carries_unchanged_coverage_and_replans_the_rest(project):
    first = cov.seed([ep("/a"), ep("/b", line=5)], project, classes=["general", "injection"])
    cov.close(first, "app.py", "general", "triage")
    cov.close(first, "app.py", "injection", "hunt", [("H1", 3)])                    # /a: candidate, /b: covered
    prior = [u.model_dump() for u in first]
    (project / "util.py").write_text("def helper():\n    return 2\n")               # unrelated change

    same = cov.seed([ep("/a"), ep("/b", line=5), ep("/c", file="util.py")], project, classes=["general", "injection"], prior=prior)
    by = {(u.surface, u.attack_class): u for u in same}
    assert by[("app.py#GET /b", "injection")].status == "covered" and by[("app.py#GET /b", "injection")].prior_status == "prior_covered_same_source"
    assert by[("app.py#GET /b", "injection")].checks[0].kind == "carried"
    assert by[("app.py#GET /a", "injection")].status == "planned" and by[("app.py#GET /a", "injection")].prior_status == "prior_other"
    assert by[("util.py#GET /c", "general")].prior_status == "new"
    assert cov.validate(same, project) == []

    (project / "app.py").write_text((project / "app.py").read_text() + "# edited\n")
    changed = cov.seed([ep("/a"), ep("/b", line=5)], project, classes=["general", "injection"], prior=prior)
    assert all(u.status == "planned" and u.prior_status in ("prior_covered_changed_source", "prior_other") for u in changed)
    assert cov.seed([ep("/a")], project, classes=["general"])[0].prior_status == "none"      # no prior ledger at all


# ---------------- inside the review ----------------

class Reviewer:
    def __init__(self):
        self.hunted = []

    def structured(self, system, user, schema):
        if schema is TriageBatch:
            file = "util.py" if "def helper" in user else "app.py"
            eps = [] if file == "util.py" else [
                EntryPoint(route="/a", methods=["GET"], handler="a", line=1, auth="none", inputs=["query:id"], sinks=["SQL"]),
                EntryPoint(route="/b", methods=["GET"], handler="b", line=5, auth="none", inputs=[], sinks=[])]
            return TriageBatch(entry_points=eps, verdicts=[], new_issues=[])
        assert schema is HuntBatch
        file = "util.py" if "def helper" in user else "app.py"
        label = system.split("This pass is for: ")[1].split(".")[0]
        self.hunted.append((file, label))
        if label == "Injection" and file == "app.py":
            return HuntBatch(issues=[NewIssue(title="SQLi in a", file="app.py", line=3, cwe="CWE-89", severity="high",
                                              rationale="r", fix="f", evidence="return q(request.args['id'])")])
        return HuntBatch(issues=[])


def test_review_without_hunters_shows_what_was_not_examined(project):
    scan = scan_code(project, llm=Reviewer(), use_semgrep=False, use_bandit=False, use_secrets=False)
    units = [cov.Unit(**u) for u in scan.ledger]
    s = cov.summarize(units)
    assert {u.attack_class for u in units if u.status == "covered"} == {"general"}
    assert s["planned"] > 0 and s["examined"] == 2 and not [e for e in scan.tool_errors if "ledger" in e]
    md = report.code_markdown(scan)
    assert "## Coverage ledger" in md and "not examined" in md and "`app.py#GET /a`" in md


def test_hunting_closes_units_and_an_incremental_rerun_skips_what_is_covered(project):
    llm = Reviewer()
    first = scan_code(project, llm=llm, use_semgrep=False, use_bandit=False, use_secrets=False,
                      hunt=["injection", "business-logic"])
    on_app = lambda r: sorted(h for h in r.hunted if h[0] == "app.py")        # hunters also read util.py (no entry points)
    assert on_app(llm) == [("app.py", "Business logic"), ("app.py", "Injection")]
    by = {(u["surface"], u["attack_class"]): u for u in first.ledger}
    assert by[("app.py#GET /a", "injection")]["status"] == "candidate" and by[("app.py#GET /b", "injection")]["status"] == "not_applicable"
    assert by[("app.py#GET /a", "business-logic")]["status"] == "covered"

    again = Reviewer()
    scan_code(project, llm=again, use_semgrep=False, use_bandit=False, use_secrets=False,
              hunt=["injection", "business-logic"], prior_ledger=first.ledger)
    assert on_app(again) == [("app.py", "Injection")]                   # business logic was covered and the file is the same
    (project / "app.py").write_text((project / "app.py").read_text() + "# edit\n")
    third = Reviewer()
    scan_code(project, llm=third, use_semgrep=False, use_bandit=False, use_secrets=False,
              hunt=["injection", "business-logic"], prior_ledger=first.ledger)
    assert on_app(third) == [("app.py", "Business logic"), ("app.py", "Injection")]           # changed source: everything again


class WindowedReviewer:
    """A fake that only reports what its OWN window of the file actually shows it (the way a real model, told
    "report only what these lines show" in `triage_large_file`'s note, is expected to behave) - unlike `Reviewer`
    above, which always answers for the whole file regardless of what `user` contains."""

    def structured(self, system, user, schema):
        assert schema is TriageBatch
        eps = []
        if "def a():" in user:
            eps.append(EntryPoint(route="/a", methods=["GET"], handler="a", line=1, auth="none", inputs=["query:id"], sinks=["SQL"]))
        if "def b():" in user:
            eps.append(EntryPoint(route="/b", methods=["GET"], handler="b", line=5, auth="none", inputs=[], sinks=[]))
        return TriageBatch(entry_points=eps, verdicts=[], new_issues=[])


def test_a_file_too_large_for_one_call_is_chunked_and_still_reviewed(project, monkeypatch):
    """A file over MAX_FILE_CHARS used to be `defer_file`'d (never triaged at all, see the ledger's one placeholder
    unit); `triage_large_file` (secai/code_scan.py, 2026-11-24) now reads it in line-boundary windows instead, each
    window shown only its own lines, merged into one TriageBatch - the file is `examined` in the ledger like any
    other, not `deferred`."""
    import secai.code_scan as cs
    monkeypatch.setattr(cs, "MAX_FILE_CHARS", 80)                   # app.py (102 chars) splits into exactly 2 windows: /a's def, then /b's
    scan = scan_code(project, llm=WindowedReviewer(), use_semgrep=False, use_bandit=False, use_secrets=False)
    assert not scan.skipped_files and not scan.refused_files                   # chunked, not skipped
    assert any("app.py" in e and "2 parts" in e for e in scan.tool_errors)
    by = {(u["surface"], u["attack_class"]): u for u in scan.ledger}
    assert by[("app.py#GET /a", "general")]["status"] == "covered" and by[("app.py#GET /b", "general")]["status"] == "covered"
    assert not any(u["status"] == "deferred" for u in scan.ledger)


def test_defer_files_fallback_unit_when_nothing_else_closed_it(project):
    """`defer_file`'s own fallback (a placeholder unit for a file `seed()` never made units for) - exercised
    directly now that `scan_code` itself no longer defers a merely-oversized file (the test above)."""
    units = cov.seed([ep("/a")], project, classes=["general"])
    cov.defer_file(units, "app.py", "too large")
    assert report.code_markdown(ScanResult("t", [], ["app.py"], ledger=[u.model_dump() for u in units])).count("⚠") >= 2


def test_agent_review_counts_only_files_the_agent_opened(project):
    from secai.agents import agent_review
    out = {"entry_points": [{"route": "/a", "methods": ["GET"], "handler": "a", "line": 1, "auth": "none",
                             "inputs": [], "sinks": [], "file": "app.py"},
                            {"route": "/c", "methods": ["GET"], "handler": "h", "line": 1, "auth": "none",
                             "inputs": [], "sinks": [], "file": "util.py"}],
           "verdicts": [], "new_issues": []}
    # the coverage gate sends the submission back twice for util.py, then gives up and accepts it
    llm = ScriptedLLM([[("read_file", {"path": "app.py"})], *[[("submit_result", out)]] * 3])
    scan, run = agent_review(project, llm, use_semgrep=False, use_bandit=False, use_secrets=False)
    by = {(u["file"], u["attack_class"]): u["status"] for u in scan.ledger}
    assert by[("app.py", "general")] == "covered"
    assert by[("util.py", "general")] == "planned"                       # named as an entry point, never opened
    assert not [e for e in scan.tool_errors if "ledger" in e]
