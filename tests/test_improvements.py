"""Ideas adopted from related work (see docs/related_work.md): evidence check, second pass, CWE hints,
threat-model structure and stricter evaluation metrics."""

import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

from evaluate import aggregate, build_views, line_anchor, score  # noqa: E402

from secai import report  # noqa: E402
from secai.code_scan import scan_code  # noqa: E402
from secai.evidence import verify_evidence  # noqa: E402
from secai.hints import hints_block, hints_for  # noqa: E402
from secai.llm import LLMRefusal  # noqa: E402
from secai.models import (Component, DataFlow, FilterBatch, FilterDecision, Finding, NewIssue, Threat,  # noqa: E402
                          ThreatModel, TriageBatch, TriageVerdict)

SAMPLE = ROOT / "samples" / "vuln_shop"
TRUTH = yaml.safe_load((ROOT / "eval" / "ground_truth.yaml").read_text())


class FakeLLM:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def structured(self, system, user, schema):
        self.calls.append((schema, user))
        return self.handler(user, schema)


# ---------------- evidence check ----------------

def test_evidence_verified_corrected_and_rejected():
    src = ["import os", "def f():", "    x = db.execute(q % v)", "    return x", "y = db.execute(q % v)"]
    assert verify_evidence(src, 3, "x = db.execute(q % v)") == (True, 3)
    assert verify_evidence(src, 1, "x = db.execute(q % v)") == (True, 3)      # wrong line number is corrected
    assert verify_evidence(src, 5, "  db.execute(q  %  v) ") == (True, 5)     # nearest of several, whitespace-insensitive
    assert verify_evidence(src, 2, "subprocess.call(cmd, shell=True)") == (False, 2)
    assert verify_evidence(src, 2, "") == (False, 2) and verify_evidence(src, 2, "x") == (False, 2)


def test_llm_only_issue_with_invented_code_is_flagged_not_trusted():
    def handler(user, schema):
        issue = lambda line, ev: NewIssue(title="t", file="app.py", line=line, cwe="CWE-862", severity="high",
                                          rationale="r", fix="f", evidence=ev)
        return TriageBatch(entry_points=[], verdicts=[], new_issues=[
            issue(10, "def delete_user(user_id):"),            # real code, wrong line -> corrected to 58
            issue(60, "os.system(request.args['cmd'])")])     # invented -> unverified

    scan = scan_code(SAMPLE, llm=FakeLLM(handler), use_semgrep=False, use_bandit=False)
    real, invented = [f for f in scan.findings if f.source == "llm"]
    assert (real.evidence_verified, real.line) == (True, 58) and "corrected from 10" in real.rationale
    assert invented.evidence_verified is False and invented.line == 60
    md = report.code_markdown(scan)
    assert "quoted code not found" in md and "found in the file: 1/2" in md
    assert line_anchor([f.model_dump() for f in scan.findings]) == (1, 2)


# ---------------- per-CWE hints ----------------

def test_hints_lookup_and_prompt_injection():
    assert set(hints_for(["CWE-89", "CWE-78", None, "CWE-99999"])) == {"CWE-78", "CWE-89"}
    assert hints_block([]) == "" and "CWE-89" in hints_block(["CWE-89"])

    seen = []

    def handler(user, schema):
        seen.append(user)
        return TriageBatch(entry_points=[], verdicts=[], new_issues=[])

    scan_code(SAMPLE, llm=FakeLLM(handler), use_semgrep=False, use_bandit=True)
    assert "Reviewer guidance" in seen[0] and "CWE-89" in seen[0]  # bandit reports SQLi in the sample


# ---------------- second pass ----------------

def _two_pass_handler(drop_line):
    def handler(user, schema):
        if schema is TriageBatch:
            import json
            ids = json.loads(user.split("Tool findings for app.py:\n", 1)[1].split("\n\n<artifact", 1)[0])
            return TriageBatch(entry_points=[], new_issues=[], verdicts=[
                TriageVerdict(finding_id=f["finding_id"], verdict="true_positive", confidence=0.8, severity="high",
                              rationale="first pass", fix="x") for f in ids])
        assert schema is FilterBatch and "sceptical" not in user  # system prompt carries that, not the user turn
        import json as j
        cands = j.loads(user.split("Candidate findings for app.py:\n", 1)[1].split("\n\n<artifact", 1)[0])
        return FilterBatch(decisions=[
            FilterDecision(finding_id=c["finding_id"], keep=c["line"] != drop_line, confidence=0.2 if c["line"] == drop_line else 0.9,
                           reason="constant argument list" if c["line"] == drop_line else "reachable") for c in cands])
    return handler


def test_second_pass_drops_findings_and_keeps_both_verdicts():
    plain = scan_code(SAMPLE, llm=FakeLLM(_two_pass_handler(None)), use_semgrep=False)
    llm = FakeLLM(_two_pass_handler(88))
    scan = scan_code(SAMPLE, llm=llm, use_semgrep=False, second_pass=True)
    assert len(llm.calls) == 2  # one triage + one filter call for the single file
    dropped = [f for f in scan.findings if f.filter_keep is False]
    assert [f.line for f in dropped] == [88] and dropped[0].verdict == "true_positive"  # first-pass verdict preserved
    assert not dropped[0].reported
    # the one finding code excludes before any model reads it is the same constant-argument call (secai/const_flow.py): code and the sceptical pass agree
    unreported = [f for f in plain.findings if not f.reported]
    assert [f.line for f in unreported] == [88] and unreported[0].excluded_by.startswith("constant-flow:")
    md = report.code_markdown(scan)
    assert "Dropped by the second sceptical pass: 1" in md and "constant-flow: the argument of check_output()" in md and "Second pass:" in md
    views = build_views([f.model_dump() for f in scan.findings])
    assert list(views) == ["SAST only", "SAST + code refutation", "SAST + LLM", "+ second pass"]
    assert len(views["+ second pass"]) == len(views["SAST + LLM"]) - 1


def test_second_pass_refusal_skips_only_that_step():
    def handler(user, schema):
        if schema is FilterBatch:
            raise LLMRefusal("cyber")
        return _two_pass_handler(None)(user, schema)

    scan = scan_code(SAMPLE, llm=FakeLLM(handler), use_semgrep=False, second_pass=True)
    assert any("second pass skipped" in e for e in scan.tool_errors)
    assert all(f.filter_keep is None and (f.reported or f.excluded_by.startswith("constant-flow:")) for f in scan.findings)


# ---------------- threat model structure ----------------

def _tm():
    comp = lambda n, z: Component(name=n, kind="svc", trust_zone=z)
    threat = lambda i, c, s, l, im: Threat(id=i, title="t", stride=s, component=c, description="d", design_evidence="e",
                                          likelihood=l, impact=im, severity="high", mitigation="m", references=[])
    return ThreatModel(
        system_summary="s", assumptions=[], trust_boundaries=["internet | internal"],
        components=[comp("Web App", "internet"), comp('API "core"]', "internal"), comp("Database", "internal")],
        data_flows=[DataFlow(source="Web App", destination='API "core"]', data="credentials", protocol="HTTPS",
                             crosses_trust_boundary=True, encrypted="yes"),
                    DataFlow(source='API "core"]', destination="Database", data="orders", protocol="SQL",
                             crosses_trust_boundary=False, encrypted="no"),
                    DataFlow(source="Database", destination="Backup bucket", data="dump", protocol="S3",
                             crosses_trust_boundary=True, encrypted="unknown")],
        threats=[threat("T01", "Web App (login)", "Spoofing", "high", "high"),
                 threat("T02", "Web App (login)", "Tampering", "low", "medium")])


def test_dfd_is_built_from_structure_and_cannot_be_broken_by_labels():
    diagram = report.dfd_mermaid(_tm())
    assert diagram.startswith("flowchart LR") and diagram.count("subgraph") == 2 and diagram.count("end") == 2
    assert "-->|" in diagram and "-.->|" in diagram                      # encrypted solid, unknown/no dashed
    assert "Backup bucket" in diagram                                    # endpoint missing from components still drawn
    assert 'n1["API core"]' in diagram                                   # quotes and brackets stripped from labels


def test_risk_score_and_stride_coverage():
    tm = _tm()
    assert [report.risk_score(t) for t in tm.threats] == [9, 2]
    cov = "\n".join(report.stride_coverage(tm))
    assert "| Web App | 1 | 1 | · | · | · | · | 2 |" in cov and cov.count("**none**") == 2  # API and Database uncovered
    md = report.threats_markdown(tm, "d.md")
    assert "```mermaid" in md and "## STRIDE coverage" in md and "Risk (1-9)" in md and "| T01 | 9 |" in md


def test_old_threat_models_without_flows_still_load():
    tm = ThreatModel.model_validate({"system_summary": "s", "components": [], "assumptions": [], "threats": []})
    assert tm.data_flows == [] and "## Data flows" not in report.threats_markdown(tm, "d.md")


# ---------------- evaluation metrics ----------------

def test_decoy_fpr_youden_and_aggregation():
    n = len(TRUTH["vulnerabilities"])      # fractions below are read against the ground truth's current count, not a fixed number
    hit = lambda line, cwe: {"id": "x", "source": "semgrep", "file": "app.py", "line": line, "cwe": cwe, "rule_id": "r"}
    noisy = score([hit(33, "CWE-89"), hit(86, "CWE-78"), hit(92, "CWE-327")], TRUTH)      # 1 real, 2 of 3 decoys
    clean = score([hit(33, "CWE-89"), hit(72, "CWE-78")], TRUTH)                         # 2 real, 0 decoys
    assert noisy["decoy_fpr"] == pytest.approx(2 / 3) and noisy["youden"] == pytest.approx(1 / n - 2 / 3)
    assert clean["decoy_fpr"] == 0 and clean["youden"] == pytest.approx(2 / n)
    agg = aggregate([{"v": noisy}, {"v": clean}])["v"]
    assert agg["runs"] == 2 and agg["recall"]["mean"] == pytest.approx(1.5 / n) and agg["recall"]["std"] > 0
    assert aggregate([{"v": clean}])["v"]["f1"]["std"] == 0.0


# ---------------- file-mode scoring (OWASP Benchmark style) ----------------

def test_wilson_interval_and_file_mode_scoring():
    from evaluate import score_file_mode, wilson
    lo, hi = wilson(8, 10)
    assert 0.49 < lo < 0.50 and 0.94 < hi < 0.95            # known value for 8/10
    assert wilson(0, 0) == (0.0, 0.0) and wilson(10, 10)[1] == 1.0

    truth = {"mode": "file", "vulnerabilities": [
                {"id": "V1", "file": "t/1.py", "cwe": ["CWE-89"], "title": "sqli"},
                {"id": "V2", "file": "t/2.py", "cwe": ["CWE-89"], "title": "sqli"},
                {"id": "V3", "file": "t/3.py", "cwe": ["CWE-22"], "title": "path"}],
             "decoys": [{"id": "D1", "file": "t/4.py", "cwe": ["CWE-89"]}, {"id": "D2", "file": "t/5.py", "cwe": ["CWE-89"]},
                        {"id": "D3", "file": "t/6.py", "cwe": ["CWE-22"]}]}
    hit = lambda f, c: {"file": f, "cwe": c, "source": "bandit", "rule_id": "r", "line": 1}
    findings = [hit("t/1.py", "CWE-89"),        # TP
                hit("t/2.py", "CWE-78"),        # wrong category on a vulnerable file: not a hit, ignored
                hit("t/4.py", "CWE-89"),        # FP on a safe twin
                hit("t/6.py", "CWE-89")]        # other CWE on a safe file: ignored
    s = score(findings, truth)                    # score() dispatches on mode
    assert (s["tp"], s["fp"], s["fn"], s["tn"]) == (1, 1, 2, 2)
    assert s["recall"] == pytest.approx(1 / 3) and s["decoy_fpr"] == pytest.approx(1 / 3) and s["youden"] == pytest.approx(0)
    assert s["found"] == ["V1"] and s["false_positives"] == ["D1"] and s["missed"] == ["V2", "V3"]
    assert s["per_cwe"]["CWE-89"] == {"vulns": 2, "decoys": 2, "tpr": 0.5, "fpr": 0.5}
    assert s["per_cwe"]["CWE-22"]["tpr"] == 0.0 and s["recall_ci"][0] < s["recall"] < s["recall_ci"][1]


def test_benchmark_sample_is_reproducible_stratified_and_facts_only(tmp_path):
    import make_benchmark_truth as m
    rows = [{"name": f"T{c}{i:03d}{real}", "category": "cat", "real": real, "cwe": f"CWE-{c}"}
            for c in (22, 89) for i in range(12) for real in (True, False)]
    a, b = m.sample(rows, 5, 42), m.sample(rows, 5, 42)
    assert [r["name"] for r in a] == [r["name"] for r in b] != [r["name"] for r in m.sample(rows, 5, 7)]
    assert len(a) == 20 and sum(1 for r in a if r["real"]) == 10     # 5 vulnerable + 5 safe for each of 2 CWEs
    truth = m.build_truth(a, "abc123")
    assert truth["mode"] == "file" and truth["source"]["commit"] == "abc123" and "GPL-3.0" in truth["source"]["license"]
    assert set(truth["vulnerabilities"][0]) == {"id", "file", "cwe", "title"}      # only facts, no code
    assert all(v["file"].startswith("testcode/") for v in truth["vulnerabilities"] + truth["decoys"])


def test_evidence_accepts_double_escaped_line_breaks():
    src = ["function f() {", "\tdb.User.find({", "\t\twhere: {", "\t\t\t'id': req.body.id", "\t\t}", "\t})"]
    quoted = "db.User.find({\\n\\t\\twhere: {\\n\\t\\t\\t'id': req.body.id\\n\\t\\t}"   # backslash + n, not a line break
    assert verify_evidence(src, 2, quoted) == (True, 2)
    assert verify_evidence(src, 2, "db.User.find({\\n\\t\\twhere: {\\n\\t\\t\\t'id': req.session.id")[0] is False   # invented code still fails


def test_a_model_may_dismiss_only_findings_that_claim_input_reaches_a_sink():
    """Replayed on 5 repositories' saved reports: free dismissal lost 2 of 47 labelled vulnerabilities (CWE-330), dismissal of data-flow classes only lost none and kept the report short."""
    from secai.demotion_guard import DATAFLOW_CWES, checked_verdict, dismissal_check
    assert {"CWE-89", "CWE-78", "CWE-79", "CWE-22", "CWE-502", "CWE-601", "CWE-918"} <= DATAFLOW_CWES
    assert not DATAFLOW_CWES & {"CWE-327", "CWE-328", "CWE-330", "CWE-614", "CWE-798", "CWE-489"}
    why = "the value is a constant string, so no input reaches the query"
    assert checked_verdict("semgrep", "false_positive", why, "CWE-89") == ("false_positive", why)           # a flow claim: the dismissal can stand
    verdict, rationale = checked_verdict("bandit", "false_positive", "it is only used as a cache key", "CWE-327")
    assert verdict == "uncertain" and "not accepted by code" in rationale and "no flow to refute" in rationale
    assert checked_verdict("bandit", "false_positive", "anything", None) == ("false_positive", "anything")  # no CWE: not classified, the older rules apply
    assert dismissal_check(why, "CWE-79") == "" and dismissal_check(why, "CWE-330") == "class"
    assert checked_verdict("llm", "false_positive", "its own finding, retracted", "CWE-327") == ("false_positive", "its own finding, retracted")   # the model's own issues are not tool findings


def test_a_weak_generator_excused_by_length_or_hashing_is_the_crypto_reason_not_class():
    """Found by review, 2026-11-17: the class check (CWE-330 is not a data-flow CWE) ran first and always matched
    before the crypto check could, making the 'crypto' verdict (and its more specific explanation) unreachable."""
    from secai.demotion_guard import dismissal_check
    assert dismissal_check("random.getrandbits(2048) hashed with sha256 is unpredictable", "CWE-330") == "crypto"
    assert dismissal_check("the value is a constant string, so no input reaches the query", "CWE-330") == "class"   # unrelated reason: unchanged
