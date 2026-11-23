"""`secai review --variants` wiring: secai/variant_search.py was written and unit-tested (tests/test_variant_search.py)
but, by its own module docstring, "not called from anywhere in the pipeline yet". This covers the opt-in flag added
to the `review` subcommand (secai/cli.py) that wires it in: for every true_positive finding, search the rest of the
code base for the same pattern, triage the candidates through the SAME per-file LLM triage pass as any other finding
(code_scan.triage_added_findings, reusing triage_checkpointed/_apply_verdicts - not a parallel verification path),
and merge them in without duplicating a finding already in the report (code_scan.add_variant_findings)."""

import json
import types
from pathlib import Path

from secai import cli, variant_search
from secai.code_scan import add_variant_findings, dedupe
from secai.library import CATALOG
from secai.models import Finding, NewIssue, TriageBatch, TriageVerdict


class FakeLLM:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []
        self.usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}

    def structured(self, system, user, schema):
        self.calls.append((system, user, schema))
        self.usage["calls"] += 1
        return self.handler(user, schema)


def _finding(id_="F1", file="a.py", line=2, cwe="CWE-78", verdict="true_positive", source="llm"):
    return Finding(id=id_, source=source, rule_id="r", file=file, line=line, severity="high",
                   message="shell injection", cwe=cwe, verdict=verdict)


# --------------------------------------------------------------------------
# add_variant_findings: the dedup helper itself (code_scan.py)
# --------------------------------------------------------------------------

def test_add_variant_findings_merges_exact_duplicates_without_touching_existing_ids():
    existing = dedupe([_finding("X1", file="a.py", line=2, source="semgrep")])
    assert [f.id for f in existing] == ["F001"]
    variant_same_spot = Finding(id="F001-variant-1", source="variant-search", rule_id="variant-of:r",
                                file="a.py", line=2, severity="high", message="m", cwe="CWE-78")
    variant_new_spot = Finding(id="F001-variant-2", source="variant-search", rule_id="variant-of:r",
                               file="b.py", line=5, severity="high", message="m", cwe="CWE-78")
    out = add_variant_findings(existing, [variant_same_spot, variant_new_spot])
    assert [f.id for f in out] == ["F001", "F002"]                     # existing id untouched, one new id appended
    assert out[0].source == "semgrep+variant-search"                   # the duplicate was folded in, not dropped silently
    assert out[1].file == "b.py" and out[1].line == 5


def test_add_variant_findings_merges_two_variants_landing_on_the_same_place():
    existing = [_finding("F001", file="a.py", line=2, source="llm")]
    v1 = Finding(id="F001-variant-1", source="variant-search", rule_id="variant-of:r1",
                file="b.py", line=9, severity="high", message="m1", cwe="CWE-78")
    v2 = Finding(id="F002-variant-1", source="variant-search", rule_id="variant-of:r2",
                file="b.py", line=9, severity="high", message="m2", cwe="CWE-78")      # a different base finding's variant, same spot
    out = add_variant_findings(existing, [v1, v2])
    assert len([f for f in out if f.file == "b.py" and f.line == 9]) == 1              # collapsed, not duplicated
    merged = next(f for f in out if f.file == "b.py")
    assert merged.id == "F002"                                                         # first new id handed out
    assert merged.source == "variant-search"
    assert "variant-of:r1" in merged.rule_id and "variant-of:r2" in merged.rule_id      # both kept, nothing silently lost


# --------------------------------------------------------------------------
# cli._variant_search: only true_positive findings are a sound starting point
# --------------------------------------------------------------------------

def test_variant_search_only_runs_for_true_positive_findings(monkeypatch):
    searched = []

    def fake_find_variants(root, finding, llm):
        searched.append(finding.id)
        return []

    monkeypatch.setattr(variant_search, "find_variants", fake_find_variants)

    scan = types.SimpleNamespace(
        target="/tmp/does-not-matter",
        tool_errors=[],
        findings=[
            _finding("F1", verdict="true_positive"),
            _finding("F2", verdict="false_positive"),
            _finding("F3", verdict="uncertain"),
            _finding("F4", verdict=None),
        ],
    )
    cli._variant_search(scan, llm=object())
    assert searched == ["F1"]       # false_positive, uncertain and un-triaged findings never start a variant search


# --------------------------------------------------------------------------
# End-to-end: scan_code() -> cli._variant_search() over a tiny synthetic repo
# --------------------------------------------------------------------------

def _repo(tmp_path: Path) -> Path:
    # a.py and e.py each have their OWN confirmed vulnerability (reported as a new_issue by the fake triage, so no
    # SAST tool is needed); b.py has the same vulnerable shape but was never flagged by the normal review - only
    # variant search, fanning out from a.py's and e.py's confirmed findings, should find it.
    (tmp_path / "a.py").write_text("import os\ndef run(cmd):\n    os.system(cmd)\n")
    (tmp_path / "e.py").write_text("import os\ndef run2(cmd):\n    os.system(cmd)\n")
    (tmp_path / "b.py").write_text("import os\ndef other(x):\n    os.system(x)\n")
    return tmp_path


def _triage_handler(user, schema):
    from secai.models import PolicyBatch
    if schema is PolicyBatch:
        return PolicyBatch(results=[])     # every policy defaults to needs_review; not what this test is about
    if schema is variant_search.VariantPattern:
        return variant_search.VariantPattern(grep_regex=r"os\.system\(", semantic_description="shell exec via os.system")
    assert schema is TriageBatch
    for fname in ("a.py", "e.py", "b.py"):
        marker = f"Tool findings for {fname}:\n"
        if marker not in user:
            continue
        tool_findings = json.loads(user.split(marker, 1)[1].split("\n\n<artifact", 1)[0])
        if fname in ("a.py", "e.py"):      # the initial scan: nothing reported by tools, the LLM finds its own issue
            return TriageBatch(entry_points=[], verdicts=[], new_issues=[
                NewIssue(title="shell injection", file=fname, line=3, cwe="CWE-78", severity="high",
                         rationale="untrusted cmd reaches os.system", fix="use shlex/allowlist",
                         evidence="os.system(cmd)" if fname == "a.py" else "os.system(cmd)")])
        if fname == "b.py" and tool_findings:   # a variant-search candidate is being triaged: confirm it
            return TriageBatch(entry_points=[], verdicts=[
                TriageVerdict(finding_id=tool_findings[0]["finding_id"], verdict="true_positive", confidence=0.9,
                             severity="high", rationale="same unsanitised os.system shape", fix="use shlex/allowlist")],
                               new_issues=[])
        return TriageBatch(entry_points=[], verdicts=[], new_issues=[])   # b.py's own initial (tool-finding-free) pass
    raise AssertionError(f"unexpected file in triage call: {user[:120]}")


def _args(tmp_path, root, variants: bool, name: str):
    return types.SimpleNamespace(
        agent=False, target=root, semgrep_config=None, no_semgrep=True, no_bandit=True, no_secrets=True,
        second_pass=False, verify=False, exclusions=None, resume=False, candidate_rules=None,
        control_leads="off", agent_files="off", polyglot="off", requirements=CATALOG, preset=None,
        out=tmp_path / name, variants=variants, cmd="review",
    )


def test_without_variants_flag_the_report_is_unaffected(tmp_path):
    """(a) `review` without --variants behaves exactly as before: cli._variant_search is never reached (spied on
    here, since without the flag it must not even be imported), and the findings are exactly the normal
    triage pass's own - nothing from b.py is ever added."""
    root = _repo(tmp_path)
    spy_calls = []
    real = cli._variant_search
    cli._variant_search = lambda *a, **k: spy_calls.append(a) or real(*a, **k)
    try:
        findings = cli._review(_args(tmp_path, root, variants=False, name="out_off"), FakeLLM(_triage_handler))
    finally:
        cli._variant_search = real
    assert spy_calls == []
    locations = sorted((f.file, f.line, f.verdict) for f in findings)
    assert locations == [("a.py", 3, "true_positive"), ("e.py", 3, "true_positive")]
    assert len(findings) == 2    # b.py's shared pattern is never looked at without --variants


def test_with_variants_flag_triggers_triage_and_dedup(tmp_path):
    """(b) a true_positive finding triggers variant search; the candidate found in b.py is triaged through the
    real per-file triage pass (not a parallel path) and confirmed true_positive; (dedup) the SAME b.py location,
    reached independently from both a.py's and e.py's confirmed findings, is reported only once, and the
    already-confirmed e.py finding (which a.py's pattern also matches) is never duplicated."""
    root = _repo(tmp_path)
    llm = FakeLLM(_triage_handler)
    findings = cli._review(_args(tmp_path, root, variants=True, name="out_on"), llm)

    locations = sorted((f.file, f.line) for f in findings)
    assert locations == [("a.py", 3), ("b.py", 3), ("e.py", 3)]    # exactly one b.py finding added, nothing duplicated

    b_finding = next(f for f in findings if f.file == "b.py")
    assert b_finding.verdict == "true_positive"                   # triaged through the real pass, not left unverified
    assert b_finding.source == "variant-search"
    assert b_finding.rule_id.startswith("variant-of:")

    e_finding = next(f for f in findings if f.file == "e.py")
    assert e_finding.id != "" and not e_finding.rule_id.startswith("variant-of:")   # untouched: not replaced by a variant

    # cheap: b.py's candidate was triaged exactly once, even though two base findings both pattern-matched it
    b_candidate_calls = [c for c in llm.calls if c[2] is TriageBatch and "Tool findings for b.py:\n[" in c[1]
                         and "Tool findings for b.py:\n[]" not in c[1]]
    assert len(b_candidate_calls) == 1
