"""Knowledge copied from threat-designer and threat-composer (Apache-2.0) reaches the threat-model prompts, and can be switched off."""
from pathlib import Path

from secai import threat_knowledge as k


def test_licences_and_notices_travel_with_the_copied_files():
    for d in (k.DESIGNER.parent, k.COMPOSER):
        assert "Apache License" in (d / "LICENSE").read_text()[:200] and (d / "NOTICE").is_file(), d


def test_guidance_comes_from_the_copied_prompt_and_drops_the_tool_specific_paragraph():
    g = k.quality_guidance()
    assert "Assumptions are guardrails" in g and "Attack chains" in g and "Shared responsibility" in g and "add_threats tool" not in g
    m = k.methodology_paragraphs()
    assert m.startswith("DATA FLOWS:") and "TRUST BOUNDARIES:" in m and "THREAT SOURCES:" in m and "ENTITY VALIDATION" not in m
    assert "Calibration guidance" in k.system_addition()


def test_examples_cover_every_stride_letter_and_stay_short():
    block = k.example_statements()
    for name in ("Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service", "Elevation of privilege"):
        assert f"- {name}:" in block
    assert all(len(line) < 330 for line in block.splitlines())


def test_the_genai_pack_is_added_only_for_a_design_that_uses_a_language_model():
    assert "Reference threats of a GenAI chatbot" in k.genai_reference("The chatbot sends each prompt to an LLM.")
    assert k.genai_reference("An online shop with a database and a cart.") == ""
    assert k.genai_reference("The word prompt appears once.") == ""


def test_threat_model_passes_the_knowledge_to_the_model_unless_switched_off(tmp_path):
    from secai.design_review import threat_model
    from secai.models import ThreatModel

    class LLM:
        def __init__(self): self.calls = []

        def structured(self, system, user, schema):
            self.calls.append((system, user))
            return ThreatModel(system_summary="s", assumptions=[], components=[], threats=[])
    design = tmp_path / "d.md"
    design.write_text("# Shop\nThe web app talks to a database. A chatbot calls an LLM with a prompt built from the order.\n")
    on, off = LLM(), LLM()
    threat_model(design, on)
    threat_model(design, off, knowledge=False)
    assert "Calibration guidance" in on.calls[0][0] and "Examples of how a threat statement is worded" in on.calls[0][1] and "GenAI chatbot" in on.calls[0][1]
    assert "Calibration guidance" not in off.calls[0][0] and "Examples of how" not in off.calls[0][1]


def _runs_fixture(tmp_path):
    from secai.models import Component, Threat, ThreatModel
    design = tmp_path / "d.md"
    design.write_text("# Shop\nThe web app logs customers in with a password. The admin panel is reachable from the internet. Backups go to a public bucket.\n")

    def threat(i, title, comp, stride, sev, quote):
        return Threat(id=i, title=title, stride=stride, component=comp, description="d", design_evidence=quote, likelihood="medium", impact="medium", severity=sev,
                      mitigation="m", references=[])
    comps = [Component(name="Web App", kind="process", trust_zone="dmz"), Component(name="Admin Panel", kind="process", trust_zone="dmz")]
    runs = [
        ThreatModel(system_summary="s1", assumptions=[], components=comps, threats=[
            threat("T1", "Password guessing against the login", "Web App", "Spoofing", "medium", "The web app logs customers in with a password."),
            threat("T2", "Admin panel exposed to the internet", "Admin Panel", "Elevation of Privilege", "medium", "The admin panel is reachable from the internet.")]),
        ThreatModel(system_summary="s2", assumptions=[], components=comps, threats=[
            threat("T1", "Guessing passwords against login", "Web App", "Spoofing", "high", "The web app logs customers in with a password."),
            threat("T2", "Public backup bucket leaks data", "Web App", "Information Disclosure", "high", "Backups go to a public bucket."),
            threat("T3", "Invented threat", "Web App", "Tampering", "low", "This sentence is not in the design at all.")]),
    ]
    return design, runs


def test_the_union_of_runs_keeps_each_threat_once_and_the_higher_severity(tmp_path):
    from secai.design_review import merge_runs
    _, runs = _runs_fixture(tmp_path)
    merged = merge_runs(runs)
    titles = [t.title for t in merged.threats]
    assert len(merged.threats) == 4 and "Password guessing against the login" in titles and "Guessing passwords against login" not in titles    # the reworded twin is a duplicate
    assert next(t for t in merged.threats if t.stride == "Spoofing").severity == "high" and merged.system_summary.startswith("[union of 2 runs]")
    assert [c.name for c in merged.components] == ["Web App", "Admin Panel"]


def test_threat_model_with_runs_asks_that_many_times_and_checks_every_threat_in_the_union(tmp_path):
    from secai.design_review import threat_model
    design, runs = _runs_fixture(tmp_path)

    class LLM:
        def __init__(self): self.n = 0

        def structured(self, system, user, schema):
            self.n += 1
            return runs[(self.n - 1) % 2].model_copy(deep=True)
    one, three = LLM(), LLM()
    threat_model(design, one)
    tm = threat_model(design, three, runs=2)
    assert one.n == 1 and three.n == 2
    assert len(tm.threats) == 4
    verified = {t.title: t.evidence_verified for t in tm.threats}
    assert verified["Invented threat"] is False and verified["Public backup bucket leaks data"] is True      # the sentence check runs on the union
    assert threat_model(design, LLM(), runs=99) and True                                                         # clamped to MAX_RUNS, no error
