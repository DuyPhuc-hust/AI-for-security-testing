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
