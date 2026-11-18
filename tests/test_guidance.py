"""Text copied from other projects (CodeGuard CC BY 4.0, Sincek MIT, deepsec Apache-2.0) is read from third_party/ and handed to the agents."""
import pytest

from secai.guidance import (CODEGUARD_DIR, DEEPSEC, GUIDANCE_FOR_KIND, METHOD_DIR, METHODS, deepsec_note, guidance_for, guidance_text,
                            guidance_tool, method_text, method_tool, topics)
from secai.sinks import KINDS


def test_every_copied_source_ships_its_licence_and_notice():
    for d in (CODEGUARD_DIR, METHOD_DIR, DEEPSEC.parent):
        assert (d / "LICENSE").is_file() and (d / "NOTICE").is_file(), d
    assert "CC BY 4.0" in (CODEGUARD_DIR / "NOTICE").read_text() and "Creative Commons Attribution 4.0" in (CODEGUARD_DIR / "LICENSE").read_text()
    assert "MIT License" in (METHOD_DIR / "LICENSE").read_text()


def test_every_site_kind_with_a_rule_points_at_a_copied_topic():
    assert len(topics()) == 23
    assert set(GUIDANCE_FOR_KIND) <= set(KINDS)
    for kind, topic in GUIDANCE_FOR_KIND.items():
        assert guidance_text(topic), (kind, topic)
    assert "Deny by Default" in guidance_text("authorization-access-control") and not guidance_text("../etc/passwd")
    assert not guidance_text("authorization-access-control").startswith("---")            # the front matter is dropped


def test_the_tools_return_the_text_with_its_source_and_refuse_an_unknown_name():
    out = guidance_tool().handler({"topic": "authorization-access-control"})
    assert "Project CodeGuard" in out and "Deny by Default" in out
    with pytest.raises(ValueError):
        guidance_tool().handler({"topic": "nope"})
    assert set(METHODS) == {"stride", "dread", "pasta"} and all(method_text(m) for m in METHODS)
    assert "Ivan Sincek" in method_tool().handler({"name": "stride"})
    with pytest.raises(ValueError):
        method_tool().handler({"name": "../x"})


def test_deepsec_notes_are_read_from_the_vendored_file():
    assert "authenticated identity" in deepsec_note("cross-tenant-id") and deepsec_note("auth-bypass") and deepsec_note("no-such-slug") == ""


def test_the_task_names_the_rule_for_each_kind_present():
    assert guidance_for(["sql", "command", "authz-endpoint"]) == {"input-validation-injection": "sql, command",
                                                                  "authorization-access-control": "authz-endpoint"}
    assert guidance_for(["unknown-kind"]) == {}


def test_the_review_agent_is_told_about_guidance_and_the_threat_agent_about_the_method():
    from pathlib import Path
    from secai.agents import agent_review
    from test_agent import SAMPLE, ScriptedLLM
    out = {"entry_points": [], "verdicts": [], "new_issues": [], "sink_dispositions": []}
    llm = ScriptedLLM([[("submit_result", out)]] * 3)
    agent_review(SAMPLE, llm, use_semgrep=False, use_bandit=False)
    task = llm.seen[0]["last"]["text"]
    assert "get_guidance" in task and "authorization-access-control (for authz-endpoint)" in task and "(deepsec)" in task


def test_the_raptor_variant_hunt_lens_is_available_next_to_the_visa_ones():
    from secai.review_lenses import LENSES, lens_text, lens_tool
    assert {"missing-controls", "sibling-instances", "variant-hunt"} == set(LENSES)
    assert "Variant Analysis" in lens_text("variant-hunt") and "Structural variants" in lens_text("variant-hunt")
    assert "Variant Analysis" in lens_tool().handler({"name": "variant-hunt"}) and lens_text("../x") == ""
