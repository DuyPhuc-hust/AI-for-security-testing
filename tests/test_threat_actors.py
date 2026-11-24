"""--actors: the actor block reaches the model only when asked, and the report shows the actor a threat is seen from."""

from secai.models import Component, Threat, ThreatModel
from secai.threat_actors import ACTORS, actor_block


def test_actor_block_lists_every_actor_and_asks_for_the_field():
    block = actor_block()
    assert all(f"- {k}:" in block for k in ACTORS) and "`actor` field" in block and "copied from the design" in block


def test_threat_model_sends_the_actor_block_only_with_actors(tmp_path):
    from secai.design_review import threat_model

    class LLM:
        def __init__(self): self.calls = []

        def structured(self, system, user, schema):
            self.calls.append(user)
            return ThreatModel(system_summary="s", assumptions=[], components=[], threats=[])
    design = tmp_path / "d.md"
    design.write_text("# Shop\nThe web app talks to a database.\n")
    on, off = LLM(), LLM()
    threat_model(design, on, actors=True)
    threat_model(design, off)
    assert "Threat actors (profile first)" in on.calls[0] and "Threat actors" not in off.calls[0]


def test_report_shows_the_actor_only_when_set():
    from secai import report
    def threat(actor):
        return Threat(id="T01", title="t", stride="Tampering", component="web", description="d", design_evidence="e", likelihood="high",
                      impact="high", severity="high", mitigation="m", references=[], actor=actor)
    def md(actor):
        tm = ThreatModel(system_summary="s", assumptions=[], components=[Component(name="web", kind="web app", trust_zone="internet")],
                         threats=[threat(actor)])
        return report.threats_markdown(tm, "d.md", [])
    assert "**Actor:** insider" in md("insider") and "**Actor:**" not in md("")


def test_paired_interval_is_exact_and_flags_a_clear_difference():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "eval"))
    from compare_threat_runs import paired_interval
    same = paired_interval([0.4, 0.5, 0.6], [0.4, 0.5, 0.6])
    assert same["diff_mean"] == 0 and not same["interval_excludes_zero"]
    up = paired_interval([0.2, 0.2, 0.2], [0.5, 0.6, 0.55])
    assert up["interval_excludes_zero"] and up["ci95"][0] > 0
    mixed = paired_interval([0.4, 0.5, 0.6], [0.5, 0.4, 0.6])        # one run up, one down, one equal: the interval spans zero
    assert not mixed["interval_excludes_zero"]
