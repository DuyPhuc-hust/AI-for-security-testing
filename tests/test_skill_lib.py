from secai import skill_lib
from secai.dynamic_scan import CATEGORY_HINTS


def test_every_listed_skill_exists_and_has_the_sections_we_use():
    for cat, skills in skill_lib.category_skills().items():
        assert cat in CATEGORY_HINTS and skills, cat
        for s in skills:
            sec = skill_lib.sections(s)
            assert sec, f"{cat}: skill {s} not found"
            assert "Validation" in sec and "False Positives" in sec, s


def test_notes_are_capped_and_framed():
    plan = skill_lib.testing_notes("access_control", limit=800)
    assert plan.startswith(skill_lib.FRAMING) and len(plan) < 800 + len(skill_lib.FRAMING) + 40
    assert "idor" in plan
    judge = skill_lib.judging_notes(["access_control", "injection", "ssrf"], limit=3000)
    assert "False Positives" in judge and len(judge) < 3000 + len(skill_lib.FRAMING) + 200 * 3


def test_unknown_names_are_harmless():
    assert skill_lib.testing_notes("no_such_category") == "" and skill_lib.judging_notes(["nope"]) == ""
    assert skill_lib.sections("../../etc/passwd") == {} and skill_lib.sections("missing_skill") == {}


def test_scan_passes_playbooks_to_planner_and_judge_only_when_asked(monkeypatch, tmp_path):
    from secai import dynamic_scan as ds
    from secai.models import ScanReport
    seen = {"plan": [], "judge": []}

    monkeypatch.setattr(ds, "load_manifest", lambda t: object())
    monkeypatch.setattr(ds, "_plan_probes_raw", lambda e, m, llm, n, hint="": seen["plan"].append(hint) or [])

    class Fake:
        def structured(self, system, user, schema):
            seen["judge"].append(system)
            return ScanReport(findings=[], secure_entry_points=[], not_probed=[])

    for skills in (False, True):
        seen["plan"].clear()
        ds.plan_probes_multi([], object(), Fake(), skills=skills)
        assert any("Background from a pentesting playbook" in h for h in seen["plan"]) is skills
    from secai.models import Probe, ProbeRun
    p = Probe(id="P1", entry_point="/a", rationale="r", method="GET", path="/a", expected_if_secure="403")
    run = ProbeRun(probe=p, status=200)
    ds.interpret([p], [run], Fake(), judge_categories=())
    ds.interpret([p], [run], Fake(), judge_categories=("access_control",))
    assert "False Positives" not in seen["judge"][0] and "False Positives" in seen["judge"][1]
