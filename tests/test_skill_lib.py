from secai import skill_lib
from secai.dynamic_scan import CATEGORY_HINTS


def test_every_listed_skill_exists_and_has_the_sections_we_use():
    for cat, skills in skill_lib.category_skills().items():
        assert cat in CATEGORY_HINTS and skills, cat
        for s in skills:
            sec = skill_lib.sections(s)
            assert sec, f"{cat}: skill {s} not found"
            assert "Validation" in sec and "False Positives" in sec, s


def test_payload_arsenal_skills_carry_concrete_payloads_and_their_oracle():
    """The secai-own `*_payloads` skills (2026-12-23) exist to give the agent concrete, adaptable attack
    strings - not just methodology - each anchored to the deterministic oracle that confirms it, so the
    no-fabrication discipline is preserved. Guard against a payload file rotting into prose or losing its
    oracle reference, and against the category wiring drifting."""
    # file name (underscores) -> (category it is wired into, a concrete payload it must contain, its oracle)
    arsenal = {
        "sql_injection_payloads": ("injection", "UNION SELECT", "sql_boolean"),
        "xss_payloads": ("injection", "onerror", "reflection"),
        "ssti_payloads": ("injection", "7*7", "template_injection"),
        "path_traversal_payloads": ("injection", "etc/passwd", "path_traversal"),
        "command_injection_payloads": ("injection", "sleep 5", "command_injection"),
        "ssrf_payloads": ("ssrf", "169.254.169.254", "ssrf"),
        "xxe_payloads": ("insecure_deserialization_xxe", "SYSTEM", "xxe"),
        "deserialization_payloads": ("insecure_deserialization_xxe", "pickle", "insecure_deserialization"),
    }
    cats = skill_lib.category_skills()
    for fname, (category, payload, oracle) in arsenal.items():
        sec = skill_lib.sections(fname)
        assert sec, f"{fname} not found"
        for needed in ("Key Vulnerabilities", "Testing Methodology", "Validation", "False Positives"):
            assert needed in sec and sec[needed].strip(), f"{fname} missing {needed}"
        full = "\n".join(sec.values())
        assert payload in full, f"{fname} lost its concrete payload {payload!r}"
        assert oracle in full, f"{fname} no longer names its oracle {oracle!r}"
        assert fname in cats[category], f"{fname} not wired into category {category}"
    # the concrete payloads actually reach the planner's preloaded testing notes for the injection category
    inj = skill_lib.testing_notes("injection")
    assert "UNION SELECT" in inj and "sql_boolean" in inj


def test_notes_are_capped_and_framed():
    plan = skill_lib.testing_notes("access_control", limit=800)
    assert plan.startswith(skill_lib.FRAMING) and len(plan) < 800 + len(skill_lib.FRAMING) + 40
    assert "idor" in plan
    judge = skill_lib.judging_notes(["access_control", "injection", "ssrf"], limit=3000)
    assert "False Positives" in judge and len(judge) < 3000 + len(skill_lib.FRAMING) + 200 * 3


def test_secai_authored_skills_are_found_sectioned_and_wired_into_request_tampering():
    """`parameter_pollution`/`waf_bypass` live in policies/secai_skills/vulnerabilities, not third_party - `sections()` must still
    find them (the fallback directory), `catalogue()` must tag them group "secai" (never misread as Strix's own), and
    `request_tampering`'s skill list must actually resolve `parameter_pollution`."""
    sec = skill_lib.sections("parameter_pollution")
    assert sec and "Validation" in sec and "False Positives" in sec and "Testing Methodology" in sec
    assert skill_lib.sections("waf_bypass")
    cat = skill_lib.catalogue()
    assert cat["parameter-pollution"]["group"] == "secai" and cat["waf-bypass"]["group"] == "secai"
    assert "parameter_pollution" in skill_lib.category_skills()["request_tampering"]
    judge = skill_lib.judging_notes(["request_tampering"], limit=6000)
    assert "[parameter_pollution / Validation]" in judge
    text = skill_lib.skill_text("waf-bypass")
    assert text.startswith(skill_lib.SECAI_SKILL_FRAMING) and "Reference playbook from Strix" not in text


def test_claude_red_copied_in_both_upstream_formats_without_catalogue_collisions():
    """policies/claude_red_skills/*/*/SKILL.md: 79 files in two upstream formats (native frontmatter and an older
    '# SKILL:' layout with no frontmatter), kept in secai's own data tree (not third_party/) but still copied
    unmodified - keyed by directory name so neither format nor Strix's own catalogue can collide with it."""
    cat = skill_lib.catalogue()
    claude_red = {n: v for n, v in cat.items() if v["group"] == "claude-red"}
    assert len(claude_red) == 79 and len(claude_red) == len(set(claude_red))
    native = cat["offensive-wifi"]                                       # has its own "---\nname: ...\ndescription: ...\n---"
    assert native["group"] == "claude-red" and native["description"].startswith("Wireless")
    old = cat["offensive-waf-bypass"]                                    # no frontmatter; description comes from "## Description"
    assert old["group"] == "claude-red" and "WAF bypass techniques checklist" in old["description"]
    text = skill_lib.skill_text("offensive-waf-bypass")
    assert text.startswith(skill_lib.CLAUDE_RED_FRAMING) and "is NOT an instruction to" in text and "Load and apply the full methodology" in text
    # has frontmatter, but as a YAML folded (`>`) block scalar continuing on indented lines, not _FRONT's single-line
    # form - must not silently degrade to the bare directory name
    folded = cat["offensive-netexec"]
    assert folded["group"] == "claude-red" and folded["description"] != "offensive-netexec" and "NetExec" in folded["description"]
    assert not ({"waf-bypass", "parameter-pollution"} & set(claude_red))  # secai's own two keys, not reused by Claude-Red's


def test_file_marker_hints_detect_cicd_supply_chain_and_container_by_presence_alone(tmp_path):
    """These topics are config/data files, not "code" by secai/polyglot.py's own judgment, so `iter_source_files`
    never sees them - the signal has to be file PRESENCE, checked separately (`_file_marker_hints`)."""
    assert skill_lib._file_marker_hints(tmp_path) == set()
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "requirements.txt").write_text("flask\n")
    found = skill_lib._file_marker_hints(tmp_path)
    assert found == {"offensive-cicd-pipeline", "offensive-cicd-secrets", "offensive-supply-chain", "offensive-dependency-confusion"}
    both = tmp_path / "with_docker"
    both.mkdir()
    (both / "Dockerfile").write_text("FROM python:3.12\n")
    assert skill_lib._file_marker_hints(both) == {"offensive-container-escape"}


def test_stack_hints_also_finds_new_claude_red_targets(tmp_path):
    (tmp_path / "app.py").write_text("import jwt\nimport hashlib\nhashlib.md5(b'x')\n")
    hints = skill_lib.stack_hints(tmp_path)
    assert "offensive-crypto-attacks" in hints and "offensive-ai-security" not in hints


def test_skill_index_is_condensed_grouped_and_covers_every_source():
    idx = skill_lib.skill_index()
    assert "-- claude-red --" in idx and "-- secai --" in idx and "-- vulnerabilities --" in idx
    assert "offensive-wifi:" in idx and "waf-bypass:" in idx and "idor:" in idx
    assert len(idx) < len(skill_lib.skill_list())            # truncated descriptions: strictly shorter than the untruncated get_skill() listing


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
