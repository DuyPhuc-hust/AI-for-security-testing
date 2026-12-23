"""The run options the web UI can send are the options the service reads (they used to drift apart silently)."""

import re
from pathlib import Path

import pytest

from secai.service import validate_options

ROOT = Path(__file__).resolve().parent.parent
UI = (ROOT / "secai" / "static" / "app.js").read_text(encoding="utf-8")
SERVICE = (ROOT / "secai" / "service.py").read_text(encoding="utf-8")


def test_every_option_the_ui_can_send_is_read_by_the_service():
    # The run cards send only what they still expose: the save-tokens switch, the agent controls and the basics.
    sent = set(re.findall(r"\bo\.(\w+) = ", UI[UI.index("const collect = () =>"):UI.index("const busy = state.runs")]))
    sent |= set(re.findall(r"\b(no_llm|mode|max_requests|max_probes|max_probes_per_entry|rounds)\b:", UI))
    sent |= {"agent"}
    read = set(re.findall(r'options\.get\("(\w+)"', SERVICE))
    assert sent, "the UI declares no options"
    assert sent <= read | {"agent"}, f"UI sends options the service never reads: {sorted(sent - read)}"


def test_the_ui_has_one_switch_for_the_extras_not_one_box_per_step():
    assert '"economy"' in UI or "o.economy" in UI
    assert "Runs in advanced mode automatically" in UI
    for name in ("hunt", "candidate_rules", "incremental", "specialize"):   # API-only now: not offered as UI controls
        assert f'cb("{name}"' not in UI and f'sel("{name}"' not in UI, name


def test_enumerated_options_are_checked_at_the_api_boundary():
    assert validate_options("review", {"exclusions": "strict", "candidate_rules": "on", "hunt": "all"}) is None
    assert validate_options("review", {"exclusions": "", "candidate_rules": "", "hunt": ""}) is None   # "Auto" in the UI
    assert "options.exclusions must be one of" in validate_options("review", {"exclusions": "aggressive"})
    assert "options.candidate_rules must be one of" in validate_options("review", {"candidate_rules": "maybe"})
    assert "unknown attack class" in validate_options("review", {"hunt": "sql"})
    assert validate_options("review", {"max_steps": 5}) is None
    assert "options.max_steps" in validate_options("review", {"max_steps": 0})


def test_service_passes_the_new_options_through(monkeypatch, tmp_path):
    """run_module -> scan_code receives hunt / exclusions / candidate_rules / use_secrets / prior_ledger."""
    import secai.service as svc
    from secai.service import ProjectFiles

    seen = {}

    def fake_scan(source, llm=None, **kw):
        seen.update(kw)
        from secai.code_scan import ScanResult
        return ScanResult("t", [], [])

    monkeypatch.setattr(svc, "scan_code", fake_scan)
    monkeypatch.setattr(svc, "check_policies", lambda *a, **k: ([], []))
    files = ProjectFiles(tmp_path)
    files.source.mkdir()
    (files.source / "app.py").write_text("x = 1\n")
    prior = {"data": {"ledger": [{"coverage_id": "x"}]}}

    class L:
        provider, model, usage = "f", "f", {"input_tokens": 0, "output_tokens": 0, "calls": 0}

    svc.run_module("review", files, [], {"verify": True, "hunt": "injection", "exclusions": "strict",
                                         "candidate_rules": "off", "no_secrets": True, "incremental": True},
                   L(), tmp_path / "w", {"review": prior})
    assert seen["verify"] is True and seen["hunt"] == ["injection"] and seen["exclusions"] == "strict"
    assert seen["candidate_rules"] is False and seen["use_secrets"] is False
    assert seen["prior_ledger"] == [{"coverage_id": "x"}]
    seen.clear()
    svc.run_module("review", files, [], {}, L(), tmp_path / "w2", {})
    assert seen["hunt"] is None and seen["exclusions"] is None and seen["candidate_rules"] is None
    assert seen["use_secrets"] is True and seen["prior_ledger"] is None


def test_page_works_under_its_own_csp():
    # The CSP has no 'unsafe-inline': a style="..." attribute (static, or set with setAttribute) is silently blocked, so
    # the page loses its layout. Found by driving the page in a real browser; static styles go in app.css and dynamic
    # ones through the CSSOM in h().
    import re
    from pathlib import Path
    static = Path(__file__).resolve().parent.parent / "secai" / "static"
    assert not re.search(r"\sstyle\s*=", (static / "index.html").read_text(encoding="utf-8"))
    js = (static / "app.js").read_text(encoding="utf-8")
    assert 'k === "style"' in js and "style.setProperty" in js


def test_web_agent_review_does_not_need_the_single_shot_checkpoint(monkeypatch, tmp_path):
    """The agent path used to end in `shutil.rmtree(checkpoint)` with `checkpoint` defined only by the single-shot path."""
    import secai.service as svc
    from secai.code_scan import ScanResult
    from secai.agent import AgentRun
    from secai.service import ProjectFiles

    monkeypatch.setattr(svc.agents, "agent_review", lambda *a, **k: (ScanResult("t", [], []), AgentRun(result=None)))
    monkeypatch.setattr(svc, "check_policies", lambda *a, **k: ([], []))
    files = ProjectFiles(tmp_path)
    files.source.mkdir()
    (files.source / "app.py").write_text("x = 1\n")

    class L:
        provider, model, usage = "f", "f", {"input_tokens": 0, "output_tokens": 0, "calls": 0}

    res = svc.run_module("review", files, [], {"agent": True}, L(), tmp_path / "w" / "run", {})
    assert "agent" in res.data


def test_web_agent_scan_runs_without_a_prior_code_review(monkeypatch, tmp_path):
    """Agent mode discovers the attack surface itself (like the CLI's `scan --agent`), so the web no longer
    forces a code review before an agent scan; the baseline (deterministic) scan still needs one. Docker is
    stubbed absent so neither path runs a real scan - we only exercise the precondition gate."""
    import secai.service as svc
    from secai.service import ProjectFiles, RunError

    monkeypatch.setattr(svc.shutil, "which", lambda name: None)   # docker "absent": both paths stop after the review gate
    files = ProjectFiles(tmp_path)
    files.source.mkdir()
    (files.source / "secai_target.yaml").write_text("start: [python, app.py]\nport: 5000\n")

    class L:
        provider, model, usage = "f", "f", {"input_tokens": 0, "output_tokens": 0, "calls": 0}

    # agent scan, NO prior review: it must get PAST the review gate (and stop at the docker check instead)
    with pytest.raises(RunError) as ei_agent:
        svc.run_module("scan", files, [], {"agent": True}, L(), tmp_path / "wa", {})
    assert "Docker is required" in str(ei_agent.value)
    assert "code review first" not in str(ei_agent.value)

    # baseline scan, NO prior review: still refused, pointing at the review (or agent mode)
    with pytest.raises(RunError) as ei_base:
        svc.run_module("scan", files, [], {}, L(), tmp_path / "wb", {})
    assert "code review first" in str(ei_base.value)


def test_agent_token_and_timeout_ceilings_are_validated_and_wired_to_the_budget():
    """The web can set the agent's token and time ceilings (2026-12-22), the two hard stops the CLI already
    exposes. Defaults preserve the previous behaviour; the UI's values flow into _agent_limits (the Budget)."""
    from secai.service import _agent_limits, validate_options
    assert _agent_limits({}) == {"max_steps": 80, "max_tokens": 600_000, "timeout": 1_800}
    assert _agent_limits({"max_agent_tokens": 2_500_000, "agent_timeout": 2_700, "max_steps": 200}) == {
        "max_steps": 200, "max_tokens": 2_500_000, "timeout": 2_700}
    # both are range-checked at the API boundary, on every agent module
    assert validate_options("scan", {"max_agent_tokens": 2_500_000, "agent_timeout": 2_700}) is None
    assert "options.max_agent_tokens" in validate_options("scan", {"max_agent_tokens": 9_000_000})
    assert "options.agent_timeout" in validate_options("scan", {"agent_timeout": 30})        # below the 60s floor
    assert "options.agent_timeout" in validate_options("review", {"agent_timeout": 99_999})  # above the 7200s cap


def test_the_ui_exposes_token_and_minute_inputs_for_an_agent_run():
    assert "o.max_agent_tokens = " in UI and "o.agent_timeout = " in UI
    assert "max tokens" in UI and "max minutes" in UI
    assert "* 60" in UI          # minutes in the UI are sent to the server as seconds


def test_the_web_dynamic_scan_runs_the_planner_with_a_raised_default_budget():
    """The web scan defaults to the planner (breadth-first over the attack surface), not the single-loop
    agent_scan, and raises the token pool as well as steps/timeout so the planner is not starved on a big
    target (2026-12-22). An explicit box value still wins over the floor."""
    from secai.service import _agent_limits, PLANNER_WEB_DEFAULTS
    # the raised floor applies only when PLANNER_WEB_DEFAULTS is passed; the bare call is the single-loop default
    assert _agent_limits({}) == {"max_steps": 80, "max_tokens": 600_000, "timeout": 1_800}
    assert _agent_limits({}, PLANNER_WEB_DEFAULTS) == {"max_steps": 200, "max_tokens": 1_500_000, "timeout": 3_600}
    # an explicit UI value overrides the floor
    assert _agent_limits({"max_agent_tokens": 600_000}, PLANNER_WEB_DEFAULTS)["max_tokens"] == 600_000
    # the scan branch calls the planner with the raised defaults, not the single-loop agent_scan
    scan_branch = SERVICE[SERVICE.index('if module == "scan":'):]
    assert "agents.agent_scan_planned(" in scan_branch
    assert "_agent_limits(options, PLANNER_WEB_DEFAULTS)" in scan_branch


def test_url_scan_options_are_validated_at_the_api_boundary():
    """A black-box URL scan is gated before it runs: it must be agent mode, the URL must be http(s), and the
    operator must tick the authorisation box (a live target is not the sandbox a source build gives)."""
    ok = {"agent": True, "authorize": True, "url": "https://t.example"}
    assert validate_options("scan", ok) is None
    assert validate_options("scan", {}) is None                       # no url: grey-box, unaffected
    assert "http://" in validate_options("scan", {**ok, "url": "ftp://t.example"})
    assert "agent-only" in validate_options("scan", {**ok, "agent": False})
    assert "authoris" in validate_options("scan", {**ok, "authorize": False}).lower()
    assert validate_options("scan", {**ok, "timeout": 30}) is None
    assert "options.timeout" in validate_options("scan", {**ok, "timeout": 0})
    assert "options.timeout" in validate_options("scan", {**ok, "timeout": 999})


def test_web_black_box_scan_dispatches_agent_scan_with_the_url(monkeypatch, tmp_path):
    """run_module -> agent_scan(None, ..., base_url=URL) in black-box mode: no source upload and no Docker check,
    and the --seed blob flows through to the agent's seed identities."""
    import secai.service as svc
    from secai.agent import AgentRun
    from secai.service import ProjectFiles

    seen = {}

    def fake_agent_scan(target, llm, entry_points, work_dir, **kw):
        seen["target"] = target
        seen["entry_points"] = entry_points
        seen.update(kw)

        class R:
            findings = []
            def model_dump(self):
                return {"findings": []}
        return R(), AgentRun(result=None)

    monkeypatch.setattr(svc.agents, "agent_scan", fake_agent_scan)
    monkeypatch.setattr(svc.report, "scan_markdown", lambda *a, **k: "scan md")
    # Docker must NOT be consulted on the black-box path (there is no container to build).
    monkeypatch.setattr(svc.shutil, "which", lambda name: (_ for _ in ()).throw(AssertionError("docker checked in url mode")))
    files = ProjectFiles(tmp_path)   # no source dir at all

    class L:
        provider, model, usage = "f", "f", {"input_tokens": 0, "output_tokens": 0, "calls": 0}

    res = svc.run_module("scan", files, [],
                         {"agent": True, "authorize": True, "url": "https://target.example", "insecure": True,
                          "timeout": 25, "seed": "description: demo\nseed:\n  users:\n    alice: {id: 1}\n"},
                         L(), tmp_path / "w", {})
    assert seen["target"] is None                       # black-box: no source tree
    assert seen["base_url"] == "https://target.example"
    assert seen["entry_points"] == []
    assert seen["description"] == "demo"
    assert seen["seed"] == {"users": {"alice": {"id": 1}}}
    assert seen["verify_tls"] is False and seen["request_timeout"] == 25.0   # TLS / timeout knobs flow through
    assert "agent" in res.data                           # the run trace is attached


def test_web_black_box_scan_needs_the_authorisation_box(monkeypatch, tmp_path):
    """Without the tick, the service refuses before sending a single request - even past the API validator."""
    import secai.service as svc
    from secai.service import ProjectFiles, RunError

    monkeypatch.setattr(svc.agents, "agent_scan", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not run")))
    files = ProjectFiles(tmp_path)

    class L:
        provider, model, usage = "f", "f", {"input_tokens": 0, "output_tokens": 0, "calls": 0}

    with pytest.raises(RunError) as ei:
        svc.run_module("scan", files, [], {"agent": True, "url": "https://t.example"}, L(), tmp_path / "w", {})
    assert "authoris" in str(ei.value).lower()


def test_web_seed_parsing_accepts_a_seed_block_or_a_bare_mapping():
    from secai.service import _web_seed, RunError
    assert _web_seed("") == ({}, "")
    assert _web_seed("   ") == ({}, "")
    assert _web_seed("description: d\nseed:\n  users: {a: {}}\n") == ({"users": {"a": {}}}, "d")
    # a bare mapping (no seed: key) is taken as the seed itself
    assert _web_seed("users: {a: {}}") == ({"users": {"a": {}}}, "")
    with pytest.raises(RunError):
        _web_seed("- not\n- a\n- mapping\n")


def test_the_ui_scan_card_exposes_the_black_box_url_controls():
    """The scan card lets you type a live URL, tick authorisation and paste a seed; entering a URL forces agent
    mode on (black-box is agent-only) and the Run button then gates on the authorisation box, not on source."""
    assert "const scanUrl =" in UI and "const scanAuthorize =" in UI and "const scanSeed =" in UI
    assert "const scanInsecure =" in UI and "o.insecure = true" in UI    # allow a self-signed staging cert
    assert "o.url =" in UI and "o.authorize =" in UI and "o.seed =" in UI
    assert "agentBox.checked || (key === \"scan\" && scanUrl.value.trim().length > 0)" in UI   # URL forces agent
    assert "scanUrl.oninput = sync" in UI and "scanAuthorize.onchange = sync" in UI             # live button gate


def test_the_ui_scan_card_defaults_to_the_planner_floor():
    """The scan card's agent ceilings start at the planner floor (200 steps / 1.5M tokens / 60 min); every other
    module keeps the single-loop default (80 steps / 600k / 30 min). The collect() comparison must use the same
    per-module default or it would send the floor as if the user had typed it."""
    assert 'key === "scan" ? { steps: 200, tokens: 1500000, mins: 60 }' in UI
    assert "{ steps: 80, tokens: 600000, mins: 30 }" in UI
    assert "!== agentDef.steps" in UI and "!== agentDef.tokens" in UI and "!== agentDef.mins" in UI
