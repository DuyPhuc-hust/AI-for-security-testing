"""secai/cli.py's argument resolution - pure parsing/defaulting logic, no LLM or Docker needed: the module
under test is monkeypatched to capture `args` right after parsing instead of actually running a scan."""

import pytest

import secai.cli as cli


def _parsed(argv, monkeypatch, dispatch_attr):
    captured = {}

    def fake(args, llm=None):
        captured["args"] = args
        raise SystemExit(0)

    monkeypatch.setattr(cli, dispatch_attr, fake)
    monkeypatch.setattr("sys.argv", ["secai", *argv])
    with pytest.raises(SystemExit):
        cli.main()
    return captured["args"]


def test_planner_mode_gets_its_own_larger_step_and_timeout_defaults(monkeypatch):
    args = _parsed(["--agent", "scan", "--planner", "/tmp/nonexistent"], monkeypatch, "_scan")
    assert args.max_steps == cli.PLANNER_DEFAULT_MAX_STEPS
    assert args.agent_timeout == cli.PLANNER_DEFAULT_TIMEOUT


def test_scan_without_planner_keeps_the_ordinary_defaults(monkeypatch):
    args = _parsed(["--agent", "scan", "/tmp/nonexistent"], monkeypatch, "_scan")
    assert args.max_steps == cli.DEFAULT_MAX_STEPS
    assert args.agent_timeout == cli.DEFAULT_TIMEOUT


def test_a_non_scan_subcommand_keeps_the_ordinary_defaults_even_with_agent(monkeypatch):
    args = _parsed(["--agent", "requirements"], monkeypatch, "_requirements")
    assert args.max_steps == cli.DEFAULT_MAX_STEPS
    assert args.agent_timeout == cli.DEFAULT_TIMEOUT


def test_an_explicit_value_is_never_overridden_even_in_planner_mode(monkeypatch):
    args = _parsed(["--agent", "--max-steps", str(cli.DEFAULT_MAX_STEPS), "--agent-timeout", str(cli.DEFAULT_TIMEOUT),
                   "scan", "--planner", "/tmp/nonexistent"], monkeypatch, "_scan")
    assert args.max_steps == cli.DEFAULT_MAX_STEPS   # user typed this value explicitly - not bumped to the planner default
    assert args.agent_timeout == cli.DEFAULT_TIMEOUT
