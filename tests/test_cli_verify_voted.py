"""The `pr` subcommand's --verify-rounds/--verify-quorum flags parse correctly and are plumbed into _pr without
touching the existing --vote wiring. No real LLM or git repo is used: Settings.make_llm and cli._pr are stubbed
out so this only exercises argument parsing and main()'s dispatch, not a real review."""

from pathlib import Path

import secai.cli as cli


class DummyLLM:
    usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}
    provider = "dummy"
    model = "dummy"


def test_verify_rounds_and_quorum_parse_and_reach_pr(monkeypatch, tmp_path):
    captured = {}

    def fake_make_llm(self, effort=None):
        return DummyLLM()

    def fake_pr(args, llm):
        captured["args"] = args
        return 0

    monkeypatch.setattr(cli.Settings, "make_llm", fake_make_llm)
    monkeypatch.setattr(cli, "_pr", fake_pr)

    repo = tmp_path / "repo"
    repo.mkdir()
    code = cli.main(["pr", str(repo), "--base", "main", "--head", "feature",
                     "--verify", "--verify-rounds", "3", "--verify-quorum", "2"])

    assert code == 0
    args = captured["args"]
    assert args.verify is True
    assert args.verify_rounds == 3
    assert args.verify_quorum == 2


def test_verify_rounds_defaults_to_none_when_not_given(monkeypatch, tmp_path):
    captured = {}

    def fake_make_llm(self, effort=None):
        return DummyLLM()

    def fake_pr(args, llm):
        captured["args"] = args
        return 0

    monkeypatch.setattr(cli.Settings, "make_llm", fake_make_llm)
    monkeypatch.setattr(cli, "_pr", fake_pr)

    repo = tmp_path / "repo"
    repo.mkdir()
    code = cli.main(["pr", str(repo), "--base", "main", "--head", "feature", "--verify"])

    assert code == 0
    args = captured["args"]
    assert args.verify is True
    assert args.verify_rounds is None
    assert args.verify_quorum is None
    assert args.vote is None  # --vote wiring is untouched by the new flags


def test_vote_flag_still_works_unaffected(monkeypatch, tmp_path):
    captured = {}

    def fake_make_llm(self, effort=None):
        return DummyLLM()

    def fake_pr(args, llm):
        captured["args"] = args
        return 0

    monkeypatch.setattr(cli.Settings, "make_llm", fake_make_llm)
    monkeypatch.setattr(cli, "_pr", fake_pr)

    repo = tmp_path / "repo"
    repo.mkdir()
    code = cli.main(["pr", str(repo), "--base", "main", "--head", "feature", "--vote", "5"])

    assert code == 0
    args = captured["args"]
    assert args.vote == 5
    assert args.verify_rounds is None
    assert args.verify_quorum is None
