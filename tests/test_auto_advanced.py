"""A web run turns its extra steps on by itself; `economy` turns them off; an explicit option wins."""

from secai.service import AUTO_ADVANCED, effective_options


def test_extra_steps_are_on_by_default():
    assert effective_options("review", {})["verify"] is True
    assert effective_options("threats", {}) == {"catalog": True, "complete": True}
    assert effective_options("pr", {})["exclusions"] == "default"
    assert effective_options("scan", {})["skills"] is True


def test_economy_turns_them_all_off_and_keeps_other_options():
    out = effective_options("threats", {"economy": True, "max_steps": 10})
    assert "complete" not in out and "catalog" not in out and out["max_steps"] == 10


def test_an_explicit_option_overrides_the_default():
    assert effective_options("review", {"verify": False})["verify"] is False
    assert effective_options("pr", {"exclusions": "strict"})["exclusions"] == "strict"


def test_nothing_that_multiplies_calls_by_project_size_is_automatic():
    on = {k for opts in AUTO_ADVANCED.values() for k in opts}
    assert not on & {"hunt", "specialize", "agent", "second_pass", "incremental"}


def test_modules_without_extras_are_untouched():
    assert effective_options("test", {"mode": "http"}) == {"mode": "http"}
