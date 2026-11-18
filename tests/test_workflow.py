"""The PR-review workflow trusts review state only from its own bot."""

from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "secai-pr-review.yml"


def test_the_previous_state_comes_only_from_the_workflows_own_bot():
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = doc["jobs"]["review"]["steps"]
    fetch = next(s for s in steps if "previous secai review" in s.get("name", ""))
    assert 'select(.author.login == "github-actions"' in fetch["run"]
    assert fetch["run"].index('.author.login == "github-actions"') < fetch["run"].index("secai-review-state")
