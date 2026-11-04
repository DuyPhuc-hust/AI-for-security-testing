from pathlib import Path

from secai.agents import agent_review
from secai.file_rank import rank_files


def _project(tmp_path: Path) -> Path:
    (tmp_path / "routes.py").write_text("from flask import request\nfrom db import run\n@app.route('/u')\n"
                                        "def u():\n    return run(request.args['q'])\n")
    (tmp_path / "db.py").write_text("def run(q):\n    cursor.execute('select * from t where a=' + q)\n")
    (tmp_path / "notes.py").write_text("X = 1\n")
    (tmp_path / "helpers.py").write_text("def pad(s):\n    return s\n")
    return tmp_path


def test_files_with_attack_surface_rank_above_boring_ones(tmp_path):
    rows = rank_files(_project(tmp_path))
    order = [r["file"] for r in rows]
    assert order[0] == "routes.py" and order.index("db.py") < order.index("notes.py")
    by = {r["file"]: r for r in rows}
    assert by["routes.py"]["reach"] == 5 and by["db.py"]["reach"] == 3 and by["notes.py"]["reach"] == 1
    assert by["db.py"]["influence"] >= 2                          # routes.py imports it


def test_a_file_sast_flagged_counts_as_reachable(tmp_path):
    root = _project(tmp_path)
    assert {r["file"]: r for r in rank_files(root, ["notes.py"])}["notes.py"]["reach"] == 5


def test_the_agent_is_shown_the_ranked_list_and_the_gate_names_the_top_unread_files(tmp_path):
    from test_agent import ScriptedLLM
    root = _project(tmp_path)
    out = {"entry_points": [], "verdicts": [], "new_issues": []}
    llm = ScriptedLLM([[("submit_result", out)]] * 3)
    _scan, run = agent_review(root, llm, use_semgrep=False, use_bandit=False)
    task = llm.seen[0]["last"]["text"]
    assert "Files in the order they are worth reading" in task
    assert task.index("routes.py") < task.index("db.py") < task.index("notes.py")
    refusal = llm.seen[1]["last"]["results"][0]["content"]
    assert "routes.py" in refusal and run.gated == 2      # the top-ranked file is named (the high-priority rule fires before the floor of reads)
