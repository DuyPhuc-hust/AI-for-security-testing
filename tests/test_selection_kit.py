"""The policy-selection gold-standard kit: labels, agreement, scoring and the deterministic baselines."""

import csv
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import selection_kit as kit  # noqa: E402


def _sheet(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["project", "policy_id", "title", "requirement", "label", "notes"])
        for proj, pid, label in rows:
            w.writerow([proj, pid, "t", "r", label, ""])
    return path


def test_labels_are_loaded_validated_and_blank_rows_skipped(tmp_path):
    p = _sheet(tmp_path / "a.csv", [("x", "P1", "applicable"), ("x", "P2", ""), ("x", "P3", " Not_Applicable ")])
    assert kit.load_labels(p) == {("x", "P1"): "applicable", ("x", "P3"): "not_applicable"}
    with pytest.raises(ValueError, match="not one of"):
        kit.load_labels(_sheet(tmp_path / "bad.csv", [("x", "P1", "maybe")]))


def test_kappa_perfect_chance_and_unsure_excluded():
    a = {("x", f"P{i}"): ("applicable" if i % 2 else "not_applicable") for i in range(10)}
    assert kit.cohen_kappa(a, dict(a)) == (1.0, 10)
    flipped = {k: ("not_applicable" if v == "applicable" else "applicable") for k, v in a.items()}
    assert kit.cohen_kappa(a, flipped)[0] == -1.0
    withunsure = dict(a)
    withunsure[("x", "P0")] = "unsure"
    assert kit.cohen_kappa(a, withunsure)[1] == 9


def test_gold_keeps_agreement_and_lists_disagreements_and_unsure():
    a = {("x", "P1"): "applicable", ("x", "P2"): "not_applicable", ("x", "P3"): "applicable", ("x", "P4"): "unsure"}
    b = {("x", "P1"): "applicable", ("x", "P2"): "applicable", ("x", "P3"): "unsure", ("x", "P4"): "applicable"}
    gold, disagree, unsure = kit.agreed_gold(a, b)
    assert gold == {("x", "P1"): True} and disagree == [("x", "P2")] and unsure == 2
    assert kit.agreed_gold(a, None)[0][("x", "P2")] is False                   # one annotator: their labels are the gold


def test_scores_precision_recall_f2_and_per_category_recall():
    gold = {("x", "A"): True, ("x", "B"): True, ("x", "C"): False, ("x", "D"): False}
    cats = {"A": "auth", "B": "files", "C": "auth", "D": "files"}
    m = kit.score_method({"x": {"A", "C"}}, gold, cats)
    assert (m["tp"], m["fp"], m["fn"]) == (1, 1, 1) and m["precision"] == 0.5 and m["recall"] == 0.5
    assert m["f2"] == 0.5 and m["recall_by_category"] == {"auth": 1.0, "files": 0.0}
    everything = kit.score_method({"x": {"A", "B", "C", "D"}}, gold, cats)
    assert everything["recall"] == 1.0 and everything["precision"] == 0.5          # select-all: perfect recall, weak precision
    assert kit.score_method({}, gold, cats)["recall"] == 0.0


def test_projects_are_listed_with_kinds_and_unique_names():
    projects = kit.load_projects()
    names = [p["name"] for p in projects]
    assert len(names) == len(set(names)) >= 8 and {"web", "api", "mobile", "cli", "llm"} <= {p["kind"] for p in projects}


def test_baselines_run_on_a_project_directory(tmp_path):
    from secai.policy import load_policies
    proj = tmp_path / "demo"
    proj.mkdir()
    (proj / "app.py").write_text("import jwt\nfrom flask import Flask\napp = Flask(__name__)\n")
    (proj / "auth.py").write_text("import jwt\ndef verify(t): return jwt.decode(t)\n")      # a feature needs two files to count
    policies = load_policies(Path(__file__).resolve().parent.parent / "policies" / "catalog.yaml")
    b = kit.baselines([{"name": "demo"}, {"name": "not-fetched"}], policies, tmp_path)
    assert b["select_all"]["demo"] == {p.id for p in policies} and "not-fetched" not in b["select_all"]
    assert "POL-14" in b["deterministic_applicable"]["demo"]                    # JWT detected
    assert b["deterministic_applicable"]["demo"] <= b["deterministic_plus_uncertain"]["demo"]


def test_pabak_and_split_are_deterministic_and_disjoint():
    a = {("p", "1"): "applicable", ("p", "2"): "applicable", ("p", "3"): "not_applicable", ("p", "4"): "unsure"}
    b = {("p", "1"): "applicable", ("p", "2"): "applicable", ("p", "3"): "applicable", ("p", "4"): "applicable"}
    assert kit.pabak(a, b) == round(2 * 2 / 3 - 1, 3) and kit.pabak({}, {}) is None
    projects = [{"name": f"p{i}"} for i in range(10)]
    tune, test = kit.split_projects(projects)
    assert len(tune) == len(test) == 5 and not set(tune) & set(test) and (tune, test) == kit.split_projects(projects)


def test_bootstrap_resamples_projects_and_a_perfect_selector_has_a_tight_interval():
    gold = {(f"p{i}", pid): pid in ("A", "B") for i in range(6) for pid in ("A", "B", "C")}
    perfect = {f"p{i}": {"A", "B"} for i in range(6)}
    ci = kit.bootstrap_by_project(perfect, gold, {})
    assert ci["recall"] == [1.0, 1.0] and ci["precision"] == [1.0, 1.0]
    everything = {f"p{i}": {"A", "B", "C"} for i in range(6)}
    assert kit.bootstrap_by_project(everything, gold, {})["precision"][1] < 0.7
    assert kit.bootstrap_by_project(perfect, {("only", "A"): True}, {}) == {}
