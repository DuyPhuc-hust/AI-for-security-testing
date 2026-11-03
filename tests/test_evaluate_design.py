"""eval/evaluate_design.py (RQ1 scoring) and the ground truth it reads. No LLM involved - this only checks
the scoring heuristic and the ground-truth file's own shape, not any actual design-review/threat-model run
(those need an API key; see docs/related_work.md section 4)."""

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

from evaluate_design import GROUND_TRUTH, _hit, _score  # noqa: E402


def test_ground_truth_design_is_well_formed():
    truth = yaml.safe_load(GROUND_TRUTH.read_text(encoding="utf-8"))
    for section in ("design_flaws", "threats"):
        items = truth[section]
        assert items, section
        ids = [i["id"] for i in items]
        assert len(ids) == len(set(ids)), f"duplicate id in {section}"
        for item in items:
            assert item["keywords"] and all(isinstance(k, str) and k for k in item["keywords"])
            assert item.get("note"), f"{item['id']} has no note citing the design text"
    stride_cats = {t["stride"] for t in truth["threats"]}
    assert stride_cats == {"Spoofing", "Tampering", "Repudiation", "Information Disclosure",
                           "Denial of Service", "Elevation of Privilege"}, "not every STRIDE category is covered"


def test_hit_requires_every_keyword():
    assert _hit("tokens never expire, kept in localStorage", ["localstorage"])
    assert not _hit("tokens never expire", ["localstorage"])
    assert _hit("admin panel is on the public api", ["admin", "public"])
    assert not _hit("admin panel only", ["admin", "public"])


def test_score_recall_and_unmatched_reported():
    truth = [{"id": "G1", "keywords": ["alpha"]}, {"id": "G2", "keywords": ["beta"]}]
    reported = [{"id": "M1", "title": "has alpha in it", "description": ""},
               {"id": "M2", "title": "unrelated gamma finding", "description": ""}]
    r = _score(truth, reported, ("title", "description"))
    assert r["recall"] == 0.5 and r["found"] == ["G1"] and r["missed"] == ["G2"]
    assert [f["id"] for f in r["unmatched_reported"]] == ["M2"]


def test_label_free_checks_are_read_from_the_report(capsys):
    from evaluate_design import _label_free
    _label_free({"threats": [{"evidence_verified": True}, {"evidence_verified": False}],
                 "checks": {"stride_cells": {"expected": 10, "missing": [["a", "process", "Spoofing"]]},
                            "rules": [{"met": True}, {"met": False}],
                            "references": {"checked": 4, "unknown": [["T01", "CWE-99999"]]}}})
    out = capsys.readouterr().out
    assert "1/2" in out and "9/10" in out and "1/2" in out and "3/4" in out


# ---- audit of 2026-11-02: what the scorer must not credit -----------------------------------------------------------------

def _t(title, stride, description="", evidence="", verified=None):
    d = {"title": title, "stride": stride, "description": description, "design_evidence": evidence}
    if verified is not None:
        d["evidence_verified"] = verified
    return d


def test_the_quoted_design_sentence_does_not_match_keywords():
    from evaluate_design import _score
    truth = [{"id": "G1", "stride": "Spoofing", "keywords": ["backup", "public"]}]
    unrelated = _t("Forged caller", "Spoofing", "An attacker impersonates the API",
                   evidence="Every service logs the full request body; backup of the card database is public")
    r = _score(truth, [unrelated], ("title", "description"), by_stride=True)
    assert r["found"] == [] and r["missed"] == ["G1"]


def test_the_stride_category_must_agree_and_one_report_credits_one_entry():
    from evaluate_design import _score
    truth = [{"id": "A", "stride": "Spoofing", "keywords": ["token"]}, {"id": "B", "stride": "Spoofing", "keywords": ["token"]},
             {"id": "C", "stride": "Tampering", "keywords": ["token"]}]
    one = [_t("Token forged", "Spoofing", "a token can be forged")]
    r = _score(truth, one, ("title", "description"), by_stride=True)
    assert r["found"] == ["A"] and r["missed"] == ["B", "C"]               # not A, B and C from one threat
    assert _score(truth, one, ("title", "description"), by_stride=False)["found"] == ["A"]


def test_a_threat_whose_evidence_is_not_in_the_design_is_not_counted():
    from evaluate_design import _score
    truth = [{"id": "A", "stride": "Spoofing", "keywords": ["token"]}]
    r = _score(truth, [_t("Token forged", "Spoofing", "", verified=False)], ("title",), by_stride=True)
    assert r["found"] == [] and r["unverified_excluded"] == 1


def test_an_entry_without_keywords_is_an_error_and_an_empty_truth_has_no_recall():
    import pytest
    from evaluate_design import _score
    with pytest.raises(ValueError, match="no keywords"):
        _score([{"id": "A", "keywords": []}], [_t("x", "Spoofing")], ("title",))
    assert _score([], [_t("x", "Spoofing")], ("title",))["recall"] is None


def test_keywords_start_a_word_they_are_not_substrings_of_other_words():
    from evaluate_design import _hit
    assert not _hit("Notable generated rate", ["no", "rate"])                          # "no" inside "Notable"
    assert not _hit("digital catalog cardinality restricted", ["git"])
    assert not _hit("digital catalog cardinality restricted", ["log", "card"])
    assert _hit("request bodies are logged with the card number", ["log", "card"])      # a short ending is fine
    assert _hit("Data is not encrypted at rest", ["encrypt", "rest"]) and _hit("Encryption at rest is missing", ["encrypt", "rest"])
    assert _hit("The Git repository holds the signing key", ["git"]) and _hit("rate limiting is absent", ["rate limit"])


def test_keywords_meet_other_forms_of_the_same_word():
    from evaluate_design import _hit
    assert _hit("Lack of Token Expiration leads to persistent access", ["expire"])
    assert _hit("tokens never expire", ["expiration"]) and _hit("data is encrypted", ["encryption"])
    assert _hit("rate limiting is absent", ["rate limit"])
    assert not _hit("the rate is not limited", ["rate limit"])                       # several words must follow one another
    assert not _hit("notable catalog digital", ["no"]) and not _hit("catalog", ["log"])


def test_a_right_threat_in_another_stride_category_is_reported_apart_not_as_missed():
    from evaluate_design import _score
    truth = [{"id": "A", "stride": "Information Disclosure", "keywords": ["shipment"]},
             {"id": "B", "stride": "Spoofing", "keywords": ["expire"]},
             {"id": "C", "stride": "Tampering", "keywords": ["sql"]}]
    rep = [_t("Broken object level authorization on shipments", "Elevation of Privilege", "a partner reads any shipment"),
           _t("Lack of token expiration", "Spoofing", "tokens never expire")]
    r = _score(truth, rep, ("title", "description"), by_stride=True)
    assert r["found"] == ["B"] and r["other_category"] == ["A"] and r["missed"] == ["C"]
    assert r["recall"] == 1 / 3 and r["recall_any_category"] == 2 / 3


def test_a_keyword_may_list_synonyms_and_any_one_counts():
    from evaluate_design import _hit      # eval/ is on the path in this test module
    kw = ["database", "plain|unencrypted|cleartext"]
    assert _hit("Sniffing of unencrypted traffic to the database", kw)
    assert _hit("The database link is plain TCP", kw)
    assert not _hit("The database link uses TLS", kw)
    assert not _hit("Unencrypted traffic to the cache", kw)         # the other keyword is still required
