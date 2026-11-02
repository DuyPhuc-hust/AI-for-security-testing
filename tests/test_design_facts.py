"""Facts about the system: the agent records them with a sentence, code checks the sentence and decides which requirements they switch off."""

from pathlib import Path

import pytest

from secai.design_facts import FactError, FactStore, mentions
from secai.library import load_catalog

DESIGNS = Path(__file__).resolve().parent.parent / "eval" / "design_samples"
D4 = (DESIGNS / "d4_batch_tool.md").read_text(encoding="utf-8")
D2 = (DESIGNS / "d2_sso_internal_tool.md").read_text(encoding="utf-8")
NO_USERS = "It has no users, no login and no network access: the server's firewall blocks all inbound and outbound connections for the job's account."
NO_DB = "It does not use a database, does not call other services and does not create or read any secrets."
CLI = "A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet"
POLICIES = [p for p in load_catalog() if "design" in p.applies_to and p.compliance_criteria]


def _na(store):
    return {p.id for p in POLICIES if store.decide(p)[0] == "not_applicable"}


def test_a_plain_sentence_of_absence_is_recorded_and_the_policies_it_rules_out_are_decided_by_code():
    st = FactStore(D4)
    for name in ("has_users", "has_login", "has_network"):
        assert "recorded" in st.record(name, False, NO_USERS)
    na = _na(st)
    assert {"POL-12", "POL-14", "POL-30"} <= na                      # brute force, JWT, password reset: no login at all
    verdict, reason, evidence = st.decide(next(p for p in POLICIES if p.id == "POL-14"))
    assert verdict == "not_applicable" and "has_login = no" in reason and evidence[0].detail == NO_USERS


def test_a_requirement_the_facts_do_not_cover_stays_judged():
    st = FactStore(D4)
    st.record("has_login", False, NO_USERS)
    assert "POL-50" not in _na(st) and "POL-40" not in _na(st)       # LLM use and business rules: nothing recorded about them
    assert _na(FactStore(D4)) == set()                               # no fact, nothing switched off


def test_a_quote_that_is_not_the_designs_sentence_word_for_word_is_refused():
    st = FactStore(D4)
    with pytest.raises(FactError, match="word for word"):
        st.record("has_login", False, "It has no users and no login")                              # a paraphrase
    with pytest.raises(FactError, match="word for word"):
        st.record("has_login", False, "It has no users, no login and no network access at all")    # one word added


def test_absence_needs_one_plain_negated_sentence_about_the_fact():
    doc = ("# The system has no login\n\nIf we ever add accounts, the system will have no login. The system may have no network. "
           "The tool reads files. It has no network access. It has no users and no login.")
    st = FactStore(doc)
    with pytest.raises(FactError, match="ONE sentence|heading"):
        st.record("has_login", False, "The system has no login")                                   # a heading
    with pytest.raises(FactError, match="plan, a condition"):
        st.record("has_login", False, "If we ever add accounts, the system will have no login.")
    with pytest.raises(FactError, match="plan, a condition"):
        st.record("has_network", False, "The system may have no network.")
    with pytest.raises(FactError, match="does not say anything is absent"):
        st.record("has_network", False, "The tool reads files.")
    with pytest.raises(FactError, match="not about"):
        st.record("has_login", False, "It has no network access.")                                 # about another fact
    assert "recorded" in st.record("has_login", False, "It has no users and no login.")


def test_absence_is_refused_when_the_design_mentions_the_thing_elsewhere_and_the_lines_are_returned():
    st = FactStore(D2)                                                # "Authentication." heading and a JWT, sessions in the text
    with pytest.raises(FactError) as err:
        st.record("login", False, "The tool has no login form and stores no credentials.")
    assert "elsewhere" in str(err.value) and "line" in str(err.value)
    assert mentions(D2, "login") and not mentions(D4, "login")       # "no login" is a negated mention, not a mention


def test_a_fact_of_presence_needs_only_a_verbatim_sentence_and_switches_nothing_off():
    st = FactStore(D2)
    assert "recorded" in st.record("has_login", True, "The API receives a JWT issued by the identity provider and validates")
    assert _na(st) == set()
    with pytest.raises(FactError, match="unknown fact"):
        st.record("has_wings", True, "x" * 12)


def test_a_command_line_tool_has_no_web_interface_unless_the_design_shows_one():
    st = FactStore(D4)
    assert "recorded" in st.record("is_command_line_tool", True, CLI)
    assert st.absent("has_web_ui") is not None and {"POL-11", "POL-54"} & _na(st)
    web = "A batch job converts files. Customers sign in with a password and see a page.\nIt is a command-line tool run by cron."
    with pytest.raises(FactError, match="served application"):
        FactStore(web).record("is_command_line_tool", True, "It is a command-line tool run by cron.")
    with pytest.raises(FactError, match="does not say the system is a command-line tool"):
        FactStore(D4).record("is_command_line_tool", True, "Output files are written with the permissions of the job account.")
    with pytest.raises(FactError, match="only as yes"):
        FactStore(D4).record("is_command_line_tool", False, CLI)


def test_a_base_fact_is_not_proved_by_a_sentence_about_a_neighbour():
    st = FactStore(D4)
    with pytest.raises(FactError, match="not about"):
        st.record("has_persistent_data", False, NO_DB)               # "no database" is not "no persistent data": files are data
    st.record("has_users", False, NO_USERS)
    assert "POL-40" not in _na(st) and "POL-45" not in _na(st)       # business rules and backups need other facts
