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
    with pytest.raises(FactError, match="ONE plain sentence"):
        st.record("has_login", False, "The system has no login")                                   # a heading
    with pytest.raises(FactError, match="plan, a condition"):
        st.record("has_login", False, "If we ever add accounts, the system will have no login.")
    with pytest.raises(FactError, match="plan, a condition"):
        st.record("has_network", False, "The system may have no network.")
    with pytest.raises(FactError, match="does not say anything is absent"):
        st.record("has_network", False, "The tool reads files.")
    with pytest.raises(FactError, match="does not say plainly"):
        st.record("has_login", False, "It has no network access.")                                 # about another fact
    assert "recorded" in st.record("has_login", False, "It has no users and no login.")


def test_absence_is_refused_when_the_design_mentions_the_thing_elsewhere_and_the_lines_are_returned():
    st = FactStore(D2)                                                # an Authentication section, a JWT, an identity provider
    with pytest.raises(FactError, match="does not say plainly|mentions it elsewhere"):
        st.record("has_login", False, "The tool has no login form and stores no credentials.")
    with pytest.raises(FactError) as err:
        FactStore("The system has no login at the moment, but users sign in through Okta SSO.").record(
            "has_login", False, "The system has no login at the moment, but users sign in through Okta SSO.")
    assert "exception or something else" in str(err.value)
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
    assert st.absent("has_web_ui") is not None and "POL-51" in _na(st)       # output encoding asks for html_output or web_forms: both need a web UI
    # cookies need a web UI OR a network (adopted 2026-11-03): an API without a web UI can still use cookie sessions, so "no web interface"
    # alone no longer switches the cookie policies off
    assert not {"POL-11", "POL-54"} & _na(st)
    web = "A batch job converts files. Customers sign in with a password and see a page.\nIt is a command-line tool run by cron."
    with pytest.raises(FactError, match="served application"):
        FactStore(web).record("is_command_line_tool", True, "It is a command-line tool run by cron.")
    with pytest.raises(FactError, match="does not say the system is a command-line tool"):
        FactStore(D4).record("is_command_line_tool", True, "Output files are written with the permissions of the job account.")
    with pytest.raises(FactError, match="only as yes"):
        FactStore(D4).record("is_command_line_tool", False, CLI)


def test_a_base_fact_is_not_proved_by_a_sentence_about_a_neighbour():
    st = FactStore(D4)
    with pytest.raises(FactError, match="does not say plainly"):
        st.record("has_persistent_data", False, NO_DB)               # "no database" is not "no persistent data": files are data
    st.record("has_users", False, NO_USERS)
    assert "POL-40" not in _na(st) and "POL-45" not in _na(st)       # business rules and backups need other facts


# ---- audit of 2026-11-02 (new code): every one of these was accepted and switched requirements off ------------------------------

D3 = (DESIGNS / "d3_api_service.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("doc, name, quote", [
    (D3, "has_login", "To keep partner integration simple, tokens do not expire."),                       # a neighbour (token lifetime)
    ("The app does not log failed authentication attempts. Users sign in.", "has_login",
     "The app does not log failed authentication attempts."),                                             # not logging is not no login
    ("The tool stores no passwords. Staff get in through Okta SSO and OAuth.", "has_login", "The tool stores no passwords."),
    ("There is no admin interface. The shop is a web application.", "has_web_ui", "There is no admin interface."),
    ("The service does not encrypt traffic on the network. It calls the payment API.", "has_network",
     "The service does not encrypt traffic on the network."),
    ("The job has no user interface. It reads files.", "has_users", "The job has no user interface."),
    ("The cache does not persist data. Files and Redis are used elsewhere.", "has_persistent_data", "The cache does not persist data."),
    ("The system no longer requires a login.", "has_login", "The system no longer requires a login."),
    ("The system has no login except for administrators.", "has_login", "The system has no login except for administrators."),
    ("The system has no login at the moment, but users sign in through Okta SSO.", "has_login",
     "The system has no login at the moment, but users sign in through Okta SSO."),
    ("The test environment has no network access. The production service calls the payments API.", "has_network",
     "The test environment has no network access."),                                                      # another environment
    ("# D\n```\nThere are no users.\n```\n", "has_users", "There are no users."),                        # a code fence
    ("## Future work\nThere is no login yet.\n", "has_login", "There is no login yet."),                  # a section about the future
    ("> Example: there are no users.\n", "has_users", "Example: there are no users."),                    # a quotation
    ("The service does not use a vault. Keys live in config files.", "secrets", "The service does not use a vault."),   # no direct claim
])
def test_a_sentence_that_does_not_show_absence_switches_nothing_off(doc, name, quote):
    st = FactStore(doc)
    with pytest.raises(FactError):
        st.record(name, False, quote)
    assert _na(st) == set()


def test_a_fact_of_presence_is_final_and_a_derivation_never_overrides_it():
    st = FactStore("The portal serves pages to browsers. Clients present an API key. A command-line tool exports reports. "
                   "It has no login.")
    st.record("has_login", True, "Clients present an API key.")
    with pytest.raises(FactError, match="already recorded as present"):
        st.record("has_login", False, "It has no login.")
    st.record("has_web_ui", True, "The portal serves pages to browsers.")
    with pytest.raises(FactError, match="served application"):
        st.record("is_command_line_tool", True, "A command-line tool exports reports.")             # the portal is on another line
    assert st.absent("has_web_ui") is None


def test_a_command_line_tool_sentence_must_be_a_plain_affirmation():
    for doc, quote in [("The system is not a command-line tool; it is a dashboard for managers.",
                        "The system is not a command-line tool; it is a dashboard for managers."),
                       ("We considered a batch job but built a customer portal instead.",
                        "We considered a batch job but built a customer portal instead.")]:
        with pytest.raises(FactError):
            FactStore(doc).record("is_command_line_tool", True, quote)


def test_a_requirement_is_not_switched_off_while_the_design_shows_a_feature_it_asks_for():
    from secai.design_facts import Fact
    st = FactStore("It has no users, no login and no network access. Clients send a JWT in each request.")
    for name in ("has_login", "has_network"):                       # as if both enabling facts had been accepted
        st.facts[name] = Fact(name, False, "It has no users, no login and no network access.")
    pol = next(p for p in POLICIES if p.id == "POL-14")              # asks for jwt
    assert st.decide(pol)[0] == "judge"                              # the design shows a JWT: never switched off
    assert FactStore("It has no users, no login and no network access.").decide(pol)[0] == "judge"


def test_a_web_requirement_needs_no_web_interface_and_no_network_a_json_service_serves_http():
    st = FactStore("The service exposes no web interface. It is a JSON service for partner systems.")
    assert "recorded" in st.record("has_web_ui", False, "The service exposes no web interface.")
    assert "POL-25" not in _na(st)                                   # security headers: it still answers HTTP clients
