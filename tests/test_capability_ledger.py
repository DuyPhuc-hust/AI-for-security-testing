"""secai/capability_ledger.py - the exploitation capability ledger adapted from ARTEX's agent/capability.go.
Pure unit tests, no Docker: the ledger itself is plain code with no LLM or network involved. The wiring into
agent_scan_planned (Intent.consumes/gains, PlannerOutput.closed_capabilities, when a capability actually gets
registered) is exercised end-to-end in test_agent_scan_planned.py instead."""

import pytest

from secai.capability_ledger import CapabilityLedger, capability_strict_enabled


def test_register_held_assigns_ids_in_order_and_tracks_verified():
    ledger = CapabilityLedger()
    cap1 = ledger.register_held("impersonate", "user_42", ["D01"])
    cap2 = ledger.register_held("read", "admin_config", [])
    assert cap1.id == "cap1" and cap1.status == "held" and cap1.verified is True
    assert cap1.proving_finding_ids == ["D01"]
    assert cap2.id == "cap2" and cap2.verified is False   # no proving finding -> unverified
    assert ledger.to_list() == [cap1.to_dict(), cap2.to_dict()]


def test_close_updates_status_and_reason_for_a_known_id():
    ledger = CapabilityLedger()
    cap = ledger.register_held("impersonate", "user_42", ["D01"])
    assert ledger.close(cap.id, "session invalidated server-side after D01, every later attempt got 401") is True
    assert cap.status == "closed"
    assert cap.close_reason == "session invalidated server-side after D01, every later attempt got 401"


@pytest.mark.parametrize("cap_id,reason", [("cap99", "unreachable"), ("", "unreachable")])
def test_close_is_a_noop_on_an_unknown_id(cap_id, reason):
    ledger = CapabilityLedger()
    ledger.register_held("impersonate", "user_42", ["D01"])
    assert ledger.close(cap_id, reason) is False
    assert ledger.to_list()[0]["status"] == "held"   # the real capability is untouched


def test_close_is_a_noop_without_a_reason():
    ledger = CapabilityLedger()
    cap = ledger.register_held("impersonate", "user_42", ["D01"])
    assert ledger.close(cap.id, "   ") is False
    assert cap.status == "held"


def test_check_intent_flags_unknown_closed_and_unverified_consumes():
    ledger = CapabilityLedger()
    verified = ledger.register_held("impersonate", "user_42", ["D01"])
    unverified = ledger.register_held("read", "admin_config", [])
    closed = ledger.register_held("retire_cert", "edge_peer", ["D02"])
    ledger.close(closed.id, "cert rotation closed this path")

    warnings = ledger.check_intent([verified.id], ["escalate:order_99"])
    assert warnings == []   # a verified, held capability consumed cleanly, and a gain was declared

    warnings = ledger.check_intent(["cap404"], ["escalate:order_99"])
    assert len(warnings) == 1 and "unknown capability cap404" in warnings[0]

    warnings = ledger.check_intent([closed.id], ["escalate:order_99"])
    assert len(warnings) == 1 and "closed capability" in warnings[0] and "cert rotation closed this path" in warnings[0]

    warnings = ledger.check_intent([unverified.id], ["escalate:order_99"])
    assert len(warnings) == 1 and "unverified capability" in warnings[0]


def test_check_intent_flags_an_intent_with_no_declared_gain():
    ledger = CapabilityLedger()
    warnings = ledger.check_intent([], [])
    assert warnings == ["intent declares no capability gain"]


def test_check_intent_can_report_several_warnings_at_once():
    ledger = CapabilityLedger()
    closed = ledger.register_held("retire_cert", "edge_peer", ["D02"])
    ledger.close(closed.id, "closed")
    warnings = ledger.check_intent([closed.id, "cap404"], [])
    assert len(warnings) == 3   # closed + unknown + no-gain


def test_overview_splits_held_from_closed_and_omits_close_reason_on_held():
    ledger = CapabilityLedger()
    held = ledger.register_held("impersonate", "user_42", ["D01"])
    closed = ledger.register_held("retire_cert", "edge_peer", ["D02"])
    ledger.close(closed.id, "closed for good")
    overview = ledger.overview()
    assert [c["id"] for c in overview["held"]] == [held.id]
    assert [c["id"] for c in overview["closed"]] == [closed.id]
    assert "close_reason" not in overview["held"][0]
    assert overview["closed"][0]["close_reason"] == "closed for good"


def test_to_dict_omits_empty_optional_fields():
    ledger = CapabilityLedger()
    cap = ledger.register_held("impersonate", "user_42", [])
    d = cap.to_dict()
    assert "close_reason" not in d
    assert "proving_finding_ids" not in d
    assert d["verified"] is False


def test_capability_strict_enabled_reads_the_env_var(monkeypatch):
    monkeypatch.delenv("SECAI_CAPABILITY_STRICT", raising=False)
    assert capability_strict_enabled() is False
    monkeypatch.setenv("SECAI_CAPABILITY_STRICT", "1")
    assert capability_strict_enabled() is True
    monkeypatch.setenv("SECAI_CAPABILITY_STRICT", "0")
    assert capability_strict_enabled() is False
