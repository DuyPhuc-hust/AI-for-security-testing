"""Pin-at-dial-time DNS guard for the OpenAI-compatible provider's custom base URL (idea from
BaaRai/ARTEX's ADR-002, AGPL-3.0, idea only - see secai/network_guard.py). Offline: no real DNS or
network I/O, `socket.getaddrinfo` is monkeypatched to simulate what a rebinding attacker controls."""

import ipaddress

import httpx
import pytest

from secai.network_guard import DialBlocked, PinnedTransport, is_unsafe_endpoint, resolve_checked


@pytest.mark.parametrize("ip", ["169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1",
                                "100.100.100.200", "168.63.129.16", "fd00:ec2::254"])
def test_unsafe_endpoints_blocked(ip):
    assert is_unsafe_endpoint(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["192.168.1.5", "127.0.0.1", "10.0.0.1", "8.8.8.8"])
def test_private_and_public_addresses_are_not_flagged_unsafe(ip):
    # Locally hosted providers (Ollama, vLLM) on a private IP are a supported, legitimate setup;
    # only link-local/metadata/multicast/unspecified/reserved addresses are ever unsafe for an LLM endpoint.
    assert not is_unsafe_endpoint(ipaddress.ip_address(ip))


def test_resolve_checked_accepts_an_ip_literal():
    assert resolve_checked("8.8.8.8") == "8.8.8.8"


def test_resolve_checked_rejects_an_unsafe_ip_literal():
    with pytest.raises(DialBlocked):
        resolve_checked("169.254.169.254")


def test_resolve_checked_rejects_a_hostname_that_now_resolves_to_metadata(monkeypatch):
    # Simulates the exact rebinding scenario: a hostname that looked fine when the endpoint was
    # configured now resolves to a cloud metadata address at the moment of the real call.
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", ("169.254.169.254", 0))])
    with pytest.raises(DialBlocked):
        resolve_checked("rebound.example.com")


def test_resolve_checked_picks_a_safe_answer_when_dns_returns_a_mix(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **kw: [
        (2, 1, 6, "", ("169.254.169.254", 0)), (2, 1, 6, "", ("93.184.216.34", 0))])
    assert resolve_checked("mixed.example.com") == "93.184.216.34"


def test_resolve_checked_raises_dial_blocked_when_dns_fails(monkeypatch):
    def raise_oserror(*a, **kw):
        raise OSError("nope")
    monkeypatch.setattr("socket.getaddrinfo", raise_oserror)
    with pytest.raises(DialBlocked):
        resolve_checked("nonexistent.invalid")


def test_pinned_transport_rewrites_the_url_to_the_resolved_address_and_keeps_the_original_host(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 0))])
    seen = {}

    class FakeInner:
        def handle_request(self, request):
            seen["url"] = request.url
            seen["host_header"] = request.headers.get("host")
            seen["sni"] = request.extensions.get("sni_hostname")
            return httpx.Response(200, request=request)

    transport = PinnedTransport()
    # Swap the real connection-pool innards for a fake one so this test makes no network I/O.
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", FakeInner.handle_request)
    response = transport.handle_request(httpx.Request("GET", "https://custom-llm.example.com/v1/chat"))
    assert response.status_code == 200
    assert seen["url"].host == "93.184.216.34"
    assert seen["host_header"] == "custom-llm.example.com"
    assert seen["sni"] == "custom-llm.example.com"


def test_pinned_transport_blocks_a_request_whose_host_now_resolves_to_metadata(monkeypatch):
    # Raised as httpx.ConnectError, never the raw DialBlocked: openai.OpenAI's own retry/translation
    # path only recognises httpx's own exception types (see providers.py's `except
    # openai.APIConnectionError`) - an uncaught DialBlocked would skip past every existing handler and
    # surface as a bare crash instead of the same friendly "cannot reach the provider" message an
    # ordinary connection failure already gets. Found running the real quorum-vote experiment
    # (2026-12-07): a transient DNS hiccup was crashing every case instead of being retried.
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", ("169.254.169.254", 0))])
    transport = PinnedTransport()
    with pytest.raises(httpx.ConnectError):
        transport.handle_request(httpx.Request("GET", "https://rebound.example.com/v1/chat"))


def test_pinned_transport_wraps_a_transient_dns_failure_the_same_way(monkeypatch):
    def raise_oserror(*a, **kw):
        raise OSError("Temporary failure in name resolution")
    monkeypatch.setattr("socket.getaddrinfo", raise_oserror)
    transport = PinnedTransport()
    with pytest.raises(httpx.ConnectError):
        transport.handle_request(httpx.Request("GET", "https://flaky-dns.example.com/v1/chat"))
