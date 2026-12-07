"""Pin-at-dial-time DNS guard for the OpenAI-compatible provider's custom base URL.

Idea read from BaaRai/ARTEX (AGPL-3.0, github.com/BaaRai/ARTEX, commit b84e669, 2026-12-06) - its
ADR-002 ("pin at dial time"): a scope decision made once is not enough, because DNS can change
between that check and the real connection, so the dialer re-resolves and connects only to the
address it just compared. No ARTEX code was read beyond its architecture docs, and none is copied
here (AGPL-3.0, idea only - see docs/related_work.md).

Where this applies in secai: `settings.check_base_url` validates a custom endpoint once, when the
user saves it in Settings; the endpoint can stay configured for the life of a long-running server
process, and nothing re-checks it before each later call. A hostname (as opposed to an IP literal)
is not resolved at that validation step at all (resolving it there would mean a unit test for a
real-looking hostname needs working DNS - see test_settings.py's `test_good_base_urls`), so a
custom endpoint that is a DNS name the server does not control could repoint to a link-local or
cloud-metadata address at any later moment (classic DNS rebinding) and the SDK's own resolver would
simply dial wherever the name currently points. This module re-resolves and re-validates
immediately before every real connection the OpenAI-compatible client makes, then pins the TCP dial
to exactly the address just compared - never a second, later resolution.
"""

from __future__ import annotations

import ipaddress
import socket

import httpx

# Singleton cloud-metadata addresses that `ipaddress`'s own is_link_local/is_multicast/is_unspecified
# checks do not catch: Alibaba Cloud's metadata service sits in the CGNAT range (not link-local);
# Azure's wire server and AWS's IMDSv2 IPv6 alias are ordinary-looking addresses with no stdlib flag.
# (ARTEX's egress-guard denies the same addresses by name, among a wider CIDR list for its own
# always-isolated target network - secai has no equivalent concept here since this guards an LLM
# provider endpoint, not a scanned target, so only the metadata singletons are relevant.)
METADATA_IPS = frozenset({"100.100.100.200", "168.63.129.16", "fd00:ec2::254"})


class DialBlocked(RuntimeError):
    pass


def is_unsafe_endpoint(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for an address no LLM endpoint should ever resolve to, regardless of whether private/
    loopback ranges are otherwise allowed for that call (a locally hosted Ollama/vLLM server on a
    private IP is a legitimate, supported setup - see settings.check_base_url)."""
    return str(ip) in METADATA_IPS or ip.is_link_local or ip.is_multicast or ip.is_unspecified


def resolve_checked(host: str) -> str:
    """Resolve `host` now, reject it if every answer is unsafe, and return ONE address to dial -
    chosen at this exact moment, never re-resolved later. Private/loopback addresses are left alone
    (locally hosted providers are a supported, legitimate use)."""
    try:
        literal = ipaddress.ip_address(host)
        candidates = [str(literal)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError as e:
            raise DialBlocked(f"could not resolve {host!r}: {e}") from e
        candidates = sorted({info[4][0] for info in infos})
    safe = [a for a in candidates if not is_unsafe_endpoint(ipaddress.ip_address(a))]
    if not safe:
        raise DialBlocked(f"{host!r} resolves only to a disallowed address (link-local / metadata range)")
    return safe[0]


class PinnedTransport(httpx.HTTPTransport):
    """Re-resolves and re-validates the request's host immediately before the real connection, then
    dials the exact address just compared by rewriting the request to that address and carrying the
    original hostname as the Host header and TLS SNI - so a DNS answer that changes again a moment
    later (after this check) cannot redirect where the connection actually goes."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        try:
            pinned = resolve_checked(host)
        except DialBlocked as e:
            # Re-raised as httpx's own connection-error type (never DialBlocked itself) so this
            # folds into the retry/translation path every caller already has for a dead connection
            # (openai.OpenAI(max_retries=...) retries httpx.ConnectError, then surfaces it as
            # openai.APIConnectionError, which secai/providers.py already turns into a plain message).
            # A transient DNS hiccup - as opposed to a genuinely unsafe resolved address, which simply
            # fails the same way again on retry - must not crash harder than an ordinary connection
            # failure would have before this guard existed (found running the real quorum-vote
            # experiment on 2026-12-07: an uncaught DialBlocked skipped straight past every existing
            # exception handler and was reported as a raw crash instead of a retried connection error).
            raise httpx.ConnectError(str(e), request=request) from e
        if pinned != host:
            request.url = request.url.copy_with(host=pinned)
            request.headers["host"] = host
            request.extensions["sni_hostname"] = host
        return super().handle_request(request)
