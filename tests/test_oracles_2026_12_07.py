"""Regression tests for oracle defects found reading module 5's code on 2026-12-07 (docs/changelog.md). Each test
reproduces the defect against the code before the fix: a false `confirmed`, or a weakness the oracle could never confirm."""
import base64
import hashlib
import hmac
import json

import pytest

from secai.agent import TargetHTTP
from secai.oracles import (Resp, _redirect_host, forged_tokens, jwt_signature_not_verified, open_redirect, oracle_tool, race_condition,
                           sequential_idor, template_injection)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _signed(key: bytes, payload: dict) -> str:
    h, p = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()), _b64(json.dumps(payload).encode())
    return f"{h}.{p}.{_b64(hmac.new(key, f'{h}.{p}'.encode(), hashlib.sha256).digest())}"


def _verifier(key: bytes, page: str):
    def send(tok: str) -> Resp:
        parts = tok.split(".")
        if len(parts) != 3:
            return Resp(401, "invalid token")
        try:
            sig = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))   # a real verifier compares the DECODED bytes
        except Exception:
            return Resp(401, "invalid token")
        ok = hmac.compare_digest(sig, hmac.new(key, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
        return Resp(200, page) if ok else Resp(401, "invalid token")
    return send


def test_damaged_signature_really_damages_a_signature_ending_in_A():
    """The last base64 character of a 32-byte signature carries 2 padding bits; "A" -> "B" only flips one of them, so the
    decoded signature was unchanged and a correctly verifying server accepted the "damaged" token: false confirmed."""
    key = b"k"
    token = next(t for t in (_signed(key, {"sub": "alice", "n": i}) for i in range(500)) if t.endswith("A"))
    page = "account of alice " * 20
    assert jwt_signature_not_verified(_verifier(key, page), token).verdict == "not_confirmed"
    damaged = dict(forged_tokens(token))["damaged signature"]
    assert _verifier(key, page)(damaged).status == 401


def test_template_injection_needs_the_product_again_not_one_lucky_response():
    calls = {"n": 0}

    def once(v: str) -> Resp:              # evaluates exactly one expression, then never again (e.g. a cached page)
        if "*" in v and calls["n"] == 0:
            calls["n"] += 1
            a, b = (int(x) for x in v.strip("{}$#<%=> ").split("*"))
            return Resp(200, f"hello {a * b}")
        return Resp(200, f"hello {v}")
    assert template_injection(once).verdict == "not_confirmed"


@pytest.mark.parametrize("location,host", [("https:/h.example/x", "h.example"), ("/\\h.example/x", "h.example"),
                                           ("\\/h.example/x", "h.example"), ("https:h.example/x", "h.example"),
                                           ("https://trusted.example@h.example/x", "h.example"),
                                           ("https://trusted.example.h.example/x", "trusted.example.h.example"),
                                           ("//H.example:8080/x", "h.example"), ("/https://h.example/x", None), ("/local", None)])
def test_redirect_host_resolves_location_like_a_browser(location, host):
    assert _redirect_host(location) == host


def test_open_redirect_confirms_a_backslash_form_echoed_verbatim():
    """A filter blocking "//" and "http" prefixes still lets "/\\host" through, which browsers follow off-site. urlparse()
    read it as a path, so before the fix this could never confirm."""
    def send(v: str) -> Resp:
        if v.startswith("//") or v.lower().startswith("http") or v.startswith("\\/"):
            return Resp(302, "", {"location": "/"})
        return Resp(302, "", {"location": v})
    got = open_redirect(send)
    assert got.verdict == "confirmed"


def test_open_redirect_still_rejects_a_path_that_only_looks_like_a_url():
    send = lambda v: Resp(302, "", {"location": "/" + v.lstrip("/")}) if v.startswith("/https") else Resp(302, "", {"location": "/"})
    assert open_redirect(send).verdict == "not_confirmed"


def test_race_condition_does_not_count_rate_limited_or_failing_attempts_as_successes():
    rejected = Resp(400, "coupon already used")
    assert race_condition(lambda: Resp(429, "too many requests"), lambda: rejected).verdict == "not_confirmed"
    assert race_condition(lambda: Resp(503, "overloaded"), lambda: rejected).verdict == "not_confirmed"
    assert race_condition(lambda: Resp(200, "coupon applied, 10% off"), lambda: rejected).verdict == "confirmed"


def test_sequential_idor_does_not_confirm_public_records():
    records = {"1": Resp(200, '{"id":1,"name":"Book","price":10}'), "2": Resp(200, '{"id":2,"name":"Pen","price":1.5}')}
    read = lambda i: records[i]
    assert sequential_idor(read, ["1", "2"], anon_read=read).verdict == "not_confirmed"          # anyone gets the same: public
    assert sequential_idor(read, ["1", "2"], anon_read=lambda i: Resp(401, "login required")).verdict == "confirmed"


def _capturing_http(tmp_path, seen: list):
    def transport(req):
        seen.append(req)
        return {"status": 200, "headers": [], "body": "ok"}
    return TargetHTTP(transport, {}, budget=50, log_path=tmp_path / "r.log")


def test_host_and_cookie_cannot_be_the_override_or_token_header(tmp_path):
    """The transport always replaces a model-set Host and Cookie, so these oracle calls could never confirm; they now say
    so instead of silently returning not_confirmed."""
    tool = oracle_tool(_capturing_http(tmp_path, []))
    with pytest.raises(ValueError, match="cannot be set"):
        tool.handler({"kind": "host_header_poisoning", "path": "/reset", "header": "Host"})
    with pytest.raises(ValueError, match="cookie_name"):
        tool.handler({"kind": "jwt_signature_not_verified", "path": "/me", "token": _signed(b"k", {"sub": "a"}), "header": "Cookie"})


def test_jwt_oracle_can_send_the_token_as_a_cookie(tmp_path):
    seen: list = []
    tool = oracle_tool(_capturing_http(tmp_path, seen))
    token = _signed(b"k", {"sub": "a"})
    tool.handler({"kind": "jwt_signature_not_verified", "path": "/me", "token": token, "cookie_name": "session_jwt"})
    assert seen and all("session_jwt=" in r["headers"].get("Cookie", "") for r in seen)
    assert any(f"session_jwt={token}" in r["headers"]["Cookie"] for r in seen)
