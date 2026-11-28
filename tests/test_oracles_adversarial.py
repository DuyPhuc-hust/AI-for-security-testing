"""Pages built to make an oracle confirm something that is not there, and the matching pages where it must still confirm. The thesis claim is that code, not the model, concludes: this is where it is tested."""

import random
import shutil
import sys
from pathlib import Path

import pytest

from secai import oracles
from secai.oracles import Resp

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))


def page(text="<html><body>welcome to the shop</body></html>", status=200, **headers):
    return Resp(status, text, {k.replace("_", "-"): v for k, v in headers.items()})


def test_a_single_page_application_answers_the_same_to_everything_so_nothing_is_confirmed():
    spa = lambda v: page("<html><body><div id=app></div><script src=main.js></script></body></html>", content_type="text/html")      # noqa: E731
    assert oracles.sql_boolean(spa, "x").verdict == "not_confirmed"
    assert oracles.reflection(spa).verdict == "not_confirmed"
    assert oracles.path_traversal(spa).verdict == "not_confirmed"
    assert oracles.xpath_injection(spa, "x").verdict == "not_confirmed"
    same_for_any_object = lambda: page("<html>public catalogue page, the same for every id</html>")      # noqa: E731
    assert oracles.cross_identity_read(same_for_any_object, same_for_any_object, same_for_any_object).verdict == "not_confirmed"


def test_a_firewall_that_blocks_anything_odd_looks_like_a_difference_but_proves_nothing():
    def waf(v):
        return page("blocked", 403) if any(c in v for c in "<'\\") or ".." in v or "%2e" in v else page(f"<p>{v}</p>", content_type="text/html")
    assert oracles.sql_boolean(waf, "x").verdict == "not_confirmed"          # TRUE and FALSE are both blocked: they do not differ from each other
    assert oracles.reflection(waf).verdict == "not_confirmed"                 # the control is reflected, the tag is blocked


def test_an_error_page_for_every_request_and_an_html_escaping_echo_confirm_nothing():
    assert oracles.sql_boolean(lambda v: page("Internal Server Error", 500), "x").verdict == "not_confirmed"
    escaped = lambda v: page("<p>" + v.replace("<", "&lt;").replace(">", "&gt;") + "</p>", content_type="text/html")      # noqa: E731
    r = oracles.reflection(escaped)
    assert r.verdict == "not_confirmed" and "HTML-escaped" in r.detail


def test_a_raw_echo_in_a_response_a_browser_does_not_render_as_html_is_not_cross_site_scripting():
    json_echo = lambda v: page('{"q": "%s"}' % v, content_type="application/json; charset=utf-8")      # noqa: E731
    r = oracles.reflection(json_echo)
    assert r.verdict == "not_confirmed" and "application/json" in r.detail
    plain = lambda v: page(v, content_type="text/plain")      # noqa: E731
    assert oracles.reflection(plain).verdict == "not_confirmed"
    html_echo = lambda v: page(f"<p>{v}</p>", content_type="text/html; charset=utf-8")      # noqa: E731
    assert oracles.reflection(html_echo).verdict == "confirmed"                # the real thing is still confirmed
    assert oracles.reflection(lambda v: page(f"<p>{v}</p>")).verdict == "confirmed"      # no header at all (a test double or a bare transport): judged on the body as before


@pytest.mark.parametrize("jitter", [0.2, 0.5, 1.0])
def test_a_page_whose_length_moves_by_itself_is_rarely_taken_for_an_injection(jitter):
    """Measured before the baseline-noise check: 3.5% to 11.6% false confirmations on such pages; after it, about 0.3% to 0.7%."""
    rng = random.Random(11)
    trials, hits = 1500, 0
    for _ in range(trials):
        noisy = lambda v: Resp(200, "word " * max(1, int(200 * (1 + rng.uniform(0, jitter))) // 5))      # noqa: E731
        hits += oracles.sql_boolean(noisy, "x").verdict == "confirmed"
    assert hits / trials < 0.02, f"{hits}/{trials} false confirmations"


def test_a_real_boolean_injection_is_still_confirmed_on_a_stable_and_on_a_mildly_noisy_page():
    rng = random.Random(3)

    def injectable(noise):
        def send(v):
            rows = 60 if ("1'='2" in v or "1=2" in v) else 120                       # the FALSE condition returns fewer rows
            return Resp(200, "row " * rows + "w " * int(rng.uniform(0, noise) * 100))
        return send
    for noise in (0.0, 0.02, 0.05):
        assert oracles.sql_boolean(injectable(noise), "x").verdict == "confirmed", noise


def test_the_oracle_evaluation_on_the_vulnerable_shop_and_its_fixed_twin():
    """The real run, over HTTP, in this process's own loopback ports: all fourteen weaknesses of the sample shop with an oracle are confirmed on the vulnerable build and nothing is confirmed on the fixed twin."""
    pytest.importorskip("flask")
    import oracle_eval
    vuln, fixed = oracle_eval.run_build("vuln_shop"), oracle_eval.run_build("vuln_shop_fixed")
    s = oracle_eval.summarise(vuln, fixed)
    assert s["recall"]["confirmed"] == s["recall"]["of"] == 14 and s["false_confirmations"]["count"] == 0
    assert [p["name"] for p in vuln if p["verdict"] == "confirmed"] and not [p for p in fixed if p["verdict"] == "confirmed"]


def test_sql_boolean_sees_a_small_change_on_a_page_with_a_large_frame():
    """DVWA: an empty result list changes a 4.5 KB page by 1.6% in length but removes a few words; the length bar alone missed it."""
    from secai import oracles
    from secai.oracles import Resp
    frame = " ".join(f"menu{i} footer{i} help{i}" for i in range(300))

    def send(v: str) -> Resp:
        hit = "AND '1'='2" in v or "AND 1=2" in v
        return Resp(200, frame + ("" if hit else " First name admin Surname administrator"))
    assert oracles.sql_boolean(send, "1").verdict == "confirmed"


def test_the_same_page_without_a_dependency_on_the_condition_confirms_nothing():
    from secai import oracles
    from secai.oracles import Resp
    frame = " ".join(f"menu{i} footer{i}" for i in range(300))
    assert oracles.sql_boolean(lambda v: Resp(200, frame), "1").verdict == "not_confirmed"


def test_a_static_page_that_prints_the_input_back_is_not_a_sql_injection():
    from secai import oracles
    from secai.oracles import Resp
    assert oracles.sql_boolean(lambda v: Resp(200, "You searched for: " + v), "1").verdict == "not_confirmed"


def test_a_static_page_whose_answer_flips_on_the_condition_is_confirmed():
    from secai import oracles
    from secai.oracles import Resp
    send = lambda v: Resp(200, '{ "present": ' + ("false" if "1=2" in v or "'2'" in v or "'1'='2" in v else "true") + "}")
    assert oracles.sql_boolean(send, "1").verdict == "confirmed"


def test_path_traversal_confirms_from_a_sensitive_file_at_depth_when_no_os_file_is_reachable():
    """A classpath-packaged app (OWASP VulnerableApp) has no /etc/passwd to read, but a config file two directories up answers differently from a name that cannot exist."""
    from secai import oracles
    from secai.oracles import Resp
    FILES = {"application.properties": "server.port=9090\nspring.datasource.password=s3cret\n"}

    def send(v: str) -> Resp:
        name = v.split("/")[-1]
        if name in FILES and v.startswith("../" * 2) and v.count("../") == 2:
            return Resp(200, '{"content":"' + FILES[name] + '","isValid":true}')
        return Resp(200, '{"content":null,"isValid":false}')
    r = oracles.path_traversal(send)
    assert r.verdict == "confirmed" and r.kind == "file_exists_outside_the_base_directory"


def test_path_traversal_does_not_confirm_when_every_name_at_a_depth_answers_the_same():
    """A server that always answers 404 the same way for any name at any depth (or genuinely blocks traversal) must not be confirmed just because SOME file name differs from
    SOME other file name at the same depth by chance; the two miss probes at a depth must themselves agree before a hit there counts."""
    from secai import oracles
    from secai.oracles import Resp
    assert oracles.path_traversal(lambda v: Resp(404, "not found")).verdict == "not_confirmed"


def test_open_redirect_falls_back_to_a_scheme_relative_form_when_the_plain_one_is_blocked():
    """A filter that rejects an absolute https:// URL but not a scheme-relative //host one: the first form the oracle tries must not be the only one it tries."""
    from secai import oracles
    from secai.oracles import Resp

    def send(v: str) -> Resp:
        if v.startswith("//") and not v.startswith("///"):
            host = v[2:].split("/")[0]
            return Resp(302, "", {"location": f"https://{host}/"})
        return Resp(200, "blocked")
    r = oracles.open_redirect(send)
    assert r.verdict == "confirmed"


def test_open_redirect_not_confirmed_when_no_form_gets_through():
    from secai import oracles
    from secai.oracles import Resp
    assert oracles.open_redirect(lambda v: Resp(200, "nope")).verdict == "not_confirmed"


def test_command_injection_is_not_confirmed_by_a_page_that_echoes_the_payload():
    """A page that reflects the raw value shows the separator and the two factors, never their product."""
    from secai import oracles
    from secai.oracles import Resp
    assert oracles.command_injection(lambda v: Resp(200, "you searched for: " + v)).verdict == "not_confirmed"


def test_command_injection_confirms_when_a_shell_actually_runs_the_injected_arithmetic():
    from secai import oracles
    from secai.oracles import Resp
    import subprocess

    def send(v: str) -> Resp:
        out = subprocess.run(["sh", "-c", "echo start " + v], capture_output=True, text=True, timeout=5)
        return Resp(200, out.stdout)
    r = oracles.command_injection(send)
    assert r.verdict == "confirmed" and r.kind == "shell_command_evaluated"


def test_command_injection_not_confirmed_against_a_safe_list_form_exec():
    """`subprocess.run([..., value])` (no shell) never evaluates a shell separator in the value."""
    from secai import oracles
    from secai.oracles import Resp
    import subprocess

    def send(v: str) -> Resp:
        out = subprocess.run(["echo", "start", v], capture_output=True, text=True, timeout=5)
        return Resp(200, out.stdout)
    assert oracles.command_injection(send).verdict == "not_confirmed"


def _vampi_style_token(claims: dict, key: bytes = b"random") -> str:
    import hmac, hashlib, base64, json as j

    def b64e(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    h = b64e(j.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64e(j.dumps(claims, separators=(",", ":")).encode())
    sig = hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64e(sig)}"


def test_differs_catches_a_same_length_record_swap_that_length_alone_would_miss():
    """VAmPI: bob's /me and admin's /me are both short JSON records of nearly the same length (1-2% apart); only the words differ."""
    from secai.oracles import differs, Resp
    bob = Resp(200, '{"data": {"admin": false, "email": "b@x.com", "username": "bob"}, "status": "success"}')
    admin = Resp(200, '{"data": {"admin": true, "email": "admin@mail.com", "username": "admin"}, "status": "success"}')
    assert differs(bob, admin)


def test_jwt_weak_key_forgery_confirms_against_a_default_signing_key():
    """A server that signs with a literal default key ("random", from this app's own source) and looks up the claimed subject: forging `sub` impersonates it."""
    from secai import oracles
    records = {"bob": '{"data": {"admin": false, "username": "bob"}}', "admin": '{"data": {"admin": true, "username": "admin"}}'}
    token = _vampi_style_token({"sub": "bob"})

    def send(t: str):
        import json as j
        try:
            parts = t.split(".")
            payload = j.loads(oracles._b64d(parts[1]))
            sig = oracles._b64d(parts[2])
            import hmac, hashlib
            if not hmac.compare_digest(hmac.new(b"random", f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest(), sig):
                raise ValueError
            sub = payload.get("sub")
            if sub not in records:
                raise ValueError
            return oracles.Resp(200, records[sub])
        except Exception:
            return oracles.Resp(401, '{"message": "invalid"}')
    r = oracles.jwt_weak_key_forgery(send, token, {"sub": "admin"})
    assert r.verdict == "confirmed" and r.kind == "jwt_weak_key_forged"
    assert r.artifact["signing_key"] == "random" and r.artifact["claims"] == {"sub": "admin"}
    # the artifact is not just a label: it is the real token `send` was called with, and it genuinely decodes
    # to the claimed identity - what a LATER, independent request can send at a different entry point to chain
    # this confirmed forgery into real, connected impact (ARTEX idea: a worker's fact stays reachable for a
    # later step instead of sealed inside the check that found it; AGPL-3.0, no code read or copied).
    import json as j
    forged_payload = j.loads(oracles._b64d(r.artifact["forged_token"].split(".")[1]))
    assert forged_payload["sub"] == "admin"


def test_jwt_weak_key_forgery_not_confirmed_with_an_unlisted_key():
    from secai import oracles
    token = _vampi_style_token({"sub": "bob"}, key=b"a-key-nobody-would-guess-9f3c7a2")
    r = oracles.jwt_weak_key_forgery(lambda t: oracles.Resp(200, "x"), token, {"sub": "admin"})
    assert r.verdict == "not_confirmed" and r.artifact == {}      # nothing reusable from a check that found nothing


def test_jwt_weak_key_forgery_not_confirmed_when_claiming_its_own_identity():
    """Forging claims equal to the identity the real token already has proves nothing new."""
    from secai import oracles
    token = _vampi_style_token({"sub": "bob"})
    assert oracles.jwt_weak_key_forgery(lambda t: oracles.Resp(200, "same response always"), token, {"sub": "bob"}).verdict == "not_confirmed"


def test_missing_role_check_confirms_only_when_state_really_changed():
    from secai import oracles
    from secai.oracles import Resp

    def make(deleted_after=True, refuse=False):
        state = {"deleted": False}

        def before():
            return Resp(404 if state["deleted"] else 200, "gone" if state["deleted"] else "user: bob, active")

        def attempt():
            if refuse:
                return Resp(403, "forbidden")
            if deleted_after:
                state["deleted"] = True
            return Resp(200, "deleted")
        return before, attempt, before

    assert oracles.missing_role_check(*make()).verdict == "confirmed"
    assert oracles.missing_role_check(*make(deleted_after=False)).verdict == "not_confirmed"  # looked accepted, nothing really changed
    assert oracles.missing_role_check(*make(refuse=True)).verdict == "not_confirmed"          # refused outright


def test_missing_role_check_does_not_confirm_on_a_naturally_noisy_state():
    """A state that already varies on its own between two reads with no action at all gives no clean comparison."""
    from secai import oracles
    from secai.oracles import Resp
    import itertools
    c = itertools.count()
    noisy = lambda: Resp(200, " ".join(f"item{next(c)}" for _ in range(5)))
    r = oracles.missing_role_check(noisy, lambda: Resp(200, "ok"), noisy)
    assert r.verdict == "not_confirmed" and "changes by itself" in r.detail


def test_csrf_missing_confirms_only_when_state_really_changed():
    """Same shape as missing_role_check: a forged-origin request that actually changes state confirms; one that
    changes nothing, or is refused, does not."""
    from secai import oracles
    from secai.oracles import Resp

    def make(changed_after=True, refuse=False):
        state = {"email": "alice@example.com"}

        def before():
            return Resp(200, f"email: {state['email']}")

        def attempt():
            if refuse:
                return Resp(403, "forbidden: origin mismatch")
            if changed_after:
                state["email"] = "attacker@evil.example"
            return Resp(200, "updated")
        return before, attempt, before

    assert oracles.csrf_missing(*make()).verdict == "confirmed"
    assert oracles.csrf_missing(*make(changed_after=False)).verdict == "not_confirmed"
    assert oracles.csrf_missing(*make(refuse=True)).verdict == "not_confirmed"
    assert oracles.csrf_missing(*make()).kind == "csrf_not_enforced"


def test_csrf_missing_does_not_confirm_on_a_naturally_noisy_state():
    from secai import oracles
    from secai.oracles import Resp
    import itertools
    c = itertools.count()
    noisy = lambda: Resp(200, " ".join(f"item{next(c)}" for _ in range(5)))
    r = oracles.csrf_missing(noisy, lambda: Resp(200, "ok"), noisy)
    assert r.verdict == "not_confirmed" and "changes by itself" in r.detail


def test_race_condition_confirms_only_when_more_than_one_concurrent_attempt_succeeds():
    """A single-use redemption with a widened, unlocked check-then-act window lets several of 10 concurrent attempts
    through; the same logic behind a lock lets exactly one through, which is the secure, not_confirmed outcome."""
    import contextlib
    import threading
    import time
    from secai import oracles
    from secai.oracles import Resp

    def make(safe):
        state, lock = {"used": 0}, threading.Lock()

        def attempt():
            with lock if safe else contextlib.nullcontext():
                if state["used"] >= 1:
                    return Resp(403, "already used")
                time.sleep(0.02)                          # widen the check-then-act window so real concurrency can land inside it
                state["used"] += 1
                return Resp(200, "redeemed")
        return attempt, lambda: Resp(403, "already used")

    vuln_attempt, vuln_control = make(safe=False)
    assert oracles.race_condition(vuln_attempt, vuln_control, parallel=10).verdict == "confirmed"

    safe_attempt, safe_control = make(safe=True)
    assert oracles.race_condition(safe_attempt, safe_control, parallel=10).verdict == "not_confirmed"


def test_race_condition_rejects_a_noisy_control():
    from secai import oracles
    from secai.oracles import Resp
    import itertools
    c = itertools.count()
    noisy_control = lambda: Resp(200, " ".join(f"item{next(c)}" for _ in range(5)))
    r = oracles.race_condition(lambda: Resp(200, "ok"), noisy_control, parallel=5)
    assert r.verdict == "not_confirmed" and "varies between two calls" in r.detail


def test_race_condition_not_confirmed_when_resource_already_exhausted():
    from secai import oracles
    from secai.oracles import Resp
    always_rejected = lambda: Resp(403, "already used")
    r = oracles.race_condition(always_rejected, always_rejected, parallel=5)
    assert r.verdict == "not_confirmed" and "0 of 5" in r.detail


def test_insecure_deserialization_confirms_only_when_the_gadget_is_actually_run():
    """A `send` that really unpickles the body (a stand-in for pickle.loads in the handler) runs time.sleep for real when the payload
    is the sleep gadget; one that ignores the body entirely (a stand-in for a safe JSON parser) never does, so no timing gap appears."""
    import pickle
    from secai import oracles
    from secai.oracles import Resp

    def vulnerable(payload: bytes) -> Resp:
        pickle.loads(payload)             # a real pickle.loads, exactly what the vulnerable handler would call
        return Resp(200, "restored")

    def safe(payload: bytes) -> Resp:
        return Resp(200, "restored")      # never looks at the bytes: e.g. json.loads with a schema check

    assert oracles.insecure_deserialization(vulnerable, seconds=0.2, repeats=1).verdict == "confirmed"
    assert oracles.insecure_deserialization(safe, seconds=0.2, repeats=1).verdict == "not_confirmed"


def test_insecure_deserialization_rejects_a_noisy_baseline():
    """A baseline response that is already slower than the intended delay gives no clean comparison to measure against."""
    import time
    from secai import oracles

    def slow(payload: bytes) -> Resp:
        time.sleep(0.2)
        return Resp(200, "restored")

    r = oracles.insecure_deserialization(slow, seconds=0.2, repeats=1)
    assert r.verdict == "not_confirmed" and "already takes" in r.detail
