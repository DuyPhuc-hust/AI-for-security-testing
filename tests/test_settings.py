"""Provider settings: key handling rules, OpenAI-compatible adapter, no key ever leaves the server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secai.llm import DEFENSIVE_CONTEXT, LLMError, LLMRefusal
from secai.llm_pool import LLMPool
from secai.models import PolicyBatch
from secai.settings import Settings, SettingsError, check_base_url, parse_llm_fallback, parse_mcp_servers
from secai.web import create_app

H = {"X-SecAI": "1"}
KEY = "sk-test-0123456789abcdefWXYZ"


# ---------------- URL validation ----------------

@pytest.mark.parametrize("url", ["http://localhost:11434/v1", "http://127.0.0.1:8000/v1", "http://192.168.1.5:8080/v1",
                                 "https://api.example.com/v1/", "http://[::1]:11434/v1"])
def test_good_base_urls(url):
    assert check_base_url(url) == url.rstrip("/")


@pytest.mark.parametrize("url", ["ftp://x/v1", "http://api.example.com/v1", "http://user:pw@localhost/v1",
                                 "https://x.com/v1?key=1", "http://169.254.169.254/latest", "file:///etc/passwd", "localhost:11434"])
def test_bad_base_urls(url):
    with pytest.raises(SettingsError):
        check_base_url(url)


# ---------------- key rules ----------------

def test_public_view_never_contains_the_key():
    s = Settings(env={})
    s.update(provider="openai", model="m", base_url="http://localhost:11434/v1", api_key=KEY)
    view = s.public()
    assert KEY not in json.dumps(view) and view["key_source"] == "session" and view["key_hint"] == "…WXYZ" and view["ready"]


def test_changing_endpoint_or_provider_drops_session_key_unless_new_key_given():
    s = Settings(env={})
    s.update(provider="openai", model="m", base_url="https://a.example.com/v1", api_key=KEY)
    s.update(model="other")  # same endpoint: key kept
    assert s.public()["key_source"] == "session"
    s.update(base_url="https://evil.example.com/v1")  # redirect attempt without a key
    assert s.public()["key_source"] == "none"
    s.update(base_url="https://a.example.com/v1", api_key=KEY)
    s.update(provider="anthropic")
    assert s.public()["key_source"] == "none" and s.public()["model"] == "claude-opus-5-5"
    s.update(provider="openai", model="m", api_key=KEY, base_url="https://a.example.com/v1")
    s.update(clear_key=True)
    assert s.public()["key_source"] == "none"


def test_env_key_is_not_used_for_a_custom_endpoint_unless_cli_opts_in():
    env = {"OPENAI_API_KEY": "sk-env-0123456789", "ANTHROPIC_API_KEY": "sk-ant-env-0123456789"}
    web = Settings(env=env)
    web.update(provider="openai", model="m")
    assert web.public()["key_source"] == "env"  # default endpoint: fine
    web.update(base_url="https://other.example.com/v1")
    assert web.public()["key_source"] == "none"  # custom endpoint: env key must not follow
    cli = Settings(env=env, env_key_on_custom_endpoint=True)
    cli.update(provider="openai", model="m", base_url="https://other.example.com/v1")
    assert cli.public()["key_source"] == "env"


@pytest.mark.parametrize("kwargs", [dict(provider="gemini"), dict(model="bad model!"), dict(effort="ultra"),
                                    dict(api_key="has space"), dict(api_key="x" * 501),
                                    dict(provider="anthropic", base_url="https://x.example.com")])
def test_invalid_updates_are_rejected_and_change_nothing(kwargs):
    s = Settings(env={})
    before = s.public()
    with pytest.raises(SettingsError):
        s.update(**kwargs)
    assert s.public() == before


def test_redact_removes_keys():
    s = Settings(env={"ANTHROPIC_API_KEY": "sk-ant-env-0123456789"})
    s.update(provider="openai", model="m", base_url="http://localhost:1/v1", api_key=KEY)
    assert s.redact(f"401 for {KEY} and sk-ant-env-0123456789") == "401 for *** and ***"


def test_make_llm_requires_a_model_for_openai():
    s = Settings(env={})
    s.update(provider="openai")
    with pytest.raises(LLMError, match="model"):
        s.make_llm()


# ---------------- SECAI_LLM_FALLBACK (secai/llm_pool.py) ----------------

def test_parse_llm_fallback_validates_each_profile():
    profiles = parse_llm_fallback('[{"provider": "openai", "model": "m2", "base_url": "http://localhost:1/v1", '
                                  '"api_key_env": "BACKUP_KEY"}]')
    assert profiles == [{"provider": "openai", "model": "m2", "base_url": "http://localhost:1/v1", "api_key_env": "BACKUP_KEY"}]


@pytest.mark.parametrize("raw,msg", [
    ("not json", "JSON array"),
    ("[]", "non-empty"),
    ("[{\"provider\": \"nope\", \"model\": \"m\"}]", "provider"),
    ("[{\"provider\": \"anthropic\"}]", "model"),
    ("[{\"provider\": \"anthropic\", \"model\": \"m\", \"base_url\": \"https://x/v1\"}]", "base_url"),
    ("[{\"provider\": \"openai\", \"model\": \"m\", \"api_key_env\": \"sk-not-an-env-name\"}]", "api_key_env"),
])
def test_parse_llm_fallback_rejects_malformed_entries(raw, msg):
    with pytest.raises(SettingsError, match=msg):
        parse_llm_fallback(raw)


# ---------------- --mcp-servers (secai/mcp_client.py) ----------------

def test_parse_mcp_servers_validates_each_entry():
    servers = parse_mcp_servers('[{"name": "scopesentry", "url": "https://mcp.example.com/mcp", '
                                '"headers": {"Authorization": "Bearer x"}}]')
    assert servers == [{"name": "scopesentry", "url": "https://mcp.example.com/mcp",
                        "headers": {"Authorization": "Bearer x"}, "insecure": False}]


@pytest.mark.parametrize("raw,msg", [
    ("not json", "JSON array"),
    ("[]", "non-empty"),
    ("[{\"name\": \"bad name!\", \"url\": \"https://x/mcp\"}]", "name"),
    ("[{\"name\": \"a\", \"url\": \"https://x/mcp\"}, {\"name\": \"a\", \"url\": \"https://y/mcp\"}]", "more than one"),
    ("[{\"name\": \"a\"}]", "url"),
    ("[{\"name\": \"a\", \"url\": \"ftp://x/mcp\"}]", "http"),
    ("[{\"name\": \"a\", \"url\": \"https://x/mcp\", \"headers\": [\"not\", \"a\", \"dict\"]}]", "headers"),
])
def test_parse_mcp_servers_rejects_malformed_entries(raw, msg):
    with pytest.raises(SettingsError, match=msg):
        parse_mcp_servers(raw)


def test_make_llm_returns_the_bare_llm_when_no_fallback_is_configured():
    s = Settings(env={"ANTHROPIC_API_KEY": "sk-ant-x"})
    llm = s.make_llm()
    assert not isinstance(llm, LLMPool)


def test_make_llm_builds_a_pool_when_fallback_is_configured():
    s = Settings(env={"ANTHROPIC_API_KEY": "sk-ant-primary",
                      "SECAI_LLM_FALLBACK": json.dumps([{"provider": "openai", "model": "backup-model",
                                                         "base_url": "http://localhost:1/v1", "api_key_env": "BACKUP_KEY"}])})
    llm = s.make_llm()
    assert isinstance(llm, LLMPool) and len(llm.members) == 2
    assert llm.model == "claude-opus-5-5"   # the primary is the head, untouched, before any call is made


def test_settings_test_checks_the_primary_profile_even_with_a_fallback_pool_configured(monkeypatch):
    """Settings.test() goes through make_llm() unchanged, which returns an LLMPool once SECAI_LLM_FALLBACK is
    set - LLMPool.client delegates to the PRIMARY member (before any real call, _last_used is still 0), so
    this still verifies what the user is actually CONFIGURING, not an AttributeError from check_connection
    reaching for a `.client` no bare Pool object has on its own."""
    s = Settings(env={"SECAI_LLM_FALLBACK": json.dumps([{"provider": "openai", "model": "backup-model",
                                                          "base_url": "http://localhost:1/v1"}])})
    s.update(provider="openai", model="local-model", base_url="http://127.0.0.1:1/v1", api_key=KEY)
    out = s.test()
    # nothing is listening on that port: a REAL connection attempt against the primary, not an AttributeError
    assert out["ok"] is False and "AttributeError" not in out["error"] and "client" not in out["error"]


# ---------------- OpenAI-compatible adapter (local mock server) ----------------

@pytest.fixture
def mock_openai():
    seen, reply = [], {"status": 200}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append({"path": self.path, "auth": self.headers.get("authorization"),
                         "body": json.loads(self.rfile.read(int(self.headers["content-length"])))})
            body = reply["body"]() if callable(reply["body"]) else reply["body"]  # callable: vary per call
            data = json.dumps(body).encode()
            self.send_response(reply["status"])
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/v1", seen, reply
    srv.shutdown()


def completion(content=None, finish="stop", refusal=None):
    return {"id": "c1", "object": "chat.completion", "created": 0, "model": "m",
            "choices": [{"index": 0, "finish_reason": finish,
                         "message": {"role": "assistant", "content": content, "refusal": refusal}}],
            "usage": {"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10}}


def llm_for(url):
    s = Settings(env={})
    s.update(provider="openai", model="local-model", base_url=url, api_key=KEY)
    return s.make_llm()


def test_openai_adapter_parses_json_object_with_schema_and_context(mock_openai):
    url, seen, reply = mock_openai
    reply["body"] = completion(json.dumps({"results": [
        {"policy_id": "POL-01", "status": "fail", "rationale": "r", "evidence": [], "remediation": "x"}]}))
    llm = llm_for(url)
    out = llm.structured("my system", "my user", PolicyBatch)
    assert out.results[0].policy_id == "POL-01" and llm.usage == {"input_tokens": 7, "output_tokens": 3, "calls": 1}
    req = seen[0]
    assert req["path"].endswith("/chat/completions") and req["auth"] == f"Bearer {KEY}"
    assert req["body"]["model"] == "local-model"
    sys_msg = req["body"]["messages"][0]["content"]
    # json_object mode (portable across OpenAI-compatible providers), schema carried in the system prompt
    assert req["body"]["response_format"]["type"] == "json_object"
    assert sys_msg.startswith("my system") and DEFENSIVE_CONTEXT in sys_msg and "JSON Schema" in sys_msg


def test_openai_adapter_maps_refusals_and_errors(mock_openai):
    url, _, reply = mock_openai
    llm = llm_for(url)
    reply["body"] = completion(refusal="I can't help with that")
    with pytest.raises(LLMRefusal):
        llm.structured("s", "u", PolicyBatch)
    reply["body"] = completion(finish="content_filter")
    with pytest.raises(LLMRefusal) as exc:
        llm.structured("s", "u", PolicyBatch)
    assert exc.value.category == "content_filter"
    reply["body"] = completion('{"results": "nope"}')
    with pytest.raises(LLMError) as exc:
        llm.structured("s", "u", PolicyBatch)
    assert not isinstance(exc.value, LLMRefusal) and "schema" in str(exc.value)
    reply.update(status=401, body={"error": {"message": "bad key", "type": "invalid_request_error"}})
    with pytest.raises(LLMError, match="authentication"):
        llm.structured("s", "u", PolicyBatch)


def test_openai_adapter_retries_a_null_message_then_succeeds(mock_openai):
    """Confirmed against a real OpenAI-compatible endpoint (Gemini): a null `message` with finish_reason
    "stop" is sometimes just that one request flaking, not a genuine decline - the exact same request
    immediately retried can come back with a full, valid answer. So this is retried like a schema miss
    (same budget), not treated as an instant LLMRefusal."""
    url, seen, reply = mock_openai
    calls = {"n": 0}

    def body():
        calls["n"] += 1
        if calls["n"] == 1:
            return {"id": "c1", "object": "chat.completion", "created": 0, "model": "m",
                   "choices": [{"index": 0, "finish_reason": "stop", "message": None}],
                   "usage": {"prompt_tokens": 1, "completion_tokens": 0, "total_tokens": 1}}
        return completion(json.dumps({"results": []}))

    reply["body"] = body
    out = llm_for(url).structured("s", "u", PolicyBatch)
    assert out.results == [] and calls["n"] == 2 and len(seen) == 2


def test_openai_adapter_raises_refusal_if_every_attempt_is_a_null_message(mock_openai):
    url, _, reply = mock_openai
    reply["body"] = {"id": "c1", "object": "chat.completion", "created": 0, "model": "m",
                     "choices": [{"index": 0, "finish_reason": "stop", "message": None}],
                     "usage": {"prompt_tokens": 1, "completion_tokens": 0, "total_tokens": 1}}
    with pytest.raises(LLMRefusal, match="empty response"):
        llm_for(url).structured("s", "u", PolicyBatch)


# ---------------- web endpoints ----------------

@pytest.fixture
def web(tmp_path):
    settings = Settings(env={})
    return TestClient(create_app(tmp_path / "d", settings=settings, inline=True)), settings


def test_settings_endpoints_are_guarded_and_write_only(web):
    c, _ = web
    body = {"provider": "openai", "model": "m", "base_url": "http://localhost:11434/v1", "api_key": KEY}
    assert c.put("/api/settings", json=body).status_code == 403  # no X-SecAI header
    r = c.put("/api/settings", json=body, headers=H)
    assert r.status_code == 200 and KEY not in r.text
    assert KEY not in c.get("/api/settings").text and KEY not in c.get("/api/health").text
    assert c.get("/api/health").json()["llm_configured"] is True
    assert c.put("/api/settings", json={"base_url": "http://evil.example.com"}, headers=H).status_code == 422
    # redirecting the endpoint without a key discards the stored key
    assert c.put("/api/settings", json={"base_url": "https://evil.example.com/v1"}, headers=H).json()["key_source"] == "none"


def test_settings_test_endpoint_and_error_redaction(web, mock_openai):
    c, settings = web
    url, _, reply = mock_openai
    c.put("/api/settings", json={"provider": "openai", "model": "m", "base_url": url, "api_key": KEY}, headers=H)
    good = {"ok": True, "items": [{"name": "alpha", "level": "low", "note": None}, {"name": "beta", "level": "high", "note": None}]}
    reply["body"] = completion(json.dumps(good))
    ok = c.post("/api/settings/test", headers=H).json()
    assert ok["ok"] is True and ok["provider"] == "openai" and "nested" in ok["detail"]
    # a model that answers but ignores the instructions is reported as too weak, not as working
    reply["body"] = completion(json.dumps(good | {"items": [{"name": "x", "level": "low", "note": None}]}))
    weak = c.post("/api/settings/test", headers=H).json()
    assert weak["ok"] is False and "too weak" in weak["error"]
    reply.update(status=500, body={"error": {"message": f"upstream failed for {KEY}"}})
    bad = c.post("/api/settings/test", headers=H).json()
    assert bad["ok"] is False and KEY not in json.dumps(bad)


def test_run_records_provider_and_model_and_redacts_errors(tmp_path, mock_openai):
    url, _, reply = mock_openai
    settings = Settings(env={})
    settings.update(provider="openai", model="local-model", base_url=url, api_key=KEY)
    c = TestClient(create_app(tmp_path / "d", settings=settings, inline=True))
    pid = c.post("/api/projects", data={"name": "p"}, headers=H).json()["id"]
    c.post(f"/api/projects/{pid}/design", data={"text": "a design"}, headers=H)
    tm = {"system_summary": "s", "components": [], "assumptions": [], "threats": []}
    reply["body"] = completion(json.dumps(tm))
    run = c.post(f"/api/projects/{pid}/runs", json={"module": "threats"}, headers=H).json()
    done = c.get(f"/api/runs/{run['id']}").json()
    assert done["status"] == "done" and done["usage"]["provider"] == "openai" and done["usage"]["model"] == "local-model"
    reply.update(status=400, body={"error": {"message": f"invalid key {KEY}"}})
    run = c.post(f"/api/projects/{pid}/runs", json={"module": "threats"}, headers=H).json()
    err = c.get(f"/api/runs/{run['id']}").json()
    assert err["status"] == "error" and KEY not in json.dumps(err)


# ---------------- connection check (zero-token) ----------------

class _Models:
    def __init__(self, exc=None):
        self.exc = exc

    def list(self, **kw):
        if self.exc:
            raise self.exc
        return []


def _llm(exc=None, provider="openai"):
    client = type("C", (), {"models": _Models(exc)})()
    return type("L", (), {"provider": provider, "client": client})()


def _status_error(cls, msg):
    import httpx
    req = httpx.Request("GET", "https://x.example.com/v1/models")
    return cls(msg, response=httpx.Response(cls.__name__ == "NotFoundError" and 404 or 401, request=req), body=None)


def test_connection_check_turns_provider_errors_into_hints():
    import httpx, openai
    s = Settings(env={})
    assert s.check_connection(_llm()) is None
    assert "rejected the API key" in s.check_connection(_llm(_status_error(openai.AuthenticationError, "bad")))
    assert s.check_connection(_llm(_status_error(openai.NotFoundError, "no route"))) is None   # /models may not exist
    assert "Cannot reach" in s.check_connection(_llm(openai.APIConnectionError(request=httpx.Request("GET", "http://x"))))
    hint = s.check_connection(_llm(RuntimeError("unauthorized client detected, contact support")))
    assert "may only allow" in hint


def test_settings_test_reports_the_connection_hint_before_spending_quota(monkeypatch):
    import openai
    s = Settings(env={})
    s.update(provider="openai", model="m", base_url="https://api.example.com/v1", api_key=KEY)
    monkeypatch.setattr(s, "make_llm", lambda effort=None: _llm(_status_error(openai.AuthenticationError, "bad")))
    out = s.test()
    assert out["ok"] is False and "rejected the API key" in out["error"] and KEY not in json.dumps(out)


# ---------------- test(): the tool-call probe is a SECOND real request - only worth it when it's actually unknown ----------------
# Found by review, 2026-11-17: test() called _probe_tools for every provider, contradicting its own docstring
# ("for OpenAI-compatible endpoints") and spending a second request even against Anthropic, which always
# supports tool calls - wasteful on the project's own documented scarce free-tier daily quotas.

def _probe_llm(provider, usage=None):
    from secai.settings import Probe, ProbeItem
    probe = Probe(ok=True, items=[ProbeItem(name="alpha", level="low"), ProbeItem(name="beta", level="high")])
    return type("L", (), {"provider": provider, "model": "m", "usage": usage or {}, "wait_budget": 0,
                          "structured": lambda self, *a, **kw: probe})()


def test_test_does_not_probe_tools_for_anthropic(monkeypatch):
    s = Settings(env={})
    calls = []
    monkeypatch.setattr(s, "make_llm", lambda effort=None: _probe_llm("anthropic"))
    monkeypatch.setattr(s, "check_connection", lambda llm: None)
    monkeypatch.setattr(Settings, "_probe_tools", staticmethod(lambda llm: calls.append(1) or True))
    out = s.test()
    assert out["ok"] is True and out["agent_tools"] is True and calls == []   # never actually called


def test_test_does_probe_tools_for_openai_compatible(monkeypatch):
    s = Settings(env={})
    calls = []
    monkeypatch.setattr(s, "make_llm", lambda effort=None: _probe_llm("openai"))
    monkeypatch.setattr(s, "check_connection", lambda llm: None)
    monkeypatch.setattr(Settings, "_probe_tools", staticmethod(lambda llm: calls.append(1) or False))
    out = s.test()
    assert out["ok"] is True and out["agent_tools"] is False and calls == [1]


def test_tool_probe_is_a_hint_that_never_raises():
    from secai.agent import ToolCall, Turn
    ok = type("L", (), {"agent_turn": lambda self, *a: Turn("", [ToolCall("1", "ping", {})])})()
    no_tools = type("L", (), {"agent_turn": lambda self, *a: Turn("hi", [])})()
    broken = type("L", (), {"agent_turn": lambda self, *a: (_ for _ in ()).throw(RuntimeError("no tools"))})()
    assert Settings._probe_tools(ok) is True and Settings._probe_tools(no_tools) is False and Settings._probe_tools(broken) is False
