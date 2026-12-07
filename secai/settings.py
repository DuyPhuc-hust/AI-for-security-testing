"""LLM provider settings for the web app and CLI.

API-key rules (see the OWASP Secrets Management guidance):
  * keys come from environment variables or from the Settings page and live only in server memory;
  * a key is write-only: nothing ever returns it, only where it comes from and its last 4 characters;
  * changing the provider or endpoint discards a session key unless a new key is supplied in the same
    request, and an environment key is never sent to a custom endpoint - so a forged request that only
    redirects the endpoint cannot make the server hand a key to another host.

`SECAI_LLM_FALLBACK` (optional, CLI/env only - not exposed in the web Settings page): a JSON array of
additional LLM profiles tried, in order, after the primary one above when it fails (secai/llm_pool.py's
`LLMPool`, ARTEX idea - its `llmpool` package's failover chain, adapted; see its module docstring for what
was and was not ported). Each entry is `{"provider", "model", "base_url"?, "api_key_env"?}` - `api_key_env`
names an ENV VAR to read the key from, keeping the same env-only rule for every profile, not just the first.
Unset (the default): `make_llm` returns the single primary LLM exactly as before this existed.
"""

from __future__ import annotations

import ipaddress
import os
import re
import threading
from typing import Literal, Optional
from urllib.parse import urlparse

from pydantic import BaseModel

from .llm import DEFAULT_EFFORT, DEFAULT_MODEL, LLM, LLMError
from .network_guard import is_unsafe_endpoint

PROVIDERS = {
    "anthropic": {"label": "Anthropic (Claude)", "env_key": "ANTHROPIC_API_KEY", "default_model": DEFAULT_MODEL,
                  "custom_endpoint": False},
    "openai": {"label": "OpenAI-compatible (OpenAI, Ollama, vLLM...)", "env_key": "OPENAI_API_KEY",
               "default_model": "", "custom_endpoint": True},
}
EFFORTS = ("low", "medium", "high", "xhigh", "max")
MODEL_RE = re.compile(r"^[\w.:/@-]{1,100}$")


class SettingsError(ValueError):
    pass


_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_MCP_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


def parse_llm_fallback(raw: str) -> list[dict]:
    """Validates `SECAI_LLM_FALLBACK`: a JSON array of 1+ profiles, each `{"provider", "model", "base_url"?,
    "api_key_env"?}` - a chain of additional LLM profiles tried, in order, after the primary one `Settings`
    already resolves (secai/llm_pool.py's `LLMPool`, ARTEX idea - its `llmpool` package). `api_key_env` names
    an ENVIRONMENT VARIABLE to read the key from, never a raw key value - the one new knob this introduces
    still keeps secai's "keys via env only" convention intact. Raises `SettingsError` with the reason on any
    malformed entry; never a partially-applied fallback chain."""
    import json
    try:
        profiles = json.loads(raw)
    except json.JSONDecodeError as e:
        raise SettingsError(f"SECAI_LLM_FALLBACK must be a JSON array of profiles: {e}") from e
    if not isinstance(profiles, list) or not profiles:
        raise SettingsError("SECAI_LLM_FALLBACK must be a non-empty JSON array of profiles")
    out = []
    for i, p in enumerate(profiles):
        if not isinstance(p, dict):
            raise SettingsError(f"SECAI_LLM_FALLBACK[{i}] must be an object")
        provider = p.get("provider")
        if provider not in PROVIDERS:
            raise SettingsError(f"SECAI_LLM_FALLBACK[{i}].provider must be one of {', '.join(PROVIDERS)}")
        model = p.get("model")
        if not isinstance(model, str) or not model or not MODEL_RE.match(model):
            raise SettingsError(f"SECAI_LLM_FALLBACK[{i}].model is missing or malformed")
        base_url = p.get("base_url")
        if base_url is not None:
            base_url = check_base_url(base_url)
            if not PROVIDERS[provider]["custom_endpoint"]:
                raise SettingsError(f"SECAI_LLM_FALLBACK[{i}]: base_url is only supported for an OpenAI-compatible provider")
        api_key_env = p.get("api_key_env")
        if api_key_env is not None and not _ENV_NAME_RE.match(api_key_env):
            raise SettingsError(f"SECAI_LLM_FALLBACK[{i}].api_key_env must be an environment variable NAME "
                                "(e.g. 'BACKUP_ANTHROPIC_KEY'), never a key value")
        out.append({"provider": provider, "model": model, "base_url": base_url, "api_key_env": api_key_env})
    return out


def parse_mcp_servers(raw: str) -> list[dict]:
    """Validates `--mcp-servers`/`SECAI_MCP_SERVERS`: a JSON array of 1+ remote MCP servers, each
    `{"name", "url", "headers"?, "insecure"?}` (secai/mcp_client.py, ARTEX idea - its `mcphttp` package).
    `url` is validated with the SAME `check_base_url` secai already applies to `--base-url` (the LLM
    endpoint) - see secai/mcp_client.py's module docstring for why that bar, not a stricter dial-time one,
    is the right consistency choice here. `name` becomes the `mcp__<name>__<tool>` prefix every one of that
    server's tools is exposed under, so it must be a plain identifier - two servers sharing a name would
    make their tools indistinguishable to the model."""
    import json
    try:
        servers = json.loads(raw)
    except json.JSONDecodeError as e:
        raise SettingsError(f"--mcp-servers must be a JSON array of servers: {e}") from e
    if not isinstance(servers, list) or not servers:
        raise SettingsError("--mcp-servers must be a non-empty JSON array of servers")
    seen_names = set()
    out = []
    for i, s in enumerate(servers):
        if not isinstance(s, dict):
            raise SettingsError(f"--mcp-servers[{i}] must be an object")
        name = s.get("name")
        if not isinstance(name, str) or not _MCP_NAME_RE.match(name):
            raise SettingsError(f"--mcp-servers[{i}].name must be a plain identifier (letters, digits, underscore)")
        if name in seen_names:
            raise SettingsError(f"--mcp-servers[{i}].name {name!r} is used by more than one server")
        seen_names.add(name)
        url = s.get("url")
        if not isinstance(url, str) or not url:
            raise SettingsError(f"--mcp-servers[{i}].url is missing")
        url = check_base_url(url)
        headers = s.get("headers")
        if headers is not None and (not isinstance(headers, dict) or not all(isinstance(v, str) for v in headers.values())):
            raise SettingsError(f"--mcp-servers[{i}].headers must be an object of string values")
        out.append({"name": name, "url": url, "headers": headers, "insecure": bool(s.get("insecure"))})
    return out


class ProbeItem(BaseModel):
    name: str
    level: Literal["low", "high"]
    note: Optional[str] = None


class Probe(BaseModel):
    """A small schema with the same shapes the real modules use (nested objects, enum, optional, list), so a
    provider that cannot handle them fails here and not halfway through a scan."""

    ok: bool
    items: list[ProbeItem]


def check_base_url(url: str) -> str:
    """Validate and normalise an endpoint URL typed by the user."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SettingsError("base URL must start with http:// or https://")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise SettingsError("base URL must not contain credentials, a query string or a fragment")
    host = parsed.hostname
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and is_unsafe_endpoint(ip):
        raise SettingsError("that address is not allowed (link-local / metadata ranges are blocked)")
    if parsed.scheme == "http":
        local = host == "localhost" or host.endswith(".localhost") or (ip is not None and (ip.is_loopback or ip.is_private))
        if not local:
            raise SettingsError("plain http is only allowed for localhost or private addresses; use https for remote hosts")
    return url.strip().rstrip("/")


class Settings:
    def __init__(self, env: dict | None = None, env_key_on_custom_endpoint: bool = False):
        """`env_key_on_custom_endpoint`: the CLI sets this because the user typed the endpoint themselves;
        the web app must not, since a forged request could otherwise aim a stored key at another host."""
        self._env = os.environ if env is None else env
        self._env_key_on_custom = env_key_on_custom_endpoint
        self._lock = threading.Lock()
        provider = self._env.get("SECAI_PROVIDER", "anthropic")
        self.provider = provider if provider in PROVIDERS else "anthropic"
        self.model = self._env.get("SECAI_MODEL") or PROVIDERS[self.provider]["default_model"]
        self.base_url: str | None = self._env.get("SECAI_BASE_URL") or None
        self.effort = self._env.get("SECAI_EFFORT", DEFAULT_EFFORT)
        self._session_key: str | None = None

    # ---------------- key handling ----------------

    def _resolve_key(self) -> tuple[str | None, str]:
        if self._session_key:
            return self._session_key, "session"
        if self.base_url is None or self._env_key_on_custom:
            key = self._env.get(PROVIDERS[self.provider]["env_key"])
            if key:
                return key, "env"
        return None, "none"

    def redact(self, text: str) -> str:
        """Remove any key we know of from text that may reach a client or a log."""
        for key in (self._session_key, self._env.get("ANTHROPIC_API_KEY"), self._env.get("OPENAI_API_KEY")):
            if key and len(key) >= 8:
                text = text.replace(key, "***")
        return text

    # ---------------- public view / update ----------------

    def public(self) -> dict:
        with self._lock:
            key, source = self._resolve_key()
            local = PROVIDERS[self.provider]["custom_endpoint"] and self.base_url is not None
            ready = bool(self.model) and (source != "none" or local)
            return {"provider": self.provider, "model": self.model, "base_url": self.base_url, "effort": self.effort,
                    "key_source": source, "key_hint": f"…{key[-4:]}" if source == "session" and len(key) >= 12 else "",
                    "ready": ready,
                    "providers": {k: {"label": v["label"], "default_model": v["default_model"],
                                      "custom_endpoint": v["custom_endpoint"], "env_key": v["env_key"]}
                                  for k, v in PROVIDERS.items()}}

    def update(self, provider: str | None = None, model: str | None = None, base_url: str | None = None,
               effort: str | None = None, api_key: str | None = None, clear_key: bool = False) -> None:
        with self._lock:
            new_provider = provider if provider is not None else self.provider
            if new_provider not in PROVIDERS:
                raise SettingsError(f"provider must be one of {', '.join(PROVIDERS)}")
            custom = PROVIDERS[new_provider]["custom_endpoint"]
            # base_url: None keeps the current value only while the provider is unchanged; "" clears it.
            if base_url is None and new_provider == self.provider:
                new_url = self.base_url
            else:
                new_url = check_base_url(base_url) if base_url else None
            if new_url and not custom:
                raise SettingsError("a custom base URL is only supported for OpenAI-compatible providers")
            new_model = model.strip() if model is not None else (
                self.model if new_provider == self.provider else PROVIDERS[new_provider]["default_model"])
            if new_model and not MODEL_RE.match(new_model):
                raise SettingsError("model name may only contain letters, digits and . _ : / @ -")
            new_effort = effort if effort is not None else self.effort
            if new_effort not in EFFORTS:
                raise SettingsError(f"effort must be one of {', '.join(EFFORTS)}")
            if api_key is not None and api_key != "":
                if len(api_key) > 500 or re.search(r"\s", api_key):
                    raise SettingsError("API key looks malformed (whitespace or too long)")

            endpoint_changed = (new_provider, new_url) != (self.provider, self.base_url)
            self.provider, self.base_url, self.model, self.effort = new_provider, new_url, new_model, new_effort
            if clear_key or (endpoint_changed and not api_key):
                self._session_key = None
            if api_key:
                self._session_key = api_key

    # ---------------- client construction ----------------

    def _build_one(self, provider: str, model: str, base_url: str | None, key: str | None, level: str):
        """One wrapped (cached) LLM/OpenAICompatLLM for `provider`/`model` - the single-profile path `make_llm`
        always used before `SECAI_LLM_FALLBACK` existed, factored out so a pool member is built exactly the
        same way as the primary."""
        from .llm_cache import wrap_from_environment        # SECAI_LLM_CACHE=<dir> records and replays every call (secai/llm_cache.py)
        if provider == "anthropic":
            import anthropic
            return wrap_from_environment(LLM(model=model, effort=level, client=anthropic.Anthropic(api_key=key) if key else None))
        from .providers import OpenAICompatLLM
        return wrap_from_environment(OpenAICompatLLM(model=model, base_url=base_url, api_key=key))

    def make_llm(self, effort: str | None = None):
        with self._lock:
            key, _ = self._resolve_key()
            provider, model, base_url = self.provider, self.model, self.base_url
            level = effort or self.effort
        if not model:
            raise LLMError("Choose a model name in Settings first")
        primary = self._build_one(provider, model, base_url, key, level)
        fallback = self._env.get("SECAI_LLM_FALLBACK")
        if not fallback:
            return primary
        from .llm_pool import LLMPool
        profiles = parse_llm_fallback(fallback)
        members = [primary]
        for p in profiles:
            members.append(self._build_one(p["provider"], p["model"], p.get("base_url"),
                                           self._env.get(p["api_key_env"]) if p.get("api_key_env") else None, level))
        return LLMPool(members)

    @staticmethod
    def _probe_tools(llm) -> bool:
        """One trivial tool call: does this model call tools at all (agent mode needs it)? A hint, not a guarantee."""
        from .agent import Tool
        try:
            turn = llm.agent_turn("Call the ping tool once.", [{"role": "user", "text": "ping"}],
                                  [Tool("ping", "Reply to a ping.", {"type": "object", "properties": {}}, lambda a: "pong")])
            return any(c.name == "ping" for c in turn.calls)
        except Exception:
            return False

    def check_connection(self, llm) -> str | None:
        """Zero-token check (list the models): catches a wrong key, a wrong base URL (often a missing /v1) and a
        gateway that blocks unknown clients, before any quota is spent. Returns a hint, or None when all is fine;
        a provider that cannot list models is not an error."""
        import anthropic
        import openai
        try:
            llm.client.models.list(limit=1) if llm.provider == "anthropic" else llm.client.models.list()
        except (openai.AuthenticationError, anthropic.AuthenticationError):
            return "The provider rejected the API key."
        except (openai.PermissionDeniedError, anthropic.PermissionDeniedError) as e:
            return self.redact(f"The provider refused this request ({str(e)[:200]}). A gateway or reseller may only "
                               "allow its own supported clients, which a key alone cannot change.")
        except (openai.NotFoundError, anthropic.NotFoundError):
            return None if llm.provider != "anthropic" else "Endpoint not found - check the base URL."
        except (openai.APIConnectionError, anthropic.APIConnectionError):
            return "Cannot reach the provider - check the base URL (https, and usually ending in /v1) and your network."
        except Exception as e:   # e.g. the endpoint answers /models in a shape the SDK does not parse: not our concern
            msg = str(e)
            if "unauthorized client" in msg.lower():
                return self.redact(f"The provider refused this client ({msg[:160]}): this gateway may only allow "
                                   "specific supported tools, so a key alone will not work here.")
            return None
        return None

    def test(self) -> dict:
        """Verify provider, key, model and structured-output support: a free check first, then one tiny structured call
        and, for OpenAI-compatible endpoints, one tool call (agent mode needs it). With SECAI_LLM_FALLBACK configured,
        `make_llm` returns an LLMPool - `check_connection`'s `.client` property then resolves to the PRIMARY member's
        client (LLMPool.client, mirroring .model/.provider), since this check's whole point is verifying the profile
        the user is configuring, not whether a backup profile happens to work."""
        try:
            llm = self.make_llm(effort="low")
            llm.wait_budget = 0          # a key test reports a busy provider at once instead of waiting it out
            hint = self.check_connection(llm)
            if hint:
                return {"ok": False, "error": hint}
            result = llm.structured(
                "Return ok=true and exactly two items: name alpha with level low, and name beta with level high. "
                "Set every note to null.", "probe", Probe)
            if not result.ok or [(i.name, i.level) for i in result.items] != [("alpha", "low"), ("beta", "high")]:
                return {"ok": False, "error": "The model answered, but did not follow the structured-output schema "
                        "correctly. It is probably too weak for this tool."}
            # the tool-call probe is a second real request: only spend it for OpenAI-compatible endpoints, where
            # whether a given gateway/model supports tool calls at all is genuinely unknown (Anthropic always does)
            agent_tools = self._probe_tools(llm) if llm.provider != "anthropic" else True
            return {"ok": True, "provider": llm.provider, "model": llm.model, "usage": llm.usage,
                    "detail": "nested structured output works", "agent_tools": agent_tools}
        except Exception as e:  # report any failure to the user, but never with a key in it
            return {"ok": False, "error": self.redact(f"{type(e).__name__}: {e}")[:400]}
