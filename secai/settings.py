"""LLM provider settings for the web app and CLI.

API-key rules (see the OWASP Secrets Management guidance):
  * keys come from environment variables or from the Settings page and live only in server memory;
  * a key is write-only: nothing ever returns it, only where it comes from and its last 4 characters;
  * changing the provider or endpoint discards a session key unless a new key is supplied in the same
    request, and an environment key is never sent to a custom endpoint - so a forged request that only
    redirects the endpoint cannot make the server hand a key to another host.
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

    def make_llm(self, effort: str | None = None):
        with self._lock:
            key, _ = self._resolve_key()
            provider, model, base_url = self.provider, self.model, self.base_url
            level = effort or self.effort
        if not model:
            raise LLMError("Choose a model name in Settings first")
        from .llm_cache import wrap_from_environment        # SECAI_LLM_CACHE=<dir> records and replays every call (secai/llm_cache.py)
        if provider == "anthropic":
            import anthropic
            return wrap_from_environment(LLM(model=model, effort=level, client=anthropic.Anthropic(api_key=key) if key else None))
        from .providers import OpenAICompatLLM
        return wrap_from_environment(OpenAICompatLLM(model=model, base_url=base_url, api_key=key))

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
        and, for OpenAI-compatible endpoints, one tool call (agent mode needs it)."""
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
