"""OpenAI-compatible provider: OpenAI itself, Azure-style gateways, and local servers such as Ollama or vLLM.

Uses the official `openai` SDK only (no multi-provider proxy library: an aggregator that holds every
provider's key is a larger supply-chain target than two thin adapters).
"""

from __future__ import annotations

import json
import re
import threading
from typing import TypeVar

import httpx
import openai
from pydantic import BaseModel, ValidationError

from .llm import (DEFENSIVE_CONTEXT, LLMBadToolCall, LLMError, LLMRefusal, LLMTransient, LLMTruncated, rate_limit_error, retry_after,
                  with_retry, TOTAL_WAIT)
from .network_guard import PinnedTransport

T = TypeVar("T", bound=BaseModel)

_FENCE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.IGNORECASE)


def _strip_fences(text: str) -> str:
    """Some providers wrap JSON in ```json ... ``` even in json_object mode."""
    return _FENCE.sub("", text).strip()


class OpenAICompatLLM:
    provider = "openai"

    def __init__(self, model: str, base_url: str | None = None, api_key: str | None = None,
                 client: openai.OpenAI | None = None):
        self.model = model
        # Local servers (Ollama, vLLM) ignore the key but the SDK insists on a non-empty one.
        # A custom base_url is a DNS name the server does not control and may stay configured for the
        # life of a long-running process; PinnedTransport re-resolves and re-validates it immediately
        # before every real connection instead of trusting a one-time check made at Settings-save time
        # (see secai/network_guard.py - idea from BaaRai/ARTEX's "pin at dial time", AGPL-3.0, idea only).
        self.client = client or openai.OpenAI(api_key=api_key or "not-needed", base_url=base_url, max_retries=2,
                                              http_client=httpx.Client(transport=PinnedTransport()) if base_url else None)
        self.null_content_ok = not base_url or any(h in base_url for h in _NULL_CONTENT_OK)
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        self._usage_lock = threading.Lock()   # see secai/llm.py's LLM._usage_lock - same reason
        self.on_wait = None   # optional callback(str) told when a call is waiting out a provider limit
        self.wait_budget = TOTAL_WAIT   # seconds one call may spend waiting; 0 = fail at the first limit (key test)
        self._no_required_tool_choice = False   # set once the server has rejected tool_choice="required"

    # Weaker OpenAI-compatible models (e.g. Gemini flash) return schema-breaking JSON now and then; since the
    # output is non-deterministic, re-asking usually fixes it, so a validation failure is retried a few times
    # (with the validation error fed back) before giving up.
    _SCHEMA_ATTEMPTS = 3

    def structured(self, system: str, user: str, schema: type[T]) -> T:
        return with_retry(lambda: self._structured_once(system, user, schema), self.on_wait, budget=self.wait_budget)

    def _structured_once(self, system: str, user: str, schema: type[T]) -> T:
        # Portable structured output: ask for a JSON object and validate with Pydantic ourselves, instead of
        # the SDK's .parse() strict-json_schema helper. Real OpenAI handles .parse() fine, but other
        # OpenAI-compatible endpoints (Gemini, some gateways) answer the strict-schema path with a response
        # the SDK cannot parse (a null message), crashing the whole run. json_object mode works everywhere.
        schema_json = json.dumps(schema.model_json_schema(), ensure_ascii=False)
        system_full = (f"{system}\n\n{DEFENSIVE_CONTEXT}\n\n"
                       "Reply with ONE JSON object only - no markdown, no code fences, no prose - that "
                       f"validates against this JSON Schema. Every required field must be present on every "
                       f"item:\n{schema_json}")
        messages = [{"role": "system", "content": system_full}, {"role": "user", "content": user}]
        last_error: ValidationError | None = None
        for attempt in range(self._SCHEMA_ATTEMPTS):
            try:
                response = self.client.chat.completions.create(
                    model=self.model, messages=messages, response_format={"type": "json_object"},
                )
            except openai.AuthenticationError as e:
                raise LLMError("Provider authentication failed - check the API key in Settings") from e
            except openai.RateLimitError as e:
                raise rate_limit_error(e, "Provider") from e
            except openai.APIStatusError as e:
                if e.status_code == 400 and ("failed_generation" in str(e.body or e.message) + str(e.message)
                                              or "Failed to generate JSON" in str(e.message)):
                    # the provider's own JSON-mode check rejected what the model wrote: a flake like a schema miss
                    last_error = None
                    if attempt < self._SCHEMA_ATTEMPTS - 1:
                        continue
                    raise LLMError("The model repeatedly failed to produce valid JSON for this request") from e
                raise (LLMTransient(f"Provider error {e.status_code}: {e.message}", retry_after(e))
                       if e.status_code >= 500 else LLMError(f"Provider error {e.status_code}: {e.message}")) from e
            except openai.APIConnectionError as e:
                raise LLMTransient("Cannot reach the provider - check the base URL and that the server is running") from e

            with self._usage_lock:
                self.usage["calls"] += 1
                if response.usage:  # some local servers omit usage
                    self.usage["input_tokens"] += response.usage.prompt_tokens or 0
                    self.usage["output_tokens"] += response.usage.completion_tokens or 0

            choice = response.choices[0]
            message = choice.message
            if message is None:
                # A null message with finish_reason "stop" is NOT a documented refusal signal anywhere in
                # the OpenAI spec - in practice (confirmed against Gemini's OpenAI-compatible endpoint)
                # it is sometimes a genuine decline, but sometimes just that one request flaking; the exact
                # same request immediately retried can come back with a full, valid answer. Since a true
                # decline is rare and a flake is not, treat it like a re-askable failure (same budget as a
                # schema-validation miss) instead of giving up on the first empty message; only report it
                # as a refusal once every attempt comes back empty.
                if attempt < self._SCHEMA_ATTEMPTS - 1:
                    continue
                raise LLMRefusal("empty response")
            if getattr(message, "refusal", None):
                raise LLMRefusal(None)
            if choice.finish_reason == "content_filter":
                raise LLMRefusal("content_filter")
            if choice.finish_reason == "length":
                raise LLMTruncated("Output hit the token limit - split the input into smaller batches")
            content = _strip_fences(message.content or "")
            if not content:
                raise LLMError("Model returned no content")
            try:
                return schema.model_validate_json(content)
            except ValidationError as e:
                last_error = e  # re-ask, showing the model exactly what it got wrong
                messages += [{"role": "assistant", "content": content},
                             {"role": "user", "content": "That JSON did not match the schema: "
                              f"{e.error_count()} errors - {'; '.join(str(x) for x in e.errors()[:5])}. "
                              "Return the corrected JSON object only."}]
        raise LLMError(f"Model returned output that does not match the expected schema after "
                       f"{self._SCHEMA_ATTEMPTS} attempts: {last_error.error_count() if last_error else 0} errors")

    def agent_turn(self, system: str, history: list[dict], tools: list, require_tool: bool = False):
        """`require_tool=True` sends `tool_choice: "required"`: the reply must be a tool call. AgentLoop asks for it
        after a turn that came back as plain text - gemini-3.5-flash did that from its first turn in 2 of 4 XBOW
        runs (2026-12-12), and plain-text nudges did not bring it back. A server that rejects the parameter
        (some local servers) is asked again without it, once per instance."""
        from .agent import ToolCall, Turn
        kwargs = dict(model=self.model, messages=_openai_messages(f"{system}\n\n{DEFENSIVE_CONTEXT}", history, self.null_content_ok),
                      tools=[{"type": "function", "function": {"name": t.name, "description": t.description,
                                                                "parameters": t.schema}} for t in tools])
        try:
            if require_tool and not self._no_required_tool_choice:
                try:
                    response = self.client.chat.completions.create(**kwargs, tool_choice="required")
                except openai.BadRequestError as e:
                    if "tool_choice" not in str(e.body or e.message):
                        raise
                    self._no_required_tool_choice = True
                    response = self.client.chat.completions.create(**kwargs)
            else:
                response = self.client.chat.completions.create(**kwargs)
        except openai.AuthenticationError as e:
            raise LLMError("Provider authentication failed - check the API key in Settings") from e
        except openai.RateLimitError as e:
            raise rate_limit_error(e, "Provider") from e
        except openai.APIStatusError as e:
            body = str(e.body or e.message)
            if e.status_code == 400 and any(k in body for k in ("tool call validation", "tool_use_failed",
                                                                 "failed_generation", "Failed to call a function")):
                raise LLMBadToolCall(body[:600]) from e
            cls = LLMTransient if e.status_code >= 500 else LLMError
            raise cls(f"Provider error {e.status_code}: {e.message}") from e
        except openai.APIConnectionError as e:
            raise LLMTransient("Cannot reach the provider - check the base URL and that the server is running") from e
        with self._usage_lock:
            self.usage["calls"] += 1
            if response.usage:
                self.usage["input_tokens"] += response.usage.prompt_tokens or 0
                self.usage["output_tokens"] += response.usage.completion_tokens or 0
        choice = response.choices[0]
        message = choice.message
        if message is None or getattr(message, "refusal", None) or choice.finish_reason == "content_filter":
            raise LLMRefusal(None)
        if choice.finish_reason == "length":  # usually a long submit_result: the model can retry shorter
            raise LLMBadToolCall("your reply was cut off because it was too long. Be concise: one short sentence "
                                 "per rationale/evidence field, no repetition, and submit again")
        calls = []
        for c in message.tool_calls or []:
            try:
                args = json.loads(c.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}  # the tool reports the missing arguments back to the model
            # Gemini 3 (OpenAI-compatible endpoint) rejects the next request unless this comes back verbatim
            extra = getattr(c, "extra_content", None) or (getattr(c, "model_extra", None) or {}).get("extra_content")
            calls.append(ToolCall(c.id, c.function.name, args if isinstance(args, dict) else {}, extra))
        return Turn(message.content or "", calls,
                    usage=((response.usage.prompt_tokens or 0, response.usage.completion_tokens or 0) if response.usage else None))


# Hosts known to accept `content: null` on an assistant message that carries tool calls (the OpenAI spec allows it). Others (Ollama, vLLM,
# LM Studio, ...) may refuse it: Ollama answers 400 "invalid message content type: <nil>" (measured with ollama 0.40.14), so they get "".
_NULL_CONTENT_OK = ("api.openai.com", "googleapis.com")


def _openai_messages(system: str, history: list[dict], null_content_ok: bool = True) -> list[dict]:
    """Neutral agent history (see secai/agent.py) -> chat-completions messages."""
    out: list[dict] = [{"role": "system", "content": system}]
    for h in history:
        if h["role"] == "user":
            out.append({"role": "user", "content": h["text"]})
        elif h["role"] == "assistant":
            m: dict = {"role": "assistant", "content": h["text"] or (None if null_content_ok else "")}
            if h["calls"]:
                m["tool_calls"] = [{"id": c["id"], "type": "function", "function": {
                    "name": c["name"], "arguments": json.dumps(c["input"])},
                    **({"extra_content": c["extra"]} if c.get("extra") else {})} for c in h["calls"]]
            out.append(m)
        else:
            out += [{"role": "tool", "tool_call_id": r["id"], "content": r["content"]} for r in h["results"]]
    return out
