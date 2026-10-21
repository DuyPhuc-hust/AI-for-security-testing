"""OpenAI-compatible provider: OpenAI itself, Azure-style gateways, and local servers such as Ollama or vLLM.

Uses the official `openai` SDK only (no multi-provider proxy library: an aggregator that holds every
provider's key is a larger supply-chain target than two thin adapters).
"""

from __future__ import annotations

from typing import TypeVar

import openai
from pydantic import BaseModel, ValidationError

from .llm import DEFENSIVE_CONTEXT, LLMError, LLMRefusal

T = TypeVar("T", bound=BaseModel)


class OpenAICompatLLM:
    provider = "openai"

    def __init__(self, model: str, base_url: str | None = None, api_key: str | None = None,
                 client: openai.OpenAI | None = None):
        self.model = model
        # Local servers (Ollama, vLLM) ignore the key but the SDK insists on a non-empty one.
        self.client = client or openai.OpenAI(api_key=api_key or "not-needed", base_url=base_url, max_retries=2)
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}

    def structured(self, system: str, user: str, schema: type[T]) -> T:
        try:
            response = self.client.chat.completions.parse(
                model=self.model,
                messages=[{"role": "system", "content": f"{system}\n\n{DEFENSIVE_CONTEXT}"},
                          {"role": "user", "content": user}],
                response_format=schema,
            )
        except openai.ContentFilterFinishReasonError as e:
            raise LLMRefusal("content_filter") from e
        except openai.LengthFinishReasonError as e:
            raise LLMError("Output hit the token limit - split the input into smaller batches") from e
        except openai.AuthenticationError as e:
            raise LLMError("Provider authentication failed - check the API key in Settings") from e
        except openai.RateLimitError as e:
            raise LLMError("Provider rate limit hit - retry later") from e
        except openai.APIStatusError as e:
            raise LLMError(f"Provider error {e.status_code}: {e.message}") from e
        except openai.APIConnectionError as e:
            raise LLMError("Cannot reach the provider - check the base URL and that the server is running") from e
        except ValidationError as e:
            raise LLMError(f"Model returned output that does not match the expected schema: {e.error_count()} errors") from e

        self.usage["calls"] += 1
        if response.usage:  # some local servers omit usage
            self.usage["input_tokens"] += response.usage.prompt_tokens or 0
            self.usage["output_tokens"] += response.usage.completion_tokens or 0

        choice = response.choices[0]
        if choice.message.refusal:
            raise LLMRefusal(None)
        if choice.message.parsed is None:
            raise LLMError("Model returned no parseable structured output")
        return choice.message.parsed
