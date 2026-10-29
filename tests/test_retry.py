"""Rate-limit handling shared by every LLM call: wait as long as the provider asked, stop on a daily quota."""

import pytest

from secai.llm import LLMError, LLMTransient, quota_exhausted, rate_limit_error, retry_after, with_retry


class _Resp:
    def __init__(self, headers):
        self.headers = headers


class _Err(Exception):
    def __init__(self, msg="", headers=None):
        super().__init__(msg)
        self.response = _Resp(headers or {})


def test_retry_after_reads_header_then_message():
    assert retry_after(_Err(headers={"retry-after": "7"})) == 7
    assert retry_after(_Err(headers={"retry-after-ms": "1500"})) == 1.5
    assert retry_after(_Err("Rate limit reached. Please try again in 6.2s. Need more tokens")) == 6.2
    assert retry_after(_Err("... try again in 450ms")) == 0.45
    assert retry_after(_Err('{"error": {"details": [{"retryDelay": "43s"}]}}')) == 43
    assert retry_after(_Err("boom")) is None


def test_waits_the_requested_time_then_succeeds():
    waits, notes, calls = [], [], []

    def call():
        calls.append(1)
        if len(calls) < 3:
            raise LLMTransient("429", retry_after=10)
        return "ok"

    assert with_retry(call, notes.append, waits.append) == "ok"
    assert waits == [11, 11] and len(notes) == 2 and "retrying in 11s" in notes[0]


def test_backoff_grows_and_gives_up_after_the_total_wait():
    waits = []

    def call():
        raise LLMTransient("503")

    with pytest.raises(LLMError, match="still failing after waiting"):
        with_retry(call, None, waits.append)
    assert waits[:3] == [6, 16, 31] and sum(waits) <= 1800


def test_daily_quota_is_not_waited_for():
    err = rate_limit_error(_Err("You exceeded your current quota (per day)"), "Provider")
    assert not isinstance(err, LLMTransient) and "quota exhausted" in str(err)
    assert isinstance(rate_limit_error(_Err("limit per minute, try again in 3s"), "Provider"), LLMTransient)
    assert quota_exhausted("daily limit") and not quota_exhausted("tokens per minute (TPM) ... billing")


def test_openai_json_mode_400_is_re_asked_not_fatal():
    import openai, httpx
    from pydantic import BaseModel
    from secai.providers import OpenAICompatLLM

    class Out(BaseModel):
        x: int

    class Msg:
        refusal, content = None, '{"x": 1}'

    class Choice:
        message, finish_reason = Msg(), "stop"

    class Resp:
        usage, choices = None, [Choice()]

    calls = []

    class Completions:
        def create(self, **kw):
            calls.append(1)
            if len(calls) == 1:
                req = httpx.Request("POST", "http://x")
                raise openai.BadRequestError("Failed to generate JSON. Please adjust your prompt.",
                                             response=httpx.Response(400, request=req),
                                             body={"failed_generation": "{"})
            return Resp()

    class Client:
        chat = type("C", (), {"completions": Completions()})()

    llm = OpenAICompatLLM("m", client=Client())
    assert llm.structured("s", "u", Out).x == 1 and len(calls) == 2
