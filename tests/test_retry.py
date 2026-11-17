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


# Found by review, 2026-11-17: `status_code == 400 and X or Y` parses as `(status_code == 400 and X) or Y`, so a
# genuine 5xx whose body happens to contain "Failed to generate JSON" (plausible from a proxy that itself tried
# JSON-mode enforcement) was misrouted into the zero-backoff "flaky JSON, retry up to 3 times" branch instead of
# LLMTransient's backoff/quota-aware retry - losing the real error and the correct retry behaviour for it.
def test_a_500_whose_body_mentions_failed_json_is_still_transient_not_a_json_retry():
    import openai, httpx
    from pydantic import BaseModel
    from secai.providers import OpenAICompatLLM

    class Out(BaseModel):
        x: int

    class Completions:
        def create(self, **kw):
            req = httpx.Request("POST", "http://x")
            raise openai.InternalServerError("Failed to generate JSON. Please adjust your prompt.",
                                             response=httpx.Response(500, request=req), body=None)

    llm = OpenAICompatLLM("m", client=type("C", (), {"chat": type("C2", (), {"completions": Completions()})()})())
    with pytest.raises(LLMTransient):      # the classification itself, not structured()'s real backoff/retry on top of it
        llm._structured_once("s", "u", Out)


@pytest.mark.parametrize("msg", [
    "Rate limit reached ... on tokens per day (TPD): Limit 100000",          # Groq
    "You exceeded your current quota, check your plan and billing details",   # OpenAI
    '{"error_code": "enforced_spend_limit_reached"}',                        # Anthropic spend cap
    "Your credit balance is too low to access the API",
])
def test_hard_limits_are_not_waited_for(msg):
    assert quota_exhausted(msg)


def test_per_minute_limits_are_waited_for():
    assert not quota_exhausted("Rate limit reached on tokens per minute (TPM): try again in 6s")


def test_review_checkpoint_resumes_without_asking_the_model_again(tmp_path):
    from pathlib import Path
    from secai.code_scan import scan_code
    from secai.models import TriageBatch

    src = tmp_path / "proj"
    src.mkdir()
    for n in ("a.py", "b.py", "c.py"):
        (src / n).write_text(f"def f():\n    return '{n}'\n")

    class LLM:
        model, usage = "m", {"input_tokens": 0, "output_tokens": 0, "calls": 0}

        def __init__(self, die_at=None):
            self.calls, self.die_at = 0, die_at

        def structured(self, system, user, schema):
            self.calls += 1
            if self.calls == self.die_at:
                raise LLMError("quota exhausted")
            return TriageBatch(entry_points=[], verdicts=[], new_issues=[])

    ck = tmp_path / "ck"
    kw = dict(use_semgrep=False, use_bandit=False, use_secrets=False, checkpoint=ck)
    first = LLM(die_at=3)
    with pytest.raises(LLMError):
        scan_code(src, llm=first, **kw)
    assert len(list(ck.glob("*.json"))) == 2                       # the two finished files were kept
    second = LLM()
    scan_code(src, llm=second, **kw)
    assert second.calls == 1                                        # only the file that failed is asked again
    third = LLM()
    scan_code(src, llm=third, **kw)
    assert third.calls == 0
    (src / "a.py").write_text("def f():\n    return 'changed'\n")   # a changed file is never served from the cache
    fourth = LLM()
    scan_code(src, llm=fourth, **kw)
    assert fourth.calls == 1


def test_a_file_whose_answer_is_cut_off_is_skipped_not_fatal(tmp_path):
    from secai.code_scan import scan_code
    from secai.llm import LLMTruncated
    from secai.models import TriageBatch

    src = tmp_path / "p"
    src.mkdir()
    (src / "big.py").write_text("x = 1\n")
    (src / "ok.py").write_text("y = 2\n")

    class LLM:
        model, usage = "m", {"input_tokens": 0, "output_tokens": 0, "calls": 0}

        def structured(self, system, user, schema):
            if "big.py" in user:
                raise LLMTruncated("Output hit the token limit")
            return TriageBatch(entry_points=[], verdicts=[], new_issues=[])

    result = scan_code(src, llm=LLM(), use_semgrep=False, use_bandit=False, use_secrets=False)
    assert any("big.py" in s and "cut off" in s for s in result.skipped_files)
    assert not any("ok.py" in s for s in result.skipped_files)
