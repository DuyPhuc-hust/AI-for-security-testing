import json

import pytest
from pydantic import BaseModel

from secai.agent import Tool, ToolCall, Turn
from secai.llm import LLMError
from secai.llm_cache import CachedLLM, ReplayMiss, wrap_from_environment


class Verdict(BaseModel):
    ok: bool
    why: str


class Other(BaseModel):
    ok: bool
    why: str


class Fake:
    """A model that counts how often it is asked and whose answer depends on the question."""
    model = "fake-1"
    provider = "openai"

    def __init__(self):
        self.calls, self.usage = 0, {"calls": 0}

    def structured(self, system, user, schema):
        self.calls += 1
        self.usage["calls"] += 1
        return schema(ok=len(user) % 2 == 0, why=f"answer to {user[:12]}")

    def agent_turn(self, system, history, tools):
        self.calls += 1
        return Turn(f"step {len(history)}", [ToolCall(f"c{len(history)}", tools[0].name, {"n": len(history)}, {"sig": "abc"})])


def test_a_repeated_call_is_answered_from_disk_and_costs_nothing(tmp_path):
    inner = Fake()
    llm = CachedLLM(inner, tmp_path)
    first = llm.structured("sys", "question one", Verdict)
    again = llm.structured("sys", "question one", Verdict)
    assert first == again and inner.calls == 1 and llm.cache_stats == {"hits": 1, "misses": 1}
    assert llm.model == "fake-1" and llm.usage["calls"] == 1                      # attributes pass through to the real model


def test_a_different_question_model_or_schema_is_a_different_call(tmp_path):
    inner = Fake()
    llm = CachedLLM(inner, tmp_path)
    llm.structured("sys", "q", Verdict)
    llm.structured("sys", "q2", Verdict)
    llm.structured("sys2", "q", Verdict)
    llm.structured("sys", "q", Other)
    inner.model = "fake-2"
    llm.structured("sys", "q", Verdict)
    assert inner.calls == 5 and len(list(tmp_path.glob("*.json"))) == 5


def test_replay_never_calls_the_model_and_names_the_call_it_does_not_have(tmp_path):
    inner = Fake()
    CachedLLM(inner, tmp_path).structured("sys", "recorded", Verdict)
    offline = Fake()
    replay = CachedLLM(offline, tmp_path, "replay")
    assert replay.structured("sys", "recorded", Verdict).why == "answer to recorded"
    with pytest.raises(ReplayMiss) as e:
        replay.structured("sys", "never asked", Verdict)
    assert offline.calls == 0 and isinstance(e.value, LLMError) and "not recorded" in str(e.value)


def test_the_prompt_is_not_stored_only_a_hash_and_the_answer(tmp_path):
    secret_code = "def f(): return 'PRIVATE-REPO-CONTENT-12345'"
    CachedLLM(Fake(), tmp_path).structured("system prompt text", secret_code, Verdict)
    text = "".join(p.read_text(encoding="utf-8") for p in tmp_path.glob("*.json"))
    assert "PRIVATE-REPO-CONTENT" not in text and "system prompt text" not in text
    entry = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert set(entry) >= {"kind", "model", "schema", "answer"}


def test_agent_turns_are_recorded_and_replayed_with_their_provider_data(tmp_path):
    tools = [Tool("read_file", "reads", {"type": "object"}, lambda a: "")]
    hist = [{"role": "user", "text": "start"}]
    inner = Fake()
    t1 = CachedLLM(inner, tmp_path).agent_turn("sys", hist, tools)
    t2 = CachedLLM(Fake(), tmp_path, "replay").agent_turn("sys", hist, tools)
    assert (t1.text, t1.calls[0].name, t1.calls[0].input, t1.calls[0].extra) == (t2.text, t2.calls[0].name, t2.calls[0].input, t2.calls[0].extra) == ("step 1", "read_file", {"n": 1}, {"sig": "abc"})
    with pytest.raises(ReplayMiss):
        CachedLLM(Fake(), tmp_path, "replay").agent_turn("sys", hist + [{"role": "user", "text": "more"}], tools)


def test_a_killed_run_leaves_no_half_written_entry_and_a_corrupt_one_is_a_miss(tmp_path):
    inner = Fake()
    llm = CachedLLM(inner, tmp_path)
    llm.structured("s", "q", Verdict)
    entry = next(tmp_path.glob("*.json"))
    entry.write_text("{not json", encoding="utf-8")                                    # e.g. a disk filled during an earlier version of the write
    llm.structured("s", "q", Verdict)
    assert inner.calls == 2 and json.loads(entry.read_text(encoding="utf-8"))["answer"]["why"] == "answer to q"
    assert not list(tmp_path.glob("*.tmp"))


def test_the_environment_switches_it_on_and_replay_on_a_wrapped_model(tmp_path, monkeypatch):
    monkeypatch.delenv("SECAI_LLM_CACHE", raising=False)
    inner = Fake()
    assert wrap_from_environment(inner) is inner
    monkeypatch.setenv("SECAI_LLM_CACHE", str(tmp_path))
    wrapped = wrap_from_environment(inner)
    assert isinstance(wrapped, CachedLLM)
    wrapped.structured("s", "q", Verdict)
    monkeypatch.setenv("SECAI_LLM_CACHE_MODE", "replay")
    with pytest.raises(ReplayMiss):
        wrap_from_environment(Fake()).structured("s", "other", Verdict)


def test_the_command_line_flags_reach_every_module_through_settings(tmp_path, monkeypatch):
    from secai.settings import Settings
    monkeypatch.setenv("SECAI_LLM_CACHE", str(tmp_path))
    monkeypatch.setenv("OPENAI_API_KEY", "k" * 20)
    s = Settings(env_key_on_custom_endpoint=True)
    s.update(provider="openai", model="m", base_url="http://127.0.0.1:9/v1")
    assert isinstance(s.make_llm(), CachedLLM)


def test_a_quota_error_names_the_limit_the_model_and_the_wait():
    """The real message of a free-tier daily limit (cut at 300 characters it used to lose this part)."""
    from secai.llm import quota_summary, rate_limit_error
    text = ("Error code: 429 - [{'error': {'code': 429, 'message': 'You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: "
            "https://aistudio.google.com/docs/rate-limits. To monitor your current usage, head to: https://ai.dev/rate-limit. \\n* Quota exceeded for metric: generativelanguage.googleapis.com/"
            "generate_content_free_tier_requests, limit: 20, model: gemini-3.6-flash, description: Generate content requests per day limit exceeded on Free Tier. See https://aistudio.google.com/docs/rate-limits.\\n"
            "Please retry in 5h47m21.654032096s.'")
    assert quota_summary(text) == "limit 20 requests per day; model gemini-3.6-flash; clears in about 5h47m21.654032096s"
    err = rate_limit_error(RuntimeError(text), "OpenAI-compatible endpoint")
    assert "quota exhausted (limit 20 requests per day; model gemini-3.6-flash" in str(err) and quota_summary("a plain 429") == ""
