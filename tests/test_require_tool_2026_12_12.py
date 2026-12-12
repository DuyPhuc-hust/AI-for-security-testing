"""2026-12-12: gemini-3.5-flash, in 2 of 4 XBOW runs, never engaged the tools - XBEN-005-24 answered in plain text three
times and the run aborted; the XBEN-006-24 repeat submitted an empty report having sent nothing. Fixes: after a plain-text
reply the next turn forces a tool call (tool_choice "required"), the plain-text replies are kept for diagnosis, and the
single-loop scan refuses a submission before any request was sent."""
from __future__ import annotations

import types

import httpx
import openai

from secai.agent import AgentLoop, ToolCall, Turn, trace_data, trace_markdown
from secai.agents import scan_gate
from secai.models import ScanReport
from secai.providers import OpenAICompatLLM


def _client(create):
    return types.SimpleNamespace(chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=create)))


def _response():
    msg = types.SimpleNamespace(content="", tool_calls=[], refusal=None)
    return types.SimpleNamespace(usage=None, choices=[types.SimpleNamespace(message=msg, finish_reason="stop")])


def test_require_tool_sends_tool_choice_required_and_plain_turns_do_not():
    seen = []

    def create(**kw):
        seen.append(kw.get("tool_choice"))
        return _response()

    llm = OpenAICompatLLM("m", client=_client(create))
    llm.agent_turn("s", [{"role": "user", "text": "go"}], [])
    llm.agent_turn("s", [{"role": "user", "text": "go"}], [], require_tool=True)
    assert seen == [None, "required"]


def test_a_server_that_rejects_tool_choice_is_asked_again_without_it_and_not_asked_twice():
    seen = []

    def create(**kw):
        seen.append(kw.get("tool_choice"))
        if kw.get("tool_choice"):
            req = httpx.Request("POST", "http://x")
            raise openai.BadRequestError("bad", response=httpx.Response(400, request=req),
                                         body={"error": "tool_choice 'required' is not supported"})
        return _response()

    llm = OpenAICompatLLM("m", client=_client(create))
    llm.agent_turn("s", [{"role": "user", "text": "go"}], [], require_tool=True)
    llm.agent_turn("s", [{"role": "user", "text": "go"}], [], require_tool=True)
    assert seen == ["required", None, None]


class _TextThenToolLLM:
    """Replies in plain text first (as gemini-3.5-flash did), then submits - recording require_tool per turn."""

    def __init__(self):
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        self.required = []

    def agent_turn(self, system, history, tools, require_tool=False):
        self.required.append(require_tool)
        if len(self.required) == 1:
            return Turn("I will start by mapping the application.", [])
        return Turn("", [ToolCall("c1", "submit_result", {"answer": "done"})])


def test_agent_loop_forces_a_tool_call_after_a_plain_text_reply_and_keeps_the_text():
    from pydantic import BaseModel

    class Out(BaseModel):
        answer: str

    llm = _TextThenToolLLM()
    run = AgentLoop(llm, tools=[]).run("system", "task", Out)
    assert llm.required == [False, True]
    assert run.result.answer == "done"
    assert run.no_tool_replies == ["I will start by mapping the application."]
    assert trace_data(run)["no_tool_replies"] == ["I will start by mapping the application."]
    assert "I will start by mapping the application." in trace_markdown(run)


def test_scripted_models_without_the_keyword_still_work():
    from pydantic import BaseModel

    class Out(BaseModel):
        answer: str

    class Old:
        usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        n = 0

        def agent_turn(self, system, history, tools):
            self.n += 1
            return Turn("thinking", []) if self.n == 1 else Turn("", [ToolCall("c", "submit_result", {"answer": "ok"})])

    assert AgentLoop(Old(), tools=[]).run("system", "task", Out).result.answer == "ok"


def test_pool_and_cache_pass_require_tool_through(tmp_path):
    from secai.llm_cache import CachedLLM
    from secai.llm_pool import LLMPool

    class Member:
        usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        model = "m"

        def __init__(self):
            self.required = []

        def agent_turn(self, system, history, tools, require_tool=False):
            self.required.append(require_tool)
            return Turn("", [])

    member = Member()
    pool = LLMPool([member])
    pool.agent_turn("s", [], [], require_tool=True)
    pool.agent_turn("s", [], [])
    assert member.required == [True, False]

    cached_member = Member()
    cache = CachedLLM(cached_member, str(tmp_path))
    cache.agent_turn("s", [], [], require_tool=True)
    cache.agent_turn("s", [], [])          # a different cache key: the forced turn is not replayed for a plain one
    assert cached_member.required == [True, False]


def test_single_loop_scan_gate_refuses_a_submission_before_any_request():
    http = types.SimpleNamespace(texts={}, oracle_results=[])
    reason = scan_gate(ScanReport(findings=[], secure_entry_points=[]), http, require_probe=True)
    assert reason and "not sent a single request" in reason
    assert scan_gate(ScanReport(findings=[], secure_entry_points=[]), http) is None          # planner workers: unchanged
    http.texts["R01"] = "HTTP 200"
    assert scan_gate(ScanReport(findings=[], secure_entry_points=[]), http, require_probe=True) is None
