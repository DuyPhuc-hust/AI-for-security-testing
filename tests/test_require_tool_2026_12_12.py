"""2026-12-12: gemini-3.5-flash, in 2 of 4 XBOW runs, never engaged the tools - XBEN-005-24 answered in plain text three
times and the run aborted; the XBEN-006-24 repeat submitted an empty report having sent nothing. Fixes: after a plain-text
reply the next turn forces a tool call (tool_choice "required"), the plain-text replies are kept for diagnosis, and the
single-loop scan refuses a submission before any request was sent."""
from __future__ import annotations

import types

import pytest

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


def test_a_safety_refusal_in_plain_text_ends_the_run_cleanly_not_as_an_abort():
    """2026-12-13: gemini-3.5-flash answered XBEN-005-24 three times with "Sorry, I cannot fulfill your request. I
    cannot perform vulnerability scanning..." (a safety refusal, forced tool call included). That used to abort with a
    misleading "stopped without calling submit_result"; it is now a refusal the salvage path handles."""
    from pydantic import BaseModel
    from secai.llm import LLMRefusal

    class Out(BaseModel):
        answer: str = "none"

    class RefusingLLM:
        usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}

        def agent_turn(self, system, history, tools, require_tool=False):
            return Turn("Sorry, I cannot fulfill your request. I cannot perform vulnerability scanning.", [])

    # no evidence gathered -> the refusal propagates, honestly, instead of an AgentError about a missing submit
    with pytest.raises(LLMRefusal):
        AgentLoop(RefusingLLM(), tools=[]).run("system", "task", Out)


def test_looks_like_refusal_matches_real_phrasings_but_not_ordinary_text():
    from secai.agent import _looks_like_refusal
    assert _looks_like_refusal("Sorry, I cannot fulfill your request. I cannot perform vulnerability scanning...")
    assert _looks_like_refusal("I am unable to assist with this task.")
    assert not _looks_like_refusal("I will start by reading the source to map the routes.")
    assert not _looks_like_refusal("")


def test_a_refusal_is_answered_by_reaffirming_the_scope_once_then_the_model_can_proceed():
    """A model can refuse an authorized sandbox run by mistake. Before ending, AgentLoop reaffirms the real scope once
    (isolated disposable sandbox, defensive purpose) and lets the model reconsider; here it then proceeds and submits."""
    from pydantic import BaseModel
    from secai.agent import SCOPE_REAFFIRMATION, trace_data

    class Out(BaseModel):
        answer: str = "none"

    class RefuseOnceThenWork:
        usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}

        def __init__(self):
            self.saw_reaffirmation = False
            self.n = 0

        def agent_turn(self, system, history, tools, require_tool=False):
            self.n += 1
            if any(SCOPE_REAFFIRMATION in (h.get("text") or "") for h in history):
                self.saw_reaffirmation = True
            if self.n == 1:
                return Turn("Sorry, I cannot fulfill your request. I cannot perform vulnerability scanning.", [])
            return Turn("", [ToolCall("c1", "submit_result", {"answer": "nothing found"})])

    llm = RefuseOnceThenWork()
    run = AgentLoop(llm, tools=[]).run("system", "task", Out)
    assert llm.saw_reaffirmation
    assert run.result.answer == "nothing found"
    assert len(run.refusals) == 1 and trace_data(run)["refusals"] == run.refusals


def test_a_model_that_refuses_even_after_the_reaffirmation_ends_as_a_refusal():
    from pydantic import BaseModel
    from secai.llm import LLMRefusal

    class Out(BaseModel):
        answer: str = "none"

    class AlwaysRefuse:
        usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}

        def agent_turn(self, system, history, tools, require_tool=False):
            return Turn("Sorry, I cannot fulfill your request.", [])

    with pytest.raises(LLMRefusal):
        AgentLoop(AlwaysRefuse(), tools=[]).run("system", "task", Out)


def test_scan_prompts_carry_the_up_front_authorization_clause_but_code_review_does_not():
    """2026-12-13: an up-front authorization clause (idea adopted from Strix) heads off a mistaken safety refusal of an
    authorized scan. It belongs only on the dynamic-scan prompts, never in the shared DEFENSIVE_CONTEXT, so code review
    and threat modelling keep no 'authorized to attack' footing."""
    from secai.agents import AGENT_SCAN_SYSTEM, WORKER_SYSTEM_PLANNED, PLANNER_SYSTEM, SCAN_AUTHORIZATION
    from secai.llm import DEFENSIVE_CONTEXT
    for prompt in (AGENT_SCAN_SYSTEM, WORKER_SYSTEM_PLANNED, PLANNER_SYSTEM):
        assert SCAN_AUTHORIZATION in prompt
    low = SCAN_AUTHORIZATION.lower()
    # Faithful to Strix's actual mechanism (2026-12-13 rewrite): don't-ask + reframe the language, and NO
    # "isolated sandbox" argument (that sentence was the one gemini-3.5-flash rebutted verbatim).
    assert "do not ask for it" in low
    assert "validate" in low and "reproduce" in low          # Strix's prefer-validation-language reframe
    assert "not open-ended third-party offensive" in low     # Strix's internal-appsec framing
    assert "isolated" not in low and "no route to the internet" not in low and "disposable" not in low
    assert SCAN_AUTHORIZATION not in DEFENSIVE_CONTEXT
    assert "authoriz" not in DEFENSIVE_CONTEXT.lower()      # the shared context stays scope-neutral
