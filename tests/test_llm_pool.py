"""secai/llm_pool.py - LLM failover, adapted from ARTEX's llmpool package. Pure unit tests over fake members,
no real network: CircuitBreaker's soft/hard trip rules and the ordered-chain failover loop are plain code with
no provider involved."""

import pytest

from secai.llm import LLMError
from secai.llm_pool import CircuitBreaker, LLMPool, LLMPoolExhausted


class FakeMember:
    """A minimal LLM/OpenAICompatLLM stand-in: `responses` is a queue of return VALUES or Exception
    INSTANCES to raise, consumed one per `structured`/`agent_turn` call."""

    def __init__(self, name, responses, provider="fake"):
        self.model, self.provider = name, provider
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        self.wait_budget = 1800.0
        self.on_wait = None
        self._responses = list(responses)

    def _answer(self):
        self.usage["calls"] += 1
        self.usage["input_tokens"] += 5
        self.usage["output_tokens"] += 2
        r = self._responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    def structured(self, system, user, schema):
        return self._answer()

    def agent_turn(self, system, history, tools):
        return self._answer()


def test_pool_uses_the_head_member_when_it_succeeds():
    head, backup = FakeMember("head", ["ok"]), FakeMember("backup", ["should not be used"])
    pool = LLMPool([head, backup])
    assert pool.structured("s", "u", None) == "ok"
    assert pool.model == "head" and backup.usage["calls"] == 0


def test_pool_falls_over_to_the_next_member_on_an_llmerror():
    head = FakeMember("head", [LLMError("transient failure")])
    backup = FakeMember("backup", ["ok from backup"])
    pool = LLMPool([head, backup])
    assert pool.structured("s", "u", None) == "ok from backup"
    assert pool.model == "backup" and pool.provider == "fake"


def test_pool_raises_llmpoolexhausted_when_every_member_fails():
    head = FakeMember("head", [LLMError("down")])
    backup = FakeMember("backup", [LLMError("also down")])
    pool = LLMPool([head, backup])
    with pytest.raises(LLMPoolExhausted):
        pool.structured("s", "u", None)


def test_quota_exhausted_trips_the_breaker_on_the_first_failure_not_the_third():
    head = FakeMember("head", [LLMError("daily quota exceeded")])
    backup = FakeMember("backup", ["answers for head"])
    pool = LLMPool([head, backup])
    assert pool.structured("s", "u", None) == "answers for head"
    assert pool.breaker.is_open(0)        # head's breaker opened after just ONE hard (quota) failure
    assert backup.usage["calls"] == 1     # exactly one real fallback call was made, not a retry loop


def test_an_ordinary_llmerror_needs_three_consecutive_failures_to_open_the_breaker():
    head = FakeMember("head", [LLMError("e1"), LLMError("e2")])
    backup = FakeMember("backup", ["b1", "b2", "b3"])
    pool = LLMPool([head, backup])
    for _ in range(2):
        pool.structured("s", "u", None)   # each time: head fails (soft), backup answers
    assert not pool.breaker.is_open(0)    # 2 consecutive: still under the soft-trip threshold
    head._responses.append(LLMError("e3"))
    pool.structured("s", "u", None)       # the 3rd consecutive soft failure trips it
    assert pool.breaker.is_open(0)


def test_a_success_clears_an_open_breaker_so_the_member_can_be_tried_again():
    head = FakeMember("head", [LLMError("daily quota exceeded")])
    backup = FakeMember("backup", ["ok"])
    pool = LLMPool([head, backup])
    pool.structured("s", "u", None)
    assert pool.breaker.is_open(0)
    pool.breaker._state[0].open_until = 0   # simulate the cooldown having elapsed
    head._responses.append("head is back")
    assert pool.structured("s", "u", None) == "head is back"
    assert not pool.breaker.is_open(0)


def test_a_member_whose_breaker_is_open_is_skipped_without_being_called():
    head = FakeMember("head", [])   # empty queue: calling it would raise IndexError
    backup = FakeMember("backup", ["ok"])
    pool = LLMPool([head, backup])
    pool.breaker.record_trip(0, "daily quota exceeded", hard=True)
    assert pool.structured("s", "u", None) == "ok"   # head never consulted


def test_usage_is_the_sum_across_every_member():
    head = FakeMember("head", [LLMError("x")])
    backup = FakeMember("backup", ["ok from backup"])
    pool = LLMPool([head, backup])
    pool.structured("s", "u", None)
    # BOTH attempts really happened (head's failed one, then backup's successful one) - a failed call is
    # still a real, billed attempt, so it counts too.
    assert pool.usage["calls"] == 2 and pool.usage["input_tokens"] == 10


def test_wait_budget_setter_propagates_to_every_member():
    head, backup = FakeMember("head", []), FakeMember("backup", [])
    pool = LLMPool([head, backup])
    pool.wait_budget = 0
    assert head.wait_budget == 0 and backup.wait_budget == 0


def test_circuit_breaker_in_isolation():
    b = CircuitBreaker()
    assert not b.is_open(1)
    assert b.record_trip(1, "e1", hard=False) is False
    assert b.record_trip(1, "e2", hard=False) is False
    assert b.record_trip(1, "e3", hard=False) is True   # 3rd consecutive soft failure trips it
    assert b.is_open(1)
    b.record_pass(1)
    assert not b.is_open(1)
