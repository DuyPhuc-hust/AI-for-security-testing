"""Tests for the opt-in paced-mode gate (`SECAI_LLM_MIN_INTERVAL`) in secai.llm.

`_pace()` spaces the start of successive API requests so a long sequential run never bursts past a
shared gateway's per-minute token cap. Default off (interval 0) must be a true no-op.
"""

import secai.llm as llm


def test_pace_off_is_noop(monkeypatch):
    """Interval 0 (the default) never sleeps, however many times it is called."""
    monkeypatch.setattr(llm, "_MIN_INTERVAL", 0.0)
    slept: list[float] = []
    monkeypatch.setattr(llm.time, "sleep", lambda s: slept.append(s))
    for _ in range(5):
        llm._pace()
    assert slept == []


def test_pace_spaces_successive_calls(monkeypatch):
    """With an interval set, back-to-back calls sleep so each starts >= interval after the previous one."""
    now = [1000.0]
    slept: list[float] = []

    def fake_sleep(s: float) -> None:
        slept.append(s)
        now[0] += s  # a real sleep would advance the clock; mirror that

    monkeypatch.setattr(llm.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(llm.time, "sleep", fake_sleep)
    monkeypatch.setattr(llm, "_MIN_INTERVAL", 5.0)
    monkeypatch.setattr(llm, "_last_call_t", 0.0)

    # First call: the previous timestamp is far in the past, so no wait.
    llm._pace()
    assert slept == []

    # Second call fires immediately (clock not advanced by any real work): must wait the full interval.
    llm._pace()
    assert slept == [5.0]

    # Third call, again immediate: the gate measures from the previous *start*, so it waits the interval again.
    llm._pace()
    assert slept == [5.0, 5.0]


def test_pace_credits_elapsed_work(monkeypatch):
    """Time already spent between calls counts toward the interval; only the remainder is slept."""
    now = [1000.0]           # a real monotonic clock is far from 0, so the first call never waits
    slept: list[float] = []

    def fake_sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    monkeypatch.setattr(llm.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(llm.time, "sleep", fake_sleep)
    monkeypatch.setattr(llm, "_MIN_INTERVAL", 5.0)
    monkeypatch.setattr(llm, "_last_call_t", 0.0)

    llm._pace()               # starts at t=1000, no wait, _last_call_t = 1000
    now[0] = 1003.0           # 3s of real request work elapses before the next call
    llm._pace()              # only 5 - 3 = 2s left to wait
    assert slept == [2.0]
