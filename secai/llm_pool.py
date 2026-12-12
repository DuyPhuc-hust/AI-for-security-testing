"""LLM failover - adapted from ARTEX's `llmpool` package (`health.go`'s circuit breaker, `pool.go`'s ordered-
chain failover; AGPL-3.0, BaaRai/ARTEX, see THIRD_PARTY_NOTICES.md). Ported because secai has hit exactly the
problem this solves - a single configured key/provider running out of its daily quota mid-run with nothing to
fall back to (project memory records this happening twice during real measurement runs).

Opt-in: `SECAI_LLM_FALLBACK` (a JSON array of `{"provider", "model", "base_url", "api_key_env"}` profiles,
each naming an ENV VAR to read its key from - never a raw key value in the config itself, keeping secai's
"keys via env only" convention). The primary provider/model/key `Settings` already resolves is always the
chain's head; unset `SECAI_LLM_FALLBACK` (the default) changes nothing at all - `Settings.make_llm` returns
the bare single LLM exactly as before.

Not ported, and why:
  - Postgres-backed breaker-state persistence across restarts (ARTEX's `Registry.persist`/`forget`) - a
    long-running SERVER's concern; secai's breaker lives only as long as one `secai` process, which is
    exactly as long as the scan/review it is protecting needs it to.
  - Context-window pre-filtering (`estimateTokens`) - secai's `LLM`/`OpenAICompatLLM` carry no per-member
    context-window metadata to filter on, and this project's own step/token budgets already bound request
    size well before a provider's window would matter.
  - The streaming-specific "only fail over before the first event reaches the caller" nuance - secai's
    `structured()`/`agent_turn()` calls are atomic from the caller's point of view (like ARTEX's own
    `Complete`, not its `Stream`), so only that simpler half of `pool.go` applies here.
  - Load-spreading rotation across equal-priority members - ARTEX rotates to spread THROUGHPUT across many
    concurrent tasks sharing one pool; secai's only concurrency (`--worker-concurrency`, a handful of planner
    workers) is too small to need it. The breaker itself is locked for that case.
  - The hard/soft failure split's EXACT signal: ARTEX reads an HTTP status code the SDK's error text carries.
    secai's own `quota_exhausted()` (secai/llm.py) already classifies "daily/billing quota gone" from the
    error message text more precisely than a bare status code could (a 429 is also what an ordinary per-
    minute rate limit raises, and that one SHOULD recover well within the cooldown ladder) - reused as the
    hard-failure signal here instead of re-deriving one from scratch.

Ported: the breaker itself (soft-trip after N consecutive non-quota failures vs hard-trip immediately on a
quota_exhausted one, the 1/5/30-minute cooldown ladder) and the ordered-chain failover loop (skip a member
whose breaker is open, try the next in order; any success clears that member's breaker)."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from .llm import LLMBadToolCall, LLMError, LLMRefusal, LLMTransient, LLMTruncated, quota_exhausted

_BACKOFF = (60.0, 300.0, 1800.0)   # 1 / 5 / 30 minutes, last rung repeats - ARTEX's own ladder
_SOFT_TRIP_AFTER = 3               # consecutive non-hard failures before a member's breaker opens


@dataclass
class _BreakerState:
    fails: int = 0
    trips: int = 0
    open_until: float = 0.0
    last_error: str = ""

    def open(self, now: float) -> bool:
        return now < self.open_until


class CircuitBreaker:
    """One registry shared by every member of a pool for the lifetime of one secai process - see module
    docstring for why no cross-process persistence is needed here."""

    def __init__(self) -> None:
        self._state: dict[int, _BreakerState] = {}
        # Several worker threads (secai scan --agent --planner --worker-concurrency N>1) can share ONE
        # LLMPool/Registry when SECAI_LLM_FALLBACK is configured; st.fails += 1 is a read-modify-write that
        # is not safe under the GIL on its own, and iterating self._state (snapshot) while another thread
        # inserts a new key via setdefault could race too.
        self._lock = threading.Lock()

    def is_open(self, member_id: int, now: float | None = None) -> bool:
        with self._lock:
            st = self._state.get(member_id)
            return st is not None and st.open(now if now is not None else time.monotonic())

    def record_pass(self, member_id: int) -> None:
        with self._lock:
            self._state.pop(member_id, None)

    def record_trip(self, member_id: int, err_msg: str, hard: bool) -> bool:
        """Returns whether THIS failure opened the breaker (so a caller can log it once)."""
        with self._lock:
            st = self._state.setdefault(member_id, _BreakerState())
            st.fails += 1
            st.last_error = err_msg
            if hard or st.fails >= _SOFT_TRIP_AFTER:
                st.trips += 1
                st.open_until = time.monotonic() + _BACKOFF[min(st.trips - 1, len(_BACKOFF) - 1)]
                st.fails = 0
                return True
            return False

    def snapshot(self) -> dict[int, _BreakerState]:
        with self._lock:
            return dict(self._state)


class LLMPoolExhausted(LLMError):
    """Every member of the failover chain failed for this one call."""


class LLMPool:
    """An `LLM`/`OpenAICompatLLM`-shaped object (same `structured`/`agent_turn`/`usage` surface) that tries
    `members` in order, skipping any whose breaker is currently open, failing over to the next on an LLMError.
    A single-member pool just behaves like that one member - see `Settings.make_llm`, which only builds a Pool
    at all when `SECAI_LLM_FALLBACK` names at least one extra profile."""

    def __init__(self, members: list, names: list[str] | None = None) -> None:
        if not members:
            raise ValueError("LLMPool needs at least one member")
        self.members = list(members)
        self.names = names or [getattr(m, "model", f"member{i}") for i, m in enumerate(members)]
        self.breaker = CircuitBreaker()
        self._last_used = 0   # index into members/names of whoever most recently actually answered

    @property
    def usage(self) -> dict:
        out = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        for m in self.members:
            u = getattr(m, "usage", {})
            for k in out:
                out[k] += u.get(k, 0)
        return out

    @property
    def model(self) -> str:
        return getattr(self.members[self._last_used], "model", self.names[self._last_used])

    @property
    def provider(self) -> str:
        return getattr(self.members[self._last_used], "provider", "")

    @property
    def client(self):
        """The raw SDK client of whoever most recently answered (the primary, before any call) - so
        `Settings.check_connection`'s `llm.client.models.list(...)` keeps working unchanged against a Pool,
        checking the one profile `Settings.test()` cares about verifying."""
        return self.members[self._last_used].client

    @property
    def wait_budget(self):
        return getattr(self.members[0], "wait_budget", None)

    @wait_budget.setter
    def wait_budget(self, value) -> None:
        for m in self.members:
            m.wait_budget = value

    @property
    def on_wait(self):
        return getattr(self.members[0], "on_wait", None)

    @on_wait.setter
    def on_wait(self, value) -> None:
        for m in self.members:
            m.on_wait = value

    def _order(self) -> list[int]:
        now = time.monotonic()
        open_ids = [i for i in range(len(self.members)) if not self.breaker.is_open(i, now)]
        return open_ids or [0]   # last resort: probe the head rather than refuse to even try

    def _call(self, name: str, *args, **kwargs):
        """Errors are not all provider failures (found 2026-12-07; before, every LLMError tripped the breaker and
        surfaced as LLMPoolExhausted, so AgentLoop's own handling never saw what really happened):
        - LLMBadToolCall / LLMTruncated describe the MODEL's last output; the caller feeds them back to the model.
          Re-raised as they are, no failover, no trip - a healthy member is not taken out for a malformed call.
        - LLMRefusal: the next member may answer; no trip. If every member refuses, the refusal itself is
          raised, so AgentLoop can salvage what the run gathered.
        - Anything else (rate limit, 5xx, quota, auth) trips the breaker and fails over. If the last member's
          failure was transient it is re-raised as LLMTransient, so with_retry can still wait and retry."""
        last: Exception | None = None
        order = self._order()
        refusals = 0
        for pos, i in enumerate(order):
            try:
                result = getattr(self.members[i], name)(*args, **kwargs)
            except (LLMBadToolCall, LLMTruncated):
                self._last_used = i
                raise
            except LLMRefusal as e:
                last, refusals = e, refusals + 1
                continue
            except LLMError as e:
                last = e
                self.breaker.record_trip(i, str(e)[:300], hard=quota_exhausted(str(e)))
                continue
            self.breaker.record_pass(i)
            self._last_used = i
            return result
        if isinstance(last, (LLMRefusal, LLMTransient)) and (refusals == len(order) or isinstance(last, LLMTransient)):
            raise last
        raise LLMPoolExhausted(f"every LLM profile in the failover chain failed ({len(order)} tried): {last}") from last

    def structured(self, system: str, user: str, schema):
        return self._call("structured", system, user, schema)

    def agent_turn(self, system: str, history: list[dict], tools: list, require_tool: bool = False):
        if require_tool:
            return self._call("agent_turn", system, history, tools, require_tool=True)
        return self._call("agent_turn", system, history, tools)
