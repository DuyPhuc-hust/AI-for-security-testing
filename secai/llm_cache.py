"""Record and replay every model call, so a scarce quota is never spent twice on the same question.

A change to the code that CHECKS a model's answer (the evidence check, the demotion guard, the report, a scoring script) needs the answer again, not a new one. Without a cache each such change
costs the whole run: on a free tier of 20 to 500 requests a day that is the difference between measuring and waiting for tomorrow. With it, `--llm-cache DIR` answers a repeated call from disk,
and `--replay` refuses to call the model at all, so a re-scoring can be run offline and is byte-identical to the first run.

What is stored: a hash of the call (model, system text, user text or agent history, tool list, schema) and the model's answer, with its token counts. The prompt itself is NOT stored: it may hold code
from a repository under review, which is untrusted and may be private. Answers are written atomically (temp file then rename), so a run that is killed leaves no half-written entry.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from .llm import LLMError

CACHE, REPLAY = "cache", "replay"


class ReplayMiss(LLMError):
    """In replay mode, the call was never recorded: the model is not called to make one up."""


def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")).hexdigest()


class CachedLLM:
    """Wraps any LLM object (`structured`, `agent_turn`) with a disk cache; everything else (usage, model, provider, wait settings) is passed through."""

    def __init__(self, inner, directory: str | Path, mode: str = CACHE):
        if mode not in (CACHE, REPLAY):
            raise ValueError(f"mode must be {CACHE!r} or {REPLAY!r}")
        self._inner, self._dir, self._mode = inner, Path(directory), mode
        self._dir.mkdir(parents=True, exist_ok=True)
        self.cache_stats = {"hits": 0, "misses": 0}

    def __getattr__(self, name):                         # usage, model, provider, on_wait, wait_budget, ...
        return getattr(self._inner, name)

    def __setattr__(self, name, value):
        if name in ("_inner", "_dir", "_mode", "cache_stats"):
            object.__setattr__(self, name, value)
        else:
            setattr(self._inner, name, value)

    # -------------------------------------------------------------------- storage
    def _path(self, key: str) -> Path:
        return self._dir / f"{key}.json"

    def _read(self, key: str) -> dict | None:
        try:
            return json.loads(self._path(key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _write(self, key: str, body: dict) -> None:
        fd, tmp = tempfile.mkstemp(dir=self._dir, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(body, fh, ensure_ascii=False)
        os.replace(tmp, self._path(key))

    def _lookup(self, key: str, what: str):
        entry = self._read(key)
        if entry is not None:
            self.cache_stats["hits"] += 1
            return entry
        if self._mode == REPLAY:
            raise ReplayMiss(f"replay: this {what} call was not recorded in {self._dir} (key {key[:12]}); run once without --replay to record it")
        self.cache_stats["misses"] += 1
        return None

    def _model(self) -> str:
        return str(getattr(self._inner, "model", ""))

    # -------------------------------------------------------------------- the two calls
    def structured(self, system: str, user: str, schema):
        key = _digest("structured", self._model(), system, user, schema.__name__, schema.model_json_schema())
        entry = self._lookup(key, "structured")
        if entry is not None:
            return schema.model_validate(entry["answer"])
        answer = self._inner.structured(system, user, schema)
        self._write(key, {"kind": "structured", "model": self._model(), "schema": schema.__name__, "answer": answer.model_dump(mode="json"), "usage": getattr(self._inner, "usage", None)})
        return answer

    def agent_turn(self, system: str, history: list[dict], tools: list, require_tool: bool = False):
        from .agent import ToolCall, Turn
        parts = ["agent_turn", self._model(), system, history, [(t.name, t.description, t.schema) for t in tools]]
        key = _digest(*parts, "require_tool") if require_tool else _digest(*parts)   # earlier cache keys stay valid
        entry = self._lookup(key, "agent turn")
        if entry is not None:
            return Turn(entry["text"], [ToolCall(c["id"], c["name"], c["input"], c.get("extra")) for c in entry["calls"]])
        turn = (self._inner.agent_turn(system, history, tools, require_tool=True) if require_tool
                else self._inner.agent_turn(system, history, tools))
        self._write(key, {"kind": "agent_turn", "model": self._model(), "text": turn.text,
                          "calls": [{"id": c.id, "name": c.name, "input": c.input, "extra": c.extra} for c in turn.calls]})
        return turn


def wrap_from_environment(llm):
    """`SECAI_LLM_CACHE=<dir>` turns the cache on, `SECAI_LLM_CACHE_MODE=replay` makes a miss an error. Used by Settings.make_llm, so the command line, the web app and the evaluation scripts share it."""
    directory = os.environ.get("SECAI_LLM_CACHE")
    if not directory:
        return llm
    return CachedLLM(llm, directory, REPLAY if os.environ.get("SECAI_LLM_CACHE_MODE", "").lower() == REPLAY else CACHE)
