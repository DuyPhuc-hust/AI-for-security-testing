"""Deterministic interpreter for Scenario/Step (secai/models.py).

No AI-authored code runs here. `op` selects one of four fixed, engine-implemented operations
(send/extract/assert/repeat); everything else is data (paths, bodies, extractor/assertion arguments).
This module has no sandbox-only dependency beyond the injected HTTP client object, so it is directly
unit-testable on the host; it is also copied into the Docker sandbox and driven by a small script there
(see SCENARIO_DRIVER in secai/dynamic_scan.py) so a scan can run multi-step scenarios for real.
"""

from __future__ import annotations

import json
import re

MAX_STEPS = 16
MAX_REPEAT = 15
_VAR_RE = re.compile(r"\{(\w+)\}")


def validate_scenario(scenario: dict) -> str | None:
    """Return a rejection reason, or None if the scenario may run. Every step may reference only ids
    declared EARLIER in the list - no forward or self references."""
    steps = scenario.get("steps") or []
    if not steps:
        return "scenario has no steps"
    seen: list[str] = []
    effective = 0
    for step in steps:
        sid, op = step.get("id"), step.get("op")
        if not sid or sid in seen:
            return f"duplicate or missing step id: {sid!r}"
        if op == "extract":
            ex = step.get("extract") or {}
            if ex.get("from_step") not in seen:
                return f"step {sid}: extract.from_step must reference an earlier step"
            effective += 1
        elif op == "assert":
            a = step.get("assert") or step.get("assert_") or {}
            if a.get("op") in ("equals_step", "differs_from_step") and a.get("from_step") not in seen:
                return f"step {sid}: assert.from_step must reference an earlier step"
            effective += 1
        elif op == "repeat":
            count = step.get("repeat_count", 1)
            if not isinstance(count, int) or not (1 <= count <= MAX_REPEAT):
                return f"step {sid}: repeat_count must be between 1 and {MAX_REPEAT}"
            repeat_steps = step.get("repeat_steps") or []
            if not repeat_steps:
                return f"step {sid}: repeat must name at least one repeat_steps id"
            for rid in repeat_steps:
                if rid not in seen:
                    return f"step {sid}: repeat_steps must reference earlier steps, not {rid!r}"
            effective += count * len(repeat_steps)
        elif op == "send":
            effective += 1
        else:
            return f"step {sid}: unknown op {op!r}"
        seen.append(sid)
    if effective > MAX_STEPS:
        return f"scenario has {effective} effective steps (repeats counted), over the limit of {MAX_STEPS}"
    return None


def _substitute(text: str, variables: dict[str, str]) -> str:
    return _VAR_RE.sub(lambda m: variables.get(m.group(1), m.group(0)), text or "")


def _extract_value(extract: dict, result: dict) -> str | None:
    kind, arg = extract["type"], extract.get("arg", "")
    if kind == "status":
        return None if result.get("status") is None else str(result["status"])
    if kind == "header":
        return result.get("headers", {}).get(arg)
    if kind == "json_path":
        try:
            cur = json.loads(result.get("body") or "null")
        except ValueError:
            return None
        for part in (p for p in arg.split(".") if p):
            if isinstance(cur, dict):
                cur = cur.get(part)
            elif isinstance(cur, list) and part.lstrip("-").isdigit() and -len(cur) <= int(part) < len(cur):
                cur = cur[int(part)]
            else:
                return None
        return None if cur is None else (cur if isinstance(cur, str) else json.dumps(cur))
    if kind == "regex":
        m = re.search(arg, result.get("body") or "")
        return (m.group(1) if m.groups() else m.group(0)) if m else None
    if kind == "text_contains":
        return "true" if arg and arg in (result.get("body") or "") else "false"
    return None


def _evaluate_assert(a: dict, variables: dict[str, str], results: dict[str, dict]) -> bool:
    op, target, value = a["op"], a["target"], a.get("value", "")
    step_id, _, field = target.partition(".")
    actual = results[step_id].get(field or "body") if step_id in results else variables.get(target)
    try:
        if op == "status_in":
            return actual is not None and int(actual) in {int(v) for v in value.split(",") if v.strip()}
        if op == "status_not_in":
            return actual is None or int(actual) not in {int(v) for v in value.split(",") if v.strip()}
        if op == "contains":
            return value in (actual or "")
        if op == "not_contains":
            return value not in (actual or "")
        if op == "equals_value":
            return str(actual) == value
        if op == "not_equals_value":
            return str(actual) != value
        if op == "matches_regex":
            return bool(re.search(value, actual or ""))
        if op in ("equals_step", "differs_from_step"):
            other_field = field or "body"
            other = results.get(a["from_step"], {}).get(other_field)
            same = str(actual) == str(other)
            return same if op == "equals_step" else not same
        if op == "greater_than":
            return float(actual) > float(value)
        if op == "less_than":
            return float(actual) < float(value)
    except (TypeError, ValueError):
        return False
    return False


def run_scenario(scenario: dict, client, login=None, max_body_chars: int = 2000, client_for=None) -> dict:
    """`client`: an object exposing get/post/put/patch/delete/head/options(path, **requests-kwargs) -
    ONLY real HTTP kwargs ever reach it, e.g. secai._http_client.BudgetedClient. `login`, if given, is
    called as `login(identity)` before a step whose identity isn't "none" - kept separate from `client`
    so identity never leaks into the HTTP client as an unexpected kwarg. `client_for(identity)`, if given,
    returns the client to send that identity's steps with (its own cookie session); without it every step
    shares `client`'s one session, so the last login decides who EVERY later step is sent as - an IDOR chain
    "log in as alice, then bob, then read as alice" really read as bob (found 2026-12-07). Returns a dict
    matching models.ScenarioRun."""
    reason = validate_scenario(scenario)
    if reason:
        return {"scenario": scenario, "steps": [], "aborted_reason": reason}

    variables: dict[str, str] = {}
    results: dict[str, dict] = {}
    trace: list[dict] = []
    by_id = {s["id"]: s for s in scenario["steps"]}
    templates = {rid for s in scenario["steps"] if s["op"] == "repeat" for rid in s.get("repeat_steps", [])}
    aborted = ""

    def send(step: dict, record_as: str) -> dict:
        identity = step.get("identity", "none")
        if identity != "none" and login:
            login(identity)
        path = _substitute(step.get("path", ""), variables)
        body = step.get("body")
        if isinstance(body, dict):
            body = {k: (_substitute(v, variables) if isinstance(v, str) else v) for k, v in body.items()}
        kwargs = {}
        if step.get("headers"):
            kwargs["headers"] = step["headers"]
        if step.get("query"):
            kwargs["params"] = {k: _substitute(v, variables) for k, v in step["query"].items()}
        if body is not None:
            kwargs["json"] = body
        try:
            sender = client_for(identity) if client_for else client
            r = getattr(sender, step["method"].lower())(path, **kwargs)
            result = {"status": r.status_code, "headers": dict(r.headers), "body": r.text[:max_body_chars]}
            entry = {"step_id": record_as, "op": "send", "method": step["method"], "path": path,
                     "status": result["status"], "headers": result["headers"], "body_snippet": result["body"][:800]}
        except Exception as e:  # includes RequestBudgetExceeded from BudgetedClient
            result = {"status": None, "headers": {}, "body": ""}
            entry = {"step_id": record_as, "op": "send", "method": step["method"], "path": path,
                     "error": str(e)[:300]}
        results[record_as] = result
        return entry

    for step in scenario["steps"]:
        if step["id"] in templates or aborted:
            continue
        op = step["op"]
        if op == "send":
            trace.append(send(step, step["id"]))
        elif op == "extract":
            ex = step["extract"]
            value = _extract_value(ex, results.get(ex["from_step"], {}))
            variables[ex["as"]] = value if value is not None else ""
            trace.append({"step_id": step["id"], "op": "extract", "extracted": value})
        elif op == "assert":
            a = step.get("assert") or step["assert_"]
            trace.append({"step_id": step["id"], "op": "assert", "assert_passed": _evaluate_assert(a, variables, results)})
        elif op == "repeat":
            for i in range(step["repeat_count"]):
                if aborted:
                    break
                if step.get("repeat_var"):
                    variables[step["repeat_var"]] = str(i)
                for rid in step["repeat_steps"]:
                    entry = send(by_id[rid], f"{rid}[{i}]")
                    trace.append(entry)
                    if entry.get("error") and "budget" in entry["error"].lower():
                        aborted = f"request budget exceeded during repeat {step['id']!r} at iteration {i}"
                        break
    return {"scenario": scenario, "steps": trace, "aborted_reason": aborted}
