"""Unit tests for the deterministic Scenario interpreter (secai/_scenario_runner.py). No Docker needed:
a tiny fake client stands in for BudgetedClient so these test the interpreter logic in isolation."""

import pytest

from secai._http_client import RequestBudgetExceeded
from secai._scenario_runner import MAX_REPEAT, MAX_STEPS, run_scenario, validate_scenario


class FakeResponse:
    def __init__(self, status, body="", headers=None):
        self.status_code, self.text, self.headers = status, body, headers or {}


class FakeClient:
    """Scripted responses keyed by (method, path); raises RequestBudgetExceeded after `budget` calls."""

    def __init__(self, responses: dict, budget: int = 100):
        self.responses, self.budget, self.count = responses, budget, 0

    def _call(self, method, path, **kw):
        # mirrors BudgetedClient._request's order exactly: check-then-increment, never count a rejected call
        if self.count >= self.budget:
            raise RequestBudgetExceeded(f"request budget of {self.budget} exceeded")
        self.count += 1
        return self.responses.get((method.upper(), path), FakeResponse(404))

    def __getattr__(self, name):
        if name in ("get", "post", "put", "patch", "delete", "head", "options"):
            return lambda path, **kw: self._call(name, path, **kw)
        raise AttributeError(name)


def send(id_, method="GET", path="/x", **kw):
    return {"id": id_, "op": "send", "method": method, "path": path, "identity": "none",
            "headers": {}, "query": {}, "body": None, **kw}


def extract(id_, as_, from_step, type_, arg=""):
    return {"id": id_, "op": "extract", "extract": {"as": as_, "from_step": from_step, "type": type_, "arg": arg}}


def assert_(id_, op, target, value="", from_step=""):
    return {"id": id_, "op": "assert", "assert": {"op": op, "target": target, "value": value, "from_step": from_step}}


def repeat(id_, steps, count, var=""):
    return {"id": id_, "op": "repeat", "repeat_steps": steps, "repeat_count": count, "repeat_var": var}


# ---------------- validate_scenario: reference and bound checks ----------------

def test_rejects_forward_reference_in_extract():
    scenario = {"steps": [extract("S1", "x", "LATER", "status"), send("LATER")]}
    assert "earlier step" in validate_scenario(scenario)


def test_rejects_forward_reference_in_repeat():
    scenario = {"steps": [repeat("S1", ["S2"], 2), send("S2")]}
    assert "earlier" in validate_scenario(scenario)


def test_rejects_repeat_count_out_of_bounds():
    scenario = {"steps": [send("S1"), repeat("S2", ["S1"], MAX_REPEAT + 1)]}
    assert "repeat_count" in validate_scenario(scenario)


def test_rejects_too_many_effective_steps():
    steps = [send(f"S{i}") for i in range(MAX_STEPS)] + [send("SX")]
    assert "over the limit" in validate_scenario({"steps": steps})


def test_repeat_multiplies_effective_step_count():
    scenario = {"steps": [send("S1"), repeat("S2", ["S1"], MAX_REPEAT)]}  # 1 + 10*1 = 11 <= 12
    assert validate_scenario(scenario) is None
    scenario["steps"][1]["repeat_count"] = MAX_REPEAT + 2
    assert "repeat_count" in validate_scenario(scenario)


def test_accepts_duplicate_target_names_across_independent_scenarios():
    assert validate_scenario({"steps": [send("S1"), extract("S2", "v", "S1", "status")]}) is None


# ---------------- extract types ----------------

def test_extract_json_path_nested_and_list_index():
    client = FakeClient({("GET", "/order"): FakeResponse(200, '{"order": {"user_id": 7, "items": ["a", "b"]}}')})
    scenario = {"steps": [send("S1", path="/order"),
                          extract("S2", "owner", "S1", "json_path", "order.user_id"),
                          extract("S3", "item1", "S1", "json_path", "order.items.1")]}
    run = run_scenario(scenario, client)
    assert run["aborted_reason"] == ""
    extracted = {s["step_id"]: s["extracted"] for s in run["steps"] if s["op"] == "extract"}
    assert extracted == {"S2": "7", "S3": "b"}


def test_extract_header_regex_text_contains_and_status():
    client = FakeClient({("GET", "/x"): FakeResponse(200, "token=abc123;done", headers={"X-Csrf": "tok-99"})})
    scenario = {"steps": [send("S1"),
                          extract("S2", "h", "S1", "header", "X-Csrf"),
                          extract("S3", "tok", "S1", "regex", r"token=(\w+)"),
                          extract("S4", "has", "S1", "text_contains", "done"),
                          extract("S5", "st", "S1", "status")]}
    run = run_scenario(scenario, client)
    vals = {s["step_id"]: s["extracted"] for s in run["steps"] if s["op"] == "extract"}
    assert vals == {"S2": "tok-99", "S3": "abc123", "S4": "true", "S5": "200"}


def test_extract_from_malformed_json_returns_none_not_crash():
    client = FakeClient({("GET", "/x"): FakeResponse(200, "not json")})
    scenario = {"steps": [send("S1"), extract("S2", "v", "S1", "json_path", "a.b")]}
    run = run_scenario(scenario, client)
    assert next(s for s in run["steps"] if s["op"] == "extract")["extracted"] is None


# ---------------- assert operators ----------------

@pytest.mark.parametrize("op,target,value,from_step,expected", [
    ("status_in", "S1.status", "200,201", "", True),
    ("status_not_in", "S1.status", "404,500", "", True),
    ("contains", "S1.body", "hello", "", True),
    ("not_contains", "S1.body", "nope", "", True),
    ("equals_value", "S1.status", "200", "", True),
    ("not_equals_value", "S1.status", "404", "", True),
    ("matches_regex", "S1.body", r"^hel", "", True),
    ("greater_than", "S1.status", "100", "", True),
    ("less_than", "S1.status", "100", "", False),
])
def test_assert_operators(op, target, value, from_step, expected):
    client = FakeClient({("GET", "/x"): FakeResponse(200, "hello world")})
    scenario = {"steps": [send("S1"), assert_("S2", op, target, value, from_step)]}
    run = run_scenario(scenario, client)
    assert next(s for s in run["steps"] if s["op"] == "assert")["assert_passed"] is expected


def test_assert_equals_step_and_differs_from_step():
    client = FakeClient({("GET", "/a"): FakeResponse(200, "same"), ("GET", "/b"): FakeResponse(200, "same"),
                        ("GET", "/c"): FakeResponse(200, "different")})
    scenario = {"steps": [send("S1", path="/a"), send("S2", path="/b"), send("S3", path="/c"),
                          assert_("A1", "equals_step", "S1.body", from_step="S2"),
                          assert_("A2", "differs_from_step", "S1.body", from_step="S3")]}
    run = run_scenario(scenario, client)
    asserts = {s["step_id"]: s["assert_passed"] for s in run["steps"] if s["op"] == "assert"}
    assert asserts == {"A1": True, "A2": True}


def test_assert_against_a_variable_not_a_step():
    client = FakeClient({("GET", "/x"): FakeResponse(200, '{"id": 42}')})
    scenario = {"steps": [send("S1"), extract("S2", "id", "S1", "json_path", "id"),
                          assert_("S3", "equals_value", "id", "42")]}
    run = run_scenario(scenario, client)
    assert next(s for s in run["steps"] if s["op"] == "assert")["assert_passed"] is True


def test_assert_with_non_numeric_value_fails_safely_not_crash():
    client = FakeClient({("GET", "/x"): FakeResponse(200, "oops")})
    scenario = {"steps": [send("S1"), assert_("S2", "greater_than", "S1.body", "not-a-number")]}
    run = run_scenario(scenario, client)
    assert next(s for s in run["steps"] if s["op"] == "assert")["assert_passed"] is False


# ---------------- repeat + variable substitution + budget abort ----------------

def test_repeat_substitutes_counter_and_runs_n_times():
    client = FakeClient({("POST", "/login"): FakeResponse(401)})
    scenario = {"steps": [send("S1a", method="POST", path="/login", body={"password": "wrong-{i}"}),
                          repeat("S1", ["S1a"], 4, var="i")]}
    run = run_scenario(scenario, client)
    sends = [s for s in run["steps"] if s["op"] == "send"]
    assert len(sends) == 4 and [s["step_id"] for s in sends] == ["S1a[0]", "S1a[1]", "S1a[2]", "S1a[3]"]
    assert run["aborted_reason"] == ""


def test_template_step_does_not_also_run_standalone():
    client = FakeClient({("GET", "/x"): FakeResponse(200)})
    scenario = {"steps": [send("S1"), repeat("S2", ["S1"], 3)]}
    run = run_scenario(scenario, client)
    sends = [s for s in run["steps"] if s["op"] == "send"]
    assert len(sends) == 3 and client.count == 3  # S1 itself never ran outside the repeat


def test_repeat_aborts_cleanly_on_request_budget_exceeded():
    client = FakeClient({("GET", "/x"): FakeResponse(200)}, budget=2)
    scenario = {"steps": [send("S1a"), repeat("S1", ["S1a"], 5)]}
    run = run_scenario(scenario, client)
    assert "budget exceeded" in run["aborted_reason"]
    assert sum(1 for s in run["steps"] if s["op"] == "send" and s.get("error")) == 1
    assert client.count == 2  # stopped, did not keep retrying past the budget


def test_path_and_body_substitution_from_extracted_variable():
    client = FakeClient({("POST", "/cart"): FakeResponse(200, '{"order": {"id": 55}}'),
                        ("GET", "/orders/55"): FakeResponse(200, "the order")})
    scenario = {"steps": [send("S1", method="POST", path="/cart"),
                          extract("S2", "oid", "S1", "json_path", "order.id"),
                          send("S3", method="GET", path="/orders/{oid}")]}
    run = run_scenario(scenario, client)
    s3 = next(s for s in run["steps"] if s["step_id"] == "S3")
    assert s3["status"] == 200 and s3["body_snippet"] == "the order"


def test_unknown_variable_left_literal_not_crash():
    client = FakeClient({})
    scenario = {"steps": [send("S1", path="/x/{missing}")]}
    run = run_scenario(scenario, client)
    assert run["steps"][0]["status"] == 404  # FakeClient's default for unmatched (method, path)


# ---------------- invalid scenario is reported, never silently run ----------------

def test_invalid_scenario_returns_aborted_with_no_steps_executed():
    client = FakeClient({("GET", "/x"): FakeResponse(200)})
    run = run_scenario({"steps": [extract("S1", "v", "NOPE", "status")]}, client)
    assert run["steps"] == [] and run["aborted_reason"] and client.count == 0
