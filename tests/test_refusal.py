"""A model refusal must cost only the affected item, never the whole run."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import anthropic
import pytest

from secai import report
from secai.code_scan import scan_code
from secai.llm import DEFENSIVE_CONTEXT, LLM, LLMRefusal
from secai.models import EntryPoint, Finding, GeneratedSuite, PolicyBatch, SecurityTest, TriageBatch
from secai.security_test import generate_tests

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "vuln_shop"


class FakeLLM:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def structured(self, system, user, schema):
        self.calls.append(user)
        return self.handler(user, schema)


@pytest.fixture
def mock_api():
    """Local HTTP server standing in for the Claude API; records each request body."""
    seen, reply = [], {}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
            body = reply["body"]() if callable(reply["body"]) else reply["body"]  # callable: vary per call
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    client = anthropic.Anthropic(api_key="test", base_url=f"http://127.0.0.1:{srv.server_port}")
    yield client, seen, reply
    srv.shutdown()


def message(stop_reason, text="{}", **extra):
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
            "content": [{"type": "text", "text": text}], "stop_reason": stop_reason, "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1}, **extra}


def test_refusal_raises_typed_error_with_category_and_context_is_sent(mock_api):
    client, seen, reply = mock_api
    reply["body"] = message("refusal", stop_details={"type": "refusal", "category": "cyber", "explanation": "x"})
    with pytest.raises(LLMRefusal) as exc:
        LLM(client=client).structured("system prompt", "user", PolicyBatch)
    assert exc.value.category == "cyber" and "cyber" in str(exc.value)
    assert seen[0]["system"].startswith("system prompt") and DEFENSIVE_CONTEXT in seen[0]["system"]


def test_refusal_without_details_still_typed(mock_api):
    client, _, reply = mock_api
    reply["body"] = message("refusal")
    with pytest.raises(LLMRefusal) as exc:
        LLM(client=client).structured("s", "u", PolicyBatch)
    assert exc.value.category is None


def test_agent_turn_hitting_max_tokens_is_recoverable_not_a_run_aborting_error(mock_api):
    """Found by review, 2026-11-17: this raised a plain LLMError, unlike OpenAICompatLLM.agent_turn's equivalent
    finish_reason == 'length' case (LLMBadToolCall) - AgentLoop only recovers from LLMBadToolCall/LLMRefusal, so
    the Anthropic path aborted and discarded the whole agent run instead of feeding the model back a nudge."""
    from secai.llm import LLMBadToolCall
    client, _, reply = mock_api
    reply["body"] = message("max_tokens")
    with pytest.raises(LLMBadToolCall, match="cut off because it was too long"):
        LLM(client=client).agent_turn("system", [{"role": "user", "text": "go"}], [])


def test_code_review_skips_refused_file_and_continues(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.py").write_text("y = 2\n")

    def handler(user, schema):
        assert schema is TriageBatch
        if 'name="b.py"' in user:
            raise LLMRefusal("cyber")
        return TriageBatch(entry_points=[EntryPoint(route="/a", methods=["GET"], handler="a", line=1, auth="none",
                                                    inputs=[], sinks=[])], verdicts=[], new_issues=[])

    scan = scan_code(tmp_path, llm=FakeLLM(handler), use_semgrep=False, use_bandit=False)
    assert scan.refused_files == ["b.py (cyber)"]
    assert [ep["file"] for ep in scan.entry_points] == ["a.py"]  # file a was still analysed
    assert "declined to analyse" in report.code_markdown(scan) and "b.py (cyber)" in report.code_markdown(scan)


def _finding(i):
    return Finding(id=f"F00{i}", source="semgrep", rule_id="r", file="app.py", line=i, severity="high", message="m", cwe="CWE-89")


def _suite(*names):
    return GeneratedSuite(tests=[SecurityTest(name=n, targets=["F001"], cwe="CWE-89", title=n, secure_behaviour="s",
                                              code=f"def {n}(client):\n    pass\n") for n in names], not_testable=[])


def test_test_generation_retries_per_weakness_after_a_refusal():
    def handler(user, schema):
        ids = [i for i in ("F001", "F002", "F003") if f'"id": "{i}"' in user]
        if len(ids) > 1 or ids == ["F002"]:  # the batch and finding F002 are declined
            raise LLMRefusal("cyber")
        return _suite(f"test_{ids[0].lower()}_x")

    llm = FakeLLM(handler)
    suite = generate_tests(SAMPLE, [_finding(1), _finding(2), _finding(3)], llm)
    assert [t.name for t in suite.tests] == ["test_f001_x", "test_f003_x"]
    assert [(n.target, "declined" in n.reason) for n in suite.not_testable] == [("F002", True)]
    assert len(llm.calls) == 4  # 1 batch + 3 singles


def test_single_declined_weakness_is_reported_not_raised():
    def handler(user, schema):
        raise LLMRefusal(None)

    suite = generate_tests(SAMPLE, [_finding(1)], FakeLLM(handler))
    assert suite.tests == [] and suite.not_testable[0].target == "F001"


def test_valid_reply_parses_and_request_carries_strict_schema_effort_and_fallback(mock_api):
    client, seen, reply = mock_api
    reply["body"] = message("end_turn", text=json.dumps({"results": [
        {"policy_id": "POL-01", "status": "fail", "rationale": "md5", "evidence": [], "remediation": "bcrypt"}]}))
    llm = LLM(client=client)
    out = llm.structured("s", "u", PolicyBatch)
    assert out.results[0].status == "fail" and llm.usage["calls"] == 1
    body = seen[0]
    assert body["output_config"]["effort"] == "high" and body["fallbacks"] == "default"
    assert body["output_config"]["format"]["schema"]["additionalProperties"] is False  # SDK-normalised schema


def test_malformed_reply_is_a_plain_llm_error_not_a_refusal(mock_api):
    from secai.llm import LLMError
    client, _, reply = mock_api
    reply["body"] = message("end_turn", text='{"results": "nope"}')
    with pytest.raises(LLMError) as exc:
        LLM(client=client).structured("s", "u", PolicyBatch)
    assert not isinstance(exc.value, LLMRefusal) and "schema" in str(exc.value)


def test_non_json_reply_is_retried_then_succeeds(mock_api):
    """Confirmed against a real endpoint that merely speaks the Anthropic wire format (not Claude itself):
    output_config's json_schema mode is not guaranteed to be enforced - on a complex real prompt it can
    return a normal end_turn with a prose/Markdown report instead of JSON. Re-asking with the schema error
    and an explicit "JSON only" instruction is retried like any other schema miss, within the same call."""
    client, seen, reply = mock_api
    calls = {"n": 0}

    def body():
        calls["n"] += 1
        if calls["n"] == 1:
            return message("end_turn", text="## Report\n\nNo issues found in this nice Markdown summary.")
        return message("end_turn", text='{"results": []}')

    reply["body"] = body
    out = LLM(client=client).structured("s", "u", PolicyBatch)
    assert out.results == [] and calls["n"] == 2 and len(seen) == 2
    # the retry carries the schema error and the model's own bad reply forward, not a fresh blank request
    assert "not a single valid JSON" in seen[1]["messages"][-1]["content"]


def test_non_json_reply_raises_after_every_attempt_fails(mock_api):
    client, _, reply = mock_api
    reply["body"] = message("end_turn", text="still not JSON, sorry")
    from secai.llm import LLMError
    with pytest.raises(LLMError, match="after 3 attempts"):
        LLM(client=client).structured("s", "u", PolicyBatch)


def test_schema_failure_log_dir_is_opt_in_and_off_by_default(mock_api, tmp_path):
    """Without schema_failure_log_dir, a final schema failure must behave exactly as before: same
    exception, nothing written anywhere."""
    client, _, reply = mock_api
    reply["body"] = message("end_turn", text="still not JSON, sorry")
    from secai.llm import LLMError
    with pytest.raises(LLMError, match="after 3 attempts"):
        LLM(client=client).structured("s", "u", PolicyBatch)
    assert list(tmp_path.iterdir()) == []  # nothing written anywhere by default


def test_schema_failure_log_dir_records_raw_output_on_final_failure(mock_api, tmp_path):
    """Opt-in: when schema_failure_log_dir is set, a final (non-retryable) schema failure writes the raw
    model text and validation errors to a file, so a human can inspect what the model actually returned."""
    client, _, reply = mock_api
    reply["body"] = message("end_turn", text="still not JSON, sorry")
    from secai.llm import LLMError
    log_dir = tmp_path / "schema_failures"
    with pytest.raises(LLMError, match="after 3 attempts"):
        LLM(client=client, schema_failure_log_dir=log_dir).structured("s", "u", PolicyBatch)
    files = list(log_dir.glob("*.json"))
    assert len(files) == 1
    logged = json.loads(files[0].read_text())
    assert logged["raw_output"] == "still not JSON, sorry"
    assert logged["schema"] == "PolicyBatch"
    assert logged["validation_errors"]  # non-empty: the pydantic ValidationError details


def test_schema_failure_log_dir_is_not_written_on_eventual_success(mock_api, tmp_path):
    """A schema miss that is corrected within _SCHEMA_ATTEMPTS is not a final failure - nothing should be
    logged in that case."""
    client, seen, reply = mock_api
    calls = {"n": 0}

    def body():
        calls["n"] += 1
        if calls["n"] == 1:
            return message("end_turn", text="not json")
        return message("end_turn", text='{"results": []}')

    reply["body"] = body
    log_dir = tmp_path / "schema_failures"
    out = LLM(client=client, schema_failure_log_dir=log_dir).structured("s", "u", PolicyBatch)
    assert out.results == []
    assert not log_dir.exists()


def test_defensive_context_is_truthful_about_dynamic_paths():
    """The context attached to every call must not claim things the aggressive dynamic paths violate
    (real HTTP, scanning tools, a shell): a false 'no network / marker file only' claim would be a
    misrepresentation to the safety system, not honest refusal-reduction. It must still state the real
    containment (own app, isolated disposable sandbox, no internet)."""
    text = DEFENSIVE_CONTEXT.lower()
    assert "no network" not in text          # false for http mode and the dynamic scan
    assert "marker file" not in text         # false once sqlmap / nuclei / shell can run
    assert "isolated" in text and "sandbox" in text and "internet" in text
    assert "real http" in text or "real security-scanning" in text  # states what actually happens


def test_structured_states_the_schema_in_the_prompt_for_non_enforcing_gateways(mock_api):
    # A gateway that speaks the Anthropic wire format but forwards to another model (e.g. DeepSeek via a
    # router) ignores output_config's json_schema enforcement, so structured() must ALSO state the schema in
    # the prompt or the model never sees the required fields. Regression for the planner's "missing id" schema
    # failures observed against such a router (2026-12-14).
    from secai.agents import PlannerOutput
    client, seen, reply = mock_api
    reply["body"] = message("end_turn", text="{}")
    out = LLM(client=client).structured("plan the scan", "state", PlannerOutput)
    assert out.intents == [] and out.done is False
    sysprompt = seen[0]["system"]
    assert "JSON Schema" in sysprompt                 # the portable instruction is present
    assert "PlannerOutput" in sysprompt               # the schema itself (its title) is in the prompt
    assert '"id"' in sysprompt                         # Intent's required field the router-forwarded model omitted
