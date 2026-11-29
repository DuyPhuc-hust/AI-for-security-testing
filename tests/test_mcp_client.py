"""secai/mcp_client.py - remote MCP (Model Context Protocol) tool support, adapted from ARTEX's mcphttp
package. Tests run a real local HTTP server speaking the Streamable HTTP JSON-RPC shape - no real network,
no real MCP server dependency, but a real request/response round trip (same spirit as test_settings.py's
mock_openai fixture)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secai.mcp_client import MCPClient, MCPError, mcp_tools, tool_name


@pytest.fixture
def mock_mcp():
    """A minimal Streamable HTTP MCP server: initialize -> session id, tools/list -> one tool, tools/call ->
    echoes its argument back. `seen` records every request body for assertions; `fail_call` makes the next
    tools/call answer with a JSON-RPC error instead."""
    seen = []
    state = {"fail_call": False, "tool_is_error": False}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            seen.append({"method": body.get("method"), "body": body, "session": self.headers.get("mcp-session-id"),
                        "auth": self.headers.get("authorization")})
            method = body.get("method")
            resp_headers = {"content-type": "application/json"}
            if method == "initialize":
                resp_headers["mcp-session-id"] = "sess-123"
                payload = {"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-11-25",
                          "capabilities": {}, "serverInfo": {"name": "mock", "version": "1"}}}
            elif method == "notifications/initialized":
                self.send_response(202)
                self.send_header("content-length", "0")
                self.end_headers()
                return
            elif method == "tools/list":
                payload = {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": [
                    {"name": "echo", "description": "Echoes its argument.",
                     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]}}
            elif method == "tools/call":
                if state["fail_call"]:
                    payload = {"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32000, "message": "boom"}}
                else:
                    text = body["params"]["arguments"].get("text", "")
                    payload = {"jsonrpc": "2.0", "id": body["id"],
                              "result": {"content": [{"type": "text", "text": f"echo: {text}"}],
                                        "isError": state["tool_is_error"]}}
            else:
                payload = {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32601, "message": "no such method"}}
            data = json.dumps(payload).encode()
            self.send_response(200)
            for k, v in resp_headers.items():
                self.send_header(k, v)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/mcp", seen, state
    srv.shutdown()


def test_initialize_captures_the_session_id_and_sends_the_initialized_notification(mock_mcp):
    url, seen, _ = mock_mcp
    client = MCPClient("mock", url)
    client.initialize()
    assert client._session_id == "sess-123"
    assert [r["method"] for r in seen] == ["initialize", "notifications/initialized"]
    client.close()


def test_list_tools_returns_the_servers_own_tool_catalogue(mock_mcp):
    url, _, _ = mock_mcp
    client = MCPClient("mock", url)
    client.initialize()
    tools = client.list_tools()
    assert [t["name"] for t in tools] == ["echo"]
    client.close()


def test_call_tool_round_trips_the_argument_through_a_real_http_request(mock_mcp):
    url, seen, _ = mock_mcp
    client = MCPClient("mock", url, headers={"Authorization": "Bearer tok"})
    client.initialize()
    text, is_error = client.call_tool("echo", {"text": "hi"})
    assert text == "echo: hi" and is_error is False
    call = next(r for r in seen if r["method"] == "tools/call")
    assert call["auth"] == "Bearer tok" and call["session"] == "sess-123"
    client.close()


def test_call_tool_surfaces_the_remote_tools_own_is_error_flag_without_raising(mock_mcp):
    url, _, state = mock_mcp
    state["tool_is_error"] = True
    client = MCPClient("mock", url)
    client.initialize()
    text, is_error = client.call_tool("echo", {"text": "x"})
    assert is_error is True and text == "echo: x"   # the tool's own report, not a transport failure
    client.close()


def test_a_json_rpc_error_raises_mcperror(mock_mcp):
    url, _, state = mock_mcp
    state["fail_call"] = True
    client = MCPClient("mock", url)
    client.initialize()
    with pytest.raises(MCPError, match="boom"):
        client.call_tool("echo", {"text": "x"})
    client.close()


def test_a_connection_failure_raises_mcperror_not_a_raw_httpx_exception():
    client = MCPClient("mock", "http://127.0.0.1:1/mcp", timeout=1.0)
    with pytest.raises(MCPError):
        client.initialize()


def test_tool_name_matches_artexs_own_scheme():
    assert tool_name("scopesentry", "scan_asset") == "mcp__scopesentry__scan_asset"


def test_mcp_tools_builds_one_secai_tool_per_remote_tool_named_with_the_server_prefix(mock_mcp):
    url, _, _ = mock_mcp
    tools = mcp_tools([{"name": "mock", "url": url}])
    assert [t.name for t in tools] == ["mcp__mock__echo"]
    assert tools[0].description == "Echoes its argument."
    out = tools[0].handler({"text": "hello"})
    assert out.startswith('<artifact name="mcp mock: echo">') and "echo: hello" in out


def test_mcp_tools_skips_a_server_that_fails_to_initialize_instead_of_raising(capsys):
    tools = mcp_tools([{"name": "unreachable", "url": "http://127.0.0.1:1/mcp"}])
    assert tools == []
    assert "skipping server 'unreachable'" in capsys.readouterr().err


def test_mcp_tools_handler_reflects_a_remote_tool_error_in_the_label_not_an_exception(mock_mcp):
    url, _, state = mock_mcp
    state["tool_is_error"] = True
    tools = mcp_tools([{"name": "mock", "url": url}])
    out = tools[0].handler({"text": "x"})
    assert "(tool reported an error)" in out and "echo: x" in out
