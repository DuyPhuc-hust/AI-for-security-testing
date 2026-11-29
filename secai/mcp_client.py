"""Remote MCP (Model Context Protocol) tool support - adapted from ARTEX's `mcphttp` package (AGPL-3.0,
BaaRai/ARTEX, see THIRD_PARTY_NOTICES.md): a minimal "Streamable HTTP" JSON-RPC client that turns a remote
MCP server's own tools into ordinary secai `Tool`s (same shape as `http_request`/`run_oracle`), named
`mcp__<server>__<tool>` exactly as ARTEX's own `ToolName` does.

This is a genuinely NEW capability, not a gap-closer: every other `--agent` tool is scoped to the one
sandboxed Docker target (TargetHTTP's transport is a fixed container/port, `run_in_target` a fixed container
exec) - an MCP server is configured by the OPERATOR and reached over the open network, widening the agent's
blast radius beyond the sandbox for the first time. Opt-in only (`--mcp-servers`/no CLI flag at all = no MCP
tools whatsoever, unchanged from before this existed); every call still goes through the same untrusted-
content boundary (`wrap_artifact`) as everything else, and every remote tool's own schema/description is
shown to the model exactly as `http_request`'s is - nothing here lets the model act without the agent's
ordinary tool-call visibility and step/token/time budget.

Not ported:
  - The legacy pre-2025 SSE transport (`NewSSE`/`readLegacySSE` in ARTEX's client.go) - a fallback for older
    MCP servers; only the current "Streamable HTTP" transport (JSON-RPC over HTTP POST) is implemented here,
    a defensible v1 scope cut given how new this capability is to secai.
  - Dial-time DNS re-resolution / `PinnedDialer`-style TOCTOU protection (ARTEX's `blockInternalDial`,
    `mcpTransport`'s custom `net.Dialer.Control` hook) - secai's `--base-url` (the LLM endpoint itself) has
    never had this protection either (`secai/settings.py`'s `check_base_url` is a one-time, config-time
    check, not a dial-time one); reusing that SAME function for an MCP server's URL keeps this capability at
    the bar secai already accepts elsewhere, rather than inventing a stricter, inconsistent one just here.
  - The human "AskUser" approval gate ARTEX wraps every remote tool call in - secai's `--agent` already runs
    unattended by design (no human-in-the-loop channel exists anywhere else in this project); the opt-in flag
    itself (`--mcp-servers`, naming the exact servers/tools in advance) is the operator's consent, same as
    `--shell`/`--shell-allow` need no PER-CALL approval either.

Ported: the wire protocol shape (JSON-RPC 2.0 over HTTP POST, `initialize` handshake, `tools/list`,
`tools/call`, the `Mcp-Session-Id` response header carried on later requests) and the tool-naming scheme."""

from __future__ import annotations

import json

import httpx

from .llm import LLMError, wrap_artifact

PROTOCOL_VERSION = "2025-11-25"
_MAX_RESPONSE_BYTES = 8 << 20   # a remote MCP server is untrusted input, same ceiling ARTEX's own client uses


class MCPError(LLMError):
    """A remote MCP server's JSON-RPC call failed (transport error, or an `error` object in its response) -
    distinct from a tool's own `isError: true` result, which is valid information for the model, not a
    failure of the call itself."""


def tool_name(server: str, name: str) -> str:
    return f"mcp__{server}__{name}"


class MCPClient:
    """One connection to one remote MCP server, Streamable HTTP transport only - see module docstring."""

    def __init__(self, server: str, url: str, headers: dict[str, str] | None = None, timeout: float = 15.0,
                insecure: bool = False):
        self.server, self.url = server, url
        self._headers = dict(headers or {})
        self._session_id: str | None = None
        self._next_id = 0
        self._client = httpx.Client(timeout=timeout, verify=not insecure)

    def _call(self, method: str, params: dict, notification: bool = False) -> dict | None:
        self._next_id += 1
        body = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            body["id"] = self._next_id
        headers = {**self._headers, "content-type": "application/json", "accept": "application/json, text/event-stream"}
        if self._session_id:
            headers["mcp-session-id"] = self._session_id
        try:
            resp = self._client.post(self.url, content=json.dumps(body), headers=headers)
        except httpx.HTTPError as e:
            raise MCPError(f"mcp {self.server}: {type(e).__name__}: {e}") from e
        if resp.headers.get("mcp-session-id"):
            self._session_id = resp.headers["mcp-session-id"]
        if notification:
            return None
        if resp.status_code >= 400:
            raise MCPError(f"mcp {self.server}: HTTP {resp.status_code} from {method}: {resp.text[:300]}")
        content_type = resp.headers.get("content-type", "")
        raw = resp.content[:_MAX_RESPONSE_BYTES]
        if "text/event-stream" in content_type:
            payload = _parse_sse_json(raw)
        else:
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError as e:
                raise MCPError(f"mcp {self.server}: {method} returned invalid JSON: {e}") from e
        if payload is None:
            raise MCPError(f"mcp {self.server}: {method} returned no JSON-RPC response")
        if payload.get("error"):
            err = payload["error"]
            raise MCPError(f"mcp {self.server}: {method} rpc error {err.get('code')}: {err.get('message')}")
        return payload.get("result") or {}

    def initialize(self) -> None:
        self._call("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                  "clientInfo": {"name": "secai", "version": "1"}})
        self._call("notifications/initialized", {}, notification=True)

    def list_tools(self) -> list[dict]:
        """Each entry: {"name", "description", "inputSchema"}."""
        result = self._call("tools/list", {})
        return result.get("tools") or []

    def call_tool(self, name: str, arguments: dict) -> tuple[str, bool]:
        """Returns (text, is_error) - is_error is the remote TOOL's own report (e.g. its own hypothesis did
        not pan out), never raised: that is informative content for the model, not a failure of the call."""
        result = self._call("tools/call", {"name": name, "arguments": arguments})
        text = "".join(b.get("text", "") for b in (result.get("content") or []) if b.get("type") == "text")
        return text, bool(result.get("isError"))

    def close(self) -> None:
        self._client.close()


def _parse_sse_json(raw: bytes) -> dict | None:
    """The Streamable HTTP spec lets a server answer as `text/event-stream` instead of plain JSON; each
    `data: ...` line (possibly wrapped across a multi-line SSE event) carries one JSON-RPC message. Only the
    first complete one is needed here (one request, one response, no server-initiated follow-up messages)."""
    for block in raw.decode("utf-8", errors="replace").split("\n\n"):
        data_lines = [line[5:].lstrip() if line.startswith("data:") else line[4:]
                     for line in block.splitlines() if line.startswith("data:") or line.startswith("data ")]
        if not data_lines:
            continue
        try:
            return json.loads("\n".join(data_lines))
        except json.JSONDecodeError:
            continue
    return None


def _tool_handler(client: MCPClient, server_name: str, remote_name: str):
    """One handler per remote tool, bound to its OWN name (not the loop variable - a closure over a `for`
    loop's variable would make every tool call the LAST tool listed)."""
    def handler(args: dict) -> str:
        text, is_error = client.call_tool(remote_name, args)
        label = f"mcp {server_name}: {remote_name}" + (" (tool reported an error)" if is_error else "")
        return wrap_artifact(label, text)
    return handler


def mcp_tools(servers: list[dict]):
    """Builds one `secai.agent.Tool` per tool every configured MCP server exposes, named
    `mcp__<server>__<tool>`. Each server is `{"name", "url", "headers"?, "insecure"?}` (already validated by
    `secai.settings.parse_mcp_servers`). A server that fails to initialize/list is skipped with a one-line
    stderr note - one broken MCP server must not abort the whole scan over tools the agent may not even need.
    A remote tool's own `isError: true` is never raised here (it is valid information for the model to read,
    not a failure of the CALL itself - see MCPClient.call_tool); only a transport/protocol failure (MCPError)
    propagates, the same as any other secai tool's handler raising."""
    import sys

    from .agent import Tool

    tools = []
    for s in servers:
        client = MCPClient(s["name"], s["url"], headers=s.get("headers"), insecure=bool(s.get("insecure")))
        try:
            client.initialize()
            remote = client.list_tools()
        except MCPError as e:
            print(f"[mcp] skipping server {s['name']!r}: {e}", file=sys.stderr)
            continue
        for rt in remote:
            name = rt.get("name", "")
            if not name:
                continue
            schema = rt.get("inputSchema") or {"type": "object", "properties": {}}
            full = tool_name(s["name"], name)
            tools.append(Tool(full, rt.get("description", "") or f"MCP tool {full}", schema,
                              _tool_handler(client, s["name"], name)))
    return tools
