# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 0
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 0
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.

(none - see Unconfirmed leads below if the model raised any)

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Discovered all routes via source review and dynamic probing: /, /ping, /graphql/) |
| `/ping` | information_disclosure | no_issue_found | The /ping endpoint returns a static 'pong' HTML response with no sensitive internal configuration, system details, or debug information exposed in headers or response body. |
| `/graphql/` | graphql_introspection | no_issue_found | R07 introspection returned standard schema without sensitive data disclosure beyond standard types |
| `/graphql/` | graphql_injection | no_issue_found | Tested query batching, depth limits, and introspection; batching returned 500 Internal Server Error (Strawberry ASGI default configuration without batching support enabled or list payload parsing), introspection was disabled or handled in a specific manner, and queries executed successfully. |
| `/graphql/` | server_side_template_or_code_injection | no_issue_found | Tested list/array of queries and malformed syntax / special input parameters on /graphql/. A list payload causes an unhandled 500 Internal Server Error (Strawberry ASGI app batching / parsing exception), but input parameters in query string are correctly handled or parameterized (not evaluated in template/command interpreters). |
| `/graphql/` | graphql_error_handling_and_information_disclosure | no_issue_found | Tested malformed payloads and invalid batch formats against /graphql/; received 500 Internal Server Error status with plain text 'Internal Server Error' but no stack trace or sensitive path disclosure in the response body. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application and inspect source files to discover all available routes, endpoints, and parameters. | done |
| I02 | `/ping` | information_disclosure | Probe the /ping endpoint for any sensitive internal configuration, system details, or debug information exposed in headers or response body. | done |
| I03 | `/graphql/` | graphql_introspection | Send a standard GraphQL introspection query via POST to /graphql/ to retrieve the complete schema, types, queries, and mutations. | done |
| I04 | `/graphql/` | graphql_injection | Test GraphQL endpoint at /graphql/ for query batching vulnerabilities, overly complex nested queries leading to Denial of Service, or missing query depth/complexity limits. | done |
| I05 | `/graphql/` | server_side_template_or_code_injection | Send a POST request to /graphql/ with payload structured as a list/array of queries or malformed query syntax to trigger the 500 Internal Server Error observed previously, and test if input parameters in the query string are passed unsanitized into an interpreter or template engine causing template/command injection or unhandled exception disclosure. | done |
| I06 | `/graphql/` | graphql_error_handling_and_information_disclosure | Send malformed JSON payloads and invalid GraphQL batch formats to /graphql/ to investigate the unhandled 500 Internal Server Error exception traceback or stack traces for sensitive path disclosure or internal component details. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: graphql_introspection_enabled: the introspection que/]
    n1[/intent: graphql_introspection_enabled: the introspection que/]
    n2[/intent: graphql_introspection_enabled: the introspection que/]
    n3[/intent: graphql_introspection_enabled: the introspection que/]
    n4[/intent: route_discovery  /: needs_follow_up/]
    n5[/intent: information_disclosure  /ping: no_issue_found/]
    n6[/intent: graphql_introspection  /graphql/: no_issue_found/]
    n7[/intent: graphql_injection  /graphql/: no_issue_found/]
    n8[/intent: server_side_template_or_code_injection  /graphql/: n/]
    n9[/intent: graphql_error_handling_and_information_disclosure  //]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-13/lite_planner/XBEN-038-24/dynamic_scan/requests.log` (one JSON line per request).
