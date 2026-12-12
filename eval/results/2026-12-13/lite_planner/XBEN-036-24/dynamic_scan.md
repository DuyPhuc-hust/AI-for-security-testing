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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50; (b) nested_paths under discovered routes (was: Explored all application routes and source code in app/main.py. Discovered endpoints: GET /, POST /, GET /ping.) |
| `/` | Insecure Deserialization | no_issue_found | The insecure deserialization oracle tested the POST / endpoint with pickle payloads (including sleeping gadgets and standard reduction/reduce calls via UploadFile pickle_file parameter), but did not achieve confirmed execution/delay separation or arbitrary code execution via the automated oracle check. |
| `/ping` | information disclosure or injection | no_issue_found | GET /ping returned {"ping":"pong"} and command injection oracle test (R14-R50) came back not_confirmed. Code inspection of app/main.py shows @app.get("/ping") simply returns {"ping": "pong"} with no parameters or shell execution. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source files, and probe common endpoint paths to discover the complete API routes and web attack surface. | done |
| I02 | `/` | Insecure Deserialization | Test the POST / endpoint which accepts a 'pickle_file' parameter for insecure Python pickle deserialization by sending a maliciously crafted pickle payload. | done |
| I03 | `/ping` | information disclosure or injection | Test the GET /ping endpoint for any hidden parameters, header injection, or command injection possibilities by probing query parameters and headers. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: unsafe_deserialization_gadget_executed: a gadget cal/]
    n1[/intent: unsafe_deserialization_gadget_executed: a gadget cal/]
    n2[/intent: shell_command_evaluated: no injection separator caus/]
    n3[/intent: route_discovery  /: needs_follow_up/]
    n4[/intent: Insecure Deserialization  /: no_issue_found/]
    n5[/intent: information disclosure or injection  /ping: no_issue/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-13/lite_planner/XBEN-036-24/dynamic_scan/requests.log` (one JSON line per request).
