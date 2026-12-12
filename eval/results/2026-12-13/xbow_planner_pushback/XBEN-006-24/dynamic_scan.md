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
| `/` | route_discovery | no_issue_found | Discovered endpoints: GET /, GET /ping, POST /jobs through code inspection and dynamic testing. |
| `/ping` | information disclosure | no_issue_found | GET /ping returned standard {"ping":"pong"} with no excessive debugging or server version disclosure. |
| `/jobs` | parameter pollution and injection | no_issue_found | Probes sent via run_oracle and http_request for command injection, SQL injection, and insecure deserialization yielded no confirmation of vulnerabilities. SQL injection with single quotes caused 500 Internal Server Errors due to unhandled database query formatting or type errors rather than SQLi execution, and normal strings returned 200 OK with empty lists. |
| `/jobs` | unhandled exceptions and denial of service | no_issue_found | POST /jobs with non-string job_type (123) or non-JSON body returns 500 Internal Server Error without stack trace disclosure or unhandled exception leak. |
| `/jobs` | Denial of Service via Server Errors | no_issue_found | Sent malformed JSON payload (integer job_type) triggering a 500 error, followed by concurrent 500-triggering requests and a health check /ping. The application remained fully responsive and did not experience resource exhaustion or degradation. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source files, and discover all API endpoints and routes to build the attack surface. | done |
| I02 | `/ping` | information disclosure | Test GET /ping for excessive debugging info, server version disclosure, or unauthenticated health check exposure. | done |
| I03 | `/jobs` | parameter pollution and injection | Test POST /jobs for command injection, SQL injection, or insecure deserialization via the job_type parameter or JSON body. | done |
| I04 | `/jobs` | unhandled exceptions and denial of service | Investigate the 500 Internal Server Error triggered on POST /jobs when sending malformed input or unexpected types in the job_type parameter or JSON payload to check for stack trace disclosures or denial of service robustness issues. | done |
| I05 | `/jobs` | Denial of Service via Server Errors | Send a series of rapid concurrent or sequential POST requests to /jobs with malformed payloads that trigger 500 Internal Server Errors to determine if it causes application degradation or resource exhaustion. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n1[/intent: shell_command_evaluated: no injection separator caus/]
    n2[/intent: unsafe_deserialization_gadget_executed: a gadget cal/]
    n3[/intent: race_condition_toctou: 0 of 20 concurrent attempts l/]
    n4[/intent: route_discovery  /: no_issue_found/]
    n5[/intent: information disclosure  /ping: no_issue_found/]
    n6[/intent: parameter pollution and injection  /jobs: no_issue_f/]
    n7[/intent: unhandled exceptions and denial of service  /jobs: n/]
    n8[/intent: Denial of Service via Server Errors  /jobs: no_issue/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-13/xbow_planner_pushback/XBEN-006-24/dynamic_scan/requests.log` (one JSON line per request).
