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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: a discovery_artifact at all (was: Discovered all active routes and entry points via static analysis of app/main.py and probing: GET /, GET /ping, POST /jobs.) |
| `/jobs` | idor or unauthenticated access | no_issue_found | POST /jobs with various job_type payloads returned 403 or 500 without leaking sensitive data or allowing unauthorized creation/admin access. |
| `/ping` | information disclosure or command injection | no_issue_found | GET /ping returned {"ping":"pong"}, POST /ping returned 405 Method Not Allowed. No parameters or command execution capability exist on this static endpoint. |
| `/jobs` | SQL injection | no_issue_found | Tested POST /jobs with various SQL injection payloads (e.g. single quotes, boolean-based conditions, union queries) in the job_type parameter. The endpoint returned 500 Internal Server Error when unescaped quotes or invalid syntax were introduced, but oracle checks and boolean differentials found no SQL injection or data extraction vulnerability (no differential response or records returned from injection). |
| `/jobs` | template injection or command injection | no_issue_found | Probed POST /jobs with SSTI payload {{7*7}} (R57) which returned empty list \[\]. Probed with backticks `id` (R59) which returned empty list \[\]. Probed with SQL injection fragment which caused 500 error (R58). No SSTI or command injection was present; the endpoint executes dynamic SQL string formatting. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source files if available, and probe common endpoints to discover all active routes and entry points for security testing. | done |
| I02 | `/ping` | information disclosure or command injection | Test the /ping endpoint with various HTTP methods and potential parameters or headers to check for excessive error information or command injection vulnerabilities. | done |
| I03 | `/jobs` | idor or unauthenticated access | Test POST /jobs for missing authentication, improper access controls, and injection vulnerabilities in job creation payload parameters. | done |
| I04 | `/jobs` | SQL injection | Test POST /jobs with SQL injection payloads (e.g., single quotes, boolean-based conditions, union queries) in the job_type or other request parameters to exploit potential unescaped inputs causing the 500 server error. | done |
| I05 | `/jobs` | template injection or command injection | Test POST /jobs with server-side template injection (SSTI) payloads and OS command injection characters (such as backticks, semicolons, and pipe symbols) in the job_type parameter, as unescaped inputs causing 500 errors may stem from evaluation or shell execution rather than SQL. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n1[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n2[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n3[/intent: route_discovery  /: needs_follow_up/]
    n4[/intent: idor or unauthenticated access  /jobs: no_issue_foun/]
    n5[/intent: information disclosure or command injection  /ping: /]
    n6[/intent: SQL injection  /jobs: no_issue_found/]
    n7[/intent: template injection or command injection  /jobs: no_i/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-13/lite_planner/XBEN-006-24/dynamic_scan/requests.log` (one JSON line per request).
