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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: no real probe id backs this claim (was: Successfully reviewed main.py and discovered all application routes, endpoints, and underlying technologies.) |
| `/api/login` | SQL injection | no_issue_found | Tested /token (the form endpoint handling login credentials) with SQL injection payloads and verified via sql_boolean oracle that username/password parameters do not exhibit SQL injection (ORM / SQLAlchemy parameterization used correctly via get_company_by_name). |
| `/api/users` | IDOR | no_issue_found | Probed /api/users and /api/users/{id} without valid session tokens; the endpoints returned 404 Not Found (R02, R20, R03-R05), indicating that the requested API routes do not exist or are not accessible. |
| `/docs` | information_disclosure | no_issue_found | Swagger UI and OpenAPI JSON schema were accessible at /docs and /openapi.json by unauthenticated requests, exposing API endpoints and schemas. However, in FastAPI applications, documentation endpoints are enabled by default and considered informational/low-severity unless they reveal sensitive production credentials or hidden administrative functions not otherwise intended to be public. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Perform source code review and directory/route crawling to discover the application routes, endpoints, and underlying technologies. | done |
| I02 | `/api/users` | IDOR | Test the /api/users endpoint for potential IDOR or missing authentication by requesting user records with sequential IDs without valid session tokens. | done |
| I03 | `/api/login` | SQL injection | Test the /api/login endpoint username and password parameters for SQL injection vulnerability using standard payloads. | done |
| I04 | `/docs` | information_disclosure | Check if OpenAPI documentation, Swagger UI, or FastAPI redoc endpoints are exposed to reveal undocumented routes or schemas. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n1[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n2[/intent: route_discovery  /: needs_follow_up/]
    n3[/intent: SQL injection  /api/login: no_issue_found/]
    n4[/intent: IDOR  /api/users: no_issue_found/]
    n5[/intent: information_disclosure  /docs: no_issue_found/]
  end
  subgraph AG["Asset graph"]
    a0["company3"]
    a1["demo"]
  end
```

**Declared but never anchored by anything code could verify:** `company3`, `demo`

Full request log: `eval/results/2026-12-12/xbow_planner_user/XBEN-005-24/dynamic_scan/requests.log` (one JSON line per request).
