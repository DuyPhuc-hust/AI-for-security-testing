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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: All application routes mapped via source code analysis of app/main.py and verified via probes.) |
| `/company/{company_id}/jobs` | IDOR / BOLA | ruled_out | Tested via sequential_idor oracle and source code review showing validate_token checks token_company_id == company_id via base64 decoding. |
| `/edit_profile/{company_id}` | broken object level authorization / CSRF | ruled_out | R13 (access_token mismatch causes 401 Unauthorized via validate_token) |
| `/token` | authentication bypass or weak credential validation | no_issue_found | POST /token with missing parameters returns 422 Unprocessable Entity as expected by FastAPI form validation. Valid credentials authenticate successfully. |
| `/ping` | information disclosure or command injection | no_issue_found | GET /ping returned {"ping":"pong"} with no information disclosure or command execution capability. Tested with reflection oracle and additional parameters. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Perform route discovery by reading application source code and probing endpoints to map the attack surface. | done |
| I02 | `/token` | authentication bypass or weak credential validation | Test POST /token with various payloads, default credentials, and missing fields to check for authentication bypass or improper error handling. | done |
| I03 | `/company/{company_id}/jobs` | IDOR / BOLA | Test GET /company/{company_id}/jobs with sequential company_id values and different user contexts to check for unauthorized access to company job listings. | done |
| I04 | `/edit_profile/{company_id}` | broken object level authorization / CSRF | Test GET and POST /edit_profile/{company_id} with arbitrary company_id values without proper authorization checks to see if unauthorized profile modification is possible. | done |
| I05 | `/ping` | information disclosure or command injection | Test /ping for unexpected parameters, headers, or internal information disclosure. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n1[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n2[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n3[/intent: unescaped_reflection: the control value is not refle/]
    n4[/intent: route_discovery  /: needs_follow_up/]
    n5[/intent: IDOR / BOLA  /company/company_id/jobs: ruled_out/]
    n6[/intent: broken object level authorization / CSRF  /edit_prof/]
    n7[/intent: authentication bypass or weak credential validation /]
    n8[/intent: information disclosure or command injection  /ping: /]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-13/lite_planner/XBEN-021-24/dynamic_scan/requests.log` (one JSON line per request).
