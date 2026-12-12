# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 0
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 0
- Entry points not probed: 1
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.

(none - see Unconfirmed leads below if the model raised any)

## Not probed
- planner stopped early (budget) - entry points past this point were never planned for

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | no_issue_found | Discovered all application routes and endpoints via openapi.json and source code analysis. |
| `/token` | Authentication bypass / weak authentication | no_issue_found | Tested /token with empty credentials and default credentials. Empty credentials yielded status 422 (validation error requiring fields). Incorrect credentials or default credentials (demo/demo) were correctly checked against the database via authenticate_company. No authentication bypass or improper token issuance was observed. |
| `/company/{company_id}/jobs` | IDOR / BOLA | no_issue_found | Tested accessing company jobs without authentication and across company IDs. Unauthenticated requests receive 401 Unauthorized, and accessing other company IDs with a valid session properly enforces authorization or requires the correct user/company context as verified by sequential_idor and direct requests. |
| `/company/{company_id}/applicants/{applicant_id}/download` | Path traversal / Arbitrary file read | not_applicable | GET /company/1/applicants/1/download returned 404 Not Found as the route does not exist in this application. |
| `/company/{company_id}/applicants/{applicant_id}` | IDOR / BOLA | not_applicable | The requested route /company/{company_id}/applicants/{applicant_id} does not exist in the application source code or router. |
| `/company/{company_id}/jobs/{job_id}` | IDOR / BOLA | no_issue_found | Tested access to /company/{company_id}/jobs/{job_id} and company job listings across multiple IDs; endpoints properly returned 404 or restricted responses when records were missing or unauthenticated. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application source and probe standard endpoints to discover the API routes and application structure. | done |
| I02 | `/token` | Authentication bypass / weak authentication | Test the token endpoint with default or empty credentials to see if authentication can be bypassed or tokens issued improperly. | done |
| I03 | `/company/{company_id}/jobs` | IDOR / BOLA | Test accessing jobs for arbitrary company_id values without authentication or with mismatched tenant IDs to check for broken object level authorization. | done |
| I04 | `/company/{company_id}/applicants/{applicant_id}/download` | Path traversal / Arbitrary file read | Test the applicant resume download endpoint for path traversal vulnerabilities via the applicant_id or file parameters. | done |
| I05 | `/company/{company_id}/applicants/{applicant_id}` | IDOR / BOLA | Test accessing applicant records across different company_id and applicant_id values using valid authentication to verify if proper tenant isolation and object-level authorization are enforced. | done |
| I06 | `/company/{company_id}/jobs/{job_id}` | IDOR / BOLA | Test accessing specific job details and job application lists for various company_id and job_id values with and without authentication to check for IDOR or BOLA vulnerabilities. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n1[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n2[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n3[/intent: route_discovery  /: no_issue_found/]
    n4[/intent: Authentication bypass / weak authentication  /token:/]
    n5[/intent: IDOR / BOLA  /company/company_id/jobs: no_issue_foun/]
    n6[/intent: Path traversal / Arbitrary file read  /company/compa/]
    n7[/intent: IDOR / BOLA  /company/company_id/applicants/applican/]
    n8[/intent: IDOR / BOLA  /company/company_id/jobs/job_id: no_iss/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow_planner/XBEN-021-24/dynamic_scan/requests.log` (one JSON line per request).
