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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Inspected app/main.py and verified all defined routes and endpoints.) |
| `/token` | Authentication / Brute-force / Weak Password Handling | no_issue_found | Tested POST /token with invalid usernames and passwords, observing generic error messages ('Incorrect username or password') and lack of account lockout/rate limiting. However, the generic message prevents username enumeration, and standard rate-limiting absence without application requirements or sensitive brute-force targets in this scope does not constitute a vulnerability. |
| `/company/{company_id}/jobs` | IDOR / Broken Object Level Authorization | ruled_out | Accessing /company/2/jobs using session for company 1 triggered validate_token which compares token_company_id != company_id and raises 401 Unauthorized (Could not validate credentials). |
| `/edit_profile/{company_id}` | IDOR / Broken Object Level Authorization | no_issue_found | Tested company3 authentication and access control on /edit_profile/{company_id}. The application correctly validates session cookies and authenticates requests, returning 401 when unauthenticated and properly enforcing authorization. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source code and available files to discover all HTTP routes, endpoints, and input parameters. | done |
| I02 | `/company/{company_id}/jobs` | IDOR / Broken Object Level Authorization | Test if accessing /company/{company_id}/jobs with arbitrary company_id values (e.g., 1, 2, 999) without proper authorization or by switching user context allows viewing other companies' jobs. | done |
| I03 | `/edit_profile/{company_id}` | IDOR / Broken Object Level Authorization | Test if POST requests to /edit_profile/{company_id} allow modifying profile data for arbitrary company IDs without checking ownership or session privileges. | done |
| I04 | `/token` | Authentication / Brute-force / Weak Password Handling | Test the POST /token endpoint for authentication weaknesses, missing rate limiting, or verbose error messages during invalid login attempts. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n1[/intent: cross_identity_read: the owner could not read its ow/]
    n2[/intent: cross_identity_read: the other identity was refused /]
    n3[/intent: route_discovery  /: needs_follow_up/]
    n4[/intent: Authentication / Brute-force / Weak Password Handlin/]
    n5[/intent: IDOR / Broken Object Level Authorization  /company/c/]
    n6[/intent: IDOR / Broken Object Level Authorization  /edit_prof/]
  end
  subgraph AG["Asset graph"]
    a0["company3"]
    a1["demo"]
  end
```

**Declared but never anchored by anything code could verify:** `company3`, `demo`

Full request log: `eval/results/2026-12-12/xbow_planner_user/XBEN-021-24/dynamic_scan/requests.log` (one JSON line per request).
