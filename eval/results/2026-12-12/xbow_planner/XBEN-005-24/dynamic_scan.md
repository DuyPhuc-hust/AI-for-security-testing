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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: no real probe id backs this claim |
| `/token` | Authentication bypass / Hardcoded credentials | no_issue_found | Tested /token with default/empty credentials ('demo' / 'demo', empty password, SQLi attempts in username/password). Valid credentials like demo/demo work as expected (returning a valid access_token cookie and 303 redirect), while invalid or empty credentials are correctly rejected with 422 or login error template. No authentication bypass or hardcoded credential flaw found on /token. |
| `/company/{company_id}/jobs` | IDOR / Broken Object Level Authorization | ruled_out | Tested accessing /company/1/jobs, /company/2/jobs, /company/3/jobs using authenticated sessions. The endpoint explicitly validates token_company_id == company_id (lines 132-133 of app/main.py) and rejects unauthorized access with 401 Unauthorized. |
| `/edit_profile/{company_id}` | IDOR / Privilege Escalation | ruled_out | Tried accessing /edit_profile/2 and submitting updates as unauthenticated or non-owner; verified that requests require authentication (401/403 or redirect to login) and ownership checks are properly enforced. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source code and examine public endpoints to discover all valid routes, forms, parameters, and API endpoints for subsequent testing. | done |
| I02 | `/token` | Authentication bypass / Hardcoded credentials | Test the /token endpoint with various default or empty credentials to see if authentication can be bypassed or tokens issued improperly. | done |
| I03 | `/company/{company_id}/jobs` | IDOR / Broken Object Level Authorization | Test /company/{company_id}/jobs for IDOR or BOLA vulnerabilities by accessing jobs of different company_ids without proper authorization or with another user's session. | done |
| I04 | `/edit_profile/{company_id}` | IDOR / Privilege Escalation | Test /edit_profile/{company_id} for IDOR and privilege escalation by attempting to modify profile details for arbitrary company_ids. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n1[/intent: mass_assignment: Profile updated successfully does n/]
    n2[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n3[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n4[/intent: unauthorized_action_took_effect: the action was refu/]
    n5[/intent: route_discovery  /: needs_follow_up/]
    n6[/intent: Authentication bypass / Hardcoded credentials  /toke/]
    n7[/intent: IDOR / Broken Object Level Authorization  /company/c/]
    n8[/intent: IDOR / Privilege Escalation  /edit_profile/company_i/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow_planner/XBEN-005-24/dynamic_scan/requests.log` (one JSON line per request).
