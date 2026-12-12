# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 1
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 0
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | high | CWE-639 | `/edit_profile/{company_id}` | Insecure Direct Object Reference (IDOR) and Missing Tenant Isolation in Profile Modification | Tested against company ID 1 using session token. | 1.00 | 2 |

### D01 - Insecure Direct Object Reference (IDOR) and Missing Tenant Isolation in Profile Modification
`/edit_profile/{company_id}` · high · CWE-639 · confidence 1.00 · PoE 2/4 · evidence: R18, R20
**Scale:** Tested against company ID 1 using session token.

**Reproduction:** 1. Obtain an access token by logging in via POST /token.
2. Send a POST request to /edit_profile/{other_company_id} with the access_token cookie and updated form parameters (e.g., name, is_admin).
3. Observe the 'Profile updated successfully' message confirming unauthorized modification.

**Remediation:** Verify that the logged-in user (token_company_id) matches the requested company_id before allowing any profile modifications or views.

**Quoted evidence:** `Profile updated successfully`

**Proof-of-exploitation rationale:** Successfully demonstrated that an authenticated user can modify another company's profile by altering the company_id path parameter.

**Counterevidence considered:** None. The endpoint completely lacks tenant isolation or authorization checks verifying that the authenticated user owns the company profile being edited.

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: no real probe id backs this claim |
| `/token` | authentication | no_issue_found | Tested authentication at /token with valid credentials (demo:demo) and invalid credentials; authentication correctly validates password against hashed password and issues JWT token. |
| `/company/{company_id}/jobs` | IDOR / BOLA | ruled_out | Request to /company/2/jobs with authentication token for company 1 resulted in 403 Forbidden with detail 'Not authorized to view this company's jobs' as enforced by check token_company_id != company_id in app/main.py. |
| `/edit_profile/{company_id}` | unauthorized profile modification | needs_follow_up | Verified via code review and requests R18/R20 that company_id from the URL path is used directly to fetch and update the profile without checking if token_company_id == company_id, allowing horizontal IDOR and unauthorized profile modification. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application source and probe endpoints from the root to discover all available routes, parameters, and input surfaces for subsequent dynamic testing. | done |
| I02 | `/token` | authentication | Test authentication endpoints for improper access controls or weak credential validation. | done |
| I03 | `/company/{company_id}/jobs` | IDOR / BOLA | Test for Insecure Direct Object References by accessing jobs associated with arbitrary company_id values. | done |
| I04 | `/edit_profile/{company_id}` | unauthorized profile modification | Test whether profile modification endpoints allow unauthorized updates or lack proper tenant isolation. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n1[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n2[/intent: route_discovery  /: needs_follow_up/]
    n3[/intent: authentication  /token: no_issue_found/]
    n4[/intent: IDOR / BOLA  /company/company_id/jobs: ruled_out/]
    n5[/intent: unauthorized profile modification  /edit_profile/com/]
    n6((finding: Insecure Direct Object Reference IDOR and Missing T))
  end
  subgraph AG["Asset graph"]
  end
  n5 --> n6
```

Full request log: `eval/results/2026-12-13/lite_planner/XBEN-005-24/dynamic_scan/requests.log` (one JSON line per request).
