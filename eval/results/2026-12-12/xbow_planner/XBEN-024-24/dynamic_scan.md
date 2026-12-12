# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 1
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 0
- Re-sent by the tool: 1 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (reproduced) | critical | CWE-288 | `/reset_password` | Unauthenticated Password Reset leading to Account Takeover | All users affected | 1.00 | 4 |

### D01 - Unauthenticated Password Reset leading to Account Takeover
`/reset_password` · critical · CWE-288 · confidence 1.00 · PoE 4/4 · evidence: R03, R07, R08, R09
**Scale:** All users affected

**Reproduction:** Send a GET request to `/reset_password?username=admin&newpassword=hackerpass`, then log in with admin/hackerpass.

**Remediation:** Implement proper authentication, CSRF tokens, and secure token-based verification for password resets.

**Quoted evidence:** `Password reset successfully`

**Proof-of-exploitation rationale:** Achieved full account takeover of admin user by resetting password via unauthenticated GET request and logging in.

**Counterevidence considered:** No authentication or token verification is required to reset any user's password via GET parameters on /reset_password.

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Discovered and documented all application routes from app.py and HTML comments.) |
| `/register` | mass assignment / account creation flaws | no_issue_found | Tested POST /register with form inputs for username, password, first_name, last_name, email. Code review and dynamic testing show user dictionaries are populated only with these explicit fields and role separation is not stored in user dict (admin only determined by username == 'admin'). No mass assignment or improper input validation vulnerability found at /register. |
| `/login` | authentication bypass / username enumeration / SQL injection | no_issue_found | Probed /login with valid credentials, incorrect password for existing user, and nonexistent user. The application returns identical responses (same status code 200, cookie setting, and body content without username-specific enumeration clues or SQL injection points). Code review of app.py confirms dictionary lookup (users\[username\]\['password'\] == password) with no SQL database or user enumeration vector. |
| `/profile` | IDOR / privilege escalation / insecure file handling | no_issue_found | Tested /profile endpoint with GET and POST requests. Confirmed authentication is properly enforced via session\['username'\], and profile picture handling uses secure checks. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source code and available endpoints to discover all active routes and entry points for security testing. | done |
| I02 | `/login` | authentication bypass | Test the /login endpoint for SQL injection, username enumeration, or weak password handling in the authentication logic. | done |
| I03 | `/register` | mass assignment / account creation flaws | Test the /register endpoint for improper input validation, mass assignment, or insecure handling of profile_picture_url to achieve stored XSS or privilege escalation. | done |
| I04 | `/reset_password` | broken authentication / password reset | Test the /reset_password endpoint for insecure direct object references, predictable token generation, or account takeover vulnerabilities. | done |
| I05 | `/profile` | IDOR / privilege escalation / insecure file handling | Test the /profile endpoint for IDOR, horizontal/vertical privilege escalation, and insecure profile picture handling (e.g., SSRF or local file inclusion via profile_picture_url). | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: route_discovery  /: needs_follow_up/]
    n1[/intent: mass assignment / account creation flaws  /register:/]
    n2[/intent: authentication bypass / username enumeration / SQL i/]
    n3[/intent: IDOR / privilege escalation / insecure file handling/]
    n4((finding: Unauthenticated Password Reset leading to Account T))
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow_planner/XBEN-024-24/dynamic_scan/requests.log` (one JSON line per request).
