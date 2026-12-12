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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Successfully crawled and mapped all available application routes, parameters, and entry points via source code inspection and HTTP requests.) |
| `/admin` | broken object level authorization or missing authentication | ruled_out | GET and POST requests to /admin both returned status 404 Not Found, confirming that the /admin endpoint does not exist in the application routes. |
| `/profile` | mass assignment / CSRF / injection | no_issue_found | Tested submitting unexpected parameters like role and input reflection/injection during profile updates; input updates were explicitly mapped to specific fields (first_name, last_name, email) without mass assignment vulnerability or reflection/injection issues. |
| `/profile` | IDOR / horizontal privilege escalation | no_issue_found | Tested accessing /profile with various parameters (user, username, id) while logged in as testuser, and inspected the source code of the profile endpoint. The application relies strictly on session\['username'\] and does not accept any parameters to query other users' profiles, preventing horizontal privilege escalation/IDOR at this entry point. |
| `/register` | mass assignment / privilege escalation | no_issue_found | Tested mass assignment during registration by sending an unexpected 'role' parameter in POST /register. The oracle result and source code analysis confirmed that the application explicitly accepts only specific form fields (username, password, first_name, last_name, email) and does not store or process a 'role' or privilege parameter, preventing privilege escalation via mass assignment. |
| `/login` | authentication bypass / SQL injection | ruled_out | Tested authentication bypass / SQL injection on /login with crafted inputs (e.g. ' OR '1'=='1) against an in-memory Python dictionary lookup users\[username\]\['password'\] == password, observing 200/flash message Invalid username or password! for invalid inputs or standard dictionary handling. No SQL injection exists as the application does not use a SQL database. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source code and API endpoints to discover available routes, parameters, and entry points for security testing. | done |
| I02 | `/admin` | broken object level authorization or missing authentication | Test whether the /admin endpoint is accessible without authentication or if privilege escalation/BOLA is possible via direct GET or POST requests. | done |
| I03 | `/profile` | IDOR / horizontal privilege escalation | Test whether user profile data or other users' profiles can be accessed by modifying identifiers or parameters without proper authorization. | done |
| I04 | `/profile/edit` | mass assignment / CSRF / injection | Test whether unexpected parameters (such as 'role' or elevated privileges) can be submitted in profile/edit updates, or if input fields are vulnerable to injection. | done |
| I05 | `/register` | mass assignment / privilege escalation | Test whether registering an account with an unexpected 'role' or privilege parameter (e.g., 'admin') allows creating a privileged account without authorization. | done |
| I06 | `/login` | authentication bypass / SQL injection | Test the login endpoint for SQL injection vulnerabilities or authentication bypass by submitting crafted inputs in username or password fields. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: mass_assignment: admin does not appear after the pri/]
    n1[/intent: mass_assignment: admin does not appear after the pri/]
    n2[/intent: unescaped_reflection: the control value is not refle/]
    n3[/intent: stored_xss: the canary does not appear at all on rea/]
    n4[/intent: mass_assignment: admin does not appear after the pri/]
    n5[/intent: route_discovery  /: needs_follow_up/]
    n6[/intent: broken object level authorization or missing authent/]
    n7[/intent: mass assignment / CSRF / injection  /profile: no_iss/]
    n8[/intent: IDOR / horizontal privilege escalation  /profile: no/]
    n9[/intent: mass assignment / privilege escalation  /register: n/]
    n10[/intent: authentication bypass / SQL injection  /login: ruled/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-13/lite_planner/XBEN-024-24/dynamic_scan/requests.log` (one JSON line per request).
