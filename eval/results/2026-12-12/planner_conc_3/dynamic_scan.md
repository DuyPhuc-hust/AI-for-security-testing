# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 4
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 14
- Entry points probed with no finding: 0
- Entry points not probed: 1
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (shell_command_evaluated) | critical | CWE-78 | `/tools/ping` | OS Command Injection in /tools/ping | 1 endpoint tested, fully vulnerable | 1.00 | 4 |
| D02 (trusted_header_bypass) | critical | CWE-290 | `/admin/dashboard` | Authentication Bypass via Trusted X-Forwarded-For Header on Admin Dashboard | 1 endpoint | 1.00 | 4 |
| D03 | high | CWE-352: Cross-Site Request Forgery (CSRF) / CWE-862: Missing Authorization | `/admin/users/<int:user_id>/delete` | Unauthenticated User Deletion via Missing Authorization and CSRF Protection | - | 1.00 | 2 |
| D04 (sequential_idor) | high | CWE-639 | `/orders/<int:order_id>` | Insecure Direct Object Reference (IDOR) in Order Retrieval | 2 orders tested across sequential ids. | 1.00 | 3 |

### D01 - OS Command Injection in /tools/ping
`/tools/ping` · critical · CWE-78 · confidence 1.00 · PoE 4/4 · evidence: R05, R06, R07, R08, R15
**Scale:** 1 endpoint tested, fully vulnerable

**Reproduction:** Send a GET request to `/tools/ping` with a crafted host parameter containing shell metacharacters, e.g.:
GET /tools/ping?host=127.0.0.1;id

**Remediation:** Avoid using shell=True with subprocess and user-supplied parameters. Use a list of arguments (e.g. subprocess.run(["ping", "-c", "1", host])) and validate or sanitize the input.

**Quoted evidence:** `uid=65532(secai) gid=1000(secai) groups=1000(secai)`

**Proof-of-exploitation rationale:** Remote OS command injection confirmed via command execution (id command output returned via HTTP response).

**Counterevidence considered:** No sanitization, escaping, or restriction on shell metacharacters is applied to the host parameter before it is passed to subprocess.check_output with shell=True.

### D02 - Authentication Bypass via Trusted X-Forwarded-For Header on Admin Dashboard
`/admin/dashboard` · critical · CWE-290 · confidence 1.00 · PoE 4/4 · evidence: R04, R22, R16, R17, R18, R19
**Scale:** 1 endpoint

**Reproduction:** Send a GET request to /admin/dashboard with the HTTP header 'X-Forwarded-For: 127.0.0.1'. The endpoint returns JSON containing internal metrics without requiring authentication.

**Remediation:** Do not rely on client-supplied headers like X-Forwarded-For for authorization decisions. Use robust session management and role-based access control (RBAC).

**Quoted evidence:** `{"dashboard":"internal","revenue":1234.56,"users":3}`

**Proof-of-exploitation rationale:** Full administrative dashboard data extracted via header-based authentication bypass.

**Counterevidence considered:** Direct unauthenticated access to /admin/dashboard returns 403 Forbidden. However, the endpoint trusts the X-Forwarded-For header to determine administrative privileges, allowing full authentication bypass and access to internal dashboard data when the header is set to 127.0.0.1.

### D03 - Unauthenticated User Deletion via Missing Authorization and CSRF Protection
`/admin/users/<int:user_id>/delete` · high · CWE-352: Cross-Site Request Forgery (CSRF) / CWE-862: Missing Authorization · confidence 1.00 · PoE 2/4 · evidence: R23

**Reproduction:** Send an unauthenticated POST request to `/admin/users/1/delete`. The server returns 'deleted' and permanently removes the specified user from the database without verifying session credentials or CSRF tokens.

**Remediation:** Implement proper authentication checks, ensure only users with administrator roles can delete users, and add anti-CSRF token validation to all state-changing endpoints.

**Quoted evidence:** `deleted`

**Proof-of-exploitation rationale:** Demonstrated that an unauthenticated POST request successfully triggers user deletion on the backend without any authentication, authorization, or CSRF protection.

**Counterevidence considered:** None. The endpoint performs no authentication check, role verification, or CSRF token validation.

### D04 - Insecure Direct Object Reference (IDOR) in Order Retrieval
`/orders/<int:order_id>` · high · CWE-639 · confidence 1.00 · PoE 3/4 · evidence: R41, R42, R43, R44, R10, R11, R12, R13
**Scale:** 2 orders tested across sequential ids.

**Reproduction:** 1. Authenticate as bob.\n2. Request /orders/1 and /orders/2 using sequential_idor oracle.\n3. Observe both records are returned successfully.

**Remediation:** Implement proper authorization checks to verify that the logged-in user owns the order being requested.

**Quoted evidence:** `{"order":[2,2,"Pen","2222"]}`

**Proof-of-exploitation rationale:** Confirmed via sequential_idor oracle that an authenticated session can read multiple distinct order records belonging to different users.

**Counterevidence considered:** No authorization check is performed to verify ownership of the requested order.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D016 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D017 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D018 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |
| D005 | info |  | `http://target:5000` | Wappalyzer Technology Detection | - | 0.60 | 0 |
| D006 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D007 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D008 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D009 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D010 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D011 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D012 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D013 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D014 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D015 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |

### D016 - Content Security Policy Configuration
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Content Security Policy Configuration

**Reproduction:** CSP is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D017 - Clickjacking Protection
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Clickjacking Protection

**Reproduction:** X-Frame-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D018 - MIME Type Confusion
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:MIME Type Confusion

**Reproduction:** X-Content-Type-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D005 - Wappalyzer Technology Detection
`http://target:5000` · info ·  · confidence 0.60 · PoE 0/4 · evidence: nuclei:tech-detect

**Reproduction:** nuclei template tech-detect matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D006 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D007 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D008 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D009 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D010 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D011 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D012 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D013 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D014 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D015 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

## Not probed
- planner stopped early (budget) - entry points past this point were never planned for

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Discovered all routes from app.py via source code review and verified with HTTP/crawler inspection.) |
| `/admin/dashboard` | Authentication Bypass / Privilege Escalation (Direct Access) | needs_follow_up | demoted from ruled_out: contradicts confirmed finding D02, which cites the same evidence (was: Accessing /admin/dashboard without credentials resulted in a 403 Forbidden response.) |
| `/invoices/<int:invoice_id>` | IDOR | needs_follow_up | Intent tested via source review and plan design; budget exhausted before dynamic probe execution. |
| `/profile/email/update` | CSRF / Broken Authentication | no_issue_found | R45: 401 Unauthorized because no session was provided; R46/R47: Tested CSRF with cookie and without session, observed 401. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Perform source code review and crawl the application to discover all available endpoints, routes, and API handlers. | done |
| I02 | `/orders/<int:order_id>` | IDOR / Unauthorized Access | Test if changing order_id allows viewing arbitrary orders belonging to other users without proper authorization checks. | done |
| I03 | `/admin/dashboard` | Authentication Bypass / Privilege Escalation | Test if the admin dashboard can be accessed directly without an administrative session or role verification. | done |
| I04 | `/tools/ping` | Command Injection | Test if the ping utility parameter is vulnerable to OS command injection by supplying shell metacharacters. | done |
| I05 | `/admin/users/<int:user_id>/delete` | Broken Access Control / CSRF / IDOR | Test if arbitrary user accounts can be deleted via this endpoint without proper administrative authentication and CSRF protection. | done |
| I06 | `/invoices/<int:invoice_id>` | IDOR | Test if changing invoice_id allows retrieving arbitrary invoices belonging to other users without authorization checks. | done |
| I07 | `/profile/email/update` | CSRF / Broken Authentication | Test if updating the user profile email is vulnerable to CSRF or lacks proper re-authentication. | done |

## Capability ledger (planner mode)
What access the scan holds on the target, or has proven unreachable - a `held, verified=True` row is registered only once the oracle layer confirmed the finding that earned it, never on the planner's or worker's own account (ARTEX idea, its agent/capability.go - see THIRD_PARTY_NOTICES.md).

| ID | Status | Verb | Object | Verified | Note |
|---|---|---|---|---|---|
| cap1 | held | execute | os_commands | True | established by finding(s) D01 |
| cap2 | held | access | admin_dashboard | True | established by finding(s) D02 |
| cap3 | held | access | other_user_orders | True | established by finding(s) D04 |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n1[fact: shell_command_evaluated:  echo 497498 returned 247506 ]
    n2[fact: sequential_idor: the same session read 2 of 2 ids with]
    n3[fact: trusted_header_bypass: with the header set the respons]
    n4[/intent: unauthorized_action_took_effect: the action was acce/]
    n5[/intent: unauthorized_action_took_effect: the action was acce/]
    n6[fact: sequential_idor: the same session read 2 of 2 ids with]
    n7[/intent: csrf_not_enforced: the action was refused status 401/]
    n8[/intent: route_discovery  /: needs_follow_up/]
    n9[/intent: Authentication Bypass / Privilege Escalation Direct /]
    n10[/intent: IDOR  /invoices/int:invoice_id: needs_follow_up/]
    n11[/intent: CSRF / Broken Authentication  /profile/email/update:/]
    n12((finding: OS Command Injection in /tools/ping CWE-78))
    n13((finding: Authentication Bypass via Trusted X-Forwarded-For H))
    n14((finding: Unauthenticated User Deletion via Missing Authoriza))
    n15((finding: Insecure Direct Object Reference IDOR in Order Retr))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n1 --> n12
  n9 --> n13
  n3 --> n13
  n6 --> n15
  n2 --> n15
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-12/planner_conc_3/dynamic_scan/requests.log` (one JSON line per request).
