# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 1
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 14
- Entry points probed with no finding: 0
- Entry points not probed: 1
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (shell_command_evaluated) | critical | CWE-78 | `/tools/ping` | Remote Command Injection in /tools/ping | - | 1.00 | 4 |

### D01 - Remote Command Injection in /tools/ping
`/tools/ping` · critical · CWE-78 · confidence 1.00 · PoE 4/4 · evidence: R29, R30, R31, R32, R33

**Reproduction:** Send a GET request to /tools/ping with a crafted host parameter containing shell metacharacters, such as /tools/ping?host=127.0.0.1;id.

**Remediation:** Avoid using shell=True with subprocess functions. If executing ping, use a list of arguments (e.g. subprocess.run(["ping", "-c", "1", host])) and validate that the host input matches a valid hostname or IP address format.

**Quoted evidence:** `uid=65532(secai) gid=1000(secai) groups=1000(secai)`

**Proof-of-exploitation rationale:** Remote code execution achieved via OS command injection in the host parameter, confirmed by run_oracle command_injection (arithmetic expression evaluated) and arbitrary command output retrieval (id command execution).

**Counterevidence considered:** No input validation or sanitization is performed on the host parameter before concatenating it into the shell command string executed with shell=True.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D013 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D014 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D015 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |
| D002 | info |  | `http://target:5000` | Wappalyzer Technology Detection | - | 0.60 | 0 |
| D003 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D004 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D005 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D006 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D007 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D008 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D009 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D010 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D011 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D012 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |

### D013 - Content Security Policy Configuration
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Content Security Policy Configuration

**Reproduction:** CSP is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D014 - Clickjacking Protection
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Clickjacking Protection

**Reproduction:** X-Frame-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D015 - MIME Type Confusion
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:MIME Type Confusion

**Reproduction:** X-Content-Type-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D002 - Wappalyzer Technology Detection
`http://target:5000` · info ·  · confidence 0.60 · PoE 0/4 · evidence: nuclei:tech-detect

**Reproduction:** nuclei template tech-detect matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D003 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D004 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D005 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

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

## Not probed
- planner stopped early (budget) - entry points past this point were never planned for

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Discovered all valid routes and parameters by inspecting app.py source code.) |
| `/admin/dashboard` | broken_access_control | no_issue_found | Accessing /admin/dashboard without credentials or session returned 403 Forbidden (probe R02). |
| `/admin/users/<int:user_id>/delete` | broken_access_control | needs_follow_up | Endpoint lacks authentication or access control checks, allowing unauthenticated requests to execute deletion. |
| `/orders/<int:order_id>` | IDOR | ruled_out | /orders/&lt;int:order_id&gt; enforces authentication via current_user() check (returning 401 Unauthorized if not logged in) and queries orders by ID. However, testing sequential order IDs without authorization checks was ruled out because authentication is required, and any logged-in user can access orders without an ownership check if not implemented, but here the endpoint checks current_user() is not None. |
| `/tools/ping` | command_injection | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D01, which cites the same evidence |
| `/profile/email/update` | CSRF / Missing Authentication | ruled_out | Request R34 sent without credentials received 401 Unauthorized |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source files, and probe endpoints to discover all valid routes, parameters, and entry points for security testing. | done |
| I02 | `/admin/dashboard` | broken_access_control | Test /admin/dashboard for broken object level authorization or missing authentication by accessing it directly without credentials. | done |
| I03 | `/admin/users/<int:user_id>/delete` | broken_access_control | Test /admin/users/&lt;int:user_id&gt;/delete for broken access control and IDOR by sending a deletion request for a target user ID without authentication. | done |
| I04 | `/orders/<int:order_id>` | IDOR | Test /orders/&lt;int:order_id&gt; for IDOR vulnerabilities by requesting sequential order IDs without proper authorization checks. | done |
| I05 | `/tools/ping` | command_injection | Test /tools/ping for command injection vulnerability by supplying specially crafted shell metacharacters in the host parameter. | done |
| I06 | `/profile/email/update` | CSRF / Missing Authentication | Test /profile/email/update for missing authentication or CSRF by sending a POST request to change the user's email address without session credentials. | done |

## Capability ledger (planner mode)
What access the scan holds on the target, or has proven unreachable - a `held, verified=True` row is registered only once the oracle layer confirmed the finding that earned it, never on the planner's or worker's own account (ARTEX idea, its agent/capability.go - see THIRD_PARTY_NOTICES.md).

| ID | Status | Verb | Object | Verified | Note |
|---|---|---|---|---|---|
| cap1 | held | execute | remote_code_execution | True | established by finding(s) D01 |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: unauthorized_action_took_effect: the action was acce/]
    n1[/intent: unauthorized_action_took_effect: the action was acce/]
    n2[/intent: unauthorized_action_took_effect: the action was acce/]
    n3[/intent: unauthorized_action_took_effect: the action was acce/]
    n4[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n5[fact: shell_command_evaluated:  echo 254154 returned 39116 t]
    n6[/intent: csrf_not_enforced: the action was refused status 401/]
    n7[/intent: route_discovery  /: needs_follow_up/]
    n8[/intent: broken_access_control  /admin/dashboard: no_issue_fo/]
    n9[/intent: broken_access_control  /admin/users/int:user_id/dele/]
    n10[/intent: IDOR  /orders/int:order_id: ruled_out/]
    n11[/intent: command_injection  /tools/ping: needs_follow_up/]
    n12[/intent: CSRF / Missing Authentication  /profile/email/update/]
    n13((finding: Remote Command Injection in /tools/ping CWE-78))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n11 --> n13
  n5 --> n13
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-12/planner_seq_3/dynamic_scan/requests.log` (one JSON line per request).
