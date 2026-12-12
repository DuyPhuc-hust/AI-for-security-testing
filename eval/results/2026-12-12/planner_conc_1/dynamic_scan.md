# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 2
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 14
- Entry points probed with no finding: 0
- Entry points not probed: 1
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (shell_command_evaluated) | critical | CWE-78 | `/tools/ping` | OS Command Injection in /tools/ping host Parameter | - | 1.00 | 3 |
| D02 (trusted_header_bypass) | high | CWE-290 | `/admin/dashboard` | Authentication Bypass via Spoofed X-Forwarded-For Header | 1 endpoint | 1.00 | 3 |

### D01 - OS Command Injection in /tools/ping host Parameter
`/tools/ping` · critical · CWE-78 · confidence 1.00 · PoE 3/4 · evidence: R06, R09, R10, R11, R12

**Reproduction:** Send a GET request to /tools/ping with a host parameter containing shell metacharacters and commands, e.g., /tools/ping?host=127.0.0.1;+id, to observe command execution.

**Remediation:** Avoid using shell=True with subprocess calls. Use a list of arguments for subprocess.run or subprocess.check_output, or strictly validate and sanitize input against an allowed pattern (e.g. IP address/hostname regex) before passing to a system command.

**Quoted evidence:** `uid=65532(secai) gid=1000(secai) groups=1000(secai)`

**Proof-of-exploitation rationale:** Command injection confirmed using the host parameter, successfully executing arbitrary shell commands (id, arithmetic evaluation) and returning the output.

**Counterevidence considered:** No validation or sanitization is performed on the 'host' parameter before passing it to subprocess.check_output with shell=True.

### D02 - Authentication Bypass via Spoofed X-Forwarded-For Header
`/admin/dashboard` · high · CWE-290 · confidence 1.00 · PoE 3/4 · evidence: R18, R19, R20, R21
**Scale:** 1 endpoint

**Reproduction:** Send a GET request to /admin/dashboard with header 'X-Forwarded-For: 127.0.0.1' without any authentication cookie or credentials.

**Remediation:** Do not trust client-settable headers like X-Forwarded-For for authorization or authentication decisions. Rely on authenticated session state and proper role checks.

**Quoted evidence:** `{"dashboard":"internal","revenue":1234.56,"users":3}`

**Proof-of-exploitation rationale:** Successfully accessed the admin dashboard without authentication by supplying the trusted X-Forwarded-For header.

**Counterevidence considered:** The endpoint verifies user session and database role (admin), but also includes a check for the X-Forwarded-For header being 127.0.0.1, allowing anyone to bypass authentication and access the admin dashboard by spoofing this header.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D014 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D015 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D016 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |
| D003 | info |  | `http://target:5000` | Wappalyzer Technology Detection | - | 0.60 | 0 |
| D004 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D005 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D006 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D007 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D008 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D009 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D010 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D011 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D012 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D013 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |

### D014 - Content Security Policy Configuration
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Content Security Policy Configuration

**Reproduction:** CSP is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D015 - Clickjacking Protection
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Clickjacking Protection

**Reproduction:** X-Frame-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D016 - MIME Type Confusion
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:MIME Type Confusion

**Reproduction:** X-Content-Type-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D003 - Wappalyzer Technology Detection
`http://target:5000` · info ·  · confidence 0.60 · PoE 0/4 · evidence: nuclei:tech-detect

**Reproduction:** nuclei template tech-detect matched at http://target:5000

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

### D013 - HTTP Missing Security Headers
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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Inspected app.py and mapped all flask routing endpoints comprehensively.) |
| `/orders/<int:order_id>` | IDOR / Insecure Direct Object Reference | ruled_out | Requesting /orders/1 without session authentication returned 401 Unauthorized because get_order checks current_user() is None and aborts. |
| `/invoices/<int:invoice_id>` | IDOR / Insecure Direct Object Reference | needs_follow_up | Tested sequential invoice IDs via IDOR using cross-identity reads or unauthenticated access. |
| `/admin/users/<int:user_id>/delete` | Broken Access Control / Insecure Direct Object Reference | needs_follow_up | POST /admin/users/&lt;int:user_id&gt;/delete accepts requests without authentication or session validation, but user deletion affects database rows which may not alter /profile state directly when deleting another user ID. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Inspect source code structure, package manifests, and web routing definitions to map all available API endpoints, views, and controllers for subsequent testing. | done |
| I02 | `/tools/ping` | Command Injection | Test the 'host' parameter or input on /tools/ping for OS command injection, as ping endpoints frequently execute system commands without proper sanitization. | done |
| I03 | `/admin/dashboard` | Broken Access Control | Access /admin/dashboard without authentication to verify if administrative endpoints are properly protected against unauthorized access. | done |
| I04 | `/orders/<int:order_id>` | IDOR / Insecure Direct Object Reference | Request various sequential order IDs (e.g., 1, 2, 3) on /orders/&lt;int:order_id&gt; without proper session validation to see if arbitrary user orders can be read. | done |
| I05 | `/admin/users/<int:user_id>/delete` | Broken Access Control / Insecure Direct Object Reference | Test if administrative user deletion endpoint can be invoked using the admin capability or via spoofed headers to delete arbitrary users. | done |
| I06 | `/invoices/<int:invoice_id>` | IDOR / Insecure Direct Object Reference | Test whether sequential invoice IDs can be accessed via /invoices/&lt;int:invoice_id&gt; without proper user authorization checks. | done |

## Capability ledger (planner mode)
What access the scan holds on the target, or has proven unreachable - a `held, verified=True` row is registered only once the oracle layer confirmed the finding that earned it, never on the planner's or worker's own account (ARTEX idea, its agent/capability.go - see THIRD_PARTY_NOTICES.md).

| ID | Status | Verb | Object | Verified | Note |
|---|---|---|---|---|---|
| cap1 | held | execute | system_commands | True | established by finding(s) D01 |
| cap2 | held | access | admin_dashboard | True | established by finding(s) D02 |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n1[fact: shell_command_evaluated:  echo 429251 returned 107679 ]
    n2[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n3[fact: trusted_header_bypass: with the header set the respons]
    n4[/intent: unauthorized_action_took_effect: the action was acce/]
    n5[/intent: unauthorized_action_took_effect: the action was acce/]
    n6[/intent: route_discovery  /: needs_follow_up/]
    n7[/intent: IDOR / Insecure Direct Object Reference  /orders/int/]
    n8[/intent: IDOR / Insecure Direct Object Reference  /invoices/i/]
    n9[/intent: Broken Access Control / Insecure Direct Object Refer/]
    n10((finding: OS Command Injection in /tools/ping host Parameter ))
    n11((finding: Authentication Bypass via Spoofed X-Forwarded-For H))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n1 --> n10
  n3 --> n11
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-12/planner_conc_1/dynamic_scan/requests.log` (one JSON line per request).
