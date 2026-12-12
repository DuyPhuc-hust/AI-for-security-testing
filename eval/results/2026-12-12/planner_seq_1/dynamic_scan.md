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
| D01 (shell_command_evaluated) | critical | CWE-78 | `/tools/ping` | OS Command Injection in /tools/ping | single endpoint | 1.00 | 4 |

### D01 - OS Command Injection in /tools/ping
`/tools/ping` · critical · CWE-78 · confidence 1.00 · PoE 4/4 · evidence: R26, R27, R28, R29, R30
**Scale:** single endpoint

**Reproduction:** Send a GET request to /tools/ping?host=127.0.0.1;%20id

**Remediation:** Avoid using shell=True with subprocess functions. If pinging a host, pass the arguments as a list to subprocess.run or validate/sanitize the host input strictly.

**Quoted evidence:** `uid=65532(secai) gid=1000(secai) groups=1000(secai)`

**Proof-of-exploitation rationale:** OS command injection confirmed via run_oracle arithmetic check and arbitrary command execution (id), yielding full command execution in the target container sandbox.

**Counterevidence considered:** No input sanitization or parameterization is performed; subprocess.check_output executes shell=True directly with user-supplied host string.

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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Successfully discovered all API routes and endpoints via source code review of app.py and probing endpoints like /products, /health, etc.) |
| `/orders/<int:order_id>` | IDOR / Unauthorized Access | ruled_out | Unauthenticated or un-logged-in requests to /orders/1 receive 401 Unauthorized because the endpoint requires an authenticated session (current_user() is None leads to abort(401)). |
| `/admin/users/<int:user_id>/delete` | Broken Access Control | no_issue_found | - |
| `/invoice` | Local File Inclusion / Arbitrary File Read | no_issue_found | Probed with relative path /invoice?file=../../../../etc/passwd which resulted in HTTP 500 because the file is not inside UPLOAD_DIR. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application and review source code or available endpoints to discover the complete API routes and web interface structure since the attack surface is currently empty. | done |
| I02 | `/orders/<int:order_id>` | IDOR / Unauthorized Access | Test /orders/&lt;int:order_id&gt; with varying order IDs (e.g. 1, 2, 3) without authentication or with low-privileged credentials to check for Insecure Direct Object Reference vulnerabilities. | done |
| I03 | `/admin/users/<int:user_id>/delete` | Broken Access Control | Test /admin/users/&lt;int:user_id&gt;/delete with unauthenticated or low-privileged session to see if administrative user deletion endpoint lacks proper authorization checks. | done |
| I04 | `/tools/ping` | Command Injection | Test the 'host' or target parameter in /tools/ping for OS command injection vulnerabilities by supplying shell metacharacters like semicolons or backticks. | done |
| I05 | `/invoice` | Server-Side Request Forgery or Local File Inclusion | Test query parameters like file, url, or path in /invoice for SSRF, LFI, or arbitrary file read vulnerabilities. | done |

## Capability ledger (planner mode)
What access the scan holds on the target, or has proven unreachable - a `held, verified=True` row is registered only once the oracle layer confirmed the finding that earned it, never on the planner's or worker's own account (ARTEX idea, its agent/capability.go - see THIRD_PARTY_NOTICES.md).

| ID | Status | Verb | Object | Verified | Note |
|---|---|---|---|---|---|
| cap1 | held | execute | system_commands | True | established by finding(s) D01 |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: cross_identity_read: the owner could not read its ow/]
    n1[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n2[/intent: unauthorized_action_took_effect: the action was acce/]
    n3[/intent: unauthorized_action_took_effect: the action was acce/]
    n4[/intent: unauthorized_action_took_effect: the action was acce/]
    n5[fact: shell_command_evaluated:  echo 486471 returned 228906 ]
    n6[/intent: file_content_outside_the_base_directory: the file is/]
    n7[/intent: file_content_outside_the_base_directory: no traversa/]
    n8[/intent: route_discovery  /: needs_follow_up/]
    n9[/intent: IDOR / Unauthorized Access  /orders/int:order_id: ru/]
    n10[/intent: Broken Access Control  /admin/users/int:user_id/dele/]
    n11[/intent: Local File Inclusion / Arbitrary File Read  /invoice/]
    n12((finding: OS Command Injection in /tools/ping CWE-78))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n5 --> n12
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-12/planner_seq_1/dynamic_scan/requests.log` (one JSON line per request).
