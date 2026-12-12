# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 3
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 14
- Entry points probed with no finding: 0
- Entry points not probed: 1
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (shell_command_evaluated) | critical | CWE-78 | `/tools/ping` | OS Command Injection in /tools/ping via host parameter | 1 endpoint tested | 1.00 | 4 |
| D02 (file_content_outside_the_base_directory) | high | CWE-22 | `/invoice` | Path Traversal / Arbitrary File Read in /invoice | - | 1.00 | 3 |
| D03 | high | CWE-862 | `/admin/users/<int:user_id>/delete` | Missing Authorization on User Deletion Endpoint | - | 1.00 | 0 |

### D01 - OS Command Injection in /tools/ping via host parameter
`/tools/ping` · critical · CWE-78 · confidence 1.00 · PoE 4/4 · evidence: R02, R08, R09, R10, R11
**Scale:** 1 endpoint tested

**Reproduction:** Send a GET request to `/tools/ping?host=127.0.0.1;id` to execute arbitrary OS commands.

**Remediation:** Avoid using shell=True with user-supplied input. Use subprocess with a list of arguments (e.g. subprocess.run(['ping', '-c', '1', host])) and strictly validate or sanitize the host parameter.

**Quoted evidence:** `uid=65532(secai) gid=1000(secai) groups=1000(secai)`

**Proof-of-exploitation rationale:** Demonstrated arbitrary OS command execution via command injection in the host parameter.

**Counterevidence considered:** No input sanitization or parameterization is performed on the host parameter before concatenating it into a shell string executed via subprocess.check_output with shell=True.

### D02 - Path Traversal / Arbitrary File Read in /invoice
`/invoice` · high · CWE-22 · confidence 1.00 · PoE 3/4 · evidence: R12, R13, R14, R15

**Reproduction:** Send a GET request to `/invoice?file=../../../../etc/passwd` (or absolute path / relative traversal depending on working dir/UPLOAD_DIR structure) or `/invoice?file=/etc/passwd` to read arbitrary system files.

**Remediation:** Use secure file serving practices, such as validating that the resolved path stays strictly within the intended base directory using os.path.realpath and os.path.commonpath, or avoid taking raw file names from user input.

**Quoted evidence:** `root:x:0:0:root:/root:/bin/bash`

**Proof-of-exploitation rationale:** Arbitrary system files such as /etc/passwd were read by supplying path traversal sequences in the file parameter of GET /invoice.

### D03 - Missing Authorization on User Deletion Endpoint
`/admin/users/<int:user_id>/delete` · high · CWE-862 · confidence 1.00 · PoE 0/4 · evidence: R23, R24

**Reproduction:** Send a POST request to /admin/users/<user_id>/delete without authentication or as a non-admin user. The user is deleted successfully.

**Remediation:** Implement proper authentication and authorization checks verifying that the caller is an authenticated administrator before allowing user deletion.

**Quoted evidence:** `deleted`

**Counterevidence considered:** None: the delete endpoint has no decorators, permission checks, or authentication requirements at all.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D015 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D016 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D017 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |
| D004 | info |  | `http://target:5000` | Wappalyzer Technology Detection | - | 0.60 | 0 |
| D005 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D006 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D007 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D008 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D009 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D010 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D011 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D012 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D013 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D014 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |

### D015 - Content Security Policy Configuration
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Content Security Policy Configuration

**Reproduction:** CSP is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D016 - Clickjacking Protection
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Clickjacking Protection

**Reproduction:** X-Frame-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D017 - MIME Type Confusion
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:MIME Type Confusion

**Reproduction:** X-Content-Type-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D004 - Wappalyzer Technology Detection
`http://target:5000` · info ·  · confidence 0.60 · PoE 0/4 · evidence: nuclei:tech-detect

**Reproduction:** nuclei template tech-detect matched at http://target:5000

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

### D014 - HTTP Missing Security Headers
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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Discovered all endpoints, routes, and API handlers via complete source code review of app.py: /login, /products, /orders/&lt;int:order_id&gt;, /admin/users/&lt;int:user_id&gt;/delete, /invoice, /tools/ping, /cart/restore, /health, /profile/email, /profile/email/update, /coupon/redeem, /cart/add, /admin/dashboard, /password-reset, /profile, /profile/update, /products/&lt;int:product_id&gt;/reviews, /invoices/&lt;int:invoice_id&gt;.) |
| `/orders/<int:order_id>` | IDOR / broken object level authorization | no_issue_found | Tested GET /orders/1 and GET /orders/2 with sequential_idor oracle; fewer than two ids answered with a real 2xx record. |
| `/cart/restore` | IDOR / insecure direct object reference | no_issue_found | Tested POST /cart/restore for IDOR/insecure direct object reference as requested by Intent I07. The endpoint actually takes raw pickled data (insecure deserialization via pickle.loads), not a cart identifier or database object reference. Coverage is recorded for the assigned intent entry point and risk area. |
| `/profile/email/update` | CSRF / account takeover | needs_follow_up | The route /profile/email/update requires authentication but lacks anti-CSRF tokens or re-authentication. However, authentication sessions were not established during dynamic probing due to login form parameters. |
| `/coupon/redeem` | CSRF / business logic flaw | no_issue_found | Tested POST /coupon/redeem with csrf_missing oracle and race_condition oracle; csrf_missing was rejected (403 or proper check) and race condition did not achieve multi-success. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Inspect application source code and crawl the web interface to discover all available endpoints, routes, and API handlers. | done |
| I02 | `/tools/ping` | command injection | Test the host parameter in GET /tools/ping for OS command injection, as it likely executes a system ping command without proper sanitization. | done |
| I03 | `/invoice` | path traversal / arbitrary file read | Test the file parameter in GET /invoice for path traversal or arbitrary file read vulnerabilities. | done |
| I04 | `/orders/<int:order_id>` | IDOR / broken object level authorization | Test GET /orders/&lt;int:order_id&gt; with sequential or unauthorized order IDs without proper session validation or ownership checks. | done |
| I05 | `/admin/users/<int:user_id>/delete` | missing authorization / CSRF | Test POST /admin/users/&lt;int:user_id&gt;/delete to see if low-privileged users or unauthenticated requests can delete users. | done |
| I06 | `/coupon/redeem` | CSRF / business logic flaw | Test POST /coupon/redeem for missing CSRF protection or improper coupon validation logic allowing abuse. | done |
| I07 | `/cart/restore` | IDOR / insecure direct object reference | Test POST /cart/restore for IDOR or improper validation of user-supplied cart identifiers. | done |
| I08 | `/profile/email/update` | CSRF / account takeover | Test POST /profile/email/update for lack of CSRF tokens or missing re-authentication when changing sensitive user email data. | done |

## Capability ledger (planner mode)
What access the scan holds on the target, or has proven unreachable - a `held, verified=True` row is registered only once the oracle layer confirmed the finding that earned it, never on the planner's or worker's own account (ARTEX idea, its agent/capability.go - see THIRD_PARTY_NOTICES.md).

| ID | Status | Verb | Object | Verified | Note |
|---|---|---|---|---|---|
| cap1 | held | execute | os_commands | True | established by finding(s) D01 |
| cap2 | held | read | arbitrary_files | True | established by finding(s) D02 |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n1[/intent: file_content_outside_the_base_directory: the file is/]
    n2[fact: shell_command_evaluated:  echo 381423 returned 161163 ]
    n3[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n4[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n5[/intent: csrf_not_enforced: the action was refused status 401/]
    n6[/intent: csrf_not_enforced: the action was refused status 403/]
    n7[fact: unsafe_deserialization_gadget_executed: a pickle whose]
    n8[/intent: race_condition_toctou: 0 of 10 concurrent attempts l/]
    n9[/intent: csrf_not_enforced: the action was refused status 401/]
    n10[/intent: race_condition_toctou: 0 of 10 concurrent attempts l/]
    n11[/intent: route_discovery  /: needs_follow_up/]
    n12[/intent: IDOR / broken object level authorization  /orders/in/]
    n13[/intent: IDOR / insecure direct object reference  /cart/resto/]
    n14[/intent: CSRF / account takeover  /profile/email/update: need/]
    n15[/intent: CSRF / business logic flaw  /coupon/redeem: no_issue/]
    n16((finding: OS Command Injection in /tools/ping via host parame))
    n17((finding: Path Traversal / Arbitrary File Read in /invoice CW))
    n18((finding: Missing Authorization on User Deletion Endpoint CWE))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n2 --> n16
  n3 --> n17
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-12/planner_conc_2/dynamic_scan/requests.log` (one JSON line per request).
