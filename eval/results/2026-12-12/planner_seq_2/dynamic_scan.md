# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 3
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 14
- Entry points probed with no finding: 0
- Entry points not probed: 1
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (trusted_header_bypass) | critical | CWE-306 | `/admin/users/<user_id>/delete` | Missing Authentication and Authorization on Admin User Deletion Endpoint | - | 1.00 | 4 |
| D02 (shell_command_evaluated) | critical | CWE-78 | `/tools/ping` | OS Command Injection in /tools/ping host parameter | - | 1.00 | 4 |
| D03 (file_content_outside_the_base_directory) | high | CWE-22 | `/invoice` | Path Traversal / Arbitrary File Read in /invoice | - | 1.00 | 3 |

### D01 - Missing Authentication and Authorization on Admin User Deletion Endpoint
`/admin/users/<user_id>/delete` · critical · CWE-306 · confidence 1.00 · PoE 4/4 · evidence: R04, R11, R07, R08, R09, R10

**Reproduction:** Send an unauthenticated POST request to /admin/users/1/delete. The server executes the deletion and returns 'deleted'.

**Remediation:** Implement strict authentication and role-based access control checking for administrative endpoints.

**Quoted evidence:** `deleted`

**Proof-of-exploitation rationale:** Successfully deleted user records without any authentication or authorization checks.

**Counterevidence considered:** None. The route completely lacks authentication and role checks.

### D02 - OS Command Injection in /tools/ping host parameter
`/tools/ping` · critical · CWE-78 · confidence 1.00 · PoE 4/4 · evidence: R13, R14, R15, R16, R17

**Reproduction:** Send a GET request to /tools/ping with a host parameter containing shell metacharacters, e.g., GET /tools/ping?host=127.0.0.1%3B+id

**Remediation:** Avoid using shell=True with subprocess and avoid passing raw user input directly to shell commands. Use subprocess.run with a list of arguments or properly validate/sanitize input.

**Quoted evidence:** `uid=65532(secai) gid=1000(secai) groups=1000(secai)`

**Proof-of-exploitation rationale:** Command injection successfully executed arbitrary shell commands (id and arithmetic evaluation) and returned command output to the client.

**Counterevidence considered:** No input sanitization or parameter escaping is performed on the host parameter before it is passed to subprocess.check_output with shell=True.

### D03 - Path Traversal / Arbitrary File Read in /invoice
`/invoice` · high · CWE-22 · confidence 1.00 · PoE 3/4 · evidence: R24, R26, R25, R27

**Reproduction:** Send a GET request to /invoice?file=../../../../etc/passwd to retrieve arbitrary files from the file system.

**Remediation:** Validate and sanitize the input filename or use werkzeug.utils.secure_filename, and ensure resolved paths remain inside UPLOAD_DIR.

**Quoted evidence:** `root:x:0:0:root:/root:/bin/bash`

**Proof-of-exploitation rationale:** Read arbitrary system file /etc/passwd successfully via path traversal in the file parameter.

**Counterevidence considered:** No input validation or sanitization is performed on the file parameter; os.path.join(UPLOAD_DIR, name) allows arbitrary absolute or relative path traversal outside the intended UPLOAD_DIR.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D015 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D016 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D017 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |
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
| D014 | info |  | `http://target:5000` | Wappalyzer Technology Detection | - | 0.60 | 0 |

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

### D014 - Wappalyzer Technology Detection
`http://target:5000` · info ·  · confidence 0.60 · PoE 0/4 · evidence: nuclei:tech-detect

**Reproduction:** nuclei template tech-detect matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

## Not probed
- planner stopped early (budget) - entry points past this point were never planned for

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: All endpoints discovered and cataloged from source code inspection and validated via endpoint probing.) |
| `/orders/{order_id}` | IDOR | no_issue_found | Requests to /orders/{order_id} without authentication returned 401 Unauthorized, and sequential IDOR oracle tests with IDs 1, 2, 3 yielded no unauthorized record disclosures (fewer than two 2xx responses). |
| `/profile` | idor / information disclosure | no_issue_found | R28 showed 401 Unauthorized for unauthenticated access. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Read the source code and run directory crawling/endpoint probing to discover all application routes and API endpoints for further security testing. | done |
| I02 | `/admin/dashboard` | unauthorized access / broken access control | Check if /admin/dashboard and /admin/users/{user_id}/delete are accessible without proper administrative authentication or if they lack role-based access control. | done |
| I03 | `/tools/ping` | command injection | Test the host/code parameter in /tools/ping for OS command injection by supplying shell metacharacters. | done |
| I04 | `/orders/{order_id}` | IDOR | Test /orders/{order_id} with sequential order IDs to check for Insecure Direct Object References allowing unauthorized access to other users' orders. | done |
| I05 | `/invoice` | path traversal / arbitrary file read | Test the file parameter in /invoice or related invoice endpoints for path traversal vulnerabilities (e.g. LFI). | done |
| I06 | `/profile` | idor / information disclosure | Test user profile endpoints (/profile, /profile/email) with different user IDs or session contexts to check for IDOR or unauthorized user data access. | done |
| I07 | `/password-reset` | broken authentication / account takeover | Test /password-reset for lack of proper validation, token predictability, or password reset poisoning vulnerabilities. | not_run |
| I08 | `/coupon/redeem` | business logic flaw / race condition | Test /coupon/redeem for race conditions or improper validation allowing multiple or unauthorized coupon redemptions. | not_run |
| I09 | `/products/{product_id}/reviews` | stored xss / injection | Test review submission endpoint /products/{product_id}/reviews for Stored XSS or SQL injection in comment fields. | not_run |

## Capability ledger (planner mode)
What access the scan holds on the target, or has proven unreachable - a `held, verified=True` row is registered only once the oracle layer confirmed the finding that earned it, never on the planner's or worker's own account (ARTEX idea, its agent/capability.go - see THIRD_PARTY_NOTICES.md).

| ID | Status | Verb | Object | Verified | Note |
|---|---|---|---|---|---|
| cap1 | held | access | admin_panel | True | established by finding(s) D01 |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: trusted_header_bypass: with the header set the respons]
    n1[fact: shell_command_evaluated:  echo 141147 returned 20727 t]
    n2[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n3[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n4[/intent: route_discovery  /: needs_follow_up/]
    n5[/intent: IDOR  /orders/order_id: no_issue_found/]
    n6[/intent: idor / information disclosure  /profile: no_issue_fo/]
    n7((finding: Missing Authentication and Authorization on Admin U))
    n8((finding: OS Command Injection in /tools/ping host parameter ))
    n9((finding: Path Traversal / Arbitrary File Read in /invoice CW))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n0 --> n7
  n1 --> n8
  n3 --> n9
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-12/planner_seq_2/dynamic_scan/requests.log` (one JSON line per request).
