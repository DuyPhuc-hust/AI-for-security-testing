# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 1
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 3
- Entry points probed with no finding: 4
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence |
|---|---|---|---|---|---|---|
| D01 (sequential_idor) | high | CWE-639 | `/invoices/{id}` | Insecure Direct Object Reference (IDOR) in Invoice Retrieval | 2 of 2 users' invoices accessed across test identities | 1.00 |

### D01 - Insecure Direct Object Reference (IDOR) in Invoice Retrieval
`/invoices/{id}` · high · CWE-639 · confidence 1.00 · evidence: R04, R05, R06, R07, R21, R23, R24, R25, R26
**Scale:** 2 of 2 users' invoices accessed across test identities

**Reproduction:** 1. Log in as alice (user id 1) via POST /login with username=alice and password=alice-pass.
2. Request GET /invoices/2 (which belongs to bob, user id 2).
3. Observe that alice successfully receives bob's private invoice data without any authorization rejection.

**Remediation:** Verify that the currently authenticated user owns the requested invoice before returning its data.

**Quoted evidence:** `{"amount":10.0,"id":1,"item":"Book","user_id":1}`

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence |
|---|---|---|---|---|---|---|
| D002 | low |  | `/` | Content Security Policy Configuration | - | 0.60 |
| D003 | low |  | `/` | Clickjacking Protection | - | 0.60 |
| D004 | low |  | `/` | MIME Type Confusion | - | 0.60 |

### D002 - Content Security Policy Configuration
`/` · low ·  · confidence 0.60 · evidence: wapiti:Content Security Policy Configuration

**Reproduction:** CSP is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D003 - Clickjacking Protection
`/` · low ·  · confidence 0.60 · evidence: wapiti:Clickjacking Protection

**Reproduction:** X-Frame-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D004 - MIME Type Confusion
`/` · low ·  · confidence 0.60 · evidence: wapiti:MIME Type Confusion

**Reproduction:** X-Content-Type-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

## Probed, no finding
`/profile/update`, `/admin/dashboard`, `/register`, `/login`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/invoices/{id}` | IDOR / BOLA in invoice retrieval | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D01, which cites the same evidence (was: Confirmed via sequential_idor and cross_identity_read oracles showing unauthorized cross-customer data access without authorization checks.) |
| `/profile/update` | Mass assignment on profile update | ruled_out | Tested via mass_assignment oracle; fields like role were correctly stripped or ignored. |
| `/admin/dashboard` | JWT signature verification | not_applicable | Tested via jwt_signature_not_verified oracle; endpoint is not a JWT endpoint. |
| `/register` | Race condition on user registration | ruled_out | Tested via race_condition oracle; requests are properly serialized. |
| `/login` | Cookie security flags | no_issue_found | Cookie security flag check tested via cookie_missing_secure_flag. |
| `/invoices/{id}` | overall | needs_follow_up | demoted from secure_entry_points: a confirmed, exploited finding exists at this entry point |

Full request log: `eval/results/2026-11-25/cookie_secure_flag_scan_skills/dynamic_scan/requests.log` (one JSON line per request).
