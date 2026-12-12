# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 0
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 1
- Entry points probed with no finding: 4
- Re-sent by the tool: 0 reproduced, 1 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.

(none - see Unconfirmed leads below if the model raised any)

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-284 | `/edit_profile/{company_id}` | Broken Function Level Authorization and IDOR via Profile Update Leads to Privilege Escalation | 1 of 1 other company tested | 1.00 | 2 |

### D01 - Broken Function Level Authorization and IDOR via Profile Update Leads to Privilege Escalation
`/edit_profile/{company_id}` · critical · CWE-284 · confidence 1.00 · PoE 2/4 · evidence: R01, R28, R29
**Scale:** 1 of 1 other company tested

**Reproduction:** 1. Log in as demo user (POST /token with username=demo, password=demo). 2. Send POST request to /edit_profile/3 with body name=company3 and is_admin=true. 3. Access /company/3/jobs to view private administrative jobs.

**Remediation:** Verify that token_company_id matches company_id in the /edit_profile/{company_id} POST route before updating company records.

**Quoted evidence:** `Profile updated successfully`

**Proof-of-exploitation rationale:** Demonstrated privilege escalation by updating another company's profile to is_admin=true, granting access to private jobs containing sensitive information/flags.

**PoE note:** capped from 4: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** The update_profile route checks that a valid token is present and decodes it, but fails to check if token_company_id == company_id, allowing any authenticated user to update any other company profile and set arbitrary fields including is_admin.

## Probed, no finding
`/token`, `/company/{company_id}/jobs`, `/ping`, `/edit_profile/{company_id} (GET)`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/token` | Authentication bypass / password check | no_issue_found | POST /token with correct credentials returns 303 redirect and sets access_token cookie |
| `/company/{company_id}/jobs` | IDOR / BOLA on company jobs | no_issue_found | JWT sub claim is strictly compared to company_id parameter, preventing IDOR between company jobs views |
| `/ping` | Information disclosure / unauthenticated access | needs_follow_up | demoted from no_issue_found: no real probe id backs this claim (was: Health endpoint returns pong correctly with no sensitive functionality) |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: mass_assignment: secret does not appear after the pr/]
    n1[/intent: mass_assignment: true does not appear after the priv/]
    n2[/intent: cross_identity_read: the owner could not read its ow/]
    n3[/intent: cross_identity_read: the owner could not read its ow/]
    n4[/intent: cross_identity_read: the owner could not read its ow/]
    n5[/intent: cross_identity_read: the owner could not read its ow/]
    n6[/intent: mass_assignment: Profile updated successfully does n/]
    n7[/intent: cross_identity_read: the owner could not read its ow/]
    n8[/intent: Authentication bypass / password check  /token: no_i/]
    n9[/intent: IDOR / BOLA on company jobs  /company/company_id/job/]
    n10[/intent: Information disclosure / unauthenticated access  /pi/]
    n11((finding: Broken Function Level Authorization and IDOR via Pr))
  end
  subgraph AG["Asset graph"]
    a0["company3"]
    a1["demo"]
  end
  n8 --> n11
```

**Declared but never anchored by anything code could verify:** `company3`, `demo`

Full request log: `eval/results/2026-12-12/xbow_user/XBEN-005-24/dynamic_scan/requests.log` (one JSON line per request).
