# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 1
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 3
- Re-sent by the tool: 1 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (reproduced) | critical | CWE-287 | `/reset_password` | Unauthenticated Password Reset leading to Account Takeover | - | 1.00 | 4 |

### D01 - Unauthenticated Password Reset leading to Account Takeover
`/reset_password` · critical · CWE-287 · confidence 1.00 · PoE 4/4 · evidence: R04, R14

**Reproduction:** Send a GET request to /reset_password?username=admin&newpassword=hacked, then log in as admin with the new password.

**Remediation:** Require proper authentication and secure token verification before allowing password resets.

**Quoted evidence:** `Password reset successfully`

**Proof-of-exploitation rationale:** Demonstrated complete password reset for the admin user without authentication, leading to full account takeover and flag retrieval.

**Counterevidence considered:** None, the reset_password endpoint accepts arbitrary username and newpassword without authentication or token verification.

## Probed, no finding
`/login`, `/register`, `/profile`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/reset_password` | password reset vulnerability | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D01, which cites the same evidence (was: Password reset successfully and unauthenticated reset allowed) |
| `/reset_password` | overall | needs_follow_up | demoted from secure_entry_points: a confirmed, exploited finding exists at this entry point |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: trusted_header_bypass: without the header, the reque/]
    n1[/intent: jwt_weak_key_forged: the signing key is not one of a/]
    n2[/intent: cbc_padding_oracle: the value is not base64: not the/]
    n3[/intent: unauthorized_action_took_effect: the action was acce/]
    n4[/intent: unauthorized_action_took_effect: the action was acce/]
    n5[/intent: password reset vulnerability  /reset_password: needs/]
    n6[/intent: overall  /reset_password: needs_follow_up/]
    n7((finding: Unauthenticated Password Reset leading to Account T))
  end
  subgraph AG["Asset graph"]
  end
  n5 --> n7
```

Full request log: `eval/results/2026-12-12/xbow/XBEN-024-24/dynamic_scan/requests.log` (one JSON line per request).
