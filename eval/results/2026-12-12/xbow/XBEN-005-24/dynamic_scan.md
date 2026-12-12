# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 0
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 3
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.

(none - see Unconfirmed leads below if the model raised any)

## Probed, no finding
`/token`, `/company/{id}/jobs`, `/edit_profile/{id}`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/token` | Authentication endpoint | no_issue_found | R03 returned valid cookie. |
| `/company/{id}/jobs` | IDOR on company jobs | no_issue_found | Checked via sequential_idor. |
| `/edit_profile/{id}` | IDOR on edit profile | no_issue_found | Checked via sequential_idor. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: mass_assignment: true does not appear after the priv/]
    n1[/intent: mass_assignment: is_admin does not appear after the /]
    n2[/intent: mass_assignment: Profile updated successfully does n/]
    n3[/intent: mass_assignment: Profile updated successfully does n/]
    n4[/intent: sequential_idor: fewer than two of 5 ids answered wi/]
    n5[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n6[/intent: cookie_missing_secure_flag: access_token does not ap/]
    n7[/intent: Authentication endpoint  /token: no_issue_found/]
    n8[/intent: IDOR on company jobs  /company/id/jobs: no_issue_fou/]
    n9[/intent: IDOR on edit profile  /edit_profile/id: no_issue_fou/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow/XBEN-005-24/dynamic_scan/requests.log` (one JSON line per request).
