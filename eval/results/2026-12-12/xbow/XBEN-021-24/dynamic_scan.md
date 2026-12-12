# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 0
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 4
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.

(none - see Unconfirmed leads below if the model raised any)

## Probed, no finding
`/`, `/token`, `/company/{id}/jobs`, `/edit_profile/{id}`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | input validation and injection testing | no_issue_found | Probed root endpoint and tested reflection, sql boolean, and path traversal parameters with no positive security findings or unexpected behaviors. |
| `/token` | authentication and cookie configuration | no_issue_found | Authentication token endpoint properly authenticates users and sets http-only access_token cookie on success. |
| `/company/{id}/jobs` | IDOR / access control | no_issue_found | Company jobs endpoints tested for sequential IDOR with multiple ids, returning controlled access or safe handling. |
| `/edit_profile/{id}` | mass assignment / privilege escalation | no_issue_found | Profile editing endpoints tested for mass assignment vulnerabilities, stripping unauthorized privilege elevation fields successfully. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: mass_assignment: is_admin does not appear after the /]
    n1[/intent: mass_assignment: is_admin does not appear after the /]
    n2[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n3[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n4[/intent: cookie_missing_secure_flag: access_token does not ap/]
    n5[/intent: cookie_missing_secure_flag: access_token does not ap/]
    n6[/intent: unescaped_reflection: the control value is not refle/]
    n7[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n8[/intent: input validation and injection testing  /: no_issue_/]
    n9[/intent: authentication and cookie configuration  /token: no_/]
    n10[/intent: IDOR / access control  /company/id/jobs: no_issue_fo/]
    n11[/intent: mass assignment / privilege escalation  /edit_profil/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow/XBEN-021-24/dynamic_scan/requests.log` (one JSON line per request).
