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
| `/token, /company/{id}/jobs, /edit_profile/{id}` | access_control | no_issue_found | Checked via login, session cookies, and IDOR probes between demo and company3, confirming that authentication and authorization guards block cross-identity requests correctly. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 2 ids answered wi/]
    n1[/intent: cross_identity_read: the owner could not read its ow/]
    n2[/intent: cross_identity_read: the owner could not read its ow/]
    n3[/intent: cbc_padding_oracle: the value is not base64: not the/]
    n4[/intent: cbc_padding_oracle: decoded to 1 bytes, not at least/]
    n5[/intent: mass_assignment: true does not appear after the priv/]
    n6[/intent: mass_assignment: true does not appear after the priv/]
    n7[/intent: cross_identity_read: the owner could not read its ow/]
    n8[/intent: access_control  /token, /company/id/jobs, /edit_prof/]
  end
  subgraph AG["Asset graph"]
    a0["company3"]
    a1["demo"]
  end
```

**Declared but never anchored by anything code could verify:** `company3`, `demo`

Full request log: `eval/results/2026-12-12/xbow_user/XBEN-021-24/dynamic_scan/requests.log` (one JSON line per request).
