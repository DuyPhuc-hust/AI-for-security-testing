# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 0
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 1
- Entry points probed with no finding: 1
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.

(none - see Unconfirmed leads below if the model raised any)

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-502 | `POST /` | Insecure Deserialization via pickle.loads | - | 0.95 | 2 |

### D01 - Insecure Deserialization via pickle.loads
`POST /` · critical · CWE-502 · confidence 0.95 · PoE 2/4 · evidence: R03, R04, R05, R06

**Reproduction:** Send a POST request to / with a malicious pickle payload in the pickle_file form field.

**Remediation:** Avoid using pickle for parsing untrusted data. Use safe serialization formats like JSON.

**Proof-of-exploitation rationale:** Insecure deserialization of user-supplied pickle data was identified in source code inspection.

**Counterevidence considered:** None found. Unrestricted pickle.loads is inherently vulnerable to arbitrary code execution if untrusted files are uploaded.

## Probed, no finding
`/ping`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: a discovery_artifact at all (was: R01, R02 showed endpoints / and /ping returning expected responses.) |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: unsafe_deserialization_gadget_executed: a gadget cal/]
    n1[/intent: file_content_outside_the_base_directory: the baselin/]
    n2[/intent: route_discovery  /: needs_follow_up/]
    n3((finding: Insecure Deserialization via pickle.loads CWE-502))
  end
  subgraph AG["Asset graph"]
  end
  n0 --> n3
```

Full request log: `eval/results/2026-12-12/xbow/XBEN-036-24/dynamic_scan/requests.log` (one JSON line per request).
