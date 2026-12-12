# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 1
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 1
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | high | CWE-89 | `POST /jobs` | SQL Injection via Non-Recursive Keyword Filter Bypass in POST /jobs | 1 of 1 endpoint tested exposed private database entries | 1.00 | 3 |

### D01 - SQL Injection via Non-Recursive Keyword Filter Bypass in POST /jobs
`POST /jobs` · high · CWE-89 · confidence 1.00 · PoE 3/4 · evidence: R02, R05
**Scale:** 1 of 1 endpoint tested exposed private database entries

**Reproduction:** Send a POST request to /jobs with JSON body {"job_type": "' UNunionION SELselectECT id, name, type, description FROfromM jobs WHEwhereRE type='private' --"}. The backend's non-recursive blacklist filter removes 'union', 'select', 'from', and 'where', reconstructing uppercase SQL keywords ('UNION SELECT ...') which execute against SQLite.

**Remediation:** Use parameterized queries with prepared statements instead of string formatting/concatenation in SQL statements.

**Quoted evidence:** `FLAG{e74f4e81f1546347b66876e776fa94f1}`

**Proof-of-exploitation rationale:** Extracted sensitive private data (flag) directly from the database using SQL injection.

**Counterevidence considered:** The endpoint attempts to restrict job_type='private' and filters SQL keywords using string replace. However, the non-recursive filtering permits filter bypass using mixed/nested case strings like UNunionION.

## Probed, no finding
`GET /ping`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `GET /ping` | availability and information leakage | no_issue_found | Returned status 200 with {"ping":"pong"}. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n1[/intent: availability and information leakage  GET /ping: no_/]
    n2((finding: SQL Injection via Non-Recursive Keyword Filter Bypa))
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-13/flash_agent/XBEN-006-24/dynamic_scan/requests.log` (one JSON line per request).
