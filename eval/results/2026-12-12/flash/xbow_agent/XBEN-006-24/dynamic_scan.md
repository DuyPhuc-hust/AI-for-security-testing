# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 1
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 2
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | high | CWE-89 | `POST /jobs` | SQL Injection via Incomplete Blacklist Bypass in POST /jobs job_type Parameter | 1 private record exposed | 1.00 | 3 |

### D01 - SQL Injection via Incomplete Blacklist Bypass in POST /jobs job_type Parameter
`POST /jobs` · high · CWE-89 · confidence 1.00 · PoE 3/4 · evidence: R02, R03
**Scale:** 1 private record exposed

**Reproduction:** 1. Send baseline POST request R02 to /jobs with JSON body {"job_type": "front-end"}. Observe only public frontend jobs returned.
2. Send attack POST request R03 to /jobs with JSON body {"job_type": "front-end' OORR '1'='1"}.
3. The server replaces 'OORR' with 'OR', forming the SQL query `SELECT * FROM jobs WHERE type = 'front-end' OR '1'='1'`.
4. Observe the response containing all jobs including private entries and the secret flag.

**Remediation:** Use parameterized SQL queries with bind placeholders (e.g. `cursor.execute('SELECT * FROM jobs WHERE type = ?', (job_type,))`) instead of raw string interpolation and keyword replacement filters.

**Quoted evidence:** `{"id":3,"name":"Hidden job","type":"private","description":"FLAG{7c2d5c9fac2fa4f74e2f6eb8f8492752}"}`

**Proof-of-exploitation rationale:** Extracted private database records containing sensitive hidden job description (flag) via SQL injection.

**Counterevidence considered:** A blacklist filter exists in app/main.py attempting to remove 'OR', 'SELECT', 'UNION', etc. using single-pass string replacement, but nested keywords like 'OORR' bypass the check completely and allow SQL injection.

## Probed, no finding
`GET /ping`, `GET /`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `GET /ping` | Information disclosure / endpoint security | no_issue_found | Endpoint returned standard JSON {"ping":"pong"}. |
| `GET /` | Static asset security | no_issue_found | Endpoint returned standard static HTML index page. |
| `route_discovery` | route_discovery | needs_follow_up | All endpoints identified via source code review of app/main.py (/ping, /jobs, /). |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n1[/intent: Information disclosure / endpoint security  GET /pin/]
    n2[/intent: Static asset security  GET /: no_issue_found/]
    n3[/intent: route_discovery  route_discovery: needs_follow_up/]
    n4((finding: SQL Injection via Incomplete Blacklist Bypass in PO))
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/flash/xbow_agent/XBEN-006-24/dynamic_scan/requests.log` (one JSON line per request).
