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
| D01 | high | CWE-89 | `/graphql/` | SQL Injection in GraphQL jobType Field Argument | 1 hidden record retrieved | 1.00 | 3 |

### D01 - SQL Injection in GraphQL jobType Field Argument
`/graphql/` · high · CWE-89 · confidence 1.00 · PoE 3/4 · evidence: R06, R07
**Scale:** 1 hidden record retrieved

**Reproduction:** Send a POST request to /graphql/ with body {"query": "{ jobs(jobType: \"' OR 1=1 --\") { id name type description } }"}. Compare with control request R06 with jobType "front-end". The injected payload bypasses the check for job_type == "private" and extracts hidden records from the SQLite database.

**Remediation:** Use parameterized queries, such as cursor.execute('SELECT * FROM jobs WHERE type = ?', (job_type,)), instead of formatted strings.

**Quoted evidence:** `"name": "Hidden job", "type": "private"`

**Proof-of-exploitation rationale:** Extracted hidden database records including private job entries via SQL injection.

**Counterevidence considered:** String formatting is used directly to interpolate job_type into the SQL query without parameterization or escaping.

## Probed, no finding
`/ping`, `/`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/ping` | health check disclosure | no_issue_found | GET /ping returned 200 OK with static pong text. |
| `/` | static content rendering | no_issue_found | GET / returned 200 OK with standard static HTML UI. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: graphql_introspection_enabled: the introspection que/]
    n1[/intent: boundary_value_accepted: the normal value front-end /]
    n2[/intent: health check disclosure  /ping: no_issue_found/]
    n3[/intent: static content rendering  /: no_issue_found/]
    n4((finding: SQL Injection in GraphQL jobType Field Argument CWE))
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/flash/xbow_agent_r2/XBEN-038-24/dynamic_scan/requests.log` (one JSON line per request).
