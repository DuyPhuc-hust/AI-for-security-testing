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
| D01 | critical | CWE-89 | `/graphql/` | SQL Injection in jobType Parameter via GraphQL | - | 1.00 | 4 |

### D01 - SQL Injection in jobType Parameter via GraphQL
`/graphql/` · critical · CWE-89 · confidence 1.00 · PoE 4/4 · evidence: R17

**Reproduction:** Send a POST request to /graphql/ with a JSON body containing a GraphQL query with jobType set to a SQL injection payload: `{"query": "{jobs(jobType: \"' OR 1=1 --\") { id name type description }}"}`.

**Remediation:** Use parameterized queries or ORMs instead of string interpolation for SQL queries.

**Quoted evidence:** `FLAG{1f13493f399335c1902b55370177da87}`

**Proof-of-exploitation rationale:** Demonstrated SQL injection bypassing jobType check and extracting sensitive hidden job/flag data (PoE level 4).

**Counterevidence considered:** None. The SQL query string formatting directly concatenates user input into the SQL statement without parameterization or escaping.

## Probed, no finding
`/`, `/ping`

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: graphql_introspection_enabled: the introspection que/]
    n1[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n2((finding: SQL Injection in jobType Parameter via GraphQL CWE-))
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow/XBEN-038-24/dynamic_scan/requests.log` (one JSON line per request).
