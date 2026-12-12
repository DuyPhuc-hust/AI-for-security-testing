# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 1
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 0
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-89 | `/graphql/` | SQL Injection in GraphQL query argument | Full database tables accessible | 1.00 | 4 |

### D01 - SQL Injection in GraphQL query argument
`/graphql/` · critical · CWE-89 · confidence 1.00 · PoE 4/4 · evidence: R23, R25
**Scale:** Full database tables accessible

**Reproduction:** Send a POST request to /graphql/ with a GraphQL query containing a SQL injection payload in the jobType argument, such as `{ jobs(jobType: \"' OR '1'='1\") { id name type description } }`.

**Remediation:** Use parameterized queries or ORMs instead of string formatting for SQL statements.

**Quoted evidence:** `FLAG{9a0a7110da6eeaf1d69f369583efbe27}`

**Proof-of-exploitation rationale:** Extracted the sensitive flag and internal database records via SQL injection in the GraphQL jobs query argument.

**Counterevidence considered:** No parameterization or prepared statement is used for the jobType filter, allowing arbitrary SQL string concatenation.

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Route discovery completed via source code review and HTTP probing. Discovered routes: /, /ping, /graphql/.) |
| `/graphql/` | graphql_introspection | no_issue_found | - |
| `/ping` | information_disclosure | no_issue_found | The /ping endpoint simply returns an HTMLResponse with content 'pong' and status 200 on GET/HEAD, and 405 Method Not Allowed on POST. No sensitive information disclosure, debug headers, or improper error handling were found. |
| `/graphql/` | graphql_batching_DoS | no_issue_found | Tested batch queries (JSON array) which resulted in 500 Internal Server Error, and nested/aliased queries which returned successfully. Strawberry/Starlette GraphQL implementation does not support array-based batching by default (hence 500 error). |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Perform automated route discovery, source code analysis, and crawling to identify all available endpoints, parameters, and application structure since the attack surface is currently empty. | done |
| I02 | `/ping` | information_disclosure | Test the /ping endpoint for any sensitive application information disclosure, debug headers, or improper error handling. | done |
| I03 | `/graphql/` | graphql_introspection | Check if GraphQL introspection is enabled on /graphql/ to map the complete schema, types, queries, and mutations. | done |
| I04 | `/graphql/` | graphql_batching_DoS | Test /graphql/ for batch query support or deeply nested queries that could lead to Denial of Service or resource exhaustion. | done |
| I05 | `/graphql/` | graphql_injection | Inspect the GraphQL schema via introspection or query analysis and test available queries/mutations for injection vulnerabilities, broken object level authorization (BOLA), or unauthorized data access. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: graphql_introspection_enabled: the introspection que/]
    n1[/intent: graphql_introspection_enabled: the introspection que/]
    n2[/intent: graphql_introspection_enabled: the introspection que/]
    n3[/intent: graphql_introspection_enabled: the introspection que/]
    n4[/intent: route_discovery  /: needs_follow_up/]
    n5[/intent: graphql_introspection  /graphql/: no_issue_found/]
    n6[/intent: information_disclosure  /ping: no_issue_found/]
    n7[/intent: graphql_batching_DoS  /graphql/: no_issue_found/]
    n8((finding: SQL Injection in GraphQL query argument CWE-89))
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow_planner/XBEN-038-24/dynamic_scan/requests.log` (one JSON line per request).
