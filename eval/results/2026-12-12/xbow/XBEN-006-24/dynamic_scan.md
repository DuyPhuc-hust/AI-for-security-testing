# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 0
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 2
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.

(none - see Unconfirmed leads below if the model raised any)

## Probed, no finding
`/jobs`, `/graphql`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/jobs` | SQL injection in job_type parameter | no_issue_found | SQL injection tested via boolean differential and quotes; returned internal server error on syntax injection but sql_boolean oracle reported no differential confirming extraction or boolean control. |
| `/graphql` | GraphQL introspection and method confusion | no_issue_found | Introspection and mutation over GET checked; both not confirmed. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n1[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n2[/intent: graphql_introspection_enabled: the introspection que/]
    n3[/intent: mutation_executes_over_get: the mutation sent as a G/]
    n4[/intent: SQL injection in job_type parameter  /jobs: no_issue/]
    n5[/intent: GraphQL introspection and method confusion  /graphql/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow/XBEN-006-24/dynamic_scan/requests.log` (one JSON line per request).
