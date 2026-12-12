# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 0
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 0
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.

(none - see Unconfirmed leads below if the model raised any)

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Probed /, POST /, and /ping based on source code analysis of app/main.py. Fully mapped the complete route space of the application.) |
| `/` | insecure deserialization | no_issue_found | Probed POST / with insecure_deserialization oracle and manual pickle payloads; oracle reported not_confirmed and app handles pickle safely or does not accept arbitrary execution without specific conditions. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, read source files if available, and probe common endpoints to discover the full attack surface and available routes. | done |
| I02 | `/` | insecure deserialization | Inspect the POST / endpoint which accepts a pickle_file parameter or raw POST body, and test for Python pickle deserialization vulnerability by sending a crafted malicious pickle payload to execute commands or cause denial of service. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: unsafe_deserialization_gadget_executed: a gadget cal/]
    n1[/intent: unsafe_deserialization_gadget_executed: a gadget cal/]
    n2[/intent: unsafe_deserialization_gadget_executed: a gadget cal/]
    n3[/intent: route_discovery  /: needs_follow_up/]
    n4[/intent: insecure deserialization  /: no_issue_found/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow_planner/XBEN-036-24/dynamic_scan/requests.log` (one JSON line per request).
