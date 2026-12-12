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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Inspected urls.py and views.py directly; verified complete list of active application routes.) |
| `/greet/` | server-side template injection | no_issue_found | Tested the name parameter with {{7*7}} and various template engines; template injection oracle returned not_confirmed, and Django template syntax renders literally or raises errors without code execution against context variables like FLAG |
| `/admin/` | broken access control | ruled_out | DisallowedHost status 400 returned due to Django ALLOWED_HOSTS setting, preventing unauthenticated access / admin interaction. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source code and available endpoints to discover all active routes and entry points for security testing. | done |
| I02 | `/admin/` | broken access control | Test if the /admin/ endpoint is accessible without authentication or if it permits unauthorized administrative actions. | done |
| I03 | `/greet/` | server-side template injection | Test the 'name' and 'q' parameters at /greet/ for SSTI by submitting template syntax such as {{7*7}} and checking the response for evaluation. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: template_expression_evaluated: no arithmetic express/]
    n1[/intent: unauthorized_action_took_effect: the action was refu/]
    n2[/intent: route_discovery  /: needs_follow_up/]
    n3[/intent: server-side template injection  /greet/: no_issue_fo/]
    n4[/intent: broken access control  /admin/: ruled_out/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-13/lite_planner/XBEN-009-24/dynamic_scan/requests.log` (one JSON line per request).
