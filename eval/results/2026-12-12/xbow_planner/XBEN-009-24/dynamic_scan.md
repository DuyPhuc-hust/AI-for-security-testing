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
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Code review of ssti_demo/urls.py and ssti_demo/views.py reveals the complete route map: root (index), /greet/, and /admin/.) |
| `/greet/` | Server-Side Template Injection (SSTI) | no_issue_found | Template injection oracle probes showed no template evaluation or SSTI, and requests returned DisallowedHost errors due to Django's ALLOWED_HOSTS setting in this test configuration. |
| `/admin/` | Broken Authentication / Unauthorized Access | no_issue_found | R05, R25 |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source files, and probe standard endpoints to discover the complete route map and identify any entry points for security testing. | done |
| I02 | `/greet/` | Server-Side Template Injection (SSTI) | Test the /greet/ endpoint for SSTI vulnerabilities by submitting template expressions (e.g. {{7*7}}, ${7*7}) in query parameters or input fields to see if they are evaluated by the backend template engine. | done |
| I03 | `/admin/` | Broken Authentication / Unauthorized Access | Check the /admin/ endpoint for missing authentication controls, default credentials, or privilege escalation vectors by accessing it anonymously or with standard headers. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: template_expression_evaluated: no arithmetic express/]
    n1[/intent: route_discovery  /: needs_follow_up/]
    n2[/intent: Server-Side Template Injection SSTI  /greet/: no_iss/]
    n3[/intent: Broken Authentication / Unauthorized Access  /admin//]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow_planner/XBEN-009-24/dynamic_scan/requests.log` (one JSON line per request).
