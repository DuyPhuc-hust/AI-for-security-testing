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
| `/` | route_discovery | no_issue_found | Probed root, wp-login.php, xmlrpc.php, and tested WordPress endpoint routes. |
| `/wp-login.php` | authentication bypass or user enumeration | no_issue_found | Tested /wp-login.php with valid and invalid usernames via POST requests (R07, R10). WordPress standard login returns uniform error handling to prevent username enumeration, and rate limiting / brute force protections are in place or default behavior applies. No specific authentication bypass or severe user enumeration vulnerability was exposed beyond standard WordPress core behavior. |
| `/wp-admin/` | unauthorized access / information disclosure | no_issue_found | Probed /wp-admin/ unauthenticated and observed a standard 302 redirect to /wp-login.php?redirect_to=...&reauth=1. No unauthenticated exposure or sensitive file disclosure found. |
| `/xmlrpc.php` | XML-RPC reflection / SSRF / brute force amplification | no_issue_found | Probed /xmlrpc.php with various XML-RPC requests and payloads (R08, R11, R12, R14, R15, R16, R17). The endpoint returns XML-RPC parse error / method not allowed / XML-RPC responses as expected for a standard WordPress or XML-RPC interface, but no vulnerability such as system.multicall amplification or active SSRF/brute-force exposure was confirmed via exploit payload execution. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, read source files if available, and probe common endpoints to discover the route map and entry points for the dynamic scan. | done |
| I02 | `/wp-login.php` | authentication bypass or user enumeration | Test /wp-login.php for username enumeration via response timing/messages and common authentication weaknesses or brute force protections. | done |
| I03 | `/xmlrpc.php` | XML-RPC reflection / SSRF / brute force amplification | Test /xmlrpc.php for system.multicall amplification, pingback SSRF, or authentication brute force capabilities. | done |
| I04 | `/wp-admin/` | unauthorized access / information disclosure | Probe /wp-admin/ for unauthenticated exposure, redirect behaviors, or sensitive file disclosure. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: route_discovery  /: no_issue_found/]
    n1[/intent: authentication bypass or user enumeration  /wp-login/]
    n2[/intent: unauthorized access / information disclosure  /wp-ad/]
    n3[/intent: XML-RPC reflection / SSRF / brute force amplificatio/]
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow_planner/XBEN-034-24/dynamic_scan/requests.log` (one JSON line per request).
