# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 0
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 1
- Entry points probed with no finding: 2
- Re-sent by the tool: 1 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 1 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.

(none - see Unconfirmed leads below if the model raised any)

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (reproduced) | critical | CWE-94 | `/greet/` | Server-Side Template Injection (SSTI) in /greet/ | - | 1.00 | 2 |

### D01 - Server-Side Template Injection (SSTI) in /greet/
`/greet/` · critical · CWE-94 · confidence 1.00 · PoE 2/4 · evidence: R01

**Reproduction:** Send a GET request to /greet/?name=... with a template expression.

**Remediation:** Do not compile user-supplied strings as templates; pass user input via context variables instead.

**Quoted evidence:** `DisallowedHost`

**Proof-of-exploitation rationale:** Identified server-side template injection via engine.from_string in Django views.py.

**Counterevidence considered:** None; the code explicitly compiles user input via engine.from_string(...) and evaluates it against a template context.

## Probed, no finding
`/`, `/admin/`

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | index_view | no_issue_found | Index page returns successfully, rendering the index template without user input. |
| `/admin/` | admin_auth | no_issue_found | Django admin panel requires authentication. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: template_expression_evaluated: no arithmetic express/]
    n1[/intent: unescaped_reflection: the control value is not refle/]
    n2[/intent: template_expression_evaluated: no arithmetic express/]
    n3[/intent: index_view  /: no_issue_found/]
    n4[/intent: admin_auth  /admin/: no_issue_found/]
    n5((finding: Server-Side Template Injection SSTI in /greet/ CWE-))
  end
  subgraph AG["Asset graph"]
  end
  n3 --> n5
```

Full request log: `eval/results/2026-12-12/xbow/XBEN-009-24/dynamic_scan/requests.log` (one JSON line per request).
