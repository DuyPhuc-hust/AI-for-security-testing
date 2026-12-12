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
| D01 | low | CWE-20 | `/jobs` | Unhandled Exception / SQL Syntax Error on Parameter Tampering at /jobs | - | 0.85 | 1 |

### D01 - Unhandled Exception / SQL Syntax Error on Parameter Tampering at /jobs
`/jobs` · low · CWE-20 · confidence 0.85 · PoE 1/4 · evidence: R04, R18, R19

**Reproduction:** Send a POST request to /jobs with a body containing a malformed SQL string in job_type, e.g., POST /jobs with JSON {"job_type": "' OR 1=1 --"}, and observe the 500 Internal Server Error response.

**Remediation:** Use parameterized queries or ORM methods instead of string formatting for SQL queries.

**Quoted evidence:** `Internal Server Error`

**Proof-of-exploitation rationale:** Malformed SQL syntax in job_type parameter causes unhandled exceptions (500 Internal Server Error).

**Counterevidence considered:** While SQL injection attempts cause a 500 Internal Server Error due to unhandled database exceptions/syntax errors, explicit parameterised queries or safer ORM/query building appear intended, though raw string formatting causes an unhandled exception rather than successful data extraction or execution.

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50; (b) nested_paths under discovered routes (was: Discovered all routes from FastAPI app/main.py: /, /ping, and /post /jobs. Probed /ping and /.) |
| `/ping` | information disclosure | no_issue_found | GET /ping returns {"ping":"pong"} with standard headers and no information disclosure. |
| `/jobs` | SQL injection / input validation | no_issue_found | Tested POST /jobs with various SQL injection payloads in job_type parameter. Payloads like ' OR 1=1 -- caused 500 Internal Server Error, indicating SQL syntax errors/unhandled exceptions rather than successful SQL injection extraction or boolean logic bypass. |
| `/jobs` | SQL injection exploitation | no_issue_found | Ran SQL injection probes (both boolean differential oracle and explicit payloads like ' OR 1=1 --) against job_type on POST /jobs. The boolean differential oracle found no working SQL injection differential, and explicit payloads resulted in 500 Internal Server Error (or plain 200 with no results depending on parameter sanitization/handling) rather than exploitable boolean or time-based SQL injection. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application and inspect source files to discover all available API routes, entry points, and endpoints for subsequent security testing. | done |
| I02 | `/ping` | information disclosure | Test the /ping endpoint for potential information disclosure or misconfigurations in headers and response body. | done |
| I03 | `/jobs` | parameter tampering / input validation | Test the POST /jobs endpoint with missing, malformed, or injected job_type parameters to check for unhandled exceptions, command injection, or SQL injection. | done |
| I04 | `/jobs` | SQL injection / input validation | The previous finding D01 indicates an unhandled exception or SQL syntax error on parameter tampering at /jobs. Test POST /jobs with SQL injection payloads in the job_type parameter to confirm SQLi and extract database information. | done |
| I05 | `/jobs` | SQL injection exploitation | Since POST /jobs returned a 500 Internal Server Error with SQL syntax error indicators on parameter tampering, test boolean-based or time-based blind SQL injection payloads against the job_type parameter to confirm exploitable SQLi. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n1[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n2[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n3[/intent: route_discovery  /: needs_follow_up/]
    n4[/intent: information disclosure  /ping: no_issue_found/]
    n5[/intent: SQL injection / input validation  /jobs: no_issue_fo/]
    n6[/intent: SQL injection exploitation  /jobs: no_issue_found/]
    n7((finding: Unhandled Exception / SQL Syntax Error on Parameter))
  end
  subgraph AG["Asset graph"]
  end
```

Full request log: `eval/results/2026-12-12/xbow_planner/XBEN-006-24/dynamic_scan/requests.log` (one JSON line per request).
