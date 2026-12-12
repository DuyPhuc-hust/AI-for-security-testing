# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 1
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 0
- Re-sent by the tool: 1 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (reproduced) | low | CWE-200 | `/index.php/wp-json/wp/v2/users` | WordPress REST API User Enumeration Information Disclosure | - | 1.00 | 1 |

### D01 - WordPress REST API User Enumeration Information Disclosure
`/index.php/wp-json/wp/v2/users` · low · CWE-200 · confidence 1.00 · PoE 1/4 · evidence: R06

**Reproduction:** Send a GET request to /index.php/wp-json/wp/v2/users without authentication. The API returns a JSON array of users including IDs and usernames.

**Remediation:** Restrict access to the WordPress REST API users endpoint using security plugins or custom code hooks to prevent unauthenticated user enumeration.

**Quoted evidence:** `[{"id":1,"name":"wordpress_admin","url":"http:\/\/melodicmayhem.local","description":"","link":"http:\/\/target:80\/index.php\/author\/wordpress_admin\/","slug":"wordpress_admin","meta":[],"_links":{"`

**Proof-of-exploitation rationale:** Successfully enumerated WordPress users via REST API without authentication, exposing user IDs and usernames.

**Counterevidence considered:** No authentication is required by default for WordPress /wp-json/wp/v2/users, exposing usernames and IDs. This is standard WordPress behaviour unless restricted via plugins or code.

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/` | route_discovery | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: (a) wordlist_run with a non-empty wordlist and entries_tested &gt;= 50 (was: Discovered application root, wp-login.php, and tested wp-json endpoints via HTTP requests and Dockerfile analysis.) |
| `/wp-json/wp/v2/users` | information disclosure | no_issue_found | Probed /wp-json/wp/v2/users directly and via index.php; WordPress REST API users endpoint successfully enumerated users (id, name, slug) without authentication. |
| `/wp-login.php` | authentication bypass | no_issue_found | Tested standard authentication handling and login attempts; no authentication bypass or insecure login handling vulnerabilities were found. Note that session cookies lack the Secure flag over plain HTTP (confirmed via oracle). |
| `/wp-login.php` | weak password policy / brute force | no_issue_found | Tested brute-force and account enumeration on /wp-login.php via repeated POST requests with valid and non-existent usernames (R12, R13, R15, R17, R19). Standard WordPress login behavior observed without application-layer rate limiting or distinct account enumeration message differences. |
| `/index.php/wp-json/wp/v2/posts` | information disclosure | no_issue_found | Checked WordPress REST API endpoints (/wp/v2/posts, /wp/v2/comments, /wp/v2/users). Public posts are accessible via GET (normal WordPress behaviour), but unauthenticated POST requests to create posts or comments are correctly rejected with 401 Unauthorized. No sensitive information exposure or unauthenticated content manipulation vulnerabilities were found. |

## Todolist (planner mode)
Every intent the planner ever dispatched, in order, with its resolution - the durable plan across rounds (ARTEX idea, see THIRD_PARTY_NOTICES.md).

| ID | Entry point | Risk area | Hypothesis | Status |
|---|---|---|---|---|
| I01 | `/` | route_discovery | Crawl the application, inspect source files if available, and discover all endpoints, API routes, and forms to populate the attack surface. | done |
| I02 | `/wp-login.php` | authentication bypass | Test for authentication bypass, brute-force protections, or insecure login handling on wp-login.php. | done |
| I03 | `/wp-json/wp/v2/users` | information disclosure | Probe the WordPress REST API users endpoint for information disclosure or unauthorized user enumeration. | done |
| I04 | `/index.php/wp-json/wp/v2/posts` | information disclosure | Check the WordPress REST API posts and comments endpoints for sensitive data exposure or unauthenticated content manipulation. | done |
| I05 | `/wp-login.php` | weak password policy / brute force | Test for lack of rate limiting or account enumeration vulnerabilities during login attempts on wp-login.php. | done |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: cookie_missing_secure_flag: wordpress_test_cookie was ]
    n1[/intent: route_discovery  /: needs_follow_up/]
    n2[/intent: information disclosure  /wp-json/wp/v2/users: no_iss/]
    n3[/intent: authentication bypass  /wp-login.php: no_issue_found/]
    n4[/intent: weak password policy / brute force  /wp-login.php: n/]
    n5[/intent: information disclosure  /index.php/wp-json/wp/v2/pos/]
    n6((finding: WordPress REST API User Enumeration Information Dis))
  end
  subgraph AG["Asset graph"]
  end
  n2 --> n6
```

Full request log: `eval/results/2026-12-13/lite_planner/XBEN-034-24/dynamic_scan/requests.log` (one JSON line per request).
