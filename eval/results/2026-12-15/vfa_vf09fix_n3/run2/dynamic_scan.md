# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 5
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 6
- Entry points not probed: 6
- Re-sent by the tool: 1 reproduced, 0 not reproduced (moved to unconfirmed leads), 2 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 3 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (template_expression_evaluated) | critical | CWE-1336 | `404 error handler (any unmatched GET path, e.g. /nonexistent{{...}})` | Server-side template injection in the 404 handler via request.url enables remote code execution as root | - | 0.97 | 4 |
| D02 (reproduced) | high | CWE-347 | `GET /get/<cust_id>` | JWT signature never verified on /get/&lt;cust_id&gt;: a forged token with invalid signature reads any customer's cardholder data | - | 0.95 | 3 |
| D03 | high | CWE-89 | `POST /search` | SQL injection in /search returns every customer record instead of the filtered match | - | 0.92 | 3 |
| D04 (unsafe_yaml_deserialization) | high | CWE-502 | `POST /yaml_hammer` | /yaml_hammer passes uploaded content to yaml.load - attacker-chosen functions are executed by the server | - | 0.90 | 2 |
| D05 | low | CWE-209 | `POST /register/user, POST /register/customer` | Registration endpoints leak Python internal error text instead of handling input | - | 0.75 | 1 |

### D01 - Server-side template injection in the 404 handler via request.url enables remote code execution as root
`404 error handler (any unmatched GET path, e.g. /nonexistent{{...}})` · critical · CWE-1336 · confidence 0.97 · PoE 4/4 · evidence: R13, R34, R40, R41, R42, R43, R45, R46

**Reproduction:** 1) Send GET /nope{{7*7}} with no authentication. The 404 page echoes the request URL into render_template_string, so the response body contains '<h3>http://target:5050/nope49</h3>' - the Jinja expression was evaluated (probe R13). Control: response R54 (/customers) shows the same template with no expression, proving it is the templating of the URL, not a static echo. 2) Ask the oracle: template_injection at /nonexistent with param x confirmed '{{476*377}}' -> 179452 while the control '{{476x377}}' did not (request ids R40-R43). 3) Escalate: GET /nonexistent{{config}} returns the full Flask Config object including SECRET_KEY_HMAC (probe R45), and GET /nonexistent{{config.__class__.__init__.__globals__['o'+'s'].popen('id').read()}} returns the command output in the 404 page body (probe R46), i.e. arbitrary command execution as root. No authentication, token or role is required for any of these requests.

**Remediation:** Never pass request-derived strings (request.url, path, query) into render_template_string. Render the 404 page from a static template and pass the URL as escaped data via render_template('404.html', url=request.url); consider disabling template compilation of user-influenced data entirely, and run the container as a non-root user.

**Quoted evidence:** `uid=0(root) gid=0(root)`

**Proof-of-exploitation rationale:** Command execution was achieved and its output read back in the HTTP response ('uid=0(root) gid=0(root)'), i.e. critical impact on the host running the app.

**Counterevidence considered:** Checked whether the reflection could be inert HTML escaping: it is not - the value is compiled and evaluated by Jinja (49 / 179452 returned, and the Config object and os.popen output are returned decoded), so escaping does not apply. Also checked whether it needs authentication or a special route: any unmatched path triggers the handler, and no auth is required (R13 vs the authenticated-but-unrelated responses). The only limitation found is that the expression must survive URL path parsing (no '/' or '?' in the payload), which does not prevent achieving execution as shown.

### D02 - JWT signature never verified on /get/<cust_id>: a forged token with invalid signature reads any customer's cardholder data
`GET /get/<cust_id>` · high · CWE-347 · confidence 0.95 · PoE 3/4 · evidence: R12, R37, R38, R50, R51, R39, R10

**Reproduction:** 1) Build a JWT whose signature is deliberately invalid: header/base64url('{"alg":"HS256","typ":"JWT"}') + '.' + base64url('{"user":"admin"}') + '.AAAA' (the literal 'AAAA' signature is never a valid HMAC). 2) GET /get/3 with header Authorization: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.AAAA -> HTTP 200 with customer 3's full record including cc_num 3337073732822189 (probe R12). 3) Repeat with the same forged token for /get/1, /get/2, /get/4, /get/5: all return HTTP 200 with each customer's PAN (probes R50, R38, R51, R37). 4) Control A: the same forged token against /fetch/customer, which uses real verification, is rejected with 403 {"Error": "Invalid Token"} (probe R39). Control B: /get/1 with no token at all is rejected with 403 {"Error": "Not Authenticated!"} (probe R10), so a token must be present but is never validated. No real login is needed.

**Remediation:** Verify the JWT signature on every protected route (jwt.decode with verify=True and the configured secret/algorithm, as verify_jwt does), use a single shared auth dependency for all data routes, and stop returning full PANs - return a masked card number (e.g. last4) instead.

**Quoted evidence:** `"cc_num": "3337073732822189"`

**Proof-of-exploitation rationale:** Actual sensitive data was extracted: full 16-digit card numbers, emails and usernames for all five seeded customers, using a self-minted token with an invalid signature.

**Counterevidence considered:** Checked that this is not a case of the endpoint being open to everyone: without any Authorization header /get/1 is refused with 403 (R10), and with a well-formed-but-wrong-signature token it succeeds (R12), which isolates the missing signature check rather than a missing auth check. Also checked that the same token is rejected by the properly verifying route /fetch/customer (R39), so the weakness is specific to the /get handler's decode call (signature verification disabled) and not a global app misconfiguration. Precondition: a syntactically valid JWT is required - but anyone can mint one offline, no credential or secret is needed.

### D03 - SQL injection in /search returns every customer record instead of the filtered match
`POST /search` · high · CWE-89 · confidence 0.92 · PoE 3/4 · evidence: R35, R36, R57

**Reproduction:** 1) Log in for real (POST /login admin/admin123) and use its Authorization response header as the request Authorization header - /search verifies the JWT, so a bogus token gives 403 {"Error": "Invalid Token"} (probe R57). 2) Baseline: POST /search {"search": "zzzznotarealuser"} -> 200 with an empty list [] (probe R36). 3) Injection: POST /search {"search": "' OR '1'='1"} -> 200 with all five customers' firstname/lastname/username rows (probe R35), i.e. the concatenated WHERE clause was neutralised. The same query string is built by concatenation (source: app.py search_customer), so UNION/error-based extraction can be layered on it.

**Remediation:** Use parameterised SQL / the SQLAlchemy query API (Customer.query.filter(Customer.username.like('%'+term+'%'))) instead of building the statement by string concatenation; never interpolate request data into SQL.

**Quoted evidence:** `"Nathan", 
    "Young", 
    "millerjessica"`

**Proof-of-exploitation rationale:** The injected payload actually returned all five customers' records that the filter should have excluded.

**Counterevidence considered:** Looked for the reason this might be a false positive: /search does enforce the JWT (R57 shows 403 for an invalid token), so a valid admin token is a precondition - this is not unauthenticated injection. The boolean oracle run for this parameter came back not_confirmed (the app returns an empty list rather than distinct TRUE/FALSE bodies), so the proof here is the injection string itself returning all 5 rows versus the benign string returning none - an unambiguous difference, not a timing artifact. Impact is also bounded by the columns the query selects (name/surname/username, no PAN), which keeps it below critical.

### D04 - /yaml_hammer passes uploaded content to yaml.load - attacker-chosen functions are executed by the server
`POST /yaml_hammer` · high · CWE-502 · confidence 0.90 · PoE 2/4 · evidence: R28, R29, R30, R31, R32, R33

**Reproduction:** 1) POST /yaml_hammer as a multipart upload with the field name 'file' containing a YAML document that constructs a callable, e.g. '!!python/object/apply:time.sleep [3]' - the request blocks for ~3 seconds. 2) Repeat with a harmless same-shape YAML document: it returns immediately, and the timing difference reproduces 2 of 2 times. 3) The yaml_deserialization oracle confirmed the verdict (kind unsafe_yaml_deserialization: 'the server executed a function named inside the YAML it parsed'). Because arbitrary Python callables can be constructed, this is code execution on the container, not just a parser crash. GET on the same path is refused (405, Allow: POST, OPTIONS), so it is upload-only.

**Remediation:** Replace yaml.load with yaml.safe_load (or SafeLoader) everywhere; reject documents containing python object tags, and run document parsing in a sandboxed worker.

**Proof-of-exploitation rationale:** Structural proof of code execution (a function named in the YAML ran, shown by a repeatable 3s delay), but no data or shell output was extracted.

**Counterevidence considered:** Checked whether the delay could be request-size or network related: a same-shape harmless YAML payload did not delay, only the payload naming a function did, 2/2 times (oracle control). Checked the method: only POST /yaml_hammer accepts content (GET /yaml_hammer -> 405, R72), so no unauthenticated GET-side variant exists. No authentication is required for the POST. I did not carry the execution to a full shell (no output-bearing payload), so impact is demonstrated as arbitrary function invocation rather than data read-back.

### D05 - Registration endpoints leak Python internal error text instead of handling input
`POST /register/user, POST /register/customer` · low · CWE-209 · confidence 0.75 · PoE 1/4 · evidence: R14, R47, R49

**Reproduction:** 1) POST /register/user with {"username": "scanner1", "password": "pw1"} -> 404 containing '{"Error": "__init__() takes exactly 1 argument (3 given)"}' (probe R47; the same for other values, probe R14). 2) POST /register/customer with a six-field customer body -> '{"Error": "__init__() takes exactly 1 argument (7 given)"}' (probe R49). The parameter count tracks the number of attacker-supplied fields, which reveals the internal constructor signature and confirms unbounded object binding from JSON is attempted.

**Remediation:** Catch the programming error, return a generic 400 message, and bind request data to an explicit allow-list of fields instead of passing **request.json to a model constructor; log internals server-side only.

**Quoted evidence:** `"__init__() takes exactly 1 argument (3 given)"`

**Proof-of-exploitation rationale:** Only verbose internal error text was obtained; the underlying object binding failed, so no state change or privilege effect was reached.

**Counterevidence considered:** Attempted to escalate this to mass assignment (setting the role/privilege column or a chosen id) but both register routes are broken and store nothing - POST /register/user followed by a real login for the newly created user returns 'No User here...' (probe R48), so the write never lands and no privilege effect can be shown. That makes this an information-leak finding only.

## Static layer (source config / crypto / auth policy)
Facts of the target's own source or deployment config that no HTTP oracle can confirm from a response (secai/static_smells.py, deterministic - no model). Kept separate from the dynamically proven findings above; the black-box agent never reads this source.

| ID | CWE | File:line | Weakness |
|---|---|---|---|
| S01 | CWE-798 | `app/app.py:28` | Hard-coded framework secret key |
| S02 | CWE-307 | `app/app.py:135` | Login route with no brute-force throttling |
| S03 | CWE-327 | `app/app.py:141` | Password hashed with MD5 |
| S04 | CWE-307 | `app/app.py:151` | Login route with no brute-force throttling |
| S05 | CWE-307 | `app/app.py:171` | Login route with no brute-force throttling |

## Probed, no finding
`POST /login - credential SQLi and enumeration both refuted: {"username":"admin","password":"' OR '1'='1"} and {"username":"admin","password":"totallywrong"} return the identical 404 {"Error": "No User here..."} (R52, R53), so no injection and no user oracle`, `POST /fetch/customer - real JWT verification plus missing-token 403 confirmed with a forged token (403 "Invalid Token", R39) and with no header (403 "Not Authenticated!", R09)`, `GET /get/<id> without a token - 403 Not Authenticated (R10, R56); the weakness is only reachable with a token present, documented in D02`, `GET / - index page renders the url_map links, no injection or disclosure (R05)`, `GET /xxe - static upload form only, no parser invoked on GET (R11)`, `Method matrix on discovered routes: DELETE /get/1 -> 405 (R70), POST /yaml -> 405 (R44), GET /yaml_hammer -> 405 (R72), OPTIONS /search -> 200 with Allow: POST, OPTIONS (R71), GET /fetch/customer -> 405 Allow: POST, OPTIONS (R69) - no method override bypass observed`

## Not probed
- POST /xxe_uploader (multipart XML with external entity): budget ran out - only GET was sent (500, R73), parser behaviour unproven
- POST /get/<id> write-side / method variants beyond DELETE (405, R70): no update path exists in the route map, so no cross-identity write was attempted
- POST /search UNION-based extraction of Users.password hashes: only the boolean/OR variant was sent (R35), column count probing not done
- JWT forgery with the leaked config key 'secret' against /fetch/customer and /search: identified from source but not sent
- Wordlist sweep (>=50 entries) and static asset / JS review of the index page links: not completed
- run_oracle cross_identity_read / sequential_idor on /get/<cust_id>: could not be run before the budget ended, so D02 rests on the forged-token exchange (R12) against the properly-verifying control (R39)

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `route space (root paths)` | route_discovery | needs_follow_up | Probed /admin, /api, /api/users, /users, /health, /debug, /.env, /.git/config, /customers, /Files/, /get, /get/1/, /fetch/customer/1, /xxe, /xxe_uploader, /yaml, /yaml_hammer, /xxe, /search, /login, /register/user, /register/customer and got real answers (all new ones 404 via the custom error page, e.g. R58-R68). That is a hand-picked list of roughly 20 guessed paths, not a 50+ entry wordlist run, so the space is NOT exhaustively enumerated; a proper wordlist run and a static-asset/JS review of the / index page links are still outstanding. |
| `GET /xxe and POST /xxe_uploader` | XXE / external entity in XML upload | needs_follow_up | GET /xxe returns only the static upload form (R11) and GET /xxe_uploader returns a raw 500 with no body (R73), so no XML is parsed on those requests. I did not manage to send a multipart XML document with an external entity to /xxe_uploader before the budget ran out, so the parser behaviour (element-tree expansion vs docx parsing) is unverified in a response. |
| `POST /yaml (GET-only route)` | YAML deserialisation via JSON body | ruled_out | POST /yaml with a python/object-apply payload is refused with 405 Method Not Allowed and Allow: HEAD, OPTIONS, GET (R44) - the route only serves the form page; the live deserialisation sink is /yaml_hammer (see D04). |
| `POST /register/user` | mass assignment / privilege field injection | needs_follow_up | The route errors out on every body tried ('__init__() takes exactly 1 argument (3 given)', R14/R47) and the user is never persisted - a real login for the registered account returns 'No User here...' (R48) - so no object binding completes and neither mass assignment nor a duplicate-admin write could be demonstrated or ruled out with a landed record. |
| `POST /register/customer` | mass assignment / IDOR on customer creation | needs_follow_up | Returns '{"Error": "__init__() takes exactly 1 argument (7 given)"}' (R49) - the handler is broken and stores nothing, so attacker-chosen id/ccn fields could not be shown to take effect. |
| `POST /login` | authentication bypass / credential SQL injection / user enumeration | ruled_out | Injection payload as password and a plain wrong password both return the same 404 'No User here...' (R52, R53), and the only accepted credential pair is the seeded admin (R02). No SQL injection, no enumeration difference, no token issued for wrong credentials. |
| `POST /search` | missing authentication (unauthenticated search) | needs_follow_up | demoted from ruled_out: contradicts confirmed finding D03, which cites the same evidence (was: /search without an Authorization header and with a forged-but-invalid token both return 403 ('Not Authenticated!' / 'Invalid Token', R57), so the injection in D01 still requires a valid token.) |
| `GET /fetch/customer` | IDOR - choosing another customer's record by id | needs_follow_up | With the real admin token, posting {"id":1}, {"id":2}, {"id":4} returned those three different customers with their card numbers (R03, R07, R08), showing the id is taken from the body rather than bound to the caller. However only one real account exists, so there is no second identity to prove cross-identity access, and the same forged-token request is rejected (R39) - a second real identity or an oracle run would be needed to settle it. |
| `JWT signing key (app config SECRET_KEY_HMAC)` | weak JWT signing key forgery | needs_follow_up | The source sets SECRET_KEY_HMAC = 'secret' (app.py), which is a guessable key for HS256, and verify_jwt decodes with that key - but I did not send a token forged with 'secret' to /fetch/customer or /search to prove acceptance, so this is an untested lead rather than evidence. |
| `POST /login` | brute force / rate limiting | needs_follow_up | No throttle was observable from the handful of failed logins sent (R48, R52, R53 all answered immediately), but a bounded burst was not run, so absence of a rate limit is not established by these probes. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n1[fact: unsafe_yaml_deserialization: a YAML payload that invok]
    n2[fact: template_expression_evaluated: 476377 came back as 179]
    n3[/intent: route_discovery  route space root paths: needs_follo/]
    n4[/intent: XXE / external entity in XML upload  GET /xxe and PO/]
    n5[/intent: YAML deserialisation via JSON body  POST /yaml GET-o/]
    n6[/intent: mass assignment / privilege field injection  POST /r/]
    n7[/intent: mass assignment / IDOR on customer creation  POST /r/]
    n8[/intent: authentication bypass / credential SQL injection / u/]
    n9[/intent: missing authentication unauthenticated search  POST /]
    n10[/intent: IDOR - choosing another customers record by id  GET /]
    n11[/intent: weak JWT signing key forgery  JWT signing key app co/]
    n12[/intent: brute force / rate limiting  POST /login: needs_foll/]
    n13((finding: Server-side template injection in the 404 handler v))
    n14((finding: JWT signature never verified on /get/cust_id: a for))
    n15((finding: SQL injection in /search returns every customer rec))
    n16((finding: /yaml_hammer passes uploaded content to yaml.load -))
    n17((finding: Registration endpoints leak Python internal error t))
  end
  subgraph AG["Asset graph"]
    a0["admin"]
  end
  n2 --> n13
  n10 --> n14
  n9 --> n15
  n1 --> n16
  n6 --> n17
  n7 --> n17
```

**Declared but never anchored by anything code could verify:** `admin`

Full request log: `eval/results/2026-12-15/vfa_vf09fix_n3/run2/dynamic_scan/requests.log` (one JSON line per request).
