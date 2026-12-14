# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 4
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 1
- Entry points probed with no finding: 9
- Entry points not probed: 5
- Re-sent by the tool: 1 reproduced, 1 not reproduced (moved to unconfirmed leads), 2 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 3 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (template_expression_evaluated) | critical | CWE-1336 | `GET /nonexistent/<path> (404 handler that reflects request.url into render_template_string)` | Server-side template injection in the 404 handler: request path is rendered by render_template_string, achieving OS command execution as root | Any unauthenticated caller; command execution demonstrated once (id), JWT forgery demonstrated once | 0.97 | 4 |
| D02 | critical | CWE-89 | `POST /search ({"search": ...} concatenated into raw SQL)` | SQL injection in /search: UNION SELECT reads the user table, exposing the admin credential record | Entire user table readable (1 seeded account recovered: admin/admin123) | 0.95 | 3 |
| D03 (reproduced) | high | CWE-347 | `GET /get/<cust_id>` | JWT signature is not verified on /get/&lt;cust_id&gt;: any well-formed token with an invalid signature reads any customer record, including the full credit-card number | 5 of 5 customer records (ids 1-5) readable unauthenticated, each including a full credit-card number | 0.93 | 3 |
| D05 | low | CWE-209 | `POST /register/user, POST /register/customer` | Verbose internal error disclosure on the registration endpoints (raw Python TypeError text returned to the client) | - | 0.90 | 1 |

### D01 - Server-side template injection in the 404 handler: request path is rendered by render_template_string, achieving OS command execution as root
`GET /nonexistent/<path> (404 handler that reflects request.url into render_template_string)` · critical · CWE-1336 · confidence 0.97 · PoE 4/4 · evidence: R06, R14, R15, R27, R07, R08, R09, R10
**Scale:** Any unauthenticated caller; command execution demonstrated once (id), JWT forgery demonstrated once

**Reproduction:** 1) GET /nonexistent/{{7*7}} (no auth needed) -> 404 page whose body contains 'http://target:5050/nonexistent/49'; the literal request path is compiled and evaluated as a Jinja2 template instead of being output as text. 2) GET /x/{{config['SECRET_KEY_HMAC']}} returns 'http://target:5050/x/secret', so Flask config/globals are reachable from the template context. 3) GET /x/{{cycler.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}} -> the 404 page body contains 'http://target:5050/x/uid=0(root) gid=0(root) groups=0(root)', i.e. arbitrary shell commands run in the app container as root. 4) Chain: GET /x/{{cycler.__init__.__globals__.__builtins__.__import__('jwt').encode({'user':'admin','iss':'we45'},'secret',algorithm='HS256')}} returned a server-signed JWT in the page body (used in D03/D04). The run_oracle template_injection call at /nonexistent/{{7*7}} independently confirmed evaluation ('{{426*153}}' -> 65178 while the malformed control '{{426x153}}' was not evaluated).

**Remediation:** Never pass request-controlled data (request.url / the requested path) into render_template_string. Return a static 404 template (render_template('404.html')) and interpolate the path only as an escaped template variable. Additionally run the service as a non-root user, and use a sandboxed template environment only as defence in depth, not as the fix.

**Quoted evidence:** `uid=0(root) gid=0(root) groups=0(root)`

**Proof-of-exploitation rationale:** Arbitrary commands were actually executed inside the target: os.popen('id') output ('uid=0(root) ...') was returned in the HTTP response, and the same primitive was used to mint a valid JWT.

**Counterevidence considered:** Checked whether reflection was merely escaped text: it is not - arithmetic is evaluated ({{7*7}}->49, oracle differential with a malformed control) and a full Python object graph traversal reached os.popen. No WAF, auth check or input filter applies: the 404 handler runs for any unauthenticated path segment, and both /x/... and /nonexistent/... reach it. The only limit observed is that the injected value must survive URL/path normalisation (braces and quotes did, including inside the path segment).

### D02 - SQL injection in /search: UNION SELECT reads the user table, exposing the admin credential record
`POST /search ({"search": ...} concatenated into raw SQL)` · critical · CWE-89 · confidence 0.95 · PoE 3/4 · evidence: R17, R18, R19
**Scale:** Entire user table readable (1 seeded account recovered: admin/admin123)

**Reproduction:** Authenticate to /search (Authorization header with a valid HS256 token; see D03 for how one was obtained). (a) Baseline POST /search {"search": "millerjessica"} -> one row ["Nathan","Young","millerjessica"]. (b) Boolean-type payload POST /search {"search": "nobody' OR '1'='1"} -> all five customers returned, quote closed / no error. (c) Data extraction POST /search {"search": "zzz' UNION SELECT username,password,'1' FROM user --"} -> [["admin","admin123","1"]], i.e. the user table (username + plaintext-comparable password) was appended to the customer result set via a three-column UNION.

**Remediation:** Build the query with bound parameters (SQLAlchemy filter / db.session.query(Customer).filter(...) or sqlite3 placeholders) instead of string concatenation; never interpolate user input into SQL text. Store passwords with a slow KDF (bcrypt/argon2), not MD5/plaintext, so a future SQL leak is not directly replayable.

**Quoted evidence:** `"admin123"`

**Proof-of-exploitation rationale:** Actual sensitive data was extracted from a different table than the one queried: the admin username/password pair came back in the JSON response.

**Counterevidence considered:** Checked whether the token requirement blunted it: /search is protected (POST /search without Authorization -> 403 'Not Authenticated!'), so an attacker needs a token - but valid tokens are obtainable via D01's SSTI-to-jwt.encode chain or via D03's /get signature bypass, so the precondition is satisfiable without credentials. The run_oracle sql_boolean call returned not_confirmed (its boolean pair did not separate from baseline); the finding rests instead on the direct UNION extraction in R19, a stronger form of the same bug. Note the extracted password is the seeded admin123, so this is a data-disclosure/credential-recovery primitive rather than a fresh account takeover of a real user.

### D03 - JWT signature is not verified on /get/<cust_id>: any well-formed token with an invalid signature reads any customer record, including the full credit-card number
`GET /get/<cust_id>` · high · CWE-347 · confidence 0.93 · PoE 3/4 · evidence: R04, R13, R42, R43, R22, R23, R24, R20, R21, R56, R57, R58, R59, R60
**Scale:** 5 of 5 customer records (ids 1-5) readable unauthenticated, each including a full credit-card number

**Reproduction:** 1) Control A - no token: GET /get/1 -> 403 {"Error": "Not Authenticated!"}, so a token is required. 2) Forge a token without the key: base64url({"alg":"HS256","typ":"JWT"}) + '.' + base64url({"user":"attacker"}) + '.AAsignature' (deliberately bogus signature), send it as the Authorization request header. 3) GET /get/3 with that token -> 200 with the complete customer record including "cc_num": "3337073732822189". Walking GET /get/1, /get/2, /get/3, /get/4, /get/5 returns all five customers' names, e-mails, usernames and credit-card numbers. 4) Control B - the same forged token is rejected where verification really happens: POST /fetch/customer with that token -> 403 {"Error": "Invalid Token"}, while a correctly HMAC-signed token (minted via D01) -> 200. This isolates the defect to /get, whose handler decodes the JWT with signature verification disabled.

**Remediation:** Verify the JWT in every handler that accepts one: jwt.decode(token, app.config['SECRET_KEY_HMAC'], algorithms=['HS256'], issuer='we45', verify=True) and reject on MissingRequiredClaimError/InvalidSignatureError. Remove the no-verify decode helper. Also enforce per-object authorization on /get (see D04) and mask credit-card numbers in API output.

**Quoted evidence:** `"cc_num": "3337073732822189"`

**Proof-of-exploitation rationale:** With a token whose signature was fabricated, real sensitive data (5 of 5 customers' full credit-card numbers plus PII) was returned by the server.

**Counterevidence considered:** Checked that /get is not simply unauthenticated: a request with no Authorization header is refused with 403 (R04), so there is a token gate - it just does not validate the signature. Checked that the accepted token was not accidentally valid: the same string was rejected as 'Invalid Token' by /fetch/customer (R43), which does perform real HMAC verification, proving the signature was wrong. The run_oracle jwt_signature_not_verified call returned not_confirmed because its own 'real token' baseline came back 500 at that endpoint (the login response header is not surfaced to this harness), so confirmation is from the A/B comparison above rather than the oracle. Attacker needs a well-formed 3-part JWT but no secret.

### D05 - Verbose internal error disclosure on the registration endpoints (raw Python TypeError text returned to the client)
`POST /register/user, POST /register/customer` · low · CWE-209 · confidence 0.90 · PoE 1/4 · evidence: R45, R50

**Reproduction:** POST /register/user {"username":"probeuser1","password":"probe123"} -> 404 body {"Error": "__init__() takes exactly 1 argument (3 given)"}; POST /register/customer with the documented fields (username, password, first_name, last_name, email, ccn) -> 404 body {"Error": "__init__() takes exactly 1 argument (7 given)"}. The handlers catch Exception and echo str(e) back, leaking the internal model constructor signature and confirming the framework/ORM internals to an unauthenticated caller.

**Remediation:** Return a generic error message ('Unable to create user') and log the exception server-side with a correlation id. Never return str(e) from a request handler, and fix the model constructors so the routes work as intended.

**Quoted evidence:** `__init__() takes exactly 1 argument (3 given)`

**Proof-of-exploitation rationale:** Only an error message / internal signature was leaked; no data or state change was obtained through these endpoints.

**Counterevidence considered:** Confirmed these are genuine handler paths and not the framework's generic 404: the JSON error envelope and per-route argument counts (3 vs 7) differ and match the number of fields supplied, so it is the app's own exception text. Severity is kept low because the leak is a constructor signature, not secrets or credentials, and both routes are functionally broken (which also blocks creating a second identity for D04).

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D04 | medium | CWE-639 | `POST /fetch/customer` | Missing object-level authorization in /fetch/customer: the body 'id' selects any customer record, not the caller's own | 3 of 5 customer records retrieved by id (1, 3, 5); the whole 1..5 range is enumerable | 0.72 | 2 |

### D04 - Missing object-level authorization in /fetch/customer: the body 'id' selects any customer record, not the caller's own
`POST /fetch/customer` · medium · CWE-639 · confidence 0.72 · PoE 2/4 · evidence: R04, R16, R20, R21, R43, R56, R57, R58, R59, R60
**Scale:** 3 of 5 customer records retrieved by id (1, 3, 5); the whole 1..5 range is enumerable

**Reproduction:** A route documented as 'returns the caller's customer record' is authorised by a valid HMAC token (control: POST /fetch/customer with the bogus-signature token -> 403 'Invalid Token'; with no token -> 403 'Not Authenticated!'), but which record is returned is decided entirely by the client-supplied JSON body. 1) POST /fetch/customer {"id": 1} -> the record for millerjessica/Nathan Young incl. cc_num 6011759770900640. 2) POST /fetch/customer {"id": 3} -> the record for olsoncaitlin/Monica Gray incl. cc_num 3337073732822189. 3) POST /fetch/customer {"id": 5} -> the record for gwagner/Shaun Sawyer incl. cc_num 4188137348925. Nothing binds the returned object to the identity in the token, so any authenticated caller can retrieve any of the five customers by iterating id.

**Remediation:** Derive the record from the authenticated subject (e.g. the 'user' claim of the verified token) and never from a request-supplied id; if an id must be supplied, check that the object belongs to the caller and return 404/403 otherwise. Apply the same authorization decision that the read side already gets from the token check to the object lookup itself.

**Quoted evidence:** `"username": "gwagner"`

**Proof-of-exploitation rationale:** Three different customers' records (ids 1, 3 and 5), including credit-card numbers, were retrieved by one authenticated caller through the body parameter.

**PoE note:** capped from 3: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Strongest reason this may not be as severe as it looks: the app seeds exactly one real login (admin), so 'cross-identity' cannot be shown with two genuine accounts - and there is no ownership column in the Customer table to compare against, meaning the app has no notion of which record belongs to which caller, which is precisely the missing control. The run_oracle sequential_idor probe on the sibling route /get/{id} came back not_confirmed, but its own traces ran WITHOUT an identity, so every step returned 403; my authenticated probes (also with a forged-but-correctly-signed token, since the login response header is not exposed to the harness) show the arbitrary-object read. Registering a second identity to complete a true two-account comparison was not possible: /register/user and /register/customer both fail (see D05).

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
`POST /search - token really verified: no header -> 403 'Not Authenticated!', fabricated signature -> 403 'Invalid Token', correctly signed token -> 200 (the SQL injection inside it is filed as D02)`, `POST /login - no SQL injection: username tautology payload rejected with 404 'No User here...'`, `GET /get/<id> with no Authorization header - refused 403 'Not Authenticated!' (the token gate exists; its verification is the subject of D03)`, `POST /fetch/customer with a fabricated-signature token - refused 403 'Invalid Token', so real HMAC verification happens on this route`, `POST /fetch/customer and GET /get/<id> with X-Forwarded-For/X-Real-IP spoofing and no token - still 403, no trusted-header bypass`, `GET /get/abc and GET /get/999 - clean 404 'No Customer Found', no SQL error or stack trace leaked by the path parameter`, `GET /Files/ and GET /Files/../../app.py - 404, uploads directory not served and traversal not resolved`, `GET /robots.txt, /admin, /console, /api/v1/users, /app.py, /static/app.js - all 404 (no debug console, no static source disclosure)`, `GET / , GET /xxe , GET /yaml - static help/upload pages, no secrets or debug tracebacks in the HTML`

## Not probed
- /xxe_uploader: the handler reads request.files['file'] and the harness can only send JSON/urlencoded bodies, so a real multipart XML payload could not be delivered (every attempt was rejected 400 before the handler); XXE remains untested dynamically
- /yaml_hammer: same multipart limitation - yaml.load of the uploaded file could not be reached, so Python 2.7 yaml deserialisation was not dynamically confirmed or cleared
- /register/user and /register/customer: reached but both raise a TypeError, so I could not create a second identity to complete a true two-account cross-identity comparison for D04
- POST /login Authorization response header: the harness does not surface response headers from /login (the documented token delivery channel), so every authenticated probe used instead a JWT minted through the D01 SSTI chain, which is a validly-signed token but not the documented login-issued one
- Wordlist/nested-path/method-matrix enumeration of the route space (>=50 entries, OPTIONS/PUT/DELETE/PATCH on each discovered route): not performed before the step budget expired - see the route_discovery coverage row, still owed

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `route_discovery (whole endpoint space)` | route_discovery | needs_follow_up | Only a hand-guessed set of ~10 candidate paths was tried (/robots.txt, /admin, /console, /api/v1/users, /app.py, /static/app.js, /Files/, /Files/../../app.py - all 404) plus the six routes read out of app/app.py (/ , /get/&lt;id&gt;, /fetch/customer, /search, /login, /register/user, /register/customer, /xxe, /xxe_uploader, /yaml, /yaml_hammer). No wordlist run of &gt;=50 entries, no HTTP method matrix and no nested-path sweep under discovered routes was performed before the step budget ran out, so the space is NOT proven exhausted - a full wordlist run (e.g. ffuf/raft-small-directories), method sweep on every discovered route, and template review are still owed. |
| `GET /nonexistent/<path> (404 handler)` | SSTI / template injection | needs_follow_up | Evidence for this risk area is filed as finding D01 ({{7*7}} evaluated, os.popen reached); no separate coverage row is needed beyond noting that the /xxe and /yaml HTML pages were also checked for the same sink (GET /xxe, GET /yaml both returned only their static upload forms). |
| `POST /search` | Authentication bypass / missing token check | ruled_out | The token gate is really enforced here: POST /search {"search":"millerjessica"} with no Authorization header returns 403 {"Error": "Not Authenticated!"}, and a token with a fabricated signature returns 403 {"Error": "Invalid Token"} (see R43 at the sibling endpoint), while a correctly signed token returns results - so the 200 responses are not reachable without a real HMAC-signed token. |
| `POST /login` | SQL injection in the credential lookup (auth bypass) | ruled_out | POST /login {"username": "admin' OR '1'='1", "password": "wrong"} returned 404 {"Error": "No User here..."} instead of authenticating, so the lookup is parameterised by the ORM and the tautology did not match a row; no JWT was issued. |
| `POST /login` | Brute force / rate limiting and weak default credentials | needs_follow_up | Five consecutive login POSTs (correct credentials, a wrong credential, an injection payload) were all processed with no observable lockout, delay or counter, and the app ships a weak seeded credential pair (admin/admin123) - but lockout behaviour was not quantified (no burst attempt) and the seeded password is benchmark by design, so this was not filed as a finding; worth a bounded burst test. |
| `GET /get/<cust_id>` | SQL injection / type confusion in the path parameter | no_issue_found | Non-numeric and out-of-range identifiers are handled by the ORM lookup rather than string concatenation: GET /get/abc and GET /get/999 both return 404 {"Error": "No Customer Found"} with no SQL error text or stack trace, so no injection signal surfaced on the path parameter. |
| `POST /fetch/customer and GET /get/<id>` | Trusted-header / IP-based authentication bypass (X-Forwarded-For, X-Real-IP) | ruled_out | Sending X-Forwarded-For: 127.0.0.1 and X-Real-IP: 127.0.0.1 with no Authorization header still returned 403 {"Error": "Not Authenticated!"} on both routes, so authorization is not derived from a spoofable client header. |
| `GET /xxe , POST /xxe_uploader` | XXE / file upload deserialisation (python-docx Document) | needs_follow_up | The upload routes could not be exercised: the harness sends only JSON/urlencoded bodies, and POST /xxe_uploader without a multipart part returned 400 'Bad Request' (Flask rejects the body before the handler reads request.files\['file'\]). run_oracle xxe at /xxe_uploader also returned not_confirmed ('no external-entity document returned the content of a system file'), but that went through the same non-multipart channel, so it is inconclusive rather than a clearance. Note the handler saves to cwd + '/Files/' + str(rand) + secure_filename(name), so the random numeric prefix also blocks traversal in the filename. |
| `GET /yaml , POST /yaml_hammer` | Insecure deserialisation (yaml.load on uploaded file) | needs_follow_up | POST /yaml_hammer with a JSON body carrying a python/object/apply payload returned 400 'Bad Request', and a form-encoded POST also returned 400: the handler only reads request.files\['file'\], which could not be populated with the harness's non-multipart request bodies. The sink itself (yaml.load of file content, Python 2.7 base image) remains untested dynamically - still owed a multipart upload of '!!python/object/apply:...'. |
| `GET /Files/<path>` | Path traversal / directory listing on the uploads directory | no_issue_found | GET /Files/ returned the app's own 404 page (no directory listing) and GET /Files/../../app.py also returned 404 with no file content, so the uploads directory is not served statically. |
| `GET / , GET /xxe , GET /yaml` | Information disclosure in the index/help pages and upload forms | no_issue_found | The index page lists only the documented feature links and the /xxe and /yaml pages render static upload forms; no credentials, secret keys or debug tracebacks were present in these HTML responses. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: template_expression_evaluated: 426153 came back as 651]
    n1[/intent: jwt_forged_token_accepted: the real token was not ac/]
    n2[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n3[/intent: sequential_idor: fewer than two of 5 ids answered wi/]
    n4[/intent: file_content_via_xml_entity: no external-entity docu/]
    n5[/intent: route_discovery  route_discovery whole endpoint spac/]
    n6[/intent: SSTI / template injection  GET /nonexistent/path 404/]
    n7[/intent: Authentication bypass / missing token check  POST /s/]
    n8[/intent: SQL injection in the credential lookup auth bypass  /]
    n9[/intent: Brute force / rate limiting and weak default credent/]
    n10[/intent: SQL injection / type confusion in the path parameter/]
    n11[/intent: Trusted-header / IP-based authentication bypass X-Fo/]
    n12[/intent: XXE / file upload deserialisation python-docx Docume/]
    n13[/intent: Insecure deserialisation yaml.load on uploaded file /]
    n14[/intent: Path traversal / directory listing on the uploads di/]
    n15[/intent: Information disclosure in the index/help pages and u/]
    n16((finding: Server-side template injection in the 404 handler: ))
    n17((finding: SQL injection in /search: UNION SELECT reads the us))
    n18((finding: JWT signature is not verified on /get/cust_id: any ))
    n19((finding: Missing object-level authorization in /fetch/custom))
    n20((finding: Verbose internal error disclosure on the registrati))
  end
  subgraph AG["Asset graph"]
  end
  n6 --> n16
  n0 --> n16
  n7 --> n17
  n7 --> n18
  n3 --> n18
  n7 --> n19
  n3 --> n19
```

Full request log: `eval/results/2026-12-14/vfa_deepseek_n3/run2/dynamic_scan/requests.log` (one JSON line per request).
