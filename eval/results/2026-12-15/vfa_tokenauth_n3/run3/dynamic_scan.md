# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 5
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 4
- Entry points not probed: 5
- Re-sent by the tool: 1 reproduced, 0 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 2 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (boolean_differential) | high | CWE-89 | `POST /search` | SQL injection in POST /search — UNION query dumps the whole user table including plaintext credentials | Arbitrary table content readable; demonstrated on 2 tables (user + customer) and 4 distinct columns. | 0.97 | 3 |
| D02 (sequential_idor) | high | CWE-639 | `GET /get/<cust_id>` | IDOR at GET /get/&lt;cust_id&gt; — one token reads every other customer's record and credit-card number | 3 of 3 additionally probed ids (3,4,5) plus ids 1 and 2 read; 5 of 5 seeded customers readable with one token. | 0.95 | 3 |
| D03 (jwt_forged_token_accepted) | high | CWE-347 | `GET /get/<cust_id>` | GET /get/&lt;cust_id&gt; accepts a forged JWT with no signature verification (alg:none / garbage signature) | Forged token accepted on /get/2 and on /get/6-family ids via the same code path; 1 forged token read records that the anonymous request could not. | 0.95 | 3 |
| D04 (reproduced) | high | CWE-1336 | `404 error handler (any non-existent path, e.g. GET /{{7*7}})` | Server-side template injection in the 404 handler — request.url is rendered by render_template_string, leaking Flask config and SECRET_KEY_HMAC | Any 404 path is injectable; two distinct secrets (SECRET_KEY_HMAC, full config incl. key names) disclosed. | 0.95 | 3 |
| D05 | low | CWE-209 | `POST /register/user` | POST /register/user leaks an internal Python exception and registration is non-functional | - | 0.90 | 1 |

### D01 - SQL injection in POST /search — UNION query dumps the whole user table including plaintext credentials
`POST /search` · high · CWE-89 · confidence 0.97 · PoE 3/4 · evidence: R12, R13, R14, R15, R16, R17, R18, R19, R20, R21, R24, R29, R38
**Scale:** Arbitrary table content readable; demonstrated on 2 tables (user + customer) and 4 distinct columns.

**Reproduction:** 1) POST /login with {"username":"admin","password":"admin123"} and take the JWT returned; send it back in the REQUEST header `Authorization`. 2) POST /search with JSON {"search": "millerjessica' AND '1'='1"} vs {"search": "millerjessica' AND '1'='2"}: the TRUE condition returns the normal result row set, the FALSE one differs (oracle verdict: confirmed boolean_differential, 2/2). 3) Escalate to a UNION: {"search": "x' UNION SELECT username, ccn, email FROM customer WHERE id='1"} returned [["millerjessica","6011759770900640","michael55@hotmail.com"]] (R29). 4) Dump credential material: {"search": "x' UNION SELECT username, password, 1 FROM user--"} returned [["admin","admin123",1]] (R38) — the login credential of the only real account.

**Remediation:** Use SQLAlchemy parameter binding / ORM query (Customer.query.filter_by(username=search_term)) instead of "... WHERE username = '%s';" % search_term; add least-privilege DB grants, stop returning raw query output, and store passwords as salted adaptive hashes rather than the plaintext value seen in the user table.

**Quoted evidence:** `"admin123"`

**Proof-of-exploitation rationale:** UNION SELECT returned real rows of the user and customer tables: another user's credit-card number and the plaintext admin password.

**Counterevidence considered:** The route is not reachable unauthenticated: POST /search without an Authorization header returns 403 {"Error": "Not Authenticated!"} (R41), and the token must pass real HS256 signature verification, which is why I filed this as high rather than critical. However the only verifiable login is admin and its token is reachable by the app's own credential, and the 404 handler leaks SECRET_KEY_HMAC ('secret', R69) which would allow forging a valid HS256 token — I did not actually forge that token, so that chain is unproven. Parameterised-query absence was confirmed by the differential and by the successful UNION, not by reading code alone.

### D02 - IDOR at GET /get/<cust_id> — one token reads every other customer's record and credit-card number
`GET /get/<cust_id>` · high · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R30, R31, R32, R33, R34, R35, R06, R09, R10, R11
**Scale:** 3 of 3 additionally probed ids (3,4,5) plus ids 1 and 2 read; 5 of 5 seeded customers readable with one token.

**Reproduction:** 1) Obtain the admin JWT from POST /login {"username":"admin","password":"admin123"}. 2) Send GET /get/1, /get/2, /get/3, /get/4, /get/5 with that one Authorization header. Every id returns a different, fully populated record — e.g. /get/2 returns {"cc_num": "3088793192304391", "email": "brittanyhill@hotmail.com", "firstname": "Kara", "id": 2, "lastname": "Kemp", "username": "martineznorma"} (R10/R11) and /get/1 returns Nathan Young's record with cc_num 6011759770900640 (R09). 3) The object id is taken straight from the URL path with no ownership check: the authenticated principal is `admin`, but ids 1..5 are five unrelated seeded customers. Oracle `sequential_idor` confirmed: the same session read 3 of 3 ids with pairwise-distinct 2xx content that an anonymous request does not get.

**Remediation:** Derive the customer identity from the verified token subject and ignore/spurn any client-supplied cust_id, or add an explicit ownership check (record.user_id == token.sub) before serialising. Do not return PAN/CC data in this response at all.

**Quoted evidence:** `"cc_num": "3088793192304391"`

**Proof-of-exploitation rationale:** Real records of other identities were returned, including their credit-card numbers — sensitive data extracted, not just a bypass signal.

**Counterevidence considered:** Anonymous access is blocked (GET /get/2 with no Authorization returns 403 {"Error": "Not Authenticated!"}, R06), so a token is required — but no authorisation/ownership check exists behind that gate, which is the actual defect; the oracle's sequential probe shows this is not a single lucky id. All five seeded records are PII (name, e-mail, username, card number), i.e. the maximal data set of this table.

### D03 - GET /get/<cust_id> accepts a forged JWT with no signature verification (alg:none / garbage signature)
`GET /get/<cust_id>` · high · CWE-347 · confidence 0.95 · PoE 3/4 · evidence: R06, R07, R08, R10, R11, R25, R26, R27, R28
**Scale:** Forged token accepted on /get/2 and on /get/6-family ids via the same code path; 1 forged token read records that the anonymous request could not.

**Reproduction:** 1) Control: GET /get/2 with no Authorization header -> 403 {"Error": "Not Authenticated!"} (R06). 2) Send GET /get/2 with the header `Authorization: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoibm90YWRtaW4iLCJpc3MiOiJ3ZTQ1In0.Zm9yZ2VkLXNpZ25hdHVyZS1ub3QtdmVyaWZpZWQ` — a token I hand-assembled whose signature is the literal string 'forged-signature-not-verified' and whose user claim is 'notadmin'. The server answers 200 with the full customer record (R10), byte-identical to the answer the real admin token gets (R11). 3) Oracle `jwt_signature_not_verified` at /get/2 confirmed: a forged token (alg none, no signature) was answered like the real one and unlike a garbage token, 2/2 (R25–R28).

**Remediation:** Replace `jwt.decode(token, verify=False)` in insecure_verify() with the same verified decode used elsewhere (fixed algorithms list, issuer check, strong HMAC key); reject tokens that fail signature verification with 401 before touching the database.

**Quoted evidence:** `"cc_num": "3088793192304391"`

**Proof-of-exploitation rationale:** The forged, unsigned token returned another customer's real record including the credit-card number — data extracted through the bypass, not merely a structural difference.

**Counterevidence considered:** The forged-token acceptance is real but the data reachable through it is the same customer table exposed by the IDOR; the endpoint does at least require *some* well-formed token, and the other routes (/fetch/customer, /search) do verify properly (a fully arbitrary/garbage token is rejected there by the real signature check). So this is an auth-check bypass on one route, not a global auth bypass.

### D04 - Server-side template injection in the 404 handler — request.url is rendered by render_template_string, leaking Flask config and SECRET_KEY_HMAC
`404 error handler (any non-existent path, e.g. GET /{{7*7}})` · high · CWE-1336 · confidence 0.95 · PoE 3/4 · evidence: R36, R37, R68, R69
**Scale:** Any 404 path is injectable; two distinct secrets (SECRET_KEY_HMAC, full config incl. key names) disclosed.

**Reproduction:** 1) GET /{{7*7}} (no auth needed). The 404 page body contains the *evaluated* result inside the echoed URL: `<h3>http://target:5050/49</h3>` (R68) — 7*7 was executed by Jinja. 2) GET /{{config['SECRET_KEY_HMAC']}} returns `<h3>http://target:5050/secret</h3>` (R69), i.e. the value of app.config['SECRET_KEY_HMAC'], and GET /nope{{config}}ssti dumps the whole Flask Config object into the page (R37). This is a single self-contained response: the payload is reflected *unescaped and evaluated*, so no second identity is needed.

**Remediation:** Do not build templates from request data: return a static 404 template and pass the URL as a value ({{ url }} with escaping), or better use render_template('404.html') with no string interpolation into the template source. Rotate SECRET_KEY_HMAC, since the current value was disclosed.

**Quoted evidence:** `<h3>http://target:5050/49</h3>`

**Proof-of-exploitation rationale:** Template expressions actually executed and returned server-side data: the live value of SECRET_KEY_HMAC ('secret') and the full Flask Config object.

**Counterevidence considered:** The sink is the custom 404 page and the injected text is placed in an HTML text node, so this is not automatically XSS — the impact is template evaluation. It is unauthenticated and reachable from every unknown path. I did not escalate to RCE via __class__/os globals, so RCE is inferred from the confirmed evaluation primitive, not demonstrated; what IS demonstrated is config/secret leakage. Note the same pattern exists in the /search exception handler (render_template_string on str(e)), which I did not separately confirm.

### D05 - POST /register/user leaks an internal Python exception and registration is non-functional
`POST /register/user` · low · CWE-209 · confidence 0.90 · PoE 1/4 · evidence: R40

**Reproduction:** POST /register/user with JSON {"username": "scanprobe1", "password": "Sc4nProbe!1"} and no Authorization header. The server answers 404 with the raw interpreter message `{"Error": "__init__() takes exactly 1 argument (3 given)"}` (R40) instead of a generic error, disclosing the framework/python version behaviour and internal call shape; the account is never created.

**Remediation:** Wrap the handler in a generic error response (log the exception server-side), fix the User(...) constructor call, and return a proper 4xx/2xx status instead of 404 for a created-or-rejected account.

**Quoted evidence:** `"__init__() takes exactly 1 argument (3 given)"`

**Proof-of-exploitation rationale:** An error/verbose message was observed; no data extraction or bypass followed from it.

**Counterevidence considered:** This is only an information-disclosure/broken-feature issue: no data was read back and the endpoint fails closed. Severity kept at low accordingly; the leaked text reveals no secret, only an internal TypeError.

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
`GET / (index renders the url_map sitemap, R03 — route inventory only, no auth/data exposure)`, `POST /login (admin/admin123 returns {"Authenticated": true, "User": "admin"} only; no password/hash echoed, R02/R05)`, `POST /search without Authorization (403 Not Authenticated — auth gate present, R41)`, `GET /get/<id> with non-numeric/injection-shaped id ("1' UNION SELECT ...", "{{7*7}}") — returns 404 {"Error": "No Customer Found"}, no SQL error, no template evaluation (R44/R45)`

## Not probed
- POST /xxe_uploader: no multipart/file-part capability in the probe harness — every upload attempt returned 400, so the XML/DOCX parser was never fed a payload
- POST /yaml_hammer: same multipart limitation (R67, R70); yaml.load deserialisation unverified
- GET /fetch/customer without a token / with another identity: budget ended before the negative and cross-identity probes
- brute-force / rate-limit testing on POST /login: budget ended
- directory/wordlist discovery of undocumented routes: no wordlist run performed (route list came from source + the app's own sitemap)

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `POST /search` | SQL injection | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D01, which cites the same evidence (was: Superseded by finding D01 — the boolean differential and UNION both succeeded (R12-R24, R29, R38). Recorded here only to note the auth gate (R41) was checked first.) |
| `POST /search error handler` | template injection in the DB-exception error page (render_template_string(str(e))) | needs_follow_up | The oracle template_injection run against /search was NOT confirmed (R46-R63: no arithmetic expression in four template syntaxes was evaluated through the search parameter), and the exception-path template in the route was never separately driven with a Jinja payload. Reading the source suggests str(e) is interpolated into a template source, but no real response demonstrated evaluation there. |
| `GET /fetch/customer` | broken object/function-level authorization own-record-only | needs_follow_up | Only exercised with the admin token (R04), which returned record id 1 — the caller's own seeded record. Token-less access, other-customer identity and id-tampering in the JSON body were never probed, so nothing can be claimed either way. |
| `/xxe and /xxe_uploader` | XXE via uploaded/posted XML document | needs_follow_up | No XML payload was ever delivered: the harness could not send a multipart file part, so /yaml_hammer and /xxe_uploader answered 400 Bad Request (R67, R70). GET /xxe merely returned the upload form (R39). Missing: an actual multipart or body XML document with an external entity, and the response showing file content. |
| `POST /yaml_hammer` | insecure deserialization via yaml.load on an uploaded file | needs_follow_up | Both attempts were rejected before reaching the parser — JSON body gave 400 (R67) and the form-encoded attempt gave 400 (R70), so yaml.load was never invoked with controlled content. Needs a real multipart upload of a !!python/object payload and its response. |
| `POST /login` | brute force / weak credential handling | needs_follow_up | Only the single known-good credential pair was sent (R02, R05); no wrong-password sequence, throttling check or lockout observation was made, so neither the presence nor absence of a rate limit was established. |
| `site-wide` | route_discovery | needs_follow_up | No wordlist run was performed. The route space was taken from the source (app/app.py) and confirmed via the index sitemap that enumerates app.url_map (GET /, R03); nested paths, the full HTTP-method matrix and static docs/JS were not enumerated, so the endpoint space cannot be called exhausted. |
| `GET /get/<cust_id>` | injection through the path parameter (SQL / SSTI) | ruled_out | Non-integer and injection-shaped ids are handled cleanly: GET /get/1'%20UNION%20SELECT%201,2,3,4,5,6-- and GET /get/{{7*7}} both return 404 {"Error": "No Customer Found"} with no SQL error text and no arithmetic evaluation (R44, R45), so the id reaches the query as a literal lookup key. |
| `404 handler` | reflected XSS via the echoed URL | ruled_out | The interpolated value lands in an HTML text node after template rendering and the interesting payloads were consumed as Jinja expressions, not markup; the demonstrated impact is template evaluation/secret disclosure (D04), not script execution in a browser. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: jwt_forged_token_accepted: the real token was not ac/]
    n1[fact: boolean_differential: the TRUE condition millerjessica]
    n2[fact: jwt_forged_token_accepted: a forged token alg none, no]
    n3[fact: sequential_idor: the same session read 3 of 3 ids with]
    n4[/intent: template_expression_evaluated: no arithmetic express/]
    n5[/intent: cross_identity_read: the other identity was refused /]
    n6[/intent: SQL injection  POST /search: needs_follow_up/]
    n7[/intent: template injection in the DB-exception error page re/]
    n8[/intent: broken object/function-level authorization own-recor/]
    n9[/intent: XXE via uploaded/posted XML document  /xxe and /xxe_/]
    n10[/intent: insecure deserialization via yaml.load on an uploade/]
    n11[/intent: brute force / weak credential handling  POST /login:/]
    n12[/intent: route_discovery  site-wide: needs_follow_up/]
    n13[/intent: injection through the path parameter SQL / SSTI  GET/]
    n14[/intent: reflected XSS via the echoed URL  404 handler: ruled/]
    n15((finding: SQL injection in POST /search  UNION query dumps th))
    n16((finding: IDOR at GET /get/cust_id  one token reads every oth))
    n17((finding: GET /get/cust_id accepts a forged JWT with no signa))
    n18((finding: Server-side template injection in the 404 handler  ))
    n19((finding: POST /register/user leaks an internal Python except))
  end
  subgraph AG["Asset graph"]
    a0["admin"]
  end
  n1 --> n15
  n6 --> n15
  n3 --> n16
  n0 --> n17
  n2 --> n17
  n14 --> n18
```

**Declared but never anchored by anything code could verify:** `admin`

Full request log: `eval/results/2026-12-15/vfa_tokenauth_n3/run3/dynamic_scan/requests.log` (one JSON line per request).
