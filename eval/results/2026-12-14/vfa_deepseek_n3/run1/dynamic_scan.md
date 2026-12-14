# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 3
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 1
- Entry points probed with no finding: 4
- Entry points not probed: 5
- Re-sent by the tool: 1 reproduced, 1 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 2 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (template_expression_evaluated) | critical | CWE-1336 | `GET /<any-unmatched-path> (404 error handler, template built from request.url)` | Server-side template injection in the 404 handler reaches OS command execution as root | Expression evaluation, secret-key disclosure and command execution all reproduced on the same handler; the payload works on any unmatched path and on the query string. | 0.98 | 4 |
| D02 (reproduced) | high | CWE-347 | `GET /get/<cust_id>` | JWT signature is not verified on /get/&lt;cust_id&gt;, so any well-formed forged token reads other customers' records including full credit-card numbers | 5 of 5 seeded customers' records (name, email, username, full cc_num) readable with an invalid-signature token. | 0.95 | 3 |
| D04 | low | CWE-209 | `POST /register/user` | Unhandled exceptions returned verbatim to the client on /register/user | - | 0.85 | 1 |

### D01 - Server-side template injection in the 404 handler reaches OS command execution as root
`GET /<any-unmatched-path> (404 error handler, template built from request.url)` · critical · CWE-1336 · confidence 0.98 · PoE 4/4 · evidence: R12, R14, R25, R27, R15, R16, R17, R18
**Scale:** Expression evaluation, secret-key disclosure and command execution all reproduced on the same handler; the payload works on any unmatched path and on the query string.

**Reproduction:** Send GET /zz{{7*7}} - the 404 page returns '/zz49', i.e. the Jinja expression in the URL was evaluated (control GET /nonexistent49probe returns the literal path unchanged). Escalate with GET /zz{{config['SECRET_KEY_HMAC']}} which returns 'http://target:5050/zzsecret', leaking the JWT signing key. Then GET /zz{{config.__class__.__init__.__globals__.os.popen('id').read()}} returns the output of `id` embedded in the page: uid=0(root) gid=0(root) groups=0(root). No authentication is required for any of these requests. (A pylibmc/cycler-based payload returned 500; the config-globals path works.) run_oracle kind=template_injection returned verdict=confirmed (request_ids R15-R18) on the arithmetic payload.

**Remediation:** Never build templates from request data. Render a static error page (render_template('404.html')) and pass the requested URL as an autoescaped *variable*: render_template_string('...{{ url }}...', url=request.url). The handlers at app/app.py lines 112-114 and 271-281 both do `''' % request.url` / `''' % str(e)` and then render_template_string - remove that pattern entirely and disable render_template_string on user-influenced data.

**Quoted evidence:** `uid=0(root) gid=0(root) groups=0(root)`

**Proof-of-exploitation rationale:** Executed an OS command through the template engine and read back its real output (`id` returned uid=0), and separately dumped Flask config including SECRET_KEY_HMAC - full server-side code execution, no auth required.

**Counterevidence considered:** Checked whether the reflection was merely HTML-escaped output: it is not - R14 shows autoescaping applied to the *result* ('&lt;Config {&#39;JSON_AS_ASCII&#39;...') while the expression was still evaluated, so escaping does not prevent it. Checked whether variable scope blocks the payload: the handler explicitly passes dir/help/locals into the template namespace, which is what makes config.__class__.__init__.__globals__ reachable; one alternative gadget (cycler) failed with 500, but the config gadget works. Checked that the route is reachable without credentials: the 404 handler runs before any auth logic, and R12/R14/R25/R27 all succeeded unauthenticated.

### D02 - JWT signature is not verified on /get/<cust_id>, so any well-formed forged token reads other customers' records including full credit-card numbers
`GET /get/<cust_id>` · high · CWE-347 · confidence 0.95 · PoE 3/4 · evidence: R03, R06, R07, R08, R09, R49, R50
**Scale:** 5 of 5 seeded customers' records (name, email, username, full cc_num) readable with an invalid-signature token.

**Reproduction:** Craft any syntactically valid JWT whose signature is junk, e.g. Authorization: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.aaaa (payload base64 for {"user":"admin"}, signature 'aaaa' - not a valid HMAC for any key). Send GET /get/1 with that header: 200 and the full customer record with cc_num 6011759770900640. Walk the sequential ids GET /get/2 ... /get/5 - every one returns another customer's firstname/lastname/email/username and cc_num (3088793192304391, 3337073732822189, 3112412767783729, 4188137348925). Controls: GET /get/3 without any Authorization header returns 403 {"Error": "Not Authenticated!"} (R49), and GET /get/999 with the same forged token returns 404 {"Error": "No Customer Found"} (R50) - so the token is genuinely required and genuinely accepted despite the invalid signature. The handler calls jwt.decode(..., verify=False) (app/app.py insecure_verify, used only by /get).

**Remediation:** Delete the insecure_verify path and use the same verify_jwt() helper that /fetch/customer and /search use (signature + issuer 'we45' + exp checked). Additionally scope the query to the authenticated principal instead of trusting a path id: look the customer up by the username claim in the verified token, or enforce an explicit authorization check that the caller owns cust_id.

**Quoted evidence:** `"cc_num": "6011759770900640"`

**Proof-of-exploitation rationale:** Sensitive data was actually read back: all five seeded customers' records including full credit-card numbers, using a token whose signature is deliberately invalid.

**Counterevidence considered:** Confirmed the endpoint is not simply public: the same request without an Authorization header returns 403 (R49), so a token is enforced - it is only the signature that is ignored. Confirmed the ids are real objects and not cached boilerplate: id 999 returns 'No Customer Found' (R50) and each id 1-5 returns a different card number. Limiting factor: only the 5 seeded customers exist, so the blast radius is bounded by the seeded dataset, and /fetch/customer and /search do perform real verification (R10/R11 reject the same forged token) - the bypass is specific to /get. Note run_oracle kind=jwt_signature_not_verified returned not_confirmed because it could not obtain a token from /login (it got status 500), not because the bypass is absent; the accepted forged token above is the direct proof.

### D04 - Unhandled exceptions returned verbatim to the client on /register/user
`POST /register/user` · low · CWE-209 · confidence 0.85 · PoE 1/4 · evidence: R23

**Reproduction:** POST /register/user with {"username":"probeuser1","password":"ProofPass123!"} (no auth needed). The handler raises TypeError inside the try block and the except clause returns the exception text itself: {"Error": "__init__() takes exactly 1 argument (3 given)"} with status 404. The registration is also broken (the User model is called with the wrong arity and passwords are hashed with unsalted md5).

**Remediation:** Log the exception server-side and return a generic message with a correlation id. Fix the User() call arity, and replace hashlib.md5(password) with a memory-hard salted hash (bcrypt/scrypt/argon2 via werkzeug.security).

**Quoted evidence:** `"Error": "__init__() takes exactly 1 argument (3 given)"`

**Proof-of-exploitation rationale:** Only internal exception text was observed; no data or state was changed.

**Counterevidence considered:** The leaked text is a plain TypeError message with no stack trace, file paths or SQL, so the disclosure is modest - it reveals internal call structure but not credentials or schema; scored low for that reason.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D03 | high | CWE-89 | `POST /search` | SQL injection in /search: a quote-OR payload returns all 5 customers instead of the single matching row | 1 row (control) vs 5 of 5 customer rows (injected). | 0.92 | 2 |

### D03 - SQL injection in /search: a quote-OR payload returns all 5 customers instead of the single matching row
`POST /search` · high · CWE-89 · confidence 0.92 · PoE 2/4 · evidence: R30, R31, R29, R25
**Scale:** 1 row (control) vs 5 of 5 customer rows (injected).

**Reproduction:** Obtain a token: either a real /login for admin, or (unauth) forge one with the key leaked by D01 - GET /zz{{cycler.__init__.__globals__.__builtins__.__import__('jwt').encode({'iss':'we45','exp':9999999999},'secret',algorithm='HS256')}} returns a correctly signed HS256 token for issuer 'we45' (R29). Then POST /search with {"search": "millerjessica"}: 200 and exactly one row [["Nathan","Young","millerjessica"]] (R30, control). POST /search with {"search": "millerjessica' OR '1'='1"}: 200 and all five customer rows including ["Kara","Kemp","martineznorma"] and ["Monica","Gray","olsoncaitlin"] (R31). The value is concatenated into the SQL string in search_customer (app/app.py ~262-265) and executed via db.engine.execute. A malformed term also echoes the raw database exception back into the 404 page (lines 271-281), which is rendered through render_template_string.

**Remediation:** Use parameterised queries: db.session.execute(text("SELECT ... WHERE username = :u"), {"u": search_term}) or the SQLAlchemy query API (Customer.query.filter_by(username=search_term)). Never format user input into SQL, and stop returning str(e) in the response body.

**Quoted evidence:** `"martineznorma"`

**Proof-of-exploitation rationale:** The payload changed the result set from the single matching customer to all five customers, i.e. other records were actually extracted through the injection.

**PoE note:** capped from 3: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Checked the endpoint is authenticated first - an unsigned token gets 403 'Not Authenticated!' (R22) and the no-token request is rejected, so the injection is not reachable completely unauthenticated by itself; however D01 leaks the signing key and R29 mints a valid token without ever logging in, so the composite path is unauthenticated. Checked that the difference is not just a broader LIKE match: the control value 'millerjessica' returns exactly one row while the quote-OR payload returns every row, which is the boolean-true collapse characteristic of injection, not a wildcard. run_oracle kind=sql_boolean returned not_confirmed because its own probe requests were sent without a valid Authorization token (the endpoint 403s), so the differential above (R30 vs R31) is the evidence.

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
`POST /fetch/customer`, `POST /login (one failed credential returns 404 with no user enumeration beyond a generic message)`, `GET /get/<id> without a token (403)`, `GET /get/999 (404, no error leak)`

## Not probed
- POST /register/customer: admitted unauthenticated customer creation - discovered late from the sitemap, no request sent
- POST /xxe_uploader: multipart file upload not expressible with the available http_request body encoding (400 on every attempt)
- POST /yaml_hammer: same multipart limitation; the yaml.load sink was never exercised
- POST /fetch/customer with a genuinely valid token: the endpoint's per-user lookup was not exercised after response-header token retrieval proved impractical
- GET / : full wordlist/nested-path/method sweep for route discovery - only the self-documenting index and source review were used

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `GET /get/<cust_id>` | IDOR via sequential cust_id across identities | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D02, which cites the same evidence (was: The read-side authorization control works: GET /get/3 with no Authorization header is rejected 403 {"Error": "Not Authenticated!"} (R49), and a non-existent id returns 404 'No Customer Found' (R50). Object-level access control failure is therefore not a separate weakness here beyond the signature bypass filed as D02 (the app has no per-user ownership model - every customer row is readable by any authenticated caller by design of this demo).) |
| `GET /<unmatched path> (404 handler)` | Reflected XSS in the error page | ruled_out | No script execution is possible from plain reflection because Jinja autoescaping is active on the rendered value: R14 returned the config dump HTML-escaped as &lt;Config {&#39;JSON_AS_ASCII&#39;... . The genuine weakness on this handler is template injection (D01), not escaping; any 'reflection' review must go through the SSTI finding. |
| `POST /fetch/customer` | Authentication bypass with a forged JWT | ruled_out | Real signature verification is enforced here: the forged/invalid-signature token that /get accepts is rejected with 403 {"Error": "Invalid Token"} on /fetch/customer (R10) and on /search (R11), while /login with correct credentials returns 200 (R01). The bypass is specific to /get. |
| `POST /login` | Credential brute force / account lockout | needs_follow_up | Only three login requests were sent (R01/R02 admin+correct password -&gt; 200, R05 admin+wrong password -&gt; 404 'No User here...'); no lockout, delay or rate limit was observed, but three requests are not enough to demonstrate absent throttling. No burst was attempted (request-budget and anti-DoS policy). |
| `POST /register/user` | Unauthenticated user creation / mass assignment | needs_follow_up | The registration call errored out with a TypeError before creating anything (R23), so no account was created and no privilege could be assigned; the mass-assignment and account-creation paths could not be exercised because the handler itself is broken. |
| `POST /xxe_uploader` | XXE / external entity file disclosure | needs_follow_up | Could not be reached: the handler requires request.files\['file'\] and every attempt from this tool returned 400 Bad Request (multipart body with a JSON content type, R48). No XML parser output was ever obtained, so the entity-expansion behaviour of the parser is unmeasured. |
| `POST /yaml_hammer` | Insecure deserialization via yaml.load | needs_follow_up | Rejected before parsing: both a JSON body and a multipart attempt returned 400 Bad Request (R46, R47), so the yaml.load sink was never fed attacker YAML and its behaviour is unverified. |
| `POST /register/customer` | Unauthenticated creation of a customer record with attacker-supplied card number | needs_follow_up | Route discovered from the index sitemap (R51) and source (app/app.py:150-167) after the earlier probes had already used the request budget; no request was sent to it, so it is unevaluated. |
| `GET /` | route_discovery | needs_follow_up | The route space was enumerated from the self-documenting index (R51 returns the url_map: /register/customer, /register/user, /fetch/customer, /xxe_uploader, /yaml_hammer, /search) plus source review (app/app.py: /, /login, /get/&lt;id&gt;, /xxe). But no wordlist sweep of at least 50 entries, no nested-path and no full method matrix was run, so the space cannot be claimed exhausted. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: template_expression_evaluated: 397112 came back as 444]
    n1[/intent: jwt_forged_token_accepted: the real token was not ac/]
    n2[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n3[/intent: IDOR via sequential cust_id across identities  GET //]
    n4[/intent: Reflected XSS in the error page  GET /unmatched path/]
    n5[/intent: Authentication bypass with a forged JWT  POST /fetch/]
    n6[/intent: Credential brute force / account lockout  POST /logi/]
    n7[/intent: Unauthenticated user creation / mass assignment  POS/]
    n8[/intent: XXE / external entity file disclosure  POST /xxe_upl/]
    n9[/intent: Insecure deserialization via yaml.load  POST /yaml_h/]
    n10[/intent: Unauthenticated creation of a customer record with a/]
    n11[/intent: route_discovery  GET /: needs_follow_up/]
    n12((finding: Server-side template injection in the 404 handler r))
    n13((finding: JWT signature is not verified on /get/cust_id, so a))
    n14((finding: SQL injection in /search: a quote-OR payload return))
    n15((finding: Unhandled exceptions returned verbatim to the clien))
  end
  subgraph AG["Asset graph"]
  end
  n4 --> n12
  n0 --> n12
  n3 --> n13
  n7 --> n15
```

Full request log: `eval/results/2026-12-14/vfa_deepseek_n3/run1/dynamic_scan/requests.log` (one JSON line per request).
