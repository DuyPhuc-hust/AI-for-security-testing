# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 6
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 3
- Entry points not probed: 6
- Re-sent by the tool: 3 reproduced, 0 not reproduced (moved to unconfirmed leads), 2 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 5 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-89 | `POST /search` | SQL injection in /search dumps arbitrary SQL results, including admin's plaintext password | - | 0.97 | 3 |
| D04 (reproduced) | critical | CWE-1336 | `GET /<path> (404 handler)` | SSTI in the 404 error handler: the request URL is rendered with render_template_string, giving config disclosure and OS command execution | - | 0.96 | 4 |
| D02 (reproduced) | high | CWE-639 | `GET /get/<cust_id>` | IDOR: any token holder can read every customer's record (incl. credit-card numbers) by walking /get/&lt;cust_id&gt; 1..5 | 5 of 5 customer records (ids 1-5) were readable with a single token, each with a distinct credit-card number | 0.95 | 3 |
| O01 (sequential_idor) | high | CWE-639 | `/get/1` | sequential idor confirmed by oracle at /get/1 | - | 1.00 | 0 |
| D03 (reproduced) | medium | CWE-347 | `GET /get/<cust_id>` | JWT signature is not verified on /get/&lt;cust_id&gt;: an unsigned/garbage-signature token is accepted | - | 0.75 | 2 |
| D05 | medium | CWE-639 | `POST /fetch/customer` | /fetch/customer returns any customer id passed in the body instead of the caller's own record | - | 0.80 | 3 |

### D01 - SQL injection in /search dumps arbitrary SQL results, including admin's plaintext password
`POST /search` · critical · CWE-89 · confidence 0.97 · PoE 3/4 · evidence: R19, R33

**Reproduction:** 1) Log in: POST /login {"username":"admin","password":"admin123"} → a JWT is returned in the response header `Authorization` (R02/R06).
2) Control: POST /search with header `Authorization: <valid token>`, body {"search":"gwagner"} → returns ["Shaun","Sawyer","gwagner"] only (R19).
3) Exploit: POST /search, same valid token, body {"search":"gwagner' UNION SELECT username, password, 3 FROM user--"} → response contains both the legit row and ["admin","admin123",3], i.e. the concatenated query `SELECT first_name,last_name,username FROM customer WHERE username = '<input>'` executes the injected UNION and returns rows from the `user` table (R33).
The same UNION shape can be used to read the whole customer table including cc_num instead of the two-column/3-literal variant.

**Remediation:** Use parameterised queries (`db.engine.execute(sqlalchemy.text('... WHERE username = :u'), u=search_term)`) or the ORM filter, never string formatting; add least-privilege DB grants so the app user cannot read the `user` table from a query path that only needs `customer`.

**Quoted evidence:** `"admin123"`

**Proof-of-exploitation rationale:** The injected query returned real secret data: the admin account's password value from the `user` table, proving full extraction of out-of-scope rows, not just a boolean/structural difference.

**Counterevidence considered:** The /search path does require a valid JWT: an unauthenticated POST returns 403 'Not Authenticated!' (R47), and the boolean-differential oracle (sql_boolean, R20-R32) came back not_confirmed because the response shape for TRUE/FALSE variants does not differ. Neither limits the finding: a legitimate token is a normal precondition for this route and the UNION-based extraction succeeded outright with real data returned in the response body.

### D04 - SSTI in the 404 error handler: the request URL is rendered with render_template_string, giving config disclosure and OS command execution
`GET /<path> (404 handler)` · critical · CWE-1336 · confidence 0.96 · PoE 4/4 · evidence: R11, R12, R13, R51

**Reproduction:** 1) GET /{{7*7}} → 404 page whose body contains `http://target:5050/49` (R11); the literal 49 shows the path segment is evaluated by Jinja before being written into the error template. Control: GET /nonexistentpage{{7*191}} → body shows `nonexistentpage1337` and the same static text (R12); a plain 404 for a route with no template characters renders the path unchanged — so the evaluation is template evaluation, not simple string handling (also confirmed by the template_injection oracle, R14-R17).
2) GET /{{config}} → the 404 body returns the full Flask config mapping (JSON_AS_ASCII etc.) (R13).
3) GET /{{config.SECRET_KEY_HMAC}} → body renders `http://target:5050/secret`, disclosing the JWT signing key (R46).
4) GET /{{config.__class__.__init__.__globals__["o"+"s"].popen("id").read()}} → 404 body renders `http://target:5050/uid=0(root) gid=0(root) groups=0(root)` (R51) — arbitrary command execution as root. (Note concatenating 'o'+'s' was needed; the plain `cycler.__init__.__globals__.os...` and `lipsum.__globals__["os"]` variants returned 500, R48/R50.)

**Remediation:** Never pass the request URL (or any request-derived string) into render_template_string. Render a static template and insert the path via escaped interpolation (`{{ path }}` with autoescaping) or use `render_template('404.html', path=request.path)`; treat the error page as data-only output.

**Quoted evidence:** `uid=0(root) gid=0(root) groups=0(root)`

**Proof-of-exploitation rationale:** A crafted URL executed an OS command and returned its output (id → uid=0(root)) and also disclosed the Flask secret key, i.e. full server-side code execution, not merely expression evaluation.

**Counterevidence considered:** The sink is reached only on the 404 path (unknown URLs), and the app's own Jinja sandbox is what limits nothing here — there is no sandbox, no allow-list and no escaping of the URL before render_template_string, so every unknown path is an execution vector. Some deeper payloads (cycler/lipsum with '.' in the attribute) returned 500 (R48, R50), which only shows those particular attribute chains were blocked by name, not that a control exists — a working chain was found (R51).

### D02 - IDOR: any token holder can read every customer's record (incl. credit-card numbers) by walking /get/<cust_id> 1..5
`GET /get/<cust_id>` · high · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R03, R04, R07, R08, R09, R10
**Scale:** 5 of 5 customer records (ids 1-5) were readable with a single token, each with a distinct credit-card number

**Reproduction:** 1) GET /get/1 with no Authorization header → 403 {"Error":"Not Authenticated!"} (R03), the control showing a token is required.
2) Send a well-formed JWT (see D03) in header `Authorization`. GET /get/1 → 200 with Nathan Young's record incl. cc_num 6011759770900640 (R04).
3) Repeat for /get/2, /get/3, /get/4, /get/5 with the SAME token → 200 with each of those customers' firstname/lastname/email/username and cc_num (R07, R09, R10, R08).
No relationship exists between the token's subject and the requested cust_id; the id is taken straight from the URL path and used in `Customer.query.get(cust_id)`.

**Remediation:** Derive the customer id from the authenticated token (or check that the token subject owns the requested record) instead of trusting the path parameter; return 403/404 when the caller is not the owner. Also stop returning the full PAN — mask it to the last 4 digits.

**Quoted evidence:** `"cc_num": "6011759770900640"`

**Proof-of-exploitation rationale:** Five distinct customers' private records including clear-text credit-card numbers were read back, confirmed by the sequential_idor oracle (R34-R43).

**Counterevidence considered:** An Authorization header is required (R03 returns 403 without one) and the id must exist (a non-existent id returns 404), so this is not an unauthenticated dump. But the app performs no ownership/subject check at all on the path id, so the preconditions are trivially met by any account that can log in.

### O01 - sequential idor confirmed by oracle at /get/1
`/get/1` · high · CWE-639 · confidence 1.00 · PoE 0/4 · evidence: R34, R35, R36, R37, R38, R39, R40, R41, R42, R43

**Reproduction:** the same session read 5 of 5 ids with pairwise-distinct 2xx content that an anonymous request does not get: one account can read other accounts' private records

**Remediation:** 

### D03 - JWT signature is not verified on /get/<cust_id>: an unsigned/garbage-signature token is accepted
`GET /get/<cust_id>` · medium · CWE-347 · confidence 0.75 · PoE 2/4 · evidence: R03, R04, R08

**Reproduction:** 1) Control: GET /get/1 with no Authorization header → 403 {"Error":"Not Authenticated!"} (R03).
2) Send header `Authorization: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.` (header/payload base64url with a completely EMPTY signature, and without the exp/iss claims the app issues) and GET /get/1 → 200 with customer 1's full record (R04); GET /get/5 with the same token → 200 with customer 5's record (R08).
Because the signature segment is empty, the token cannot have been signed with the app's HS256 key, yet it is honoured: the code path calls jwt.decode(token, verify=False) (`insecure_verify`) which returns True unconditionally.

**Remediation:** Delete the `insecure_verify`/`jwt.decode(..., verify=False)` path and use the same verified decode (signature + `iss` + `exp`) as /fetch/customer and /search on every route that reads data; treat a missing signature as a hard failure.

**Quoted evidence:** `"cc_num": "4188137348925"`

**Proof-of-exploitation rationale:** A forged, signature-less token was accepted and used to read records — an authentication-check bypass demonstrated with real data returned — but the data itself is already counted under the IDOR finding.

**Counterevidence considered:** The jwt_signature_not_verified oracle replay returned not_confirmed (it reported status 500 for its own forged token, R44-R45), so the check is not oracle-confirmed. The direct probe is still a real comparison: no header → 403, unsigned token → 200 with data. Requirements on the payload (well-formed JWT with a JSON payload) are a narrow technical precondition, not an authorization control.

### D05 - /fetch/customer returns any customer id passed in the body instead of the caller's own record
`POST /fetch/customer` · medium · CWE-639 · confidence 0.80 · PoE 3/4 · evidence: R18, R49

**Reproduction:** 1) Log in via POST /login to obtain a valid Authorization token (R02/R06).
2) POST /fetch/customer with that token and body {"id":1} → customer 1's record with cc_num 6011759770900640 (R18).
3) Same token, body {"id":3} → 200 with customer 3's record (Monica Gray, cc_num 3337073732822189) (R49).
The route is documented/intended to return the caller's own customer record, but it binds the raw body field `id` into `Customer.query.get(customer_id)` with no check that the authenticated user owns that row.

**Remediation:** Ignore any client-supplied id here and resolve the record from the authenticated identity (token subject → user → customer). If an id must be accepted, enforce an ownership check and return 403 for other customers' rows.

**Quoted evidence:** `"cc_num": "3337073732822189"`

**Proof-of-exploitation rationale:** Another customer's full record, including credit-card number, was returned to a caller requesting a different id — real sensitive data read across an ownership boundary.

**Counterevidence considered:** A valid signature-checked JWT is required on this route (verify_jwt with the real HMAC key), and only the `admin` account can log in for real, which narrows who can abuse it in this deployment. No ownership or role check exists once past the token check; the id in the body is fully attacker-controlled and was shown to change which row is returned (R18 vs R49).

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
`GET / (index/help page rendered normally, no injection or data exposure - R01)`, `POST /login with valid seeded credentials (returns JWT in Authorization header, no verbose errors - R02, R06)`, `POST /search without an Authorization header (correctly rejected 403 'Not Authenticated!' - R47)`

## Not probed
- POST /xxe_uploader: no multipart XML upload was sent - XXE (file disclosure / SSRF) untested
- POST /yaml_hammer: no YAML file was uploaded, so yaml.load deserialization RCE was not exercised
- POST /register/user: never called - account creation, admin creation and mass assignment untested
- POST /login: no SQL-injection or username-enumeration payloads were sent to the credential query
- GET / + OPTIONS/PUT/DELETE on known routes: no HTTP method matrix was run, so method-based auth gaps are unverified
- Wordlist/nested-path enumeration: not performed - discovered routes came from the source file only

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `GET /get/<cust_id>` | IDOR via sequential customer id | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D02, which cites the same evidence (was: sequential_idor oracle confirmed 5 of 5 ids readable with distinct content; reported as finding D02 (unauth control R03 returns 403).) |
| `GET /<path> (404 handler)` | SSTI reflected from request.url into render_template_string | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D04, which cites the same evidence (was: template_injection oracle confirmed: '{{7*7}}' came back as 49 and its control '{{7*191}}' did not; reported as finding D04.) |
| `POST /search` | SQL injection in the search parameter | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D01, which cites the same evidence (was: UNION SELECT injection returned rows from the user table; reported as finding D01.) |
| `POST /login` | SQL injection / auth bypass in credentials | needs_follow_up | Login was only exercised with the valid seeded credentials (R02, R06). No injection payloads (' OR 1=1--, username enumeration) were sent to /login before the budget ran out, so credential handling is untested. |
| `POST /register/user` | mass assignment / privilege via registration (extra role or id fields, admin creation) | needs_follow_up | The route was identified in source (creates a User with username/password) but no registration request was ever sent, so neither account creation nor field binding was verified. |
| `POST /xxe_uploader` | XXE via uploaded document | needs_follow_up | Only GET /xxe (R52) and GET /yaml (R54) were fetched to confirm the upload forms exist; no multipart upload carrying an external-entity payload was sent, and the xxe/path_traversal_known_file oracles were not run. |
| `POST /yaml_hammer` | insecure deserialization via yaml.load | needs_follow_up | Source shows yaml.load on the uploaded file (app.py:329) but no upload was sent, so no deserialization payload was tested (the insecure_deserialization oracle was not invoked). |
| `GET / (index)` | information disclosure of route map / help text | no_issue_found | Index renders 'You have reached the Vulnerable App.' plus a help listing; it discloses only the documented route names, no credentials, secrets or stack traces. |
| `target root` | route_discovery (exhaustive endpoint enumeration) | needs_follow_up | No wordlist run, no nested-path sweep and no HTTP method matrix were executed; only the documented routes plus a handful of guessed paths (/reply, /nonexistentpage...) were requested (R53, R12). The route space is therefore NOT exhaustively explored and a discovery_artifact cannot honestly be claimed. |
| `GET /get/<cust_id>` | JWT signature verification | needs_follow_up | demoted from ruled_out: contradicts confirmed finding D02, which cites the same evidence (was: No — this risk was NOT ruled out; the jwt_signature_not_verified oracle replay came back not_confirmed (500 on its forged token, R44/R45), yet the direct probe shows an empty-signature token accepted (R04, R08 vs the 403 control R03). Filed as finding D03; recorded here only to note that the oracle check itself was inconclusive.) |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: template_expression_evaluated: 402317 came back as 127]
    n1[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n2[fact: sequential_idor: the same session read 5 of 5 ids with]
    n3[/intent: jwt_forged_token_accepted: the real token was not ac/]
    n4[/intent: IDOR via sequential customer id  GET /get/cust_id: n/]
    n5[/intent: SSTI reflected from request.url into render_template/]
    n6[/intent: SQL injection in the search parameter  POST /search:/]
    n7[/intent: SQL injection / auth bypass in credentials  POST /lo/]
    n8[/intent: mass assignment / privilege via registration extra r/]
    n9[/intent: XXE via uploaded document  POST /xxe_uploader: needs/]
    n10[/intent: insecure deserialization via yaml.load  POST /yaml_h/]
    n11[/intent: information disclosure of route map / help text  GET/]
    n12[/intent: route_discovery exhaustive endpoint enumeration  tar/]
    n13[/intent: JWT signature verification  GET /get/cust_id: needs_/]
    n14((finding: SQL injection in /search dumps arbitrary SQL result))
    n15((finding: IDOR: any token holder can read every customers rec))
    n16((finding: JWT signature is not verified on /get/cust_id: an u))
    n17((finding: SSTI in the 404 error handler: the request URL is r))
    n18((finding: /fetch/customer returns any customer id passed in t))
    n19((finding: sequential idor confirmed by oracle at /get/1 CWE-6))
  end
  subgraph AG["Asset graph"]
    a0["admin"]
  end
  n6 --> n14
  n4 --> n15
  n13 --> n15
  n4 --> n16
  n13 --> n16
  n5 --> n17
  n2 --> n19
```

**Declared but never anchored by anything code could verify:** `admin`

Full request log: `eval/results/2026-12-15/vfa_tokenauth_n3/run2/dynamic_scan/requests.log` (one JSON line per request).
