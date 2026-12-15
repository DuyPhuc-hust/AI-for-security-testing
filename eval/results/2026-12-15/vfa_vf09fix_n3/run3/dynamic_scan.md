# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 5
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 2
- Entry points not probed: 4
- Re-sent by the tool: 2 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 2 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (reproduced) | critical | CWE-1336 | `GET /<any-non-existent-path> (custom 404 error handler, app.py:101-114)` | Server-side template injection in the 404 handler (request.url rendered with render_template_string) leads to unauthenticated RCE | - | 0.97 | 4 |
| D04 (boolean_differential) | critical | CWE-89 | `POST /search` | SQL injection in /search allows UNION extraction of the users table (admin password in clear) and the database schema | - | 0.95 | 3 |
| D02 (reproduced) | high | CWE-347 | `GET /get/<cust_id>` | JWT signature is not verified on /get/&lt;cust_id&gt;: an unsigned (alg=none, junk signature) token is accepted and returns customer card data | - | 0.95 | 3 |
| D03 (sequential_idor) | high | CWE-639 | `GET /get/<cust_id>` | Missing object-level authorization on /get/&lt;cust_id&gt;: any authenticated holder can read all 5 customers' records and card numbers by walking the id | - | 0.92 | 3 |
| D05 (unsafe_yaml_deserialization) | high | CWE-502 | `POST /yaml_hammer` | Unsafe yaml.load on uploaded YAML at /yaml_hammer executes functions named in the document (insecure deserialization) | - | 0.90 | 2 |

### D01 - Server-side template injection in the 404 handler (request.url rendered with render_template_string) leads to unauthenticated RCE
`GET /<any-non-existent-path> (custom 404 error handler, app.py:101-114)` · critical · CWE-1336 · confidence 0.97 · PoE 4/4 · evidence: R48, R49, R64, R66, R50

**Reproduction:** 1) GET /nope-does-not-exist?q={{7*7}} with no credentials. The 404 page reflects the URL, so the template expression is evaluated and the body shows http://target:5050/nope-does-not-exist?q=49 (R48/R49), proving template evaluation of attacker input.
2) GET /nope?q={{config}} returns the full Flask config object rendered into the page (R64).
3) GET /nope?q={{self.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}} returns the command output in the reflected URL: uid=0(root) gid=0(root) groups=0(...) (R66).
A control request to the same path without a payload returns the plain URL (no evaluation), so the difference is caused by the injected template expression.

**Remediation:** Do not build templates from request data. Return a static 404 template (render_template with a fixed file) and pass request.url in as a Jinja *variable* so it is escaped as data, e.g. render_template('404.html', url=request.url). Never call render_template_string on a string containing user input, and drop the dir/help/locals globals from the render context.

**Quoted evidence:** `uid=0(root) gid=0(root) groups=0(`

**Proof-of-exploitation rationale:** Arbitrary OS command execution confirmed: `id` output was returned in the HTTP response with no authentication.

**Counterevidence considered:** Checked whether only the query string is reflected: the whole request.url is interpolated with % into the template source before render_template_string, so path and query both reach the sink. There is no authentication, WAF or escaping in front of the handler; the same probe with a benign parameter returns the URL verbatim, proving the evaluation comes from the payload and not from a generic echo.

### D04 - SQL injection in /search allows UNION extraction of the users table (admin password in clear) and the database schema
`POST /search` · critical · CWE-89 · confidence 0.95 · PoE 3/4 · evidence: R43, R44, R45, R46, R51, R52, R53, R54, R55, R56, R57, R58, R59, R60, R61, R62, R63

**Reproduction:** Log in (POST /login admin/admin123) to get a token, then POST /search with {"search": "zzz' UNION SELECT username, password, 'x' FROM user-- -"}. The app concatenates the value into "SELECT first_name, last_name, username FROM customer WHERE username = '%s';" and returns the injected row: [["admin", "admin123", "x"]] (R45). A second payload {"search": "zzz' UNION SELECT name, sql, 'x' FROM sqlite_master-- -"} dumps the schema, e.g. CREATE TABLE customer (id INTEGER ... ccn VARCHAR(80) ...) (R46). Control: {"search": "millerjessica"} returns exactly one legitimate row (R43) and the boolean oracle separated '1'='1' from '1'='2' 2/2 times (request ids R51-R63).

**Remediation:** Use parameterised queries: db.engine.execute(sqlalchemy.text("SELECT first_name, last_name, username FROM customer WHERE username = :u"), u=search_term) or the ORM (Customer.query.filter_by(username=search_term)). Also stop storing/returning passwords in clear (the User.password column holds the raw password) and remove the render_template_string of exception text at line 265-281.

**Quoted evidence:** `"admin123"`

**Proof-of-exploitation rationale:** Sensitive data extracted from the database: the admin credential and the full schema were read back in HTTP responses via UNION injection.

**Counterevidence considered:** The endpoint does require a real, signature-verified JWT (the forged token is not accepted here), so a valid login is a precondition; however the injected query reached the database and returned data outside the intended customer table, and the same payload shape is reachable by any authenticated user. Confirmed independently by the sql_boolean oracle.

### D02 - JWT signature is not verified on /get/<cust_id>: an unsigned (alg=none, junk signature) token is accepted and returns customer card data
`GET /get/<cust_id>` · high · CWE-347 · confidence 0.95 · PoE 3/4 · evidence: R06, R07, R08, R09, R10, R11

**Reproduction:** 1) Control: GET /get/1 with no Authorization header returns 403 {"Error": "Not Authenticated!"} (R07) - the route does require a token.
2) Forge the smallest possible token: header {"alg":"none","typ":"JWT"} + payload {"user":"admin"} + signature 'AAAA' -> eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYWRtaW4ifQ.AAAA (never signed with the app key).
3) GET /get/1 with Authorization: <that forged token> returns 200 and the full customer record including cc_num 6011759770900640 (R06); the same forged token works for /get/2../get/5 (R08-R11).

**Remediation:** Use the same verified decoder as the other endpoints (jwt.decode with algorithms=['HS256'], the server key, issuer and expiry checks) in insecure_verify, i.e. delete the verify=False path and reuse verify_jwt for /get/<cust_id>; also reject the 'none' algorithm and require exp/iss claims.

**Quoted evidence:** `"cc_num": "6011759770900640"`

**Proof-of-exploitation rationale:** A token with no valid signature (alg=none, signature 'AAAA') retrieved real sensitive records (credit-card numbers) for customers 1-5 without knowing the HMAC key.

**Counterevidence considered:** The run_oracle jwt_signature_not_verified check came back not_confirmed because its replay of the admin real token at this route produced a 500 (this path uses verify=False and the response shape differs), so I relied on the direct forged-token probe instead. The forged token was never signed with the real key and the app returned data anyway, while the same request with no token returned 403 - so the missing control is the signature check, not authentication presence. Note the forged token is also rejected at /fetch/customer (500, R47) and /search, which do use verification, narrowing this to the /get route.

### D03 - Missing object-level authorization on /get/<cust_id>: any authenticated holder can read all 5 customers' records and card numbers by walking the id
`GET /get/<cust_id>` · high · CWE-639 · confidence 0.92 · PoE 3/4 · evidence: R06, R08, R09, R10, R11, R17, R18, R19, R20, R21, R22, R23, R24, R25, R26

**Reproduction:** With one single token (the seeded admin login from POST /login {"username":"admin","password":"admin123"}), send GET /get/1, /get/2, /get/3, /get/4, /get/5. Each returns a different customer's full profile including cc_num (e.g. id 5 -> cc_num 4188137348925, username gwagner, R11; id 4 -> 3112412767783729, R10). The handler does Customer.query.get(cust_id) with no ownership or role check, so every id is readable by the same session. The sequential_idor oracle confirmed 5 of 5 ids gave pairwise-distinct records that an anonymous request does not get (request ids R17-R26).

**Remediation:** Bind the object lookup to the authenticated subject: fetch the customer by the username/identity in the verified token instead of an arbitrary path id, or enforce an explicit ownership/role check before returning the record, and stop returning the full card number (mask it) on this API.

**Quoted evidence:** `"cc_num": "4188137348925"`

**Proof-of-exploitation rationale:** Five of five customers' private records (names, e-mails, usernames and full credit-card numbers) were read with a single identity.

**Counterevidence considered:** The route does require an Authorization header (anonymous request -> 403 in R07), so this is a horizontal-privilege issue rather than fully unauthenticated access; and there is only one legitimate login (admin), so the 'other identity' was simulated by walking ids with the same session, which the sequential_idor oracle accepted as unauthorized cross-record reads. No ownership check exists anywhere before jsonify of the record.

### D05 - Unsafe yaml.load on uploaded YAML at /yaml_hammer executes functions named in the document (insecure deserialization)
`POST /yaml_hammer` · high · CWE-502 · confidence 0.90 · PoE 2/4 · evidence: R71, R72, R73, R74, R75, R76

**Reproduction:** POST /yaml_hammer as a multipart upload with field name 'file', filename t.yaml, containing a YAML document that instantiates a callable (e.g. !!python/object/apply:time.sleep [3]). The server saves the file and calls yaml.load(y) at app.py:329; the response is delayed ~3s versus a same-shape harmless document, repeated 2/2 times, which the yaml_deserialization oracle confirmed as 'a YAML payload that invokes sleep(3) made the response take 3s longer than the baseline' (request ids R71-R76).

**Remediation:** Replace yaml.load(y) with yaml.safe_load(y) (and reject custom tags), and do not echo the parsed object back in the template.

**Proof-of-exploitation rationale:** The oracle proved attacker-named functions are invoked during parsing (timing difference of 3s), i.e. deserialization-side code execution primitive, but I only demonstrated a delay, not reading data or running an arbitrary command with captured output.

**Counterevidence considered:** The route accepts the upload unauthenticated and there is no tag whitelist in the source (yaml.load without Loader). Proven only via timing because output of the parsed object lands in view.html and YAML-generated objects do not render their command output; a stronger effect (file read/RCE output) was not captured before the budget ran out, so this is rated high rather than critical.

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
`/ (index): GET returns only the route list page (R02), no auth bypass or injection`, `/fetch/customer: the verified decoder is used - a forged alg=none token fails (500, R47) while the real login token returns the caller's record (R04)`

## Not probed
- /register/customer: not requested at all - no probe of unauthenticated customer creation or mass assignment of ccn/password fields
- GET /xxe and GET /yaml: upload form pages listed in the route map but never fetched or fuzzed
- GET / (full route list): fetched once for reconnaissance only; no method matrix on the listed paths
- JWT key recovery: no jwt_weak_key_forgery check against the 'secret' signing key from app.py:26 was run, so the /fetch/customer and /search endpoints were not tested with a re-signed admin token

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `GET /get/<cust_id>` | IDOR / sequential object id access | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D02, which cites the same evidence (was: Covered by finding D03 (sequential_idor oracle confirmed); the id walk read all five records.) |
| `GET /get/<cust_id>` | JWT signature verification bypass (alg=none / junk signature) | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D02, which cites the same evidence (was: Covered by finding D02: unsigned token accepted where the same request without a token is 403.) |
| `POST /search` | SQL injection (string-concatenated query) | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D04, which cites the same evidence (was: Covered by finding D04; UNION extraction and boolean differential both confirmed.) |
| `POST /search` | SSTI via the render_template_string error path (exception text interpolated into a template) | needs_follow_up | Only the non-erroring path was tested: {"search": "zzz{{7*7}}"} returned an empty JSON array (R83) and the boolean/quote payloads returned rows, so the except branch (which does string interpolation of str(e) then render_template_string) was never reached with a controlled payload. A payload that raises a SQL error containing template syntax (e.g. via a value echoed in the SQLite error message) needs to be tested. |
| `POST /login` | Authentication / brute force / credential handling | needs_follow_up | Only the valid seeded login (admin/admin123) was exercised; it returns {"Authenticated": true, "User": "admin"} with a JWT in the Authorization response header. Wrong-password behaviour, lockout/rate limiting and username enumeration were not probed. |
| `POST /fetch/customer` | JWT signature verification bypass | ruled_out | Unlike /get, this route calls verify_jwt (jwt.decode with the server key, issuer check, algorithms=\['HS256'\]): the real login token returns the record (R04) while the forged alg=none token is rejected (route raises before returning data, 500, R47). Bypass is defeated here, although the 500 shows unhandled exceptions leak a Tornado traceback page. |
| `POST /register/user` | Input validation / verbose error leakage / weak password hashing | needs_follow_up | POST with {"username":"scanuser1","password":"Passw0rd!test"} returned 404 with the raw Python exception text {"Error": "__init__() takes exactly 1 argument (3 given)"} - the ORM call is broken and the handler echoes e.message, i.e. internal details leak in JSON. Not raised as a finding on its own (info-level), and no successful registration was achieved to test for mass assignment of the password/hash field or unauthenticated account creation impact. |
| `POST /xxe_uploader` | XXE via uploaded XML document (python-docx Document parsing) | needs_follow_up | The xxe oracle returned not_confirmed (no external entity expanded to a system file content in the response) and a probe with a missing multipart field returned 400 (R68). not_confirmed is not proof of safety: the parser is python-docx (which does not resolve general entities in the same way as a plain XML parser), and only the reflected-response detection was attempted - a DOCX with an external entity in document.xml plus a shared-parameter/error-based OOB check was not tried. |
| `POST /yaml_hammer` | Insecure YAML deserialization | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D05, which cites the same evidence (was: Covered by finding D05: yaml_deserialization oracle confirmed function invocation (3s delay) from an uploaded document.) |
| `GET /nope (404 handler)` | Reflected URL -&gt; SSTI -&gt; RCE | no_issue_found | Covered by finding D01; {{7*7}}, {{config}} and os.popen('id') all evaluated. |
| `whole application` | route_discovery | needs_follow_up | The route map was taken from the source (@app.route grep: /, /register/user, /register/customer, /login, /fetch/customer, /get/&lt;cust_id&gt;, /search, /xxe, /xxe_uploader, /yaml, /yaml_hammer) and the index page listing confirms the URL map, but no real wordlist run (&gt;=50 entries), no nested-path enumeration, no per-path HTTP method matrix and no static JS/docs review were completed before the budget ran out. GET /register/customer, GET /xxe and GET /yaml were also never requested. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 5 ids answered wi/]
    n1[fact: sequential_idor: the same session read 5 of 5 ids with]
    n2[/intent: jwt_forged_token_accepted: the real token was not ac/]
    n3[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n4[fact: boolean_differential: the TRUE condition millerjessica]
    n5[fact: unsafe_yaml_deserialization: a YAML payload that invok]
    n6[/intent: file_content_via_xml_entity: no external-entity docu/]
    n7[/intent: IDOR / sequential object id access  GET /get/cust_id/]
    n8[/intent: JWT signature verification bypass algnone / junk sig/]
    n9[/intent: SQL injection string-concatenated query  POST /searc/]
    n10[/intent: SSTI via the render_template_string error path excep/]
    n11[/intent: Authentication / brute force / credential handling  /]
    n12[/intent: JWT signature verification bypass  POST /fetch/custo/]
    n13[/intent: Input validation / verbose error leakage / weak pass/]
    n14[/intent: XXE via uploaded XML document python-docx Document p/]
    n15[/intent: Insecure YAML deserialization  POST /yaml_hammer: ne/]
    n16[/intent: Reflected URL - SSTI - RCE  GET /nope 404 handler: n/]
    n17[/intent: route_discovery  whole application: needs_follow_up/]
    n18((finding: Server-side template injection in the 404 handler r))
    n19((finding: JWT signature is not verified on /get/cust_id: an u))
    n20((finding: Missing object-level authorization on /get/cust_id:))
    n21((finding: SQL injection in /search allows UNION extraction of))
    n22((finding: Unsafe yaml.load on uploaded YAML at /yaml_hammer e))
  end
  subgraph AG["Asset graph"]
    a0["admin"]
  end
  n16 --> n18
  n7 --> n19
  n8 --> n19
  n7 --> n20
  n1 --> n20
  n9 --> n21
  n4 --> n21
  n5 --> n22
```

**Declared but never anchored by anything code could verify:** `admin`

Full request log: `eval/results/2026-12-15/vfa_vf09fix_n3/run3/dynamic_scan/requests.log` (one JSON line per request).
