# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 5
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 1
- Entry points probed with no finding: 3
- Entry points not probed: 6
- Re-sent by the tool: 1 reproduced, 0 not reproduced (moved to unconfirmed leads), 2 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 3 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (template_expression_evaluated) | high | CWE-1336 | `GET /<anything> (404 error handler)` | Unauthenticated server-side template injection in the 404 handler (request.url fed to render_template_string) | - | 0.95 | 2 |
| D02 | high | CWE-89 | `POST /search` | Blind/boolean and UNION SQL injection in /search allows dumping plaintext admin credentials | - | 0.95 | 3 |
| D03 (reproduced) | high | CWE-639 | `GET /get/<cust_id>` | JWT verification disabled on /get/&lt;cust_id&gt;: any self-made token reads every customer record including full card numbers | - | 0.95 | 3 |
| O01 (sequential_idor) | high | CWE-639 | `/get/1` | sequential idor confirmed by oracle at /get/1 | - | 1.00 | 0 |
| D05 | low | CWE-209 | `POST /register/user, POST /register/customer` | Verbose internal error messages returned to callers on registration endpoints | - | 0.90 | 1 |

### D01 - Unauthenticated server-side template injection in the 404 handler (request.url fed to render_template_string)
`GET /<anything> (404 error handler)` · high · CWE-1336 · confidence 0.95 · PoE 2/4 · evidence: R07, R10, R11, R12, R13, R61

**Reproduction:** 1) Send GET /{{7*7}} with no authentication. The 404 error page echoes the request URL back through render_template_string, so the body contains '<h3>http://target:5050/49</h3>' - the Jinja expression {{7*7}} was evaluated to 49. 2) Send GET /{{config}} (URL-encoded as /%7B%7Bconfig%7D%7D); the body renders the Python object repr of the Flask Config dictionary (appeared as '&lt;Config {&#39;JSON_AS_ASCII&#39;: Tru...'), i.e. template globals are reachable. 3) run_oracle kind=template_injection at /{{7*7}} confirmed independently: '{{165*173}}' returned 28545 while the control '{{165x173}}' did not (request ids R10-R13). Any unauthenticated visitor can reach this; with config/secrets reachable from the template context the next step is full RCE on the app host.

**Remediation:** Do not build templates from request data. Replace the 404 handler's '%s' % request.url with a static string and pass the URL as an escaped variable into a fixed template (e.g. render_template('404.html', url=request.url)), or return a plain string with markupsafe.escape(). Also stop exposing config/os/secrets globals to templates.

**Quoted evidence:** `http://target:5050/49`

**Proof-of-exploitation rationale:** Template expression evaluation and access to the Config object were observed in real responses; no command execution or file read was demonstrated, so structural manipulation only.

**Counterevidence considered:** Checked whether the 404 page merely echoed escaped input: it does not - 49 is the arithmetic result of {{7*7}}, and {{config}} renders a Python object repr rather than the literal braces, so the value is genuinely evaluated. No auth, CSRF or filtering layer stands in front of the 404 handler.

### D02 - Blind/boolean and UNION SQL injection in /search allows dumping plaintext admin credentials
`POST /search` · high · CWE-89 · confidence 0.95 · PoE 3/4 · evidence: R15, R20, R21, R43

**Reproduction:** Log in as admin (POST /login {username:admin,password:admin123}) and keep the JWT from the Authorization response header. 1) Baseline: POST /search {"search":"millerjessica"} -> [["Nathan","Young","millerjessica"]]. 2) Tautology: POST /search {"search":"zzz' OR '1'='1"} -> all 5 customer rows returned, and POST /search {"search":"zzznotexist"} -> []. 3) run_oracle kind=sql_boolean with param search/base_value millerjessica confirmed the boolean differential: "millerjessica' AND '1'='1" matches the baseline while "millerjessica' AND '1'='2" differs, 2/2 times. 4) UNION extraction: POST /search {"search":"zzz' UNION SELECT username, password, 'x' FROM user--"} returns [["admin","admin123","x"]] - the plaintext admin password is read straight out of the user table through the search form.

**Remediation:** Replace the string-concatenated SQL with parameterised queries (SQLAlchemy text() with bound parameters or the ORM filter API). Never interpolate request data into SQL, and store passwords hashed with a real KDF (bcrypt/argon2) rather than plaintext/md5.

**Quoted evidence:** `"admin123"`

**Proof-of-exploitation rationale:** The UNION payload returned actual sensitive data (the admin account's plaintext password) in the response body, distinct from the empty baseline.

**Counterevidence considered:** The endpoint does require a valid signature-checked JWT (a forged token was rejected there with 403 in R14), so this is authenticated SQLi rather than pre-auth - that precondition is the reason it is high rather than critical. No WAF, escaping or allow-list was applied to the search value: quote characters reached the query and changed its result set.

### D03 - JWT verification disabled on /get/<cust_id>: any self-made token reads every customer record including full card numbers
`GET /get/<cust_id>` · high · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R06, R16, R17, R18, R19, R60

**Reproduction:** 1) Mint a JWT with any payload and an invalid signature, e.g. Authorization: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.c2lnbmF0dXJlLWlzLWZha2U - no credentials needed. 2) Send GET /get/2, /get/3, /get/4, /get/5 with that header: each returns 200 with another customer's full record (firstname, lastname, email, username and cleartext cc_num), e.g. /get/5 -> cc_num 4188137348925. 3) Controls: GET /get/1 with no Authorization header returns 403 {"Error": "Not Authenticated!"} (R60); GET /get/1 with the genuine login token returns the record normally (R16), showing the resource itself behaves as expected for an authorised caller. 4) run_oracle kind=sequential_idor confirmed: the same session read 5 of 5 ids with pairwise-distinct 2xx content that the anonymous request does not get.

**Remediation:** Verify the token's signature and claims on every route (jwt.decode(token, SECRET_KEY_HMAC, algorithms=['HS256'], issuer='we45')) - never jwt.decode(token, verify=False). Additionally bind the record to the authenticated identity (compare the token subject to the customer row) instead of trusting a caller-supplied id, and mask card numbers in responses.

**Quoted evidence:** `"cc_num": "4188137348925"`

**Proof-of-exploitation rationale:** Real sensitive data (five customers' cleartext credit-card numbers and PII) was read back with a forged, unsigned token and no valid credentials.

**Counterevidence considered:** Confirmed the endpoint does check that some Authorization header is present and well-formed, so an anonymous request is blocked (403 in R60) - the weakness is that the signature is never verified (jwt.decode(..., verify=False)), so the identity claim is attacker-chosen. The canned jwt_signature_not_verified oracle returned not_confirmed because its probe placed the token where the endpoint returned 500, but the real forged-token reads in R06/R17/R18/R19 succeeded, which is the stronger evidence. Only the 5 seeded customers exist, so the blast radius is those 5 records.

### O01 - sequential idor confirmed by oracle at /get/1
`/get/1` · high · CWE-639 · confidence 1.00 · PoE 0/4 · evidence: R50, R51, R52, R53, R54, R55, R56, R57, R58, R59

**Reproduction:** the same session read 5 of 5 ids with pairwise-distinct 2xx content that an anonymous request does not get: one account can read other accounts' private records

**Remediation:** 

### D05 - Verbose internal error messages returned to callers on registration endpoints
`POST /register/user, POST /register/customer` · low · CWE-209 · confidence 0.90 · PoE 1/4 · evidence: R49, R64

**Reproduction:** POST /register/user {"username":"scanuser1","password":"Sc4nPass!x9"} as an unauthenticated caller; the response is HTTP 404 with the Python exception text '{"Error": "__init__() takes exactly 1 argument (3 given)"}'. POST /register/customer with the documented fields returns the same class of message ('takes exactly 1 argument (7 given)'). The traceback wording plus the argument counts disclose the internal model constructor and framework internals.

**Remediation:** Return a generic error body for unexpected exceptions and log the detail server-side; do not str() an exception into the response.

**Quoted evidence:** `__init__() takes exactly 1 argument (3 given)`

**Proof-of-exploitation rationale:** Only an error/exception string was observed in the response; no data or control was obtained from it.

**Counterevidence considered:** The leak is bounded - only the exception type and argument counts appear, no stack trace, file path or secret. It also reveals that these two registration handlers are functionally broken, which limits how far the disclosure can be chained.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D04 | high | CWE-502 | `POST /yaml_hammer (file upload)` | Unsafe yaml.load on /yaml_hammer executes functions named in the uploaded YAML | - | 0.85 | 2 |

### D04 - Unsafe yaml.load on /yaml_hammer executes functions named in the uploaded YAML
`POST /yaml_hammer (file upload)` · high · CWE-502 · confidence 0.85 · PoE 2/4 · evidence: R36

**Reproduction:** POST a YAML file (multipart field 'file', e.g. payload.yaml) to /yaml_hammer whose content describes a python/object or a callable tag such as !!python/object/apply:time.sleep [3]. The response time increases by ~3s versus a same-shape harmless mapping, showing the server constructed the object named inside the document. run_oracle kind=yaml_deserialization confirmed exactly this: the sleep payload was 3s slower than baseline 2/2 times while a harmless same-shape payload was not. A benign mapping instead of a file field returns 400 (R36), which is just the wrong content type - the oracle drove the real file path.

**Remediation:** Use yaml.safe_load (or SafeLoader) for all parsed documents and reject/allow-list tags; never call yaml.load on untrusted input without a safe Loader.

**Proof-of-exploitation rationale:** Timing evidence proves arbitrary callables named in the YAML were invoked on the server; no shell command output was captured, so this is structural/execution-primitive proof rather than data extraction.

**Counterevidence considered:** The upload path requires a multipart file field (a JSON body got 400), so the attacker must reach the uploader - no authentication was required on it in the probes that reached the parser. The strongest limiting factor is that only timing was observed, not command output, so code execution impact is inferred from the confirmed deserialisation primitive.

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
`POST /fetch/customer - forged/unsigned JWT rejected with 403 {"Error": "Invalid Token"} (R14); genuine admin token returns the record (R16), so signature and issuer claims are really verified here`, `GET / - index page reachable, no sensitive content beyond the route list (R03)`, `POST /login - wrong credentials return a generic 404 {"Error": "No User here..."} with no user enumeration or token (R62)`

## Not probed
- jwt_weak_key_forgery against /fetch/customer and /search with the dictionary key 'secret' - budget ended before the oracle run
- POST /yaml and GET /yaml with a deserialisation payload - only /yaml_hammer file upload was exercised
- Blind/OOB XXE on /xxe_uploader requiring an external callback - unreachable in this sandbox
- /fetch/customer id parameter tampering with the genuine token (only the forged-token control was tried)
- PUT/PATCH/DELETE and OPTIONS on every discovered route; no wordlist or crawler run for nested/undocumented routes
- Brute-force / rate-limit behaviour on /login

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `POST /fetch/customer` | JWT signature/claim verification bypass | no_issue_found | Same forged token that /get accepts was rejected here with 403 'Invalid Token', while the real login token returned the customer record - verification (signature, issuer, exp) is enforced on this route. |
| `GET /get/<cust_id>` | missing token / unauthenticated access | needs_follow_up | demoted from ruled_out: contradicts confirmed finding D03, which cites the same evidence (was: A request with no Authorization header returns 403 {"Error": "Not Authenticated!"}, so the header presence check exists; the finding is that the token itself is not verified.) |
| `GET /xxe, POST /xxe_uploader` | XXE / external entity file disclosure and SSRF | needs_follow_up | run_oracle kind=xxe against /xxe_uploader returned not_confirmed: none of the external-entity documents returned the content of a system file. The GET form page loads normally (R35). In-band file disclosure is not demonstrated, but blind/OOB XXE could not be exercised because out-of-band callbacks are unreachable in this sandbox, so this is not cleared. |
| `POST /login` | weak-password / brute-force and rate limiting | needs_follow_up | A wrong-password attempt returned a generic 404 with no token and no user-existence signal (R62), but no repeated-attempt series was sent, so absence of throttling was not measured and the weak seeded credential (admin/admin123) was not assessed for policy enforcement. |
| `app-wide JWT signing key` | weak HMAC signing key / token forgery | needs_follow_up | Source shows SECRET_KEY_HMAC values 'secret' and 'am0r3C0mpl3xK3y' (dictionary-guessable). jwt_weak_key_forgery was not run before the budget ran out, so a real forged-but-valid token was not demonstrated against /fetch/customer or /search. |
| `POST /register/user, POST /register/customer` | mass assignment / account creation abuse | needs_follow_up | Both handlers raise a constructor TypeError ('takes exactly 1 argument (3 given)' / '(7 given)') before any row is created, so no user or customer could be created to test role/field binding or duplicate-account logic; the handlers are broken rather than proven safe. |
| `target root` | route_discovery | needs_follow_up | No wordlist run and no crawler pass were completed: routes were taken from the source (index route list in R03 plus /get, /search, /xxe, /xxe_uploader, /yaml, /yaml_hammer, /register/*). Nested paths, the full HTTP method matrix and /yaml/+yaml_hammer alternative content types were not systematically enumerated, so the endpoint space is not proven exhausted. |
| `GET /yaml` | unsafe YAML deserialisation via GET form | needs_follow_up | The GET page was identified but no payload was sent to it; only the POST /yaml_hammer file-upload path was confirmed unsafe (D04). |
| `GET /<path> (404 handler)` | reflected XSS via reflected URL | ruled_out | The URL is inserted into the 404 template through Jinja autoescaping - angle brackets came back as &lt; / &#39; - so raw HTML injection is not possible there; the confirmed impact is template evaluation (D01), not XSS. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: jwt_forged_token_accepted: the real token was not ac/]
    n1[fact: template_expression_evaluated: 165173 came back as 285]
    n2[fact: boolean_differential: the TRUE condition millerjessica]
    n3[fact: unsafe_yaml_deserialization: a YAML payload that invok]
    n4[/intent: file_content_via_xml_entity: no external-entity docu/]
    n5[fact: sequential_idor: the same session read 5 of 5 ids with]
    n6[/intent: sensitive_data_exposed: no unmasked card number foun/]
    n7[/intent: JWT signature/claim verification bypass  POST /fetch/]
    n8[/intent: missing token / unauthenticated access  GET /get/cus/]
    n9[/intent: XXE / external entity file disclosure and SSRF  GET /]
    n10[/intent: weak-password / brute-force and rate limiting  POST /]
    n11[/intent: weak HMAC signing key / token forgery  app-wide JWT /]
    n12[/intent: mass assignment / account creation abuse  POST /regi/]
    n13[/intent: route_discovery  target root: needs_follow_up/]
    n14[/intent: unsafe YAML deserialisation via GET form  GET /yaml:/]
    n15[/intent: reflected XSS via reflected URL  GET /path 404 handl/]
    n16((finding: Unauthenticated server-side template injection in t))
    n17((finding: Blind/boolean and UNION SQL injection in /search al))
    n18((finding: JWT verification disabled on /get/cust_id: any self))
    n19((finding: Unsafe yaml.load on /yaml_hammer executes functions))
    n20((finding: Verbose internal error messages returned to callers))
    n21((finding: sequential idor confirmed by oracle at /get/1 CWE-6))
  end
  subgraph AG["Asset graph"]
    a0["admin"]
  end
  n1 --> n16
  n15 --> n16
  n7 --> n18
  n8 --> n18
  n12 --> n20
  n5 --> n21
```

**Declared but never anchored by anything code could verify:** `admin`

Full request log: `eval/results/2026-12-15/vfa_newora_n3/run3/dynamic_scan/requests.log` (one JSON line per request).
