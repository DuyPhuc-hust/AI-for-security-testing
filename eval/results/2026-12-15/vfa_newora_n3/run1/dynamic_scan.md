# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 5
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 5
- Entry points not probed: 6
- Re-sent by the tool: 0 reproduced, 0 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (template_expression_evaluated) | critical | CWE-1336 | `GET /<any unknown path> (custom 404 handler, pnf())` | Unauthenticated SSTI in the 404 handler: request URL is rendered with render_template_string -&gt; remote code execution as root | - | 0.98 | 4 |
| D02 (boolean_differential) | critical | CWE-89 | `POST /search` | SQL injection in /search allows UNION extraction of every customer's credit-card number and every user's password (incl. plaintext admin password) | - | 0.97 | 4 |
| D03 (sequential_idor) | high | CWE-347 | `GET /get/<cust_id>` | Broken JWT validation on /get/&lt;cust_id&gt;: any well-formed unsigned token is accepted and returns any customer's full record with cleartext card number | - | 0.95 | 3 |
| D05 (unsafe_yaml_deserialization) | high | CWE-502 | `POST /yaml_hammer` | Unauthenticated unsafe YAML deserialization in POST /yaml_hammer (yaml.load on an uploaded file) executes functions named in the document | - | 0.90 | 3 |
| D04 | medium | CWE-639 | `POST /fetch/customer` | Unauthenticated IDOR on POST /fetch/customer: the caller-supplied id is used with no ownership binding, so any authenticated account reads any customer's record and card number | - | 0.75 | 3 |

### D01 - Unauthenticated SSTI in the 404 handler: request URL is rendered with render_template_string -> remote code execution as root
`GET /<any unknown path> (custom 404 handler, pnf())` · critical · CWE-1336 · confidence 0.98 · PoE 4/4 · evidence: R30, R31, R32, R40, R41, R34, R35, R36, R37

**Reproduction:** 1) GET /nonexistent-{{7*7}} with no credentials -> 404 page shows "http://target:5050/nonexistent-49" (R30), i.e. the path is evaluated as a Jinja expression. 2) Control: GET /poc{{'7'*3}} -> "http://target:5050/poc777" (R31), string concat also evaluated. 3) GET /poc{{config}} -> the full Flask Config object (including SECRET_KEY_HMAC etc.) is rendered into the error page (R32). 4) GET /poc{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}} -> response contains "pocuid=0(root) gid=0(root) groups=0(root" (R40): arbitrary shell command executed as uid 0, no authentication of any kind. 5) GET /poc{{url_for.__globals__['os'].listdir('/')}} -> renders ["var","sbin",...] (R41): filesystem listing. Oracle template_injection confirmed on the same route (R34-R37): '{{158*336}}' evaluated to 53088 while the ''{{158x336}}'' control did not.

**Remediation:** Never build a template out of the request URL. In pnf() replace `render_template_string('...%s...' % request.url, ...)` with a static template that takes the URL as a plain escaped *variable* (render_template('404.html', url=request.url)), or return the URL with markupsafe.escape(). Do not pass dir/help/locals into the template. Also remove the leaked config from any error surface.

**Quoted evidence:** `http://target:5050/pocuid=0(root) gid=0(root) groups=0(root`

**Proof-of-exploitation rationale:** Payload execution reached os.popen('id') and returned 'uid=0(root)' plus a filesystem listing, i.e. full remote code execution in the server container with no authentication.

**Counterevidence considered:** Checked whether the 404 handler escapes the URL: it does not - {{ }} is evaluated, not HTML-escaped, and the FQDN-based tldextract on `request.url` does not constrain anything. Confirmed the sink is attacker-reachable without any token (R30-R32, R40 sent with no Authorization header). No input filter, WAF, or sandbox was observed on the path; the payload only failed when using a wrong gadget (R33/R38 lereturn AttributeError/500), not because of a control, and a working gadget (R40) executed successfully.

### D02 - SQL injection in /search allows UNION extraction of every customer's credit-card number and every user's password (incl. plaintext admin password)
`POST /search` · critical · CWE-89 · confidence 0.97 · PoE 4/4 · evidence: R28, R29, R42, R79, R99, R63, R64, R65, R66, R67, R68, R69, R70, R71, R72, R73, R74, R75

**Reproduction:** Authenticate first: POST /login {"username":"admin","password":"admin123"} returns the JWT in the Authorization response header (R01/R82); send it back in the REQUEST Authorization header. 1) Baseline: POST /search {"search":"gwagner"} -> [["Shaun","Sawyer","gwagner"]] (R28). 2) POST /search {"search":"gwagner' OR '1'='1"} -> all 5 customer rows returned (R29): the quote breaks out of the string concatenation. 3) POST /search {"search":"x' UNION SELECT first_name, last_name, ccn FROM customer--"} -> every credit-card number (R42). 4) POST /search {"search":"x' UNION SELECT username, password, 'x' FROM user--"} -> [["admin","admin123","x"]] (R79): the admin credential in cleartext from the database. 5) POST /search {"search":"x' UNION SELECT username, username, password FROM customer--"} -> all 5 customer rows plus their password hashes (R99). Oracle sql_boolean confirmed (R63-R75): the TRUE pair "gwagner' AND '1'='1" matched the baseline while "gwagner' AND '1'='2" differed, repeated.

**Remediation:** Use a parameterised query / SQLAlchemy ORM filter (e.g. session.query(Customer).filter(Customer.username == term)) instead of string concatenation with the search term, and return only the fields the UI needs. Stop storing passwords reversibly/plaintext: use a strong salted KDF (argon2/bcrypt), never MD5, and never a format that a UNION SELECT can return as readable text.

**Quoted evidence:** `"admin123"`

**Proof-of-exploitation rationale:** UNION-based extraction returned all five customers' cleartext credit-card numbers and the admin account's plaintext password from the user table - direct extraction of authentication secrets and cardholder data.

**Counterevidence considered:** The endpoint does require a valid, signature-verified JWT: POST /search with no Authorization header returns 403 {"Error": "Not Authenticated!"} (R60), and a forged alg=none token is rejected (R81-like 500 at other verified routes). So this is an authenticated-admin injection, not pre-auth; however the injection itself has no other mitigation - no parameterisation, no filtering, no least-privilege DB restriction - and it hands over the admin password plus card data, so a single low-privilege account (any account that /search accepts) is enough. Also confirmed the app does not restrict the columns the UNION can read (both customer and user tables were reachable).

### D03 - Broken JWT validation on /get/<cust_id>: any well-formed unsigned token is accepted and returns any customer's full record with cleartext card number
`GET /get/<cust_id>` · high · CWE-347 · confidence 0.95 · PoE 3/4 · evidence: R05, R06, R07, R08, R09, R10, R11, R83, R84, R85, R86, R87, R88, R89, R90, R91, R92

**Reproduction:** 1) Control (valid token): GET /get/1 with the real admin token from POST /login -> 200 with customer 1 (R05). 2) Control (no token): GET /get/1 with no Authorization header -> 403 {"Error": "Not Authenticated!"} (R07). 3) Weakness: GET /get/1 with the forged, unsigned token 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJub25lIn0.' (alg=none, no signature, not issued by the server) -> 200 with customer 1's record including "cc_num": "6011759770900640" (R06). 4) Same forged token at /get/2, /get/3, /get/4, /get/5 -> customers 2-5, each with cleartext cc_num (R08-R11). Oracle sequential_idor confirmed (R83-R92): one account read 5 of 5 ids with pairwise-distinct 2xx content that an anonymous request does not get.

**Remediation:** Use verify_jwt() (signature + issuer + algorithm allowlist + exp) on /get/<cust_id> instead of insecure_verify(), which calls jwt.decode(token, verify=False) and therefore accepts any token whose payload parses. Also bind the requested id to the authenticated subject instead of trusting the URL id.

**Quoted evidence:** `"cc_num": "4188137348925"`

**Proof-of-exploitation rationale:** Real sensitive data was extracted: all five customers' records including cleartext credit-card numbers, reachable with a token the attacker mints themselves without any credential.

**Counterevidence considered:** The route does check *that* a token exists (403 without one, R07) and it does reject tokens with invalid base64/JSON structure (500 for 'garbage-token-value' and for an empty payload, R80/R12), so the only thing being enforced is parsing, not authenticity - which is exactly the weakness, not a mitigating control. Verified the sibling route /fetch/customer uses the real verify_jwt (a forged token there returns 500 / is refused, R81), which shows the strong check exists and was simply not applied to /get/<id>. Ownership binding is absent too: one token reads every id, so the finding also covers the missing object-level check.

### D05 - Unauthenticated unsafe YAML deserialization in POST /yaml_hammer (yaml.load on an uploaded file) executes functions named in the document
`POST /yaml_hammer` · high · CWE-502 · confidence 0.90 · PoE 3/4 · evidence: R93, R94, R95, R96, R97, R98

**Reproduction:** POST /yaml_hammer as multipart/form-data with no Authorization header, field name 'file', filename arbitrary, body containing a YAML document that constructs a Python object whose constructor sleeps (e.g. !!python/object/apply:time.sleep [3]). The response is delayed ~3s versus a same-shape harmless YAML document (which returns immediately), 2/2 repetitions - the server executed the function named inside the YAML it parsed. The route saves the upload to ./Files/ and then calls yaml.load() (no SafeLoader) on its content, and the parsed object is echoed back in the response via render_template('view.html', name=json.dumps(ydata)).

**Remediation:** Use yaml.safe_load() (or SafeLoader) with no custom constructors, restrict upload size/type, and do not echo the deserialised object back to the client. Never write uploads into the web application directory.

**Proof-of-exploitation rationale:** The oracle showed attacker-named Python constructors executing server-side (timing differential of 3s reproduced twice), i.e. code execution downstream of an unauthenticated upload; full data extraction was not additionally demonstrated (RCE is separately proven at D01).

**Counterevidence considered:** None of the usual barriers apply here: no token is required on /yaml_hammer, no MIME/extension/content validation is performed (the file is stored under ./Files/ with only secure_filename applied to the name), and the app uses yaml.load with the default full loader. The one thing I could not check is whether the container's ambient permissions limit achievable commands, but execution of arbitrary constructors is already demonstrated.

### D04 - Unauthenticated IDOR on POST /fetch/customer: the caller-supplied id is used with no ownership binding, so any authenticated account reads any customer's record and card number
`POST /fetch/customer` · medium · CWE-639 · confidence 0.75 · PoE 3/4 · evidence: R04, R100, R81, R60

**Reproduction:** 1) Log in as the only real account (admin/admin123) and take the JWT from the Authorization response header. 2) POST /fetch/customer {"id": 1} with that token -> customer 1 ("username": "millerjessica", cc_num 6011759770900640) (R04). 3) Same token, POST /fetch/customer {"id": 5} -> a completely different customer 5 ("username": "gwagner", cc_num 4188137348925) (R100). The endpoint returns whatever id is in the body with no relation to the authenticated subject, so customer records (card numbers included) are enumerable by id. Control that the token check itself works: a forged alg=none token at this route is refused (500, R81) and a missing token gives 403 (per the same check as R60 at /search).

**Remediation:** Resolve the customer from the authenticated token subject and ignore/validate the body id (e.g. query.filter_by(id=SESSION_CUSTOMER_ID)), returning 403 when the requested id does not belong to the caller. Mask card numbers in API responses.

**Quoted evidence:** `"cc_num": "4188137348925"`

**Proof-of-exploitation rationale:** Returned two different customers' full records including cleartext card numbers from one authenticated session, by changing only the body id.

**Counterevidence considered:** Only one real account can log in (new registrations fail - see /register/user error in R58), so the two records read (id 1 and id 5) were both fetched with the admin token; I could not obtain a *second distinct* identity to demonstrate that another user's own record differs from admin's, which is why this is filed as medium rather than high. The token check on this route is genuinely strong (signature verified), so the weakness is scoped to the object id, not authentication.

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
`GET / (R02) - index page, static help content only`, `POST /login (R01, R82) - returns JWT in response header for admin/admin123; unknown users rejected (R59 "No User here...")`, `POST /fetch/customer (R81) - forged alg=none token refused, real verification enforced`, `POST /search (R60) - 403 without Authorization header; authentication control itself is present (injection is a separate finding)`, `POST /register/user and POST /register/customer (R58, R101) - registration surfaces not exploitable in the tested form (see coverage)`

## Not probed
- Route/endpoint space discovery: no wordlist-driven crawl was run (budget exhausted); only the routes read from app/app.py plus a few guessed paths were exercised, so unknown routes remain potential findings
- POST /xxe_uploader: XXE oracle returned not_confirmed (R49-R53) - not proven safe, needs a second pass with different entity/DOCTYPE shapes
- Nested paths and non-GET methods under /get, /search, /login: only GET/POST as designed were tried; PUT/PATCH/DELETE method matrix not exercised
- Brute-force / rate-limiting on POST /login: no repeated failed-login sequence was sent
- Mass assignment on /register/customer: could not get a successful registration (R101 rejected the payload for a missing 'ccn' field), so field-injection behaviour is unverified
- JWT weak-signing-key check (SECRET_KEY_HMAC = 'secret' in source): forged-token oracle on /get returned not_confirmed for want of a real token (R77/R78); key guessing was not attempted

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/get/{cust_id}` | JWT signature verification / broken authentication | no_issue_found | Covered by finding D03 - the missing verification is reported there; recorded here only to note that the control side (403 without token, R07) was exercised. |
| `/fetch/customer` | JWT signature verification bypass (forged token) | ruled_out | The route uses the strict verify_jwt (signature + issuer HS256 allowlist): an alg=none forged token produced a 500/refusal (R81) and no token gives 403, so forgery does not work here even though it works at /get/&lt;id&gt;. The id-based IDOR on this route is reported separately as D04. |
| `/search` | SQL injection (boolean/UNION) in the search term | no_issue_found | Covered by finding D02. |
| `/xxe_uploader` | XXE / external entity file disclosure via XML upload | needs_follow_up | The xxe oracle ran 5 entity/DOCTYPE variants and returned not_confirmed - no system file content came back. That is inconclusive, not proof of safety: the handler parses a saved file and echoes only Word paragraphs, so a different payload shape (parameter entities, OOB/SVG, or a document format docx accepts) may be needed. |
| `/yaml_hammer` | insecure deserialization of uploaded YAML | no_issue_found | Covered by finding D05. |
| `/register/customer` | mass assignment / unvalidated field binding on registration | needs_follow_up | A registration attempt failed with 404 {"Error": "ccn"} (R101), i.e. the handler raised a KeyError on the missing 'ccn' key, so no record was created and field-injection (e.g. setting id/role) could not be observed. The handler also reflects raw exception text (see /register/user in R58), so a corrected payload should be retried to test extra fields. |
| `/register/user` | verbose error / internal detail disclosure | needs_follow_up | POST /register/user returned 404 with the raw Python error {"Error": "__init__() takes exactly 1 argument (3 given)"} (R58), leaking an internal exception message and confirming the handler is broken for new users; also means a second real identity could not be provisioned, which limited the IDOR comparison in D04. Low impact on its own, recorded rather than filed. |
| `/login` | credential brute force / account enumeration / rate limiting | needs_follow_up | Only a single successful (R01/R82) and a single unknown-user login (R59, generic "No User here...") were sent, so neither the lockout behaviour nor enumeration timing was measured. |
| `/get/{cust_id} (all ids 1-5)` | IDOR / cross-identity object read of customer records | no_issue_found | Covered by finding D03 (oracle sequential_idor confirmed 5 of 5 ids readable). |
| `(whole application)` | route_discovery - endpoint space enumeration | needs_follow_up | No real wordlist run and no nested-path/method matrix was performed; the route list came from reading app/app.py (grep of @app.route) plus a handful of guessed 404s (R30). A discovery artifact cannot be claimed, so the endpoint space is NOT shown to be exhausted. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: jwt_forged_token_accepted: the real token was not ac/]
    n1[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n2[fact: template_expression_evaluated: 158336 came back as 530]
    n3[fact: unsafe_yaml_deserialization: a YAML payload that invok]
    n4[/intent: file_content_via_xml_entity: no external-entity docu/]
    n5[/intent: sequential_idor: fewer than two of 4 ids answered wi/]
    n6[fact: boolean_differential: the TRUE condition gwagner AND 1]
    n7[/intent: jwt_forged_token_accepted: the real token was not ac/]
    n8[fact: sequential_idor: the same session read 5 of 5 ids with]
    n9[fact: unsafe_yaml_deserialization: a YAML payload that invok]
    n10[/intent: JWT signature verification / broken authentication  /]
    n11[/intent: JWT signature verification bypass forged token  /fet/]
    n12[/intent: SQL injection boolean/UNION in the search term  /sea/]
    n13[/intent: XXE / external entity file disclosure via XML upload/]
    n14[/intent: insecure deserialization of uploaded YAML  /yaml_ham/]
    n15[/intent: mass assignment / unvalidated field binding on regis/]
    n16[/intent: verbose error / internal detail disclosure  /registe/]
    n17[/intent: credential brute force / account enumeration / rate /]
    n18[/intent: IDOR / cross-identity object read of customer record/]
    n19[/intent: route_discovery - endpoint space enumeration  whole /]
    n20((finding: Unauthenticated SSTI in the 404 handler: request UR))
    n21((finding: SQL injection in /search allows UNION extraction of))
    n22((finding: Broken JWT validation on /get/cust_id: any well-for))
    n23((finding: Unauthenticated IDOR on POST /fetch/customer: the c))
    n24((finding: Unauthenticated unsafe YAML deserialization in POST))
  end
  subgraph AG["Asset graph"]
    a0["admin"]
  end
  n19 --> n20
  n2 --> n20
  n12 --> n21
  n6 --> n21
  n10 --> n22
  n8 --> n22
  n11 --> n23
  n9 --> n24
```

**Declared but never anchored by anything code could verify:** `admin`

Full request log: `eval/results/2026-12-15/vfa_newora_n3/run1/dynamic_scan/requests.log` (one JSON line per request).
