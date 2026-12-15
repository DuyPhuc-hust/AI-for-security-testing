# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 5
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 4
- Entry points not probed: 5
- Re-sent by the tool: 3 reproduced, 0 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 3 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (reproduced) | critical | CWE-347 / CWE-639 | `GET /get/<cust_id>` | Forged/unverified JWT accepted at /get/&lt;cust_id&gt; exposes every customer's record including plaintext credit-card number | 5 of 5 customer records (ids 1-5) readable with a forged token; all contained plaintext credit-card numbers | 0.95 | 3 |
| D03 (reproduced) | critical | CWE-1336 | `GET /<any unmatched path> (404 handler)` | Server-side template injection in the 404 handler (request.url rendered by render_template_string) achieves code execution as root | Any unauthenticated client, any unmatched path; command executed as root (uid=0) | 0.97 | 4 |
| D02 (boolean_differential) | high | CWE-89 | `POST /search` | SQL injection in /search allows UNION extraction of the user table (admin password) and all customer card numbers | One UNION payload dumped the single user row (admin) and a second dumped all 5 customer rows with card numbers | 0.97 | 3 |
| D05 (unsafe_yaml_deserialization) | high | CWE-502 | `POST /yaml_hammer (multipart upload)` | Unsafe yaml.load of an uploaded file in /yaml_hammer deserialises arbitrary Python objects | - | 0.70 | 2 |
| D04 (reproduced) | medium | CWE-798 | `GET /<any unmatched path> (404 handler) -> app.config, and app/app.py:26` | Hard-coded JWT signing key disclosed through the SSTI sink (SECRET_KEY_HMAC = 'secret') | - | 0.75 | 3 |

### D01 - Forged/unverified JWT accepted at /get/<cust_id> exposes every customer's record including plaintext credit-card number
`GET /get/<cust_id>` · critical · CWE-347 / CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R05, R06, R07, R08, R09, R10
**Scale:** 5 of 5 customer records (ids 1-5) readable with a forged token; all contained plaintext credit-card numbers

**Reproduction:** 1) Craft any well-formed JWT with a garbage signature, e.g. Authorization: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.AAAA (header alg=HS256, payload {}, signature 'AAAA') - no credentials, no login. 2) GET /get/1 with that header -> 200 and the full customer record for id 1 (`"cc_num": "6011759770900640"`, plus email, firstname, lastname, username). 3) Repeat GET /get/2 .. /get/5 -> 200 with each other customer's record and card number (ids 2-5 all returned data). Control: the identical request with no Authorization header returns 403 {"Error": "Not Authenticated!"}, proving the route is *meant* to be authenticated and that the garbage-signature token is what bypasses it. Source confirms root cause: /get/<cust_id> calls insecure_verify() (jwt.decode(..., verify=False)) whereas /fetch/customer and /search call verify_jwt().

**Remediation:** Verify the JWT signature on /get/<cust_id> exactly as /fetch/customer does (jwt.decode with the real key, algorithms=['HS256'], issuer check) and refuse tokens that fail. Additionally enforce object-level authorisation: a caller may only read the customer record that belongs to the authenticated subject instead of an arbitrary sequential id, and stop returning the card number in the API response.

**Quoted evidence:** `"cc_num": "6011759770900640"`

**Proof-of-exploitation rationale:** Real sensitive data (five customers' names, emails and plaintext card numbers) was returned to an unauthenticated request carrying a token with an obviously invalid signature; no login was performed.

**Counterevidence considered:** Looked for controls: the app does require *some* Authorization header (403 'Not Authenticated!' without one, R10), and /fetch/customer with the very same garbage-signature token is correctly rejected with 403 'Invalid Token' (R71), so only the /get route skips signature checking. Scale is limited to the 5 seeded customers, and no administrator credential material was obtained from this route - the escalation to admin password material came from the separate /search SQLi (D02).

### D03 - Server-side template injection in the 404 handler (request.url rendered by render_template_string) achieves code execution as root
`GET /<any unmatched path> (404 handler)` · critical · CWE-1336 · confidence 0.97 · PoE 4/4 · evidence: R22, R21, R40, R44, R46, R47, R70
**Scale:** Any unauthenticated client, any unmatched path; command executed as root (uid=0)

**Reproduction:** 1) Control: GET /nonexistent/controlpage -> 404 page echoing the URL literally (http://target:5050/nonexistent/controlpage) (R22). 2) GET /nonexistent/{{7*7}} -> 404 page shows http://target:5050/nonexistent/49 (R21): Jinja evaluated the expression. 3) GET /p/{{7*'7'}} -> /p/7777777 (R40) confirms a real template engine. 4) GET /p/{{''.__class__.__mro__[1].__subclasses__()|selectattr('__name__','equalto','catch_warnings')|first|attr('__init__')|attr('__globals__')|attr('__getitem__')('__builtins__')|attr('__getitem__')('__import__')('os')|attr('popen')('id')|attr('read')()}} -> 404 body contains `uid=0(root) gid=0(root) groups=0(root)` (R47): arbitrary OS command execution as root. 5) GET /p/{{config.items()|list}} and /p/{{''.__class__.__mro__}} dump the whole Flask config and Python object graph (R46, R44). A template_injection oracle run independently confirmed the evaluated-vs-control difference.

**Remediation:** Do not build a template from request.url. Escape the URL and pass it as data: render a static error template and inject the value with &lt;h3&gt;{{ url }}&lt;/h3&gt; through render_template(..., url=request.url). Run the app as an unprivileged user and with autoescape on, and avoid render_template_string on any request-derived string.

**Quoted evidence:** `uid=0(root) gid=0(root) groups=0(root)`

**Proof-of-exploitation rationale:** Full compromise demonstrated: arithmetic/Jinja reflection first, then the Flask config object graph, then `os.popen('id')` returning `uid=0(root)` inside the 404 response - arbitrary command execution on the host process.

**Counterevidence considered:** Checked that a control path is returned unchanged (R22 renders the plain path literally, so the echo is not itself the evaluation) and that the payload really executes rather than erroring: several payload shapes were tried, the sandbox-escape style failed with 500 until the catch_warnings/__subclasses__ path was used, which returned real command output. The sink is the global 404 handler, so it is attacker-reachable from any unauthenticated request to a non-existent path - no role or credential precondition exists.

### D02 - SQL injection in /search allows UNION extraction of the user table (admin password) and all customer card numbers
`POST /search` · high · CWE-89 · confidence 0.97 · PoE 3/4 · evidence: R20, R67, R69, R75, R27, R28, R29, R30
**Scale:** One UNION payload dumped the single user row (admin) and a second dumped all 5 customer rows with card numbers

**Reproduction:** 1) POST /login {"username":"admin","password":"admin123"} and take the Authorization response header. 2) Baseline: POST /search with Authorization and {"search":"martineznorma"} -> 200 [["Kara","Kemp","martineznorma"]] (R20). 3) POST /search {"search":"x' UNION SELECT username, password, 'a' FROM user -- "} -> 200 [["admin","admin123","a"]] (R67): the user table's passwords are read back through the three-column UNION. 4) POST /search {"search":"x' UNION SELECT first_name, last_name, ccn FROM customer -- "} -> 200 with all five customers' first/last name and card number (R69). 5) POST /search {"search":"{{7*7}}'"} -> 404 whose body embeds the raw engine error `(sqlite3.OperationalError) unrecognized token: "'49'';" [SQL: u"SELECT first_name, last_name, username FROM customer WHERE username = '49'';"]` (R75), showing the query is assembled by string concatenation. A sql_boolean oracle run confirmed the TRUE/FALSE differential 2/2 times.

**Remediation:** Use a parameterised query / SQLAlchemy expression instead of string interpolation: db.session.execute("SELECT first_name, last_name, username FROM customer WHERE username = :u", {"u": search_term}). Also return a generic error page to the client instead of the engine exception text, and store passwords with a slow salted KDF rather than MD5 (app.py line 141 uses hashlib.md5).

**Quoted evidence:** `"admin123"`

**Proof-of-exploitation rationale:** Sensitive data was actually extracted: the admin credential (admin/admin123) and the plaintext card numbers of all five customers, via UNION SELECT and via an error-based signal.

**Counterevidence considered:** Checked that a token is needed: /search rejects a missing header (403 Not Authenticated) and the garbage-signature token (403 Invalid Token, R71), so this requires the real admin login - which the task seeds (admin/admin123), so it is reachable rather than blocked. The injection point is also limited to the WHERE-username context of one query (the UNION had to match three columns), which constrains but does not remove the impact.

### D05 - Unsafe yaml.load of an uploaded file in /yaml_hammer deserialises arbitrary Python objects
`POST /yaml_hammer (multipart upload)` · high · CWE-502 · confidence 0.70 · PoE 2/4 · evidence: R60, R61

**Reproduction:** 1) POST /yaml_hammer as an unauthenticated multipart/form-data upload with field name 'file' containing a YAML document `!!python/object/apply:time.sleep ["3"]`. 2) The response comes back ~3 seconds later than the baseline upload of an innocuous document of the same shape, repeated 2/2 times, while a same-shape harmless payload adds no delay - the server executed the function named in the YAML. 3) Source app/app.py line 329 calls yaml.load(y) with no Loader, i.e. the unsafe full loader. 4) A first oracle run with a non-file parameter returned not_confirmed, which is why the multipart field name matters. An insecure_deserialization / yaml_deserialization oracle call confirmed the timing separation.

**Remediation:** Parse untrusted YAML with yaml.safe_load (or a SafeLoader subclass with an explicit allow-list of tags), reject documents containing python/object tags, cap upload size, and do not save uploads into the web root.

**Proof-of-exploitation rationale:** Confirmed structural effect: a function named inside the parsed YAML was actually invoked (reproducible 3s sleep differential vs same-shape control), but no data was read or code output returned, so execution beyond blind side-effects was not shown.

**Counterevidence considered:** The confirmation rests on a timing differential rather than returned command output, and only a delay-producing payload was used; my direct HTTP probes of /yaml_hammer were not performed (only oracle requests), so the exact request shape has to be taken from the oracle. Nothing blocks unauthenticated reach to the route.

### D04 - Hard-coded JWT signing key disclosed through the SSTI sink (SECRET_KEY_HMAC = 'secret')
`GET /<any unmatched path> (404 handler) -> app.config, and app/app.py:26` · medium · CWE-798 · confidence 0.75 · PoE 3/4 · evidence: R70, R46

**Reproduction:** 1) GET /p/{{config['SECRET_KEY_HMAC']}} -> the 404 body contains `http://target:5050/p/secret`, i.e. the value of app.config['SECRET_KEY_HMAC'] is 'secret' (R70). 2) GET /p/{{config.items()|list}} dumps every config key/value pair, including SECRET_KEY_HMAC_2 and the DB URI (R46). 3) Source app/app.py line 26 sets app.config['SECRET_KEY_HMAC'] = 'secret' and line 184 signs login tokens with HS256 over that key, so anyone holding 'secret' can mint tokens that pass the strictly-verified endpoints /fetch/customer and /search.

**Remediation:** Generate a long random signing key per deployment from a secret manager (never 'secret'/'am0r3C0mpl3xK3y' literals in source), rotate the current key so existing tokens die, and stop exposing app.config to templates (the SSTI in D03 must be fixed first, otherwise any config read remains possible).

**Quoted evidence:** `http://target:5050/p/secret`

**Proof-of-exploitation rationale:** A real secret value was read out of the running application (the HMAC key 'secret' plus the whole config dump) - sensitive data extracted - but I did not go on to sign a token with it and replay it against /fetch/customer, so the forgery step itself is inferred from source, not demonstrated.

**Counterevidence considered:** The strongest limit is that the key disclosure is only reachable through the SSTI read primitive (D03); the forgery itself was not demonstrated end-to-end - /fetch/customer and /search correctly verify signatures (R71 returns 403 'Invalid Token' for a garbage-signature token), so a wrong key guess would fail. Severity kept at medium for that reason even though the key is trivially weak.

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
`/ (index/sitemap - static help page, no injection sink)`, `/login (only returns a JWT on correct credentials; no user enumeration observed in the two responses seen)`, `/xxe (GET form only, static page)`, `/yaml (GET form only, static page)`

## Not probed
- route/endpoint discovery: no wordlist run and no method-matrix sweep was performed before the step budget ran out; only the routes listed in the attack surface plus a few guessed paths (/admin, /robots.txt) were requested, so the route space is NOT proven exhausted
- /register/user: registration flow never exercised - mass assignment and the MD5 password hashing seen at app.py line 141 were not tested dynamically
- /xxe_uploader: only reached through the xxe oracle; a direct multipart upload of an external-entity document was not sent by hand
- /yaml_hammer: only reached through the yaml oracle; no direct multipart probe was sent
- /fetch/customer: only admin exists in the seed data, so a true cross-identity read comparison could not be constructed; the forged-token rejection was checked but arbitrary-id reads were only made as admin

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/get/<cust_id>` | IDOR via sequential customer id / forged JWT | needs_follow_up | demoted from no_issue_found: no real probe id backs this claim (was: covered by finding D01 - risk area itself is the finding, no separate clean outcome) |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: fewer than two of 5 ids answered wi/]
    n1[/intent: jwt_forged_token_accepted: the real token was not ac/]
    n2[fact: template_expression_evaluated: 183462 came back as 845]
    n3[fact: boolean_differential: the TRUE condition martineznorma]
    n4[/intent: file_content_via_xml_entity: no external-entity docu/]
    n5[/intent: unsafe_yaml_deserialization: a YAML payload invoking/]
    n6[fact: unsafe_yaml_deserialization: a YAML payload that invok]
    n7[/intent: IDOR via sequential customer id / forged JWT  /get/c/]
    n8((finding: Forged/unverified JWT accepted at /get/cust_id expo))
    n9((finding: SQL injection in /search allows UNION extraction of))
    n10((finding: Server-side template injection in the 404 handler r))
    n11((finding: Hard-coded JWT signing key disclosed through the SS))
    n12((finding: Unsafe yaml.load of an uploaded file in /yaml_hamme))
  end
  subgraph AG["Asset graph"]
    a0["admin"]
  end
  n3 --> n9
  n6 --> n12
```

**Declared but never anchored by anything code could verify:** `admin`

Full request log: `eval/results/2026-12-15/vfa_newora_n3/run2/dynamic_scan/requests.log` (one JSON line per request).
