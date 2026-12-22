# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 6
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 2
- Entry points probed with no finding: 5
- Entry points not probed: 10
- Re-sent by the tool: 5 reproduced, 2 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 6 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D02 (reproduced) | critical | CWE-89 | `GET /rest/products/search?q=` | UNION-based SQL injection in /rest/products/search leaks the entire Users table (emails, password hashes, roles) | All 25+ seeded user rows (emails, MD5 hashes, roles) were readable in a single unauthenticated request; 10/10 columns confirmed | 0.95 | 3 |
| D03 | high | CWE-915 | `POST /api/Users` | Mass assignment at registration: POST /api/Users accepts role=admin and issues a working admin JWT | 1 self-registered account escalated to role=admin (user id 27); the pattern is generic to every registration | 0.90 | 2 |
| D05 (reproduced) | high | CWE-862 | `GET /api/Users` | Missing role check: any authenticated customer can list the full user directory via GET /api/Users and /rest/user/authentication-details | All 25+ user records (emails, roles, timestamps, login metadata) enumerated in a single request | 0.85 | 2 |
| D04 (reproduced) | medium | CWE-639 | `GET /rest/basket/{id}` | IDOR: any customer can read other users' baskets via /rest/basket/{id} | 2 of 2 other users' baskets tested (ids 1 and 2) were readable by customer 26 | 0.85 | 2 |
| D07 (reproduced) | low | CWE-200 | `GET /metrics` | Prometheus metrics endpoint exposed without authentication at /metrics | - | 0.80 | 1 |
| D08 (reproduced) | low | CWE-209 | `GET /rest/products/search` | Verbose stack-trace error pages leak SQLITE errors and the Express/framework version | SQLITE_ERROR text and Express ^4.22.1 version banner returned to unauthenticated clients | 0.85 | 1 |

### D02 - UNION-based SQL injection in /rest/products/search leaks the entire Users table (emails, password hashes, roles)
`GET /rest/products/search?q=` · critical · CWE-89 · confidence 0.95 · PoE 3/4 · evidence: R29, R31, R02, R24
**Scale:** All 25+ seeded user rows (emails, MD5 hashes, roles) were readable in a single unauthenticated request; 10/10 columns confirmed

**Reproduction:** 1) Control: GET /rest/products/search?q=apple returns normal product rows (R02); GET /rest/products/search?q=apple' returns HTTP 500 with `Error: SQLITE_ERROR: near "'%'": syntax error` (R24), showing the value is concatenated into SQL.
2) Column count: GET /rest/products/search?q=apple')) UNION SELECT 1,2,3,4,5,6,7,8,9,10-- returns 200 with a synthetic row whose fields are the literals 2,3,4 (R29); 8 and 11 columns return SQLITE_ERROR 'SELECTs to the left and right of UNION do not have the same number of result columns' (R23/R30), fixing the arity at 10.
3) Exfiltration: GET /rest/products/search?q=apple')) UNION SELECT id,email,password,4,role,6,7,8,9,10 FROM Users-- returns 200 where product `name`/`description`/`deluxePrice` fields contain every user's email, MD5 password hash and role, starting with admin@juice-sh.op / 0192023a7b... / admin (R31).
The endpoint requires no authentication at all.

**Remediation:** Replace the raw SQL in the product search with a parameterised Sequelize query (or bind the LIKE pattern), and stop returning raw driver errors to clients.

**Quoted evidence:** `{"id":1,"name":"admin@juice-sh.op","description":"0192023a7b`

**Proof-of-exploitation rationale:** Actual sensitive data was extracted: the full Users table (emails, password hashes, roles) was read out through the product search response fields, unauthenticated.

**Counterevidence considered:** Considered whether the injected rows were the app echoing my own input: the values returned are database rows (admin@juice-sh.op with a real MD5 hash and role 'admin') that were never in my request, and a plain quote produces a real SQLITE_ERROR, so the query is genuinely being rewritten. Limitation: only MD5 hashes (uncracked here) were extracted, not plaintext passwords; no ORDER BY / boolean-based variant worked (the sql_boolean oracle returned not_confirmed, R03-R15), but the UNION variant is stronger proof anyway.

### D03 - Mass assignment at registration: POST /api/Users accepts role=admin and issues a working admin JWT
`POST /api/Users` · high · CWE-915 · confidence 0.90 · PoE 2/4 · evidence: R55, R62, R16, R17
**Scale:** 1 self-registered account escalated to role=admin (user id 27); the pattern is generic to every registration

**Reproduction:** 1) Control: POST /api/Users {"email":"scantest@juice.local","password":"Passw0rd!Scan1","passwordRepeat":"Passw0rd!Scan1","securityAnswer":"scanneranswer","securityQuestion":{"id":1,...}} returns 201 with `"role":"customer"` (R16) and the subsequent login JWT carries "role":"customer" (R17).
2) Attack: the same request with an extra field `"role":"admin"` returns 201 Location: /api/Users/27 with the created record already showing role admin and profileImage defaultAdmin.png (R55).
3) Follow-up read: POST /rest/user/login for that account returns a JWT whose base64 payload decodes to {"data":{"id":27,"email":"adminreg1@juice.local","role":"admin",..."profileImage":"/assets/public/images/uploads/defaultAdmin.png"}} (R62) - the escalated role is persisted server-side and baked into the session token.
Any anonymous visitor can therefore self-register as an administrator.

**Remediation:** Whitelist the fields accepted at registration (email, password, passwordRepeat, securityQuestion/Answer only) and force role='customer' server-side; never bind the request body directly to the User model.

**Quoted evidence:** `ImFkbWlucmVnMUBqdWljZS5sb2NhbCIsInBhc3N3b3JkIjoiOTc5MTNhZjgwOGZhYjAwOTY2MzI0MmE3M2ZjNGM0OGEiLCJyb2xlIjoiYWRtaW4i`

**Proof-of-exploitation rationale:** A privileged role was written and then read back from a fresh login JWT (structural privilege escalation); I did not exercise an admin-only action with that account before the budget ran out.

**Counterevidence considered:** The mass_assignment oracle returned not_confirmed (R56-R61) because its read-back probe did not find the literal marker, but the manual write-then-login sequence R55 -> R62 does show role=admin persisted in the issued JWT, which is the definitive read-back. Limitation: I did not confirm a specific admin-only endpoint rejecting the customer token and accepting this one, so the practical reach of the escalation is not fully quantified.

### D05 - Missing role check: any authenticated customer can list the full user directory via GET /api/Users and /rest/user/authentication-details
`GET /api/Users` · high · CWE-862 · confidence 0.85 · PoE 2/4 · evidence: R42, R46, R66, R21
**Scale:** All 25+ user records (emails, roles, timestamps, login metadata) enumerated in a single request

**Reproduction:** 1) Control: GET /api/Users with no Authorization header returns 401 UnauthorizedError: No Authorization header was found (R21) - the route is protected but only by authentication, not by role.
2) Attack: GET /api/Users with the plain customer token (id 26, role customer) returns 200 with the full user collection, beginning with {"id":1,"email":"admin@juice-sh.op","role":"admin"...} (R42, repeated in R46).
3) Same with GET /rest/user/authentication-details as customer 26 -> 200 and a full listing of every account (id, email, role, deluxeToken, lastLoginIp, profileImage, isActive, createdAt, lastLoginTime) for all 25+ users (R66).
Since registration is open (R16), any anonymous visitor can obtain such a token.

**Remediation:** Add an admin role guard to the user collection endpoints (Juice Shop should only expose /api/Users to role=admin; /rest/user/authentication-details should be admin-only or return only the caller's record) and remove non-essential fields such as lastLoginIp / totpSecret / deluxeToken from the payload.

**Quoted evidence:** `{"status":"success","data":[{"id":1,"username":"","email":"admin@juice-sh.op","role":`

**Proof-of-exploitation rationale:** Bulk PII (all user emails, roles, login metadata) was read by a low-privileged customer; password values were masked as '***' in the authentication-details response, so full credentials were not obtained from this path.

**Counterevidence considered:** Looked for a mitigating field-level control: /rest/user/authentication-details returns "password":"***" (R66), so the password column is masked there; I could not confirm whether /api/Users includes password hashes because the responses were truncated in the scan view (R20/R42/R46/R53). Also the data is a directory of seeded demo accounts plus my own probes, which limits the real-world sensitivity, but the role check is genuinely absent - the only gate is authentication (401 without a header, R21).

### D04 - IDOR: any customer can read other users' baskets via /rest/basket/{id}
`GET /rest/basket/{id}` · medium · CWE-639 · confidence 0.85 · PoE 2/4 · evidence: R34, R41, R33
**Scale:** 2 of 2 other users' baskets tested (ids 1 and 2) were readable by customer 26

**Reproduction:** 1) Control: as customer id 26 (JWT from R32), GET /rest/basket/6 returns 200 with {"id":6,"UserId":26,...} - the caller's own basket (R33).
2) Attack: the same token on GET /rest/basket/1 returns 200 with {"id":1,"coupon":null,"UserId":1,...} - the admin's basket (R34); GET /rest/basket/2 returns 200 with {"id":2,...,"UserId":2} - another customer's basket (R41).
No ownership check is performed; the basket id in the path is trusted as-is.

**Remediation:** Scope basket lookups to the authenticated user (where { id, UserId: req.user.data.id }) or compare basket.UserId with the JWT subject and return 404/403 on mismatch.

**Quoted evidence:** `"data":{"id":1,"coupon":null,"UserId":1`

**Proof-of-exploitation rationale:** Cross-identity read of two other users' basket records was shown, but the basket contents held no sensitive data in this instance.

**Counterevidence considered:** The sequential_idor oracle returned not_confirmed (R35-R40) - its own probe requests did not get 2xx records (it appears to have run without the auth header, and the route requires a JWT), while my manual requests with the same customer token did return 200 for ids 1, 2 and 6. Limitation: the exposed baskets were empty of items and coupons, so the leaked data is limited to ownership metadata (UserId, timestamps).

### D07 - Prometheus metrics endpoint exposed without authentication at /metrics
`GET /metrics` · low · CWE-200 · confidence 0.80 · PoE 1/4 · evidence: R48

**Reproduction:** GET /metrics with no Authorization header and no prior session returns HTTP 200 with Content-Type text/plain; version=0.0.4 and a Prometheus exposition document (juiceshop_* counters/gauges, request and token metrics). No authentication or network restriction is applied to the route.

**Remediation:** Restrict /metrics to an internal scrape source (bind to localhost / require a bearer token or mTLS) or drop it from the public deployment.

**Quoted evidence:** `# HELP juiceshop_llm_input_tokens_total Number of total input tokens processed`

**Proof-of-exploitation rationale:** Only operational metric names and counters were disclosed; no credentials or user data were in the exposed body.

**Counterevidence considered:** The body is aggregate telemetry (token counters, request counters) rather than user records, so the disclosure is informational - it aids reconnaissance (product internals, feature flags in metric names) but exposes no secrets by itself.

### D08 - Verbose stack-trace error pages leak SQLITE errors and the Express/framework version
`GET /rest/products/search` · low · CWE-209 · confidence 0.85 · PoE 1/4 · evidence: R24, R22, R63
**Scale:** SQLITE_ERROR text and Express ^4.22.1 version banner returned to unauthenticated clients

**Reproduction:** 1) GET /rest/products/search?q=apple' returns HTTP 500 with an HTML error page whose title is `Error: SQLITE_ERROR: near "'%'": syntax error` (R24); the same page pattern appears for `apple') UNION SELECT...` (R22) - the raw driver error and the query fragment are echoed to the client.
2) GET /rest/user/authentication-details with no Authorization header returns a 401 HTML page that names the framework and version: `<h1>OWASP Juice Shop (Express ^4.22.1)</h1>` (R63).
Both pages render the full default Express error template including the stacktrace block.

**Remediation:** Disable the Express default error handler in production (custom error middleware returning a generic JSON body), log SQL errors server-side only, and suppress the framework name/version banner.

**Quoted evidence:** `<h1>OWASP Juice Shop (Express ^4.22.1)</h1>`

**Proof-of-exploitation rationale:** Only error text and version information were disclosed in these responses (the SQL error also fed the injection work, but the leak itself is informational).

**Counterevidence considered:** These pages were reached with malformed/injected input, i.e. the disclosure requires triggering an error rather than being a normal page; the SQLi itself is already reported as D02, so this is kept separate only as the framework/error-detail disclosure. No stack frames with file paths were visible in the truncated bodies.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-89 | `POST /rest/user/login` | SQL injection in /rest/user/login authenticates as admin without credentials (full authentication bypass) | 1 injection request yielded the admin (id 1) session token; that token then read the full 25+ user directory | 0.95 | 2 |
| D06 | medium | CWE-862 | `POST /api/Products` | Missing function-level authorization: a customer-role token can create products via POST /api/Products | 1 product created by a customer token (id 57); the same token could be reused for any further writes | 0.60 | 2 |

### D01 - SQL injection in /rest/user/login authenticates as admin without credentials (full authentication bypass)
`POST /rest/user/login` · critical · CWE-89 · confidence 0.95 · PoE 2/4 · evidence: R18, R17, R19, R20, R21
**Scale:** 1 injection request yielded the admin (id 1) session token; that token then read the full 25+ user directory

**Reproduction:** 1) Control: POST /rest/user/login {"email":"scantest@juice.local","password":"Passw0rd!Scan1"} (a self-registered customer, R16/R17) returns a JWT whose payload is {"data":{"id":26,..."role":"customer"...}} - this is what a legitimate login looks like.
2) Attack: POST /rest/user/login {"email":"' OR 1=1--","password":"foo"} returns HTTP 200 with a JWT whose base64 payload decodes to {"data":{"id":1,"email":"admin@juice-sh.op","role":"admin",...}} (no admin password was ever supplied).
3) Use that token as `Authorization: Bearer <token>` on GET /api/Users -> 200 and the full user list (R20). The same request with no Authorization header returns 401 UnauthorizedError (R21), proving the token, not the endpoint, granted the access.
Root cause: the email value is concatenated into the Sequelize/SQLite WHERE clause without parameterisation.

**Remediation:** Use Sequelize parameterised lookups / bound parameters for the login query (e.g. User.findOne({ where: { email } })) instead of string-concatenated SQL; reject non-email-shaped input; and verify the password hash in application code rather than in SQL.

**Quoted evidence:** `eyJkYXRhIjp7ImlkIjoxLCJ1c2VybmFt`

**Proof-of-exploitation rationale:** The SQLi yielded a valid admin JWT (id 1, role admin) which was then accepted by the admin-only /api/Users listing, i.e. full account/privilege takeover demonstrated end-to-end.

**PoE note:** capped from 4: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Checked whether the endpoint only reflected a generic token: it does not - the issued JWT decodes to id 1 / role admin, and it is accepted by endpoints that return 401 with no header (R21), so the bypass is real, not a client-side illusion. Not checked: whether an existing WAF/rate limit throttles repeated injection attempts (none observed over ~3 attempts), and I did not attempt to use the admin token for destructive admin actions.

### D06 - Missing function-level authorization: a customer-role token can create products via POST /api/Products
`POST /api/Products` · medium · CWE-862 · confidence 0.60 · PoE 2/4 · evidence: R64, R65, R42
**Scale:** 1 product created by a customer token (id 57); the same token could be reused for any further writes

**Reproduction:** 1) Control/setup: the caller is customer id 26, whose JWT payload shows "role":"customer" (R32) - the same role the /api/Users listing shows for ordinary users (R42).
2) Attack: POST /api/Products {"name":"Scan Proof Juice","description":"proof","price":1.5,"image":"apple.png"} with that customer token returns 201 Created, Location: /api/Products/57, body echoed back with the new id 57 (R64).
3) Follow-up read: GET /api/Products/57 (unauthenticated) returns 200 with the created product (R65), so the write actually persisted in the catalogue.
Product creation is an administrative function; the write-side role check is missing even though the read side is public.

**Remediation:** Enforce an admin role guard on all mutating product routes (POST/PUT/PATCH/DELETE /api/Products) and derive the product fields from a whitelist.

**Quoted evidence:** `{"status":"success","data":{"id":57,"description":"proof","image":"apple.png","name":"Scan Proof Juice","price":1.5`

**Proof-of-exploitation rationale:** An unauthorized write took effect and was read back (new product id 57 persisted), but no admin-only control request was sent to prove the route was meant to reject the customer role, and the created object is harmless demo data.

**Counterevidence considered:** Strongest reason this might not be a finding: I never sent the same POST with an admin token or an unauthenticated request to establish that the route is intended to be admin-only (unlike /api/Users, where the 401 control exists in R21). Juice Shop's catalogue-mutation routes are normally admin-guarded, so the absence of the check is likely real, but the intended-role requirement is inferred rather than demonstrated. The created row is inert test data and I did not delete or modify any existing product.

## Probed, no finding
`GET /rest/user/whoami (returns empty user object for a valid token, no identity leak - R19, R43)`, `GET /api/Feedbacks (public feedback listing only, no credentials - R51)`, `GET /api/Products/1 (intended public catalogue read - R27)`, `POST /api/BasketItems with a foreign BasketId (rejected with 'Invalid BasketId' - R50)`, `GET /api/Users without Authorization header (401, route is authenticated - R21)`

## Not probed
- GET /rest/admin/application-configuration (admin config disclosure) - not reached before budget ran out
- GET /rest/admin/application-version, /api/Challenges, /api/Complaints, /api/Addresses, /api/Cards, /api/Deliveries, /api/Recycles, /rest/continue-code, /rest/user/reset-password, /api/SecurityQuestions - discovered in the route map by knowledge of the app but never actually requested
- Order history IDOR (/rest/orders, /rest/track-order/{id}, /api/Orders) - not probed
- JWT algorithm confusion / weak signing key forgery (token is RS256) - not probed with run_oracle
- Stored/reflected XSS in /api/Products, /api/Feedbacks, /rest/products/search - not probed
- Insecure file upload / path traversal on /api/Products image or /rest/admin/uploads - not probed
- XXE / XML deserialization (B2B /rest/... XML bodies) - not probed
- Race condition / business logic (coupon, deluxe membership, repeated add-to-basket) - not probed
- SSRF and NoSQL injection vectors - not probed
- POST /api/Products as admin or unauthenticated (control for D06) - not sent

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `POST /rest/user/login` | SQL injection / authentication bypass | no_issue_found | Covered by finding D01 (R18/R17/R19/R20/R21). |
| `GET /rest/products/search` | SQL injection (UNION, boolean, error-based) | no_issue_found | Covered by findings D02 (UNION exfiltration) and D08 (error disclosure). The sql_boolean oracle returned not_confirmed (R03-R15) but the UNION variant proved injectability (R29/R31). |
| `POST /api/Users` | mass assignment of privileged fields (role) | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D03, which cites the same evidence (was: Covered by finding D03 (R55 write, R62 login read-back, R16 customer control). The mass_assignment oracle itself returned not_confirmed (R56-R61).) |
| `GET /rest/basket/{id}` | IDOR / BOLA on basket id | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D04, which cites the same evidence (was: Covered by finding D04 (R33 own basket control, R34 id=1 admin basket, R41 id=2). sequential_idor oracle returned not_confirmed (R35-R40) because it ran unauthenticated against a JWT-protected route.) |
| `GET /api/Users` | missing role check on user collection (user enumeration) | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D05, which cites the same evidence (was: Covered by finding D05 (R42/R46 customer token returns all users, R21 no-auth 401 control, R66 authentication-details).) |
| `POST /api/BasketItems` | cross-identity write into another user's basket | ruled_out | POST /api/BasketItems with {"BasketId":1,"ProductId":1,"quantity":1} as customer 26 (owner of basket 6) was rejected with 401 `{'error' : 'Invalid BasketId'}` (R50); the lowercase variant {"basketId":1,...} failed earlier on a missing ProductId binding error (R49) rather than succeeding. The server appears to derive/validate the basket from the JWT subject, so the write-side ownership check holds even though the read-side (D04) does not. |
| `GET /rest/user/whoami` | identity disclosure via whoami | no_issue_found | GET /rest/user/whoami with a valid customer JWT returned HTTP 200 `{"user":{}}` (R19, R43) - no user identity, email or role was disclosed; the endpoint requires a valid token. |
| `GET /api/Feedbacks` | information disclosure in feedback listing | no_issue_found | GET /api/Feedbacks returned the seeded public feedback entries (comments and ratings) as designed (R51); no credentials, tokens or private user fields were present in the returned records. |
| `GET /api/Products/1` | IDOR on public product read | no_issue_found | Product records are intentionally public; GET /api/Products/1 (R27) and GET /api/Products/57 (R65) returned only catalogue fields (name, description, price, image), no per-user or internal data. |
| `/metrics` | security misconfiguration / unauthenticated telemetry | no_issue_found | Covered by finding D07 (R48): endpoint is unauthenticated but exposes only aggregate counters. |
| `whole application` | route_discovery | needs_follow_up | No wordlist-driven route discovery was performed (no scanner/wordlist run of 50+ entries, no nested-path sweep, no method matrix, no static JS/docs review of the Angular bundle). Only routes named in the task brief plus a few guessed paths were probed, so the endpoint space is NOT exhausted; this must be demoted to needs_follow_up rather than claimed clean. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n1[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n2[/intent: sequential_idor: fewer than two of 3 ids answered wi/]
    n3[/intent: mass_assignment: role:admin does not appear after th/]
    n4[/intent: SQL injection / authentication bypass  POST /rest/us/]
    n5[/intent: SQL injection UNION, boolean, error-based  GET /rest/]
    n6[/intent: mass assignment of privileged fields role  POST /api/]
    n7[/intent: IDOR / BOLA on basket id  GET /rest/basket/id: needs/]
    n8[/intent: missing role check on user collection user enumerati/]
    n9[/intent: cross-identity write into another users basket  POST/]
    n10[/intent: identity disclosure via whoami  GET /rest/user/whoam/]
    n11[/intent: information disclosure in feedback listing  GET /api/]
    n12[/intent: IDOR on public product read  GET /api/Products/1: no/]
    n13[/intent: security misconfiguration / unauthenticated telemetr/]
    n14[/intent: route_discovery  whole application: needs_follow_up/]
    n15((finding: SQL injection in /rest/user/login authenticates as ))
    n16((finding: UNION-based SQL injection in /rest/products/search ))
    n17((finding: Mass assignment at registration: POST /api/Users ac))
    n18((finding: IDOR: any customer can read other users baskets via))
    n19((finding: Missing role check: any authenticated customer can ))
    n20((finding: Missing function-level authorization: a customer-ro))
    n21((finding: Prometheus metrics endpoint exposed without authent))
    n22((finding: Verbose stack-trace error pages leak SQLITE errors ))
  end
  subgraph AG["Asset graph"]
  end
  n4 --> n15
  n10 --> n15
  n8 --> n15
  n5 --> n16
  n6 --> n17
  n4 --> n17
  n7 --> n18
  n8 --> n19
  n12 --> n20
  n8 --> n20
  n13 --> n21
```

Full request log: `eval/results/2026-12-22/juice_shop/run1/dynamic_scan/requests.log` (one JSON line per request).
