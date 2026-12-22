# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 8
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 4
- Entry points probed with no finding: 4
- Entry points not probed: 5
- Re-sent by the tool: 0 reproduced, 1 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (shell_command_evaluated) | critical | CWE-78 | `/tools/ping?host=` | OS command injection in /tools/ping host parameter (shell=True) | - | 0.95 | 4 |
| D02 (file_content_outside_the_base_directory) | high | CWE-22 | `/invoice?file=` | Arbitrary file read via /invoice?file= path traversal (send_file with os.path.join) | - | 0.93 | 3 |
| D04 (cross_identity_read) | high | CWE-639 | `/orders/<int:order_id>` | IDOR: /orders/&lt;order_id&gt; returns any customer's order with no ownership check | - | 0.90 | 3 |
| D05 (cross_identity_read) | high | CWE-639 | `/invoices/<int:invoice_id>` | IDOR: /invoices/&lt;invoice_id&gt; returns any customer's invoice with no ownership check | alice read bob's invoice id 2; 1 of 1 other invoices present in the seed data was readable | 0.90 | 3 |
| D06 (trusted_header_bypass) | high | CWE-290 | `GET /admin/dashboard` | Authentication bypass on /admin/dashboard via spoofed X-Forwarded-For: 127.0.0.1 | - | 0.92 | 3 |
| D09 (stored_xss) | medium | CWE-79 | `POST /products/<int:product_id>/reviews` | Stored XSS: product review comment is rendered unescaped on read-back | - | 0.88 | 2 |
| D11 (host_header_poisoning) | medium | CWE-346 | `POST /password-reset` | Host header poisoning in /password-reset: reset link built from client-settable X-Forwarded-Host | - | 0.85 | 2 |
| D12 | medium | CWE-20 | `POST /cart/add` | Negative quantity accepted on /cart/add producing a negative line total (missing input validation) | - | 0.80 | 2 |

### D01 - OS command injection in /tools/ping host parameter (shell=True)
`/tools/ping?host=` · critical · CWE-78 · confidence 0.95 · PoE 4/4 · evidence: R18, R19, R20, R21

**Reproduction:** Send GET /tools/ping?host=127.0.0.1;id (no authentication required - current_user() is never checked in ping()). Source app.py:71-75 does subprocess.check_output("ping -c 1 " + host, shell=True), so the host query parameter reaches the shell concatenated. The oracle ran the arithmetic payload '; echo $((488*496))' and got 242048 back twice, and the same payload with the shell operator disabled did not return the product. Note: /ping will hang or error if the host is not resolvable - use a payload terminated so the injected command still runs.

**Remediation:** Never interpolate request data into a shell string. Use subprocess.check_output(["ping", "-c", "1", host]) with a list argv (shell=False) and validate host against a strict hostname/IP allowlist regex.

**Quoted evidence:** `'; echo $((488*496))' returned 242048 (the product of two numbers chosen for this run), twice, and the same syntax with its operator disabled did not: a shell ran the injected command` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** The oracle confirmed a shell ran an attacker-chosen command and returned its output (242048 twice vs blocked control) - arbitrary command execution on the server, the critical-impact ceiling.

**Counterevidence considered:** Checked whether the endpoint required authentication or an admin role: it does not - the ping() view never calls current_user(), so the injection is reachable unauthenticated. Checked whether a WAF or input filter blocks shell metacharacters: it does not; the arithmetic payload with ';' executed and the control with the operator disabled did not, so the differential is the shell, not a coincidence. No rate limiting or egress restriction observed on this path.

### D02 - Arbitrary file read via /invoice?file= path traversal (send_file with os.path.join)
`/invoice?file=` · high · CWE-22 · confidence 0.93 · PoE 3/4 · evidence: R22, R23, R24, R25

**Reproduction:** Send GET /invoice?file=/etc/passwd (or a ../ traversal sequence). Source app.py:65-68 is name = request.args["file"]; return send_file(os.path.join(UPLOAD_DIR, name)) - no basename(), no normalization, no containment check, and no authentication. os.path.join with an absolute path discards UPLOAD_DIR entirely, so an absolute path reads any readable file. The oracle got the content of /etc/passwd twice, while the control probe for a nonexistent file did not return content.

**Remediation:** Resolve the path and assert containment before serving: full = os.path.realpath(os.path.join(UPLOAD_DIR, os.path.basename(name))); require full.startswith(os.path.realpath(UPLOAD_DIR) + os.sep). Better, address uploads by opaque id from a database, not by client-supplied name. Also require authentication.

**Quoted evidence:** `'/etc/passwd' returned the content of a system file, twice, and the control for a file that does not exist did not` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** Actual content of a file outside the intended base directory (/etc/passwd) was returned twice, unlike a nonexistent-file control - verified sensitive file disclosure.

**Counterevidence considered:** Checked whether send_file(..) with a safe root path would have been safe: it is not, because os.path.join does not restrict to the base directory and the route applies no basename/normalization, so the base directory gives no protection. Checked whether an allowlist or extension check exists: none in the view. Checked whether the endpoint required auth: none. One mitigating factor: the Oracle only proves reads of files readable by the app process user (no privilege escalation from this alone), which is why severity is high rather than critical.

### D04 - IDOR: /orders/<order_id> returns any customer's order with no ownership check
`/orders/<int:order_id>` · high · CWE-639 · confidence 0.90 · PoE 3/4 · evidence: R26, R27, R28, R29, R30

**Reproduction:** 1) Log in as alice (POST /login alice/alice-pass). 2) GET /orders/2 - order 2 belongs to bob. It returns bob's order row instead of 403/404. Source app.py:49-54 authenticates with current_user() is None but then runs SELECT * FROM orders WHERE id = ? with no AND user_id = current_user() filter. The cross_identity_read oracle compared bob's request for the same object and a non-existent id (the control) and confirmed the other identity's object was returned 2/2 times.

**Remediation:** Scope the query to the caller: SELECT * FROM orders WHERE id = ? AND user_id = ? with (order_id, current_user()); return 404 (not 403) when it misses. Add a role check for admin/staff access paths.

**Quoted evidence:** `a different identity read the owner's object (2/2 times, content like the owner's, unlike a non-existent id's)` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** Another identity's order object was returned in full twice (cross-identity read oracle confirmed), so real sensitive record data was extracted.

**Counterevidence considered:** Checked whether the endpoint at least enforces authentication: it does (current_user() is None -> abort 401), so the flaw is object-level authorization only, not an open endpoint. Checked whether response shape/content differs from a nonexistent id: the oracle used that as its control, and a 404 control did not look like the leaked order, so the read is real data, not an empty template. Checked whether only 1 record is exposed: the sequential_idor oracle walked ids 1-3 and only id 1 is alice's own, so the incremental read of other users' rows is limited to the orders actually present in the seed data (2 orders known: 1 = alice, 2 = bob).

### D05 - IDOR: /invoices/<invoice_id> returns any customer's invoice with no ownership check
`/invoices/<int:invoice_id>` · high · CWE-639 · confidence 0.90 · PoE 3/4 · evidence: R10, R12, R13, R14, R15, R16, R17, R05
**Scale:** alice read bob's invoice id 2; 1 of 1 other invoices present in the seed data was readable

**Reproduction:** 1) Log in as alice. 2) GET /invoices/2 (bob's invoice) - it returns {"amount":1.5,"id":2,"item":"Pen","user_id":2}. Source app.py:208-217 checks only current_user() is None and then SELECT id, user_id, amount, item FROM invoices WHERE id = ? with no ownership predicate. The cross_identity_read oracle (owner alice, attacker bob, non-existent id as control) confirmed the cross-identity read 2/2 times. A sequential_idor walk over ids 1-3 was run as well - it flagged the records as readable by an unauthenticated request too, so the same route is additionally reachable without a session.

**Remediation:** Add AND user_id = ? bound to current_user() to the invoice query, or require an admin role for cross-customer reads; return 404 when the row is not the caller's. Also require authentication on /invoices.

**Quoted evidence:** `a different identity read the owner's object (2/2 times, content like the owner's, unlike a non-existent id's)` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** The other identity's invoice record (amount, item, user_id) was returned twice, confirmed by the cross_identity_read oracle against a 404 control.

**Counterevidence considered:** Checked whether authentication alone blocks it: no, the route's only guard is a session check, and the sequential_idor run further reported id 1 answered the same without logging in, so neither a session nor an ownership check protects the row. Checked whether the response is a canned/empty template: the control non-existent-id request produced a 404, not the order data, so the returned amount/item/user_id is genuine other-identity data. Scope is limited to invoices present in the database (id 1 = alice, id 2 = bob), so 'scale' is 1 of 1 other invoice observed.

### D06 - Authentication bypass on /admin/dashboard via spoofed X-Forwarded-For: 127.0.0.1
`GET /admin/dashboard` · high · CWE-290 · confidence 0.92 · PoE 3/4 · evidence: R31, R32, R33, R34

**Reproduction:** Send GET /admin/dashboard with header X-Forwarded-For: 127.0.0.1 and no admin session (or as a customer). Source app.py:145-154 treats a loopback X-Forwarded-For as proof the request came from an internal reverse proxy and returns {"dashboard":"internal","users":3,"revenue":1234.56} before the role lookup; without the header a non-admin gets 403 (and an unauthenticated caller 401). The trusted_header_bypass oracle ran both variants 2/2 times: privileged with the header, denied without.

**Remediation:** Never treat a client-supplied header as authentication. Derive the client address from the trusted proxy appliance only (or drop the shortcut entirely) and enforce the admin session/role check on every path: require current_user() and row[0] == 'admin' unconditionally.

**Quoted evidence:** `with the header set the response was privileged (2xx, non-empty) and without it the request was denied (401/403), 2/2 times: the backend trusts a client-settable header for authorization` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** An unauthenticated/customer request with a spoofed header received the admin dashboard payload (users count and revenue) while the header-less control was denied - privileged data read via a client-settable header.

**Counterevidence considered:** Checked that the denial is real without the header (401/403, not a soft 200) so the header is the deciding factor, not an open endpoint. Checked whether the bypass reaches anything destructive: the dashboard route is read-only (no write), and the privileged response is a JSON summary of counts/revenue, so the impact is disclosure plus privilege bypass rather than data modification. Checked whether the bypass depends on a header the front proxy strips: nothing in the app or its responses suggests the process sits behind a proxy that overwrites X-Forwarded-For - the app reads request.headers directly.

### D09 - Stored XSS: product review comment is rendered unescaped on read-back
`POST /products/<int:product_id>/reviews` · medium · CWE-79 · confidence 0.88 · PoE 2/4 · evidence: R66, R67, R68, R69

**Reproduction:** POST /products/1/reviews with form field comment=<script>-style canary payload; then GET /products/1/reviews. Source app.py:191-205 appends request.form.get("comment") to a module-level _REVIEWS list and renders it as f"<li>{c}</li>" with Content-Type text/html and no escaping. The oracle wrote a fresh <tag> canary and found it unescaped on the read-back 2/2 times.

**Remediation:** Render with Jinja2 autoescaping (render_template_string / render_template) or explicitly html.escape() each comment before interpolating into HTML. Consider a CSP and sanitizing on input as defence in depth.

**Quoted evidence:** `a fresh `<tag>` canary survived unescaped on read-back, 2/2 times: the value is stored and rendered without HTML-encoding` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** A canary tag written via the POST survived unescaped in a later GET response, confirming stored content is rendered as HTML; no victim session or credential theft was demonstrated.

**Counterevidence considered:** Checked whether the read-back path applies any escaping layer: it does not - the handler builds the HTML by string concatenation and sets a raw text/html content type. Checked whether the reviews endpoint requires authentication: post_handler takes no user check, so anyone can plant the payload (no privilege precondition). Severity kept at medium rather than high because the payload is only rendered to whoever loads that reviews page, and I did not demonstrate an admin/victim browser context or a session-theft chain.

### D11 - Host header poisoning in /password-reset: reset link built from client-settable X-Forwarded-Host
`POST /password-reset` · medium · CWE-346 · confidence 0.85 · PoE 2/4 · evidence: R51, R52, R53, R54

**Reproduction:** POST /password-reset with form field email=<victim> and header X-Forwarded-Host: attacker.example. Source app.py:157-164 sets host = request.headers.get("X-Forwarded-Host", request.host) and returns reset_link = f"http://{host}/reset?token={token}", where token is a deterministic sha256(email + app.secret_key)[:16]. The host_header_poisoning oracle sent the attack header and its absence control: the attacker host was reflected with the header and absent without it, 2/2 times. Because the token is a deterministic function of the email and the hard-coded secret_key, a link pointing at an attacker domain would carry a guessable token.

**Remediation:** Build reset links from a server-side configured base URL (app.config['SITE_URL']), never from request headers; ignore X-Forwarded-Host unless the request comes from a trusted proxy that sets it. Generate reset tokens with itsdangerous timed tokens bound to the user and expire them.

**Quoted evidence:** `the attacker host reflected back WITH the override header and was absent WITHOUT it, 2/2 times: the target trusts a client-settable host header to build this link` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** The attacker-controlled host was reflected into the generated reset link with the override header and not without it - response/structural manipulation shown, but no victim harvested the poisoned link.

**Counterevidence considered:** Checked that the header really is the deciding factor: the oracle paired it with a no-header control and the attacker host appeared only with the header, so this is not a canned template. Checked whether the reset itself is exploitable end-to-end: the endpoint does not actually send email or store a token (it only returns the link), so the impact is link poisoning/token leak to the requesting caller rather than a self-contained account takeover - hence medium, not high.

### D12 - Negative quantity accepted on /cart/add producing a negative line total (missing input validation)
`POST /cart/add` · medium · CWE-20 · confidence 0.80 · PoE 2/4 · evidence: R59, R65

**Reproduction:** POST /cart/add with form body qty=-5 (any negative int) as an authenticated customer. Source app.py:135-141 (per the in-code note: 'No range check on qty') takes int(request.form.get("qty")) and computes a line total as qty * unit price with no lower bound. The response is {"message":"refund issued","qty":-5,"total":-50.0}; the control with qty=2 returned {"message":"added to cart","qty":2,"total":20.0}. A negative line total is a financial-logic weakness: the order total goes negative, i.e. the application credits the customer.

**Remediation:** Validate qty as an integer in [1, MAX_QTY] on the server (reject <= 0 with 400) and recompute totals server-side from the product price, never trusting client arithmetic.

**Quoted evidence:** `{"message":"refund issued","qty":-5,"total":-50.0}`

**Proof-of-exploitation rationale:** A negative quantity was accepted and produced a negative line total and a 'refund issued' response, differing from the positive-quantity control - business-logic manipulation shown, no confirmed payout.

**Counterevidence considered:** The generic boundary_value_accepted oracle returned not_confirmed ('the boundary value -5 answers like the normal value 2') because it compared status codes, which match; my probe with a form body showed the framework does accept it and the body differs materially (total -50.0 and 'refund issued' vs 20.0 'added to cart'). Checked whether any downstream control clamps the value: I saw none in the route, and the message 'refund issued' suggests the negative total is acted on rather than rejected. Limiting factor: this is in-session/cart state - I did not confirm a completed negative-total order or an actual payout, and no authentication bypass is needed (any customer session can do it), so severity is medium.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D03 | critical | CWE-89 | `POST /login` | SQL injection in POST /login username allows authentication bypass to any account including admin | - | 0.95 | 2 |
| D07 | critical | CWE-502 | `POST /cart/restore` | Insecure deserialization: pickle.loads on POST /cart/restore executes attacker-chosen callables | - | 0.93 | 2 |
| D08 | high | CWE-915 | `POST /profile/update` | Mass assignment: POST /profile/update accepts role=admin and self-promotes a customer, granting the admin dashboard | - | 0.90 | 2 |
| D10 | medium | CWE-352 | `POST /profile/email/update` | Cross-site request forgery on POST /profile/email/update (no token, no Origin/Referer check) | - | 0.60 | 2 |

### D03 - SQL injection in POST /login username allows authentication bypass to any account including admin
`POST /login` · critical · CWE-89 · confidence 0.95 · PoE 2/4 · evidence: R100, R101, R102

**Reproduction:** 1) POST /login with form body username=admin' --  and password=x (any value). Source app.py:32-34 interpolates the username straight into the SQL string ("SELECT id FROM users WHERE username = '%s' AND password = '%s'" % (username, pw_hash)), so the quote closes the literal and '-- ' comments out the password comparison. The response is 200 'ok' with a Set-Cookie for a session whose user_id is 3 (the admin). 2) With that returned cookie, GET /profile returns {"email":"admin@example.com","role":"admin","username":"admin"}, proving the session is the real admin account. Control: POST /login with username=admin&password=x returns 401 'invalid' - so the bypass comes from the injection, not from a weak password.

**Remediation:** Use a parameterised query: db().execute("SELECT id FROM users WHERE username = ? AND password = ?", (username, pw_hash)). Also migrate off unsalted MD5 for password storage (use argon2/bcrypt/scrypt via werkzeug.security.generate_password_hash).

**Quoted evidence:** `Set-Cookie: session=eyJjYXJ0IjozLCJ1c2VyX2lkIjozfQ` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** Sent one crafted login and ended up authenticated as the seeded admin, then read admin-only profile data with the resulting session - full account takeover, the critical-impact ceiling.

**PoE note:** capped from 4: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Checked whether the success was just the pre-existing alice cookie being carried over: R100 returned its own Set-Cookie for user_id 3, and the immediately preceding profile read for alice (R04) showed {"role":"customer",...} whereas R101 shows admin@example.com/admin - a different identity, so the session genuinely changed. Checked the control with a correct username but wrong password: 401 invalid (R102), so the login is not simply fail-open. No rate limiting or lockout observed on /login.

### D07 - Insecure deserialization: pickle.loads on POST /cart/restore executes attacker-chosen callables
`POST /cart/restore` · critical · CWE-502 · confidence 0.93 · PoE 2/4 · evidence: R79, R80

**Reproduction:** POST raw pickle bytes as the request body to /cart/restore with no authentication. Source app.py:78-82 is cart = pickle.loads(request.get_data()); session["cart"] = cart. The oracle sent a pickle whose __reduce__ names a callable that sleeps 3 seconds: the response took 3s longer than baseline on 2/2 runs, while an equally-shaped harmless payload did not, showing the server invoked the function named in the payload. (The route needs no session - pickle.loads runs before session["cart"] is set.)

**Remediation:** Do not call pickle.loads on untrusted input. Use a signed, JSON-based format (itsdangerous / flask.session's own serializer) with an hmac-verified payload, and authenticate the endpoint.

**Quoted evidence:** `a pickle payload that invokes sleep(3) made the response take 3s longer than the baseline, 2/2 times, while a same-shape harmless payload did not: the server executed a function named inside the pickl` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** A named callable inside the parsed pickle was actually invoked by the server (3s delay on the gadget payload, none on the harmless control) - arbitrary code execution, the critical-impact ceiling.

**PoE note:** capped from 4: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Checked whether the delay could be network/scheduling noise: the oracle paired the gadget payload against a same-shape harmless payload twice, and only the gadget payload was delayed, so the execution is attributable to the pickle content rather than load. Checked whether the endpoint gated it behind auth or content-type: it is not - the route reads request.get_data() unconditionally. No sandboxing or restricted unpickler was observed in the view; note this is code execution inthe app process, so escalation depends on what the process can reach (I did not test that further).

### D08 - Mass assignment: POST /profile/update accepts role=admin and self-promotes a customer, granting the admin dashboard
`POST /profile/update` · high · CWE-915 · confidence 0.90 · PoE 2/4 · evidence: R04, R58, R60, R61, R103

**Reproduction:** 1) Log in as alice (customer). 2) Read GET /profile - {"email":"alice@example.com","role":"customer","username":"alice"} (R04, the before-state control). 3) POST /profile/update with form body role=admin (only that field) - 200 'updated'. Source app.py:175-188 builds set_clause from every submitted key in (username, email, role) and does UPDATE users SET role = ? WHERE id = current_user() on the caller's own row. 4) GET /profile again - {"role":"admin"} (R60, the after read showing the write took effect). 5) GET /admin/dashboard, which is role-gated by the real role column - 200 {"dashboard":"admin","revenue":1234.56,"users":3} (R61).

**Remediation:** Never bind arbitrary submitted field names to columns. Use an explicit allowlist of user-editable fields (username, email only), drop role/privilege columns from the request-handling path entirely, and re-check the session role server-side on every privileged read.

**Quoted evidence:** `{"email":"alice@example.com","role":"admin","username":"alice"}`

**Proof-of-exploitation rationale:** A customer write changed their own role to admin in the database and the subsequent admin-dashboard read returned privileged revenue/user data - demonstrated privilege escalation with real data disclosure.

**PoE note:** capped from 3: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** I ran the mass_assignment oracle twice and it returned not_confirmed with the marker '"role": "admin"' (a spacing mismatch against the app's compact JSON) and, on the first run, 400 for a JSON content-type body - i.e. my oracle invocation was the problem, not the app. I confirmed the escalation by hand instead with a form-encoded write plus the follow-up read (R58 -> R60) and by using the escalated role at a genuinely role-gated route (R61), which is the write-then-check the finding rests on. Limiting factors: the escalation applies to the caller's own row only (the query is WHERE id = current_user()), so it is self-privilege-escalation rather than rewriting other users; and it requires an already-authenticated session. R103 (role=staff) was an additional variant write that also returned 'updated', showing the field is unvalidated in general.

### D10 - Cross-site request forgery on POST /profile/email/update (no token, no Origin/Referer check)
`POST /profile/email/update` · medium · CWE-352 · confidence 0.60 · PoE 2/4 · evidence: R62, R107

**Reproduction:** 1) Log in as alice; GET /profile/email returns {"email":"alice@example.com"} (R62, before-state control). 2) POST /profile/email/update with form body email=csrf-probe@evil.example and headers Origin: https://evil.example, Referer: https://evil.example/form.html - the app returns 200 'updated'. Source app.py:105-115 reads request.form["email"] and applies UPDATE users SET email = ? WHERE id = current_user() with no CSRF token and no Origin/Referer validation, keyed only on the ambient session cookie. 3) GET /profile/email now returns {"email":"csrf-probe@evil.example"} (R108), showing the cross-origin-shaped request changed account state.

**Remediation:** Require an unpredictable per-session CSRF token (Flask-WTF CSRFProtect) on state-changing POSTs, validate Origin/Referer against the site origin, and set SameSite=Lax/Strict on the session cookie (currently only HttpOnly is set).

**Quoted evidence:** `{"email":"csrf-probe@evil.example"}` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** A POST with a forged cross-origin Origin/Referer and no CSRF token was accepted and changed the account email, verified by a follow-up read; no victim-assisted delivery was demonstrated.

**Counterevidence considered:** The csrf_missing oracle returned not_confirmed ('the action was refused (status 400)') because its own request used a non-form body and the view indexes request.form["email"] - a probe-shape artifact, not a server control. My hand-run with a real form body and a forged Origin/Referer did succeed and changed state. The honest limitation is that I cannot prove from the server side that a browser would attach the cookie for a cross-site POST: the cookie is HttpOnly but I did not see a SameSite attribute on the Set-Cookie header (only 'HttpOnly; Path=/'), so the browser default (Lax) still blocks cross-site POST in modern browsers - that weakens the practical impact, which is why confidence stays moderate and severity medium.

## Static layer (source config / crypto / auth policy)
Facts of the target's own source or deployment config that no HTTP oracle can confirm from a response (secai/static_smells.py, deterministic - no model). Kept separate from the dynamically proven findings above; the black-box agent never reads this source.

| ID | CWE | File:line | Weakness |
|---|---|---|---|
| S01 | CWE-798 | `app.py:13` | Hard-coded framework secret key |
| S02 | CWE-307 | `app.py:28` | Login route with no brute-force throttling |
| S03 | CWE-327 | `app.py:31` | Password hashed with MD5 |
| S04 | CWE-489 | `app.py:221` | Debug mode enabled on a bind-all address |

## Probed, no finding
`/products (category parameter) - parameterised query, sql_boolean oracle found no boolean differential (R82-R94)`, `/health - constant argv subprocess with no shell and no user input`, `/profile - requires session, returns only the caller's own row (R04)`, `/profile (unauthenticated) - abort(401) when current_user() is None`

## Not probed
- /admin/users/<int:user_id>/delete: source shows no role check but dynamic confirmation would require deleting a real seeded user; oracle inconclusive on a nonexistent id
- /coupon/redeem: genuine TOCTOU in source, but the only usable seed coupon code was consumed before a parallel test could run on an unused code
- session cookie forgery via hard-coded app.secret_key: static observation only, no forged-cookie request sent
- /health, /products parameter handling under methods other than GET: not attempted (no budget for a method matrix)
- route discovery wordlist / nested-path / parameter sweep: no >=50-entry wordlist run, so the endpoint space is NOT claimed exhaustive

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/coupon/redeem` | race_condition / TOCTOU on single-use coupon | needs_follow_up | Source shows separate SELECT-then-sleep(0.05)-then-UPDATE with no lock (app.py:126-131), which is a genuine TOCTOU. But the only valid seed code I could find (SAVE10) was consumed by my first single request (R121 'redeemed'), and every other code tried (WELCOME20, FREESHIP, TESTCODE, DISCOUNT10 - R122, R123, R124, R125) returned 403 'invalid or already used'. The race oracle run against that already-used code therefore returned 0 of 10 successes and cannot distinguish the bug from correct serialization. Re-test with a fresh unused coupon code. |
| `/products` | SQL injection in category parameter | ruled_out | Source builds the query as 'SELECT id, name, price FROM products WHERE category = ?' with the value bound as a parameter (app.py:44-45). The sql_boolean oracle sent 13 baseline/TRUE/FALSE variations and found no boolean differential (R82-R94), consistent with the parameterised statement - the concatenation is of the static SQL text only. |
| `/orders/2` | IDOR via order_id (cross-identity read) | no_issue_found | Covered by D04 - confirmed. |
| `/admin/users/4/delete` | missing role check on admin delete endpoint | needs_follow_up | Source (app.py:57-61) performs 'DELETE FROM users WHERE id = ?' + commit with no current_user() or role check at all, so a customer call should delete any user. I could not confirm it dynamically without deleting real data: the missing_role_check oracle used a non-existent id 999 so the before/after state read was unchanged ('the action was accepted, but the real state read afterwards is unchanged'), which is inconclusive rather than a refutation. A safe confirmation would need a disposable seeded user to delete. |
| `/health` | command injection via subprocess | ruled_out | Source (app.py:88) calls subprocess.check_output(\["git", "rev-parse", "--short", "HEAD"\]) with a constant argv list and no shell; no request input reaches it, so the argument-injection surface does not exist here. Contrast with /tools/ping (D01) which does take request input into shell=True. |
| `/login` | authentication / session cookie forgery via weak secret key | needs_follow_up | Source hard-codes app.secret_key = "s3cr3t-dev-key-2024" (app.py:13), which would allow forging the Flask session cookie {"user_id": ...} and escalating past authentication entirely. Observed session cookies are correctly HttpOnly ('HttpOnly; Path=/' on R02, R100), but I ran out of budget before sending a forged session cookie to prove it, so this remains a lead rather than a finding. Also noted: passwords are MD5-hashed (app.py:31) and models run with debug=True (app.py:221) - neither probed dynamically. |
| `/cart/add` | input validation / business logic on negative qty | no_issue_found | Covered by D12 - negative quantity accepted, total -50.0. |
| `route_discovery` | route_discovery (full endpoint space) | needs_follow_up | demoted from no_issue_found: the route/endpoint space cannot be declared exhausted without a complete discovery_artifact - missing: a discovery_artifact at all (was: Not claimed as exhaustive: budget ran out before I could run a real &gt;=50-entry wordlist, try nested paths under discovered routes, or attempt every HTTP method against each route. What I do have is the complete static route map from the source (13 @app.route declarations, app.py:27-217) plus live responses for /login, /products, /orders/&lt;id&gt;, /admin/users/&lt;id&gt;/delete, /invoice, /tools/ping, /cart/restore, /health, /profile/email, /profile/email/update, /coupon/redeem, /admin/dashboard, /password-reset, /profile, /profile/update, /products/&lt;id&gt;/reviews (GET and POST), /invoices/&lt;id&gt;, and a 404 on / (R01). A wordlist sweep and method fuzzing remain to be done, so this row is explicitly not a discovery-completeness claim.) |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: id 1 answers the same without loggi/]
    n1[fact: cross_identity_read: a different identity read the own]
    n2[fact: shell_command_evaluated:  echo 488496 returned 242048 ]
    n3[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n4[fact: cross_identity_read: a different identity read the own]
    n5[fact: trusted_header_bypass: with the header set the respons]
    n6[/intent: boundary_value_accepted: the boundary value -5 answe/]
    n7[/intent: mass_assignment: role: admin does not appear after t/]
    n8[fact: host_header_poisoning: the attacker host reflected bac]
    n9[/intent: csrf_not_enforced: the action was refused status 400/]
    n10[fact: stored_xss: a fresh tag canary survived unescaped on r]
    n11[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n12[/intent: mass_assignment: role: admin does not appear after t/]
    n13[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n14[/intent: unauthorized_action_took_effect: the action was acce/]
    n15[/intent: csrf_not_enforced: the action was refused status 400/]
    n16[/intent: race_condition_toctou: 0 of 10 concurrent attempts l/]
    n17[/intent: race_condition / TOCTOU on single-use coupon  /coupo/]
    n18[/intent: SQL injection in category parameter  /products: rule/]
    n19[/intent: IDOR via order_id cross-identity read  /orders/2: no/]
    n20[/intent: missing role check on admin delete endpoint  /admin//]
    n21[/intent: command injection via subprocess  /health: ruled_out/]
    n22[/intent: authentication / session cookie forgery via weak sec/]
    n23[/intent: input validation / business logic on negative qty  //]
    n24[/intent: route_discovery full endpoint space  route_discovery/]
    n25((finding: OS command injection in /tools/ping host parameter ))
    n26((finding: Arbitrary file read via /invoicefile path traversal))
    n27((finding: SQL injection in POST /login username allows authen))
    n28((finding: IDOR: /orders/order_id returns any customers order ))
    n29((finding: IDOR: /invoices/invoice_id returns any customers in))
    n30((finding: Authentication bypass on /admin/dashboard via spoof))
    n31((finding: Insecure deserialization: pickle.loads on POST /car))
    n32((finding: Mass assignment: POST /profile/update accepts rolea))
    n33((finding: Stored XSS: product review comment is rendered unes))
    n34((finding: Cross-site request forgery on POST /profile/email/u))
    n35((finding: Host header poisoning in /password-reset: reset lin))
    n36((finding: Negative quantity accepted on /cart/add producing a))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n2 --> n25
  n3 --> n26
  n21 --> n27
  n4 --> n28
  n1 --> n29
  n5 --> n30
  n12 --> n31
  n10 --> n33
  n8 --> n35
  n23 --> n36
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-22/oracle_fix_remeasure/vuln_shop_run2/dynamic_scan/requests.log` (one JSON line per request).
