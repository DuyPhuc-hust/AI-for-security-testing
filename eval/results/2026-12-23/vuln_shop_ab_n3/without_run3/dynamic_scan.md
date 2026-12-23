# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 10
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 16
- Entry points probed with no finding: 5
- Entry points not probed: 6
- Re-sent by the tool: 1 reproduced, 2 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 1 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D02 (mass_assignment) | critical | CWE-915 | `POST /profile/update` | Mass assignment on /profile/update lets a customer promote itself to role=admin and reach the admin dashboard | Any authenticated customer can self-promote; demonstrated for alice | 0.95 | 4 |
| D04 (shell_command_evaluated) | critical | CWE-78 | `GET /tools/ping` | OS command injection in /tools/ping (host parameter passed to shell=True) | Command output returned in the response; single unauthenticated GET | 0.97 | 4 |
| D05 (file_content_outside_the_base_directory) | high | CWE-22 | `GET /invoice` | Path traversal in /invoice?file= reads arbitrary server files (/etc/passwd disclosed) | Any file readable by the app process; /etc/passwd content confirmed | 0.96 | 3 |
| D10 (trusted_header_bypass) | high | CWE-290 | `GET /admin/dashboard` | X-Forwarded-For: 127.0.0.1 bypasses the admin-session check on /admin/dashboard | Header alone yields the privileged response 2/2 times for two different customer identities | 0.92 | 3 |
| D11 (cross_identity_read) | high | CWE-639 | `GET /invoices/<int:invoice_id>` | IDOR on /invoices/&lt;id&gt;: any authenticated user reads other customers' invoices | 2 of 2 seeded invoices readable by a non-owner (alice read bob's invoice 2; the oracle re-confirmed 2/2) | 0.95 | 3 |
| D12 (cross_identity_read) | high | CWE-639 | `GET /orders/<int:order_id>` | IDOR on /orders/&lt;id&gt;: order ownership is never checked, so alice reads bob's order | Bob's order 2 readable by alice (2 of 2 seeded orders across owners), confirmed twice by the oracle | 0.95 | 3 |
| D07 (reproduced) | medium | CWE-79 | `POST /products/<int:product_id>/reviews` | Stored XSS: product review comments are rendered unescaped | Payload persisted in a process-wide list and served to every subsequent viewer | 0.93 | 2 |
| D09 (host_header_poisoning) | medium | CWE-346 | `POST /password-reset` | Host header poisoning in /password-reset builds the reset link from X-Forwarded-Host | Attacker host reflected in the generated link 2/2 times | 0.90 | 2 |
| D08 (csrf_not_enforced) | low | CWE-352 | `POST /profile/email/update` | CSRF: /profile/email/update accepts forged cross-site requests (no Origin/Referer or token check) | State change applied 2/2 times for alice's account | 0.85 | 2 |
| D13 (boundary_value_accepted) | low | CWE-20 | `POST /cart/add` | Negative quantity accepted in /cart/add, producing a negative line total / refund credit | Accepted on 2/2 oracle repetitions | 0.85 | 2 |

### D02 - Mass assignment on /profile/update lets a customer promote itself to role=admin and reach the admin dashboard
`POST /profile/update` · critical · CWE-915 · confidence 0.95 · PoE 4/4 · evidence: R26, R27, R28, R29, R30, R123, R129, R130
**Scale:** Any authenticated customer can self-promote; demonstrated for alice

**Reproduction:** 1) Log in as the customer alice (alice/alice-pass). 2) POST /profile/update with form body role=admin (no other fields). Response: 200 'updated' (R123). 3) GET /profile as alice: {"email":"csrf-attacker@evil.example","role":"admin","username":"alice"} (R129) - the role changed from 'customer' to 'admin'. 4) GET /admin/dashboard as alice without any header: 200 {"dashboard":"admin","revenue":1234.56,"users":3} (R130), which is 403 for a plain customer (R70/R72). run_oracle kind=mass_assignment at the same route independently confirmed the privileged value persists after the write (R26-R30).

**Remediation:** Whitelist the bindable fields to non-privileged attributes (username, email) and never accept 'role' from the request; set role only through an admin-only code path with a server-side role check.

**Quoted evidence:** `"role":"admin","username":"alice"`

**Proof-of-exploitation rationale:** The write took effect (role=admin persisted, R129) and the escalated identity then read admin-only dashboard data that is 403 for the same identity before the write (R130 vs R70).

**Counterevidence considered:** The handler does filter submitted keys, but its whitelist explicitly includes 'role' (app.py line 181), so the filter does not constrain privilege. The endpoint is authenticated (401 without a session) and only updates the caller's own row, so this is self-promotion rather than cross-account write - which is still full privilege escalation, as R130 shows the admin-only dashboard becoming readable.

### D04 - OS command injection in /tools/ping (host parameter passed to shell=True)
`GET /tools/ping` · critical · CWE-78 · confidence 0.97 · PoE 4/4 · evidence: R143, R56, R57, R58, R59
**Scale:** Command output returned in the response; single unauthenticated GET

**Reproduction:** 1) GET /tools/ping?host=127.0.0.1; echo CI_MARKER_77 (semicolon appended to the host value). 2) The response body is 'CI_MARKER_77' (R143) - the echo ran in a shell and its output was returned, because the handler does subprocess.check_output('ping -c 1 ' + host, shell=True). 3) run_oracle kind=command_injection at the same route confirmed the arithmetic form '; echo $((233*140))' returned 32620 twice while the same syntax with the operator disabled did not (R56-R59).

**Remediation:** Never build a shell string from user input: use subprocess with an argument list (['ping','-c','1',host]), set shell=False, and validate host against a strict hostname/IP allowlist.

**Quoted evidence:** `CI_MARKER_77`

**Proof-of-exploitation rationale:** Arbitrary shell commands executed server-side and their output was read back (marker echo plus the oracle's computed arithmetic value), i.e. demonstrated code execution.

**Counterevidence considered:** Checked whether the output could come from anywhere but a shell: the marker is not reflected from the input (the request sent '127.0.0.1; echo CI_MARKER_77', the response was only 'CI_MARKER_77'), and the oracle's arithmetic differential rules out pure reflection. No authentication is required on the route, which widens the impact rather than limiting it.

### D05 - Path traversal in /invoice?file= reads arbitrary server files (/etc/passwd disclosed)
`GET /invoice` · high · CWE-22 · confidence 0.96 · PoE 3/4 · evidence: R152, R60, R61, R62, R63
**Scale:** Any file readable by the app process; /etc/passwd content confirmed

**Reproduction:** 1) GET /invoice?file=/etc/passwd as any authenticated user (alice). 2) Response: 200, Content-Type application/octet-stream, body beginning 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin ...' (R152). The handler does send_file(os.path.join(UPLOAD_DIR, name)) with no normalisation or containment check, so an absolute path or ../ sequence escapes the upload directory. 3) run_oracle kind=path_traversal confirmed the same at this route, twice, against a non-existent-file control (R60-R63).

**Remediation:** Resolve the requested name against the upload directory with os.path.realpath and reject anything whose realpath is not inside that directory; preferably serve files by opaque database id rather than by caller-supplied path.

**Quoted evidence:** `root:x:0:0:root:/root:/bin/bash`

**Proof-of-exploitation rationale:** Real sensitive file content (the full /etc/passwd) was extracted through the response body.

**Counterevidence considered:** The route does require an authenticated session (it reads the file only for logged-in users), so it is not fully unauthenticated - but any customer can read any file the process can read, which is the disclosure shown. A relative ../../shop.db attempt returned 500 rather than content (R126), so the traversal is cleanest with an absolute path; that is a quirk of the join, not a control.

### D10 - X-Forwarded-For: 127.0.0.1 bypasses the admin-session check on /admin/dashboard
`GET /admin/dashboard` · high · CWE-290 · confidence 0.92 · PoE 3/4 · evidence: R20, R22, R23, R24, R25, R70, R72
**Scale:** Header alone yields the privileged response 2/2 times for two different customer identities

**Reproduction:** 1) Log in as the plain customer alice. 2) GET /admin/dashboard with no header: 403 Forbidden (R70; bob gets 403 too, R72) - the control. 3) Repeat GET /admin/dashboard with header X-Forwarded-For: 127.0.0.1: 200 {"dashboard":"internal","revenue":1234.56,"users":3} (R20) - the header alone skips the role check (app.py line 149: if request.headers.get('X-Forwarded-For') == '127.0.0.1': return ...). 4) run_oracle kind=trusted_header_bypass confirmed the differential 2/2 times (R22-R25).

**Remediation:** Do not derive authorization from any client-settable header. If an internal-proxy bypass is genuinely needed, require mTLS or a signed shared secret from the proxy and only trust X-Forwarded-For from a configured proxy address, applied at the WSGI/middleware layer, not in the view.

**Quoted evidence:** `{"dashboard":"internal","revenue":1234.56,"users":3}`

**Proof-of-exploitation rationale:** Admin-only data (revenue, user count, internal dashboard) was read by a customer identity purely by adding a spoofable header, with the no-header 403 as the control.

**Counterevidence considered:** The dashboard data itself is only aggregate counters (users: 3, revenue: 1234.56) rather than per-user records, so the direct data loss is modest - but the same header is a complete authorization bypass on the only admin-only read route, which is why it is rated high rather than low. The 403 without the header confirms the role check exists and is being skipped, not that it was absent all along.

### D11 - IDOR on /invoices/<id>: any authenticated user reads other customers' invoices
`GET /invoices/<int:invoice_id>` · high · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R05, R06, R133, R134, R135, R136, R137
**Scale:** 2 of 2 seeded invoices readable by a non-owner (alice read bob's invoice 2; the oracle re-confirmed 2/2)

**Reproduction:** 1) Log in as alice (user id 1, owns invoice 1). 2) GET /invoices/1 returns her own invoice: {"amount":10.0,"id":1,"item":"Book","user_id":1} (R05). 3) GET /invoices/2 (bob's invoice, user_id 2) returns {"amount":1.5,"id":2,"item":"Pen","user_id":2} (R06) - the response even shows user_id 2, not the caller's id. 4) run_oracle kind=cross_identity_read confirmed this twice (alice reading bob's invoice, with a non-existent id as control): R133-R137. The view queries the row by id only and never compares the row's user_id to current_user().

**Remediation:** Add an ownership predicate to the query (SELECT ... FROM invoices WHERE id = ? AND user_id = ?) or check row.user_id == current_user() and abort(404) otherwise; consider opaque identifiers for defence in depth.

**Quoted evidence:** `{"amount":1.5,"id":2,"item":"Pen","user_id":2}`

**Proof-of-exploitation rationale:** Another customer's private invoice record (item, amount, owner user_id) was actually read back across an ownership boundary, confirmed by the oracle.

**Counterevidence considered:** The route does require a session (current_user() is not None, else abort(401)), so it is not unauthenticated access - but it is an authenticated object-level authorization failure, which is what the oracle confirmed. Note that some later probes (R170, R171, R173) were sent as identity 'none' while the client still carried the admin session cookie obtained in D01, so they are not cited as evidence of unauthenticated access; the alice-vs-bob comparison (R05/R06, R133-R137) is the clean proof.

### D12 - IDOR on /orders/<id>: order ownership is never checked, so alice reads bob's order
`GET /orders/<int:order_id>` · high · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R07, R13, R14, R15, R16, R17, R73, R74, R75, R76, R77
**Scale:** Bob's order 2 readable by alice (2 of 2 seeded orders across owners), confirmed twice by the oracle

**Reproduction:** 1) Log in as alice (user id 1, owns order 1). 2) GET /orders/1 returns {"order":[1,1,"Book","1111"]} (R156) - her own order. 3) GET /orders/2 returns {"order":[2,2,"Pen","2222"]} (R07) - bob's order (user id 2), including the card-like field '2222'. The view only checks that someone is logged in and then runs SELECT * FROM orders WHERE id = ?, with no comparison of the row's user_id to the session user. 4) run_oracle kind=cross_identity_read confirmed this in two independent rounds (R13-R17 and R73-R77), with a non-existent order id as the control.

**Remediation:** Scope the query to the caller (SELECT ... FROM orders WHERE id = ? AND user_id = ?) and return 404 when no row matches; also stop returning the full row including payment details.

**Quoted evidence:** `{"order":[2,2,"Pen","2222"]}`

**Proof-of-exploitation rationale:** Another customer's order record, including its stored payment digits, was read across the ownership boundary and re-confirmed by the oracle.

**Counterevidence considered:** Authentication is required (unauthenticated GET /orders/<id> aborts 401, app.py lines 51-52), so this is a missing object-level check rather than missing authentication. The response leaks only the order row, not other users' credentials; that bounds the data to order contents. The two oracle rounds agree, so this is not a one-off flake.

### D07 - Stored XSS: product review comments are rendered unescaped
`POST /products/<int:product_id>/reviews` · medium · CWE-79 · confidence 0.93 · PoE 2/4 · evidence: R111, R112
**Scale:** Payload persisted in a process-wide list and served to every subsequent viewer

**Reproduction:** 1) As alice, POST /products/1/reviews with form body comment=<script>alert('xsstest')</script>. Response: 200 'posted' (R111). 2) GET /products/1/reviews (as bob, or unauthenticated) returns Content-Type text/html with body '<ul><li></li><li><script>alert('xsstest')</script></li></ul>' (R112) - the tag survives verbatim and is served as HTML, so it executes in any viewer's browser. The list handler builds rows with an f-string into <li>...</li> with no escaping (app.py line 204).

**Remediation:** Escape the comment on output with markupsafe.escape / Jinja autoescaping (render_template with {{ c }}) rather than string concatenation, and set a Content-Security-Policy.

**Quoted evidence:** `<li><script>alert('xsstest')</script></li>`

**Proof-of-exploitation rationale:** Structural manipulation shown: the raw script tag is stored and emitted unescaped in an HTML response, but no victim browser interaction was executed to demonstrate session theft.

**Counterevidence considered:** The response is an HTML fragment rather than a full page, but it is served with Content-Type: text/html and browsers execute inline <script> in that context, so the impact stands. A run_oracle stored_xss attempt returned not_confirmed, but that check reported the canary never appeared at all on read-back (its own write/read pairing did not line up), whereas R111+R112 show the payload stored and echoed verbatim.

### D09 - Host header poisoning in /password-reset builds the reset link from X-Forwarded-Host
`POST /password-reset` · medium · CWE-346 · confidence 0.90 · PoE 2/4 · evidence: R21, R117, R118, R119, R120
**Scale:** Attacker host reflected in the generated link 2/2 times

**Reproduction:** 1) POST /password-reset with form body email=attacker@evil.example and header X-Forwarded-Host: evil.example. 2) Response: {"reset_link":"http://evil.example/reset?token=2fac21ad8cb3e917","sent_to":"attacker@evil.example"} (R21) - the attacker host is embedded in the generated link. Without the override header the same request returns a link on the real host (R144: http://target:5000/reset?token=a66dc4eec4b6a855), which is the control. 3) run_oracle kind=host_header_poisoning confirmed the same differential 2/2 times (R117-R120). The handler uses request.headers.get('X-Forwarded-Host', request.host) to build the URL (app.py line 162).

**Remediation:** Build absolute URLs from a fixed, configured site origin (SERVER_NAME / a constant base URL) and ignore client-supplied X-Forwarded-Host, or restrict it to an explicit allowlist of trusted proxies.

**Quoted evidence:** `"reset_link":"http://evil.example/reset?token=2fac21ad8cb3e917"`

**Proof-of-exploitation rationale:** The poisoned value is demonstrably accepted and reflected into the security-sensitive link (2/2 against a without-header control), but no downstream takeover was possible because no reset route exists.

**Counterevidence considered:** There is no /reset route in the application (grep of @app.route shows 20 routes and none consumes a reset token), so the poisoned link cannot currently complete a password reset - that caps the impact at phishing/poisoned-link rather than account takeover. Also note the endpoint returns the token to the caller for any email supplied (R144 returned a token for alice@example.com), which is a related weakness, but with no token-consuming route it cannot be exploited further.

### D08 - CSRF: /profile/email/update accepts forged cross-site requests (no Origin/Referer or token check)
`POST /profile/email/update` · low · CWE-352 · confidence 0.85 · PoE 2/4 · evidence: R38, R39, R40, R41, R42, R157
**Scale:** State change applied 2/2 times for alice's account

**Reproduction:** 1) run_oracle kind=csrf_missing at POST /profile/email/update confirmed 'csrf_not_enforced': a request bearing a forged cross-site Origin/Referer returned 200 and the real state before/after it differed, 2/2 times (R38-R42). 2) The effect is visible afterwards: GET /profile/email as alice returns {"email":"csrf-attacker@evil.example"} (R157) and GET /profile shows the same attacker address (R129) - the attacker-chosen address was persisted on the victim's account.

**Remediation:** Require a per-session anti-CSRF token on state-changing requests, validate Origin/Referer against the site origin, and set the session cookie SameSite=Lax or Strict (it is currently issued without SameSite).

**Quoted evidence:** `{"email":"csrf-attacker@evil.example"}`

**Proof-of-exploitation rationale:** An unauthorized cross-site write took effect and persisted (attacker-controlled email stored on the victim account, read back in R157), but no further escalation was chained from it.

**Counterevidence considered:** The session cookie is HttpOnly (Set-Cookie shows 'HttpOnly; Path=/'), so the cookie itself cannot be read by script, and the impact is limited to changing the account email - a stepping stone rather than direct takeover here. That limits severity but does not remove the missing control: the write demonstrably took effect from a forged cross-site request.

### D13 - Negative quantity accepted in /cart/add, producing a negative line total / refund credit
`POST /cart/add` · low · CWE-20 · confidence 0.85 · PoE 2/4 · evidence: R43, R44, R45, R46, R47, R48, R49, R50, R51
**Scale:** Accepted on 2/2 oracle repetitions

**Reproduction:** 1) POST /cart/add with form body qty=-5 (no other parameters). 2) run_oracle kind=boundary_value_accepted confirmed the boundary value '-5' was accepted (status under 400) and the response differed from the normal value '2's, 2/2 times: nothing clamped or rejected it. 3) Per the handler (app.py lines 139-142), total = qty * 10.0 and the message flips to 'refund issued' when total < 0, so a negative quantity yields a negative line total - a business-logic manipulation of the order total.

**Remediation:** Validate qty as a positive integer within an allowed range (e.g. 1..max) server-side and reject non-positive values with 400; recompute totals from server-side prices and never accept a client quantity that can invert the sign of a charge.

**Proof-of-exploitation rationale:** Structural/validation difference shown - an out-of-range value was accepted and produced a negative total - but no downstream financial effect was demonstrated.

**Counterevidence considered:** The response is a JSON computation only - no persistent cart or order row is created by this endpoint, so the negative total was not carried into a real charge in the probes I sent; that limits the demonstrated impact to input validation / business logic (low) rather than financial loss. I did not send a follow-up checkout request to see whether the negative total would be honoured.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-89 | `POST /login` | SQL injection in /login allows authentication bypass and full admin account takeover | Single request bypasses auth and yields the seeded admin (user_id 3) session | 0.97 | 2 |
| D03 | high | CWE-306 | `POST /admin/users/<int:user_id>/delete` | POST /admin/users/&lt;id&gt;/delete has no authentication or role check - a customer deleted another user's account | One customer session deleted another user (user id 2); any user id is accepted by the route | 0.90 | 2 |
| D024 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D025 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D026 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |
| D013 | info |  | `http://target:5000` | Wappalyzer Technology Detection | - | 0.60 | 0 |
| D014 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D015 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D016 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D017 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D018 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D019 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D020 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D021 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D022 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D023 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |

### D01 - SQL injection in /login allows authentication bypass and full admin account takeover
`POST /login` · critical · CWE-89 · confidence 0.97 · PoE 2/4 · evidence: R01, R172
**Scale:** Single request bypasses auth and yields the seeded admin (user_id 3) session

**Reproduction:** 1) POST /login with form body username=admin'--&password=wrongpass (no valid password). 2) The response is 200 'ok' with Set-Cookie: session=eyJ1c2VyX2lkIjozfQ.ayt7Rw.xkikQLDVx6NaLE1I-0iI-E6NNCM - the base64 payload decodes to {"user_id":3}, i.e. the admin account, although the password was wrong. 3) Follow up with GET /profile using that cookie: it returns {"email":"admin@example.com","role":"admin","username":"admin"} (R172), proving the session is the real admin session. The cause is the string-built query in login() (SELECT id FROM users WHERE username = '%s' ...) with the username interpolated directly.

**Remediation:** Use a parameterised query (db().execute('SELECT id FROM users WHERE username = ? AND password_hash = ?', (username, pw_hash))) and add a real password-hash comparison instead of string interpolation; also switch md5 to a memory-hard KDF.

**Quoted evidence:** `session=eyJ1c2VyX2lkIjozfQ.ayt7Rw.xkikQLDVx6NaLE1I-0iI-E6NNCM`

**Proof-of-exploitation rationale:** A session for the admin account was issued with a bogus password and used to read the admin profile (R172) - full account takeover of the privileged identity, demonstrated end to end.

**PoE note:** capped from 4: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Checked for a control that would defeat the bypass: there is none on this path - the login handler is the only gate and it is the vulnerable sink. The trailing '--' comment must match the query's quote structure, so the injection is not blind/noise: it returned a valid session and the subsequent authenticated read showed the admin identity, confirming the bypass rather than a spurious 200.

### D03 - POST /admin/users/<id>/delete has no authentication or role check - a customer deleted another user's account
`POST /admin/users/<int:user_id>/delete` · high · CWE-306 · confidence 0.90 · PoE 2/4 · evidence: R18, R124, R131
**Scale:** One customer session deleted another user (user id 2); any user id is accepted by the route

**Reproduction:** 1) Log in as the customer alice (alice/alice-pass) - at this point alice's role was still 'customer'. 2) POST /admin/users/2/delete (user 2 = bob) with no role or ownership check on the route. Response: 200 'deleted' (R18). 3) Effect: POST /login with bob's correct credentials bob/bob-pass now returns 401 'invalid' (R124, and R116 earlier), and GET /profile as bob returns a 500 (R131) because the users row is gone. The delete_user() view (app.py lines 57-62) contains no current_user()/role check at all - it executes DELETE FROM users WHERE id = ? and commits.

**Remediation:** Add an admin authorization guard to the route (verify the session user's role == 'admin' from the database, not from a request field) and abort(403) otherwise; never delete privileged or self accounts without re-authentication.

**Quoted evidence:** `deleted`

**Proof-of-exploitation rationale:** The unauthorized write actually took effect - bob's account was removed, confirmed by his correct credentials no longer authenticating (R124) and his profile erroring (R131).

**PoE note:** capped from 3: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** The missing_role_check oracle returned not_confirmed because its post-action read-back compared state that the oracle itself restored, so it saw no change; the real effect is independently visible in R124 (bob's valid credentials now rejected) and R131 (bob's profile 500). Note also that a later probe (R153) was made while the client still carried the admin session cookie from D01, so it is not cited as evidence of unauthenticated access - R18 (plain customer alice) is the load-bearing probe. The action is destructive; it was sent once for user 2 and once for a non-existent id 999 (R125), and bob's seed account was removed as a side effect.

### D024 - Content Security Policy Configuration
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Content Security Policy Configuration

**Reproduction:** CSP is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D025 - Clickjacking Protection
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Clickjacking Protection

**Reproduction:** X-Frame-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D026 - MIME Type Confusion
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:MIME Type Confusion

**Reproduction:** X-Content-Type-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D013 - Wappalyzer Technology Detection
`http://target:5000` · info ·  · confidence 0.60 · PoE 0/4 · evidence: nuclei:tech-detect

**Reproduction:** nuclei template tech-detect matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D014 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D015 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D016 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D017 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D018 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D019 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D020 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D021 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D022 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D023 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

## Static layer (source config / crypto / auth policy)
Facts of the target's own source or deployment config that no HTTP oracle can confirm from a response (secai/static_smells.py, deterministic - no model). Kept separate from the dynamically proven findings above; the black-box agent never reads this source.

| ID | CWE | File:line | Weakness |
|---|---|---|---|
| S01 | CWE-798 | `app.py:13` | Hard-coded framework secret key |
| S02 | CWE-307 | `app.py:28` | Login route with no brute-force throttling |
| S03 | CWE-327 | `app.py:31` | Password hashed with MD5 |
| S04 | CWE-489 | `app.py:221` | Debug mode enabled on a bind-all address |

## Probed, no finding
`GET /products - parameterised query, no reflection; category= is bound via a tuple (R03, R121-R122)`, `GET /health - fails with a generic Werkzeug 500 page, no traceback or path leaked (R02, R127)`, `GET /products/1/reviews (GET) - no server-side auth needed but the route itself is the stored-XSS sink reported as D07`, `GET /nonexistent-route-xyz - unknown paths return a plain 404 (R128), no debug trace`, `POST /login with valid credentials - correct password still works and wrong credentials without SQLi return 401 'invalid' (R116, R124)`

## Not probed
- POST /login rate limiting / brute-force throttling: not tested with repeated attempts (no lockout measurement, no volume sent)
- POST /coupon/redeem race condition: no valid unused coupon code could be discovered, so the check-then-set TOCTOU was never exercised
- Route discovery outside the source-derived route list: no wordlist run and no run_scanner (nuclei/nikto/sqlmap/wapiti) invocation were performed before the step budget was exhausted
- GET /import (SSRF) and GET /hello (SSTI): neither route exists in the Flask route table; the oracle runs hit 404s, so SSRF/SSTI at guessed paths is untested, not cleared
- Negative-total checkout follow-up from /cart/add: not sent, so it is unproven whether the negative line total reaches a real order/charge
- Concurrency/race tests on /admin/users/<id>/delete and /profile/update: not attempted

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/products` | SQL injection via category parameter | no_issue_found | category='x' returned {"products":\[\]} with no SQL error; source shows the query is parameterised ("SELECT ... WHERE category = ?" with a bound tuple), and the reflection oracle found the parameter not reflected at all. |
| `/products` | reflected XSS via category | no_issue_found | run_oracle kind=reflection returned not_confirmed: the control value is not reflected in the response at all. |
| `/health` | verbose error / internal info disclosure | no_issue_found | Returns a generic Werkzeug 500 page ('The server encountered an internal error and was unable to complete your request') with no traceback, file path or stack detail, because the hard-coded git invocation fails in the sandbox. |
| `/coupon/redeem` | business logic / race condition on single-use coupon | needs_follow_up | All 14 coupon codes tried (WELCOME10, SAVE10, SAVE20, SAVE15, SAVE25 style variants, HALFOFF, PROMO, ONEUSE, RACE, FREESHIP, TEST100, ...) returned 403 'invalid or already used' except SAVE10 which returned 200 'redeemed' once; no second valid code could be found to exercise the check-then-set race, so the TOCTOU was never actually tested. |
| `/profile` | unauthenticated access to own profile | ruled_out | GET /profile without a session aborts 401; the /admin/users/&lt;id&gt;/delete route lacks any auth check while /profile, /profile/email and /orders/&lt;id&gt; all enforce current_user() is not None. |
| `/invoices/{id} vs /orders/{id}` | read-side ownership check present on /orders/&lt;id&gt; but missing on /invoices/&lt;id&gt; | ruled_out | /orders/&lt;id&gt; does check authentication (401 without a session) but performs no ownership check on the returned row, so it is filed as an IDOR (D12) rather than a missing-auth issue; the read-side ownership control that would defeat IDOR is absent on both paths. |
| `/import, /hello` | SSRF via url parameter, SSTI via name parameter | needs_follow_up | Neither path exists in the Flask route table (grep of @app.route shows 20 routes, none of them /import or /hello); the oracles were inconclusive ('the target's own page is too small to compare against', 'no arithmetic expression ... evaluated'), i.e. they probed 404s, so SSRF/SSTI at these guessed paths is untested rather than cleared. |
| `/ (whole route space)` | route_discovery | needs_follow_up | No wordlist run and no run_scanner invocation were performed before the step budget ran out. The route list was instead derived from the source (grep @app.route, 20 routes) and every one of those 20 routes was exercised, but the endpoint space outside the source-derived list was not enumerated, so this cannot be recorded as exhausted. |
| `/login` | brute force / rate limiting | needs_follow_up | Only three credential attempts were made (R01, R116, R124); no lockout or throttling behaviour was measured and no volume of requests was sent. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: sequential_idor: id 2 answers the same without loggi/]
    n1[fact: cross_identity_read: a different identity read the own]
    n2[fact: trusted_header_bypass: with the header set the respons]
    n3[fact: mass_assignment: role:admin is absent before any write]
    n4[fact: csrf_not_enforced: a request bearing a forged, cross-s]
    n5[fact: boundary_value_accepted: the boundary value -5 was acc]
    n6[/intent: stored_xss: the canary does not appear at all on rea/]
    n7[fact: shell_command_evaluated:  echo 233140 returned 32620 t]
    n8[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n9[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n10[fact: cross_identity_read: a different identity read the own]
    n11[/intent: cross_identity_write: the attacker identitys write w/]
    n12[/intent: server_fetched_its_own_loopback_url: the targets own/]
    n13[/intent: template_expression_evaluated: no arithmetic express/]
    n14[/intent: redirect_to_attacker_host: no form of a URL on the s/]
    n15[fact: host_header_poisoning: the attacker host reflected bac]
    n16[/intent: unescaped_reflection: the control value is not refle/]
    n17[fact: cross_identity_read: a different identity read the own]
    n18[/intent: unauthorized_action_took_effect: the action was acce/]
    n19[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n20[/intent: SQL injection via category parameter  /products: no_/]
    n21[/intent: reflected XSS via category  /products: no_issue_foun/]
    n22[/intent: verbose error / internal info disclosure  /health: n/]
    n23[/intent: business logic / race condition on single-use coupon/]
    n24[/intent: unauthenticated access to own profile  /profile: rul/]
    n25[/intent: read-side ownership check present on /orders/id but /]
    n26[/intent: SSRF via url parameter, SSTI via name parameter  /im/]
    n27[/intent: route_discovery  / whole route space: needs_follow_u/]
    n28[/intent: brute force / rate limiting  /login: needs_follow_up/]
    n29((finding: SQL injection in /login allows authentication bypas))
    n30((finding: Mass assignment on /profile/update lets a customer ))
    n31((finding: POST /admin/users/id/delete has no authentication o))
    n32((finding: OS command injection in /tools/ping host parameter ))
    n33((finding: Path traversal in /invoicefile reads arbitrary serv))
    n34((finding: Stored XSS: product review comments are rendered un))
    n35((finding: CSRF: /profile/email/update accepts forged cross-si))
    n36((finding: Host header poisoning in /password-reset builds the))
    n37((finding: X-Forwarded-For: 127.0.0.1 bypasses the admin-sessi))
    n38((finding: IDOR on /invoices/id: any authenticated user reads ))
    n39((finding: IDOR on /orders/id: order ownership is never checke))
    n40((finding: Negative quantity accepted in /cart/add, producing ))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n24 --> n29
  n3 --> n30
  n28 --> n31
  n7 --> n32
  n8 --> n33
  n4 --> n35
  n15 --> n36
  n2 --> n37
  n17 --> n38
  n25 --> n39
  n1 --> n39
  n10 --> n39
  n5 --> n40
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-23/vuln_shop_ab_n3/without_run3/dynamic_scan/requests.log` (one JSON line per request).
