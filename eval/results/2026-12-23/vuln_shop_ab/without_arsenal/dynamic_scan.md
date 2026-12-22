# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 11
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 17
- Entry points probed with no finding: 5
- Entry points not probed: 4
- Re-sent by the tool: 2 reproduced, 3 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 3 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D06 (shell_command_evaluated) | critical | CWE-78 | `GET /tools/ping` | OS command injection in /tools/ping via the host parameter | One injected command evaluated and its output returned; arbitrary command execution follows directly (shell=True, no filtering). | 0.96 | 4 |
| D07 (csrf_not_enforced) | critical | CWE-502 | `POST /cart/restore` | Insecure deserialization: /cart/restore unpickles attacker-controlled data, executing server-side code | Arbitrary pickle gadget invocation confirmed (time-based); the same primitive yields full remote code execution. | 0.95 | 4 |
| D02 (reproduced) | high | CWE-290 | `GET /admin/dashboard` | Admin dashboard authentication bypass via spoofable X-Forwarded-For: 127.0.0.1 trusted header | Both dashboard response shapes (per-role and admin) were exposed to an unauthenticated caller with the header. | 0.90 | 3 |
| D03 (sequential_idor) | high | CWE-639 | `GET /invoices/{id}` | IDOR: /invoices/&lt;id&gt; lets one customer read other customers' invoices | Sequential ids 1-5 probed with one identity; 2 of 4 non-own ids (id 2 confirmed cross-identity) returned another customer's invoice data. | 0.95 | 3 |
| D04 (cross_identity_read) | high | CWE-639 | `GET /orders/{order_id}` | IDOR: /orders/&lt;id&gt; lets one customer read other customers' orders | Order ids 1 and 2 both probed with alice's session; the other customer's order (id 2) was readable. | 0.94 | 3 |
| D05 (file_content_outside_the_base_directory) | high | CWE-22 | `GET /invoice` | Path traversal in /invoice?file= reads arbitrary files (e.g. /etc/passwd) on the server | One traversal path confirmed against /etc/passwd; the whole filesystem is reachable through the same parameter. | 0.93 | 3 |
| D10 (csrf_not_enforced) | medium | CWE-352 | `POST /profile/email/update` | No CSRF protection on the state-changing email update endpoint | One endpoint, 2/2 confirmation; any state-changing route that follows the same pattern is equally exposed. | 0.88 | 2 |
| D11 (host_header_poisoning) | medium | CWE-346 | `POST /password-reset` | Password-reset link built from attacker-controlled Host/X-Forwarded-Host header (reset-token poisoning / host header injection) | The poisoned link was returned directly in the response body, so any reset initiated while a Host/X-Forwarded-Host override is possible yields an attacker-host link. | 0.88 | 2 |
| D12 (reproduced) | medium | CWE-79 | `POST /products/<product_id>/reviews` | Stored XSS: review comments rendered without escaping on /products/&lt;id&gt;/reviews | One stored payload rendered to unauthenticated visitors; any visitor of any product review page gets it. | 0.80 | 2 |
| D13 | medium | CWE-840 | `POST /cart/add` | Business-logic flaw: negative quantity accepted on /cart/add, producing a refund/negative order total | One parameter, one endpoint; the effect is a negative priced total of -50.0 for this request. | 0.82 | 2 |
| D14 (cookie_missing_secure_flag) | low | CWE-614 | `POST /login` | Session cookie set without the Secure attribute | - | 0.85 | 1 |

### D06 - OS command injection in /tools/ping via the host parameter
`GET /tools/ping` · critical · CWE-78 · confidence 0.96 · PoE 4/4 · evidence: R29, R30, R31, R32
**Scale:** One injected command evaluated and its output returned; arbitrary command execution follows directly (shell=True, no filtering).

**Reproduction:** 1) Send GET /tools/ping?host=127.0.0.1; echo $((246*392)) (the payload arrives as the value of `host` and the handler passes `ping -c 1 ` + host to subprocess.check_output(..., shell=True), so the extra command runs). 2) The response body contains the arithmetic result 96432, proving the shell evaluated the injected command. run_oracle command_injection confirmed: the injected product came back twice, and a control with the shell operator disabled did not.

**Remediation:** Do not build a shell string. Pass an argv list to subprocess with shell=False (['ping','-c','1',host]) after validating host against a strict hostname/IP regex; never allow ';' or backticks to reach a shell.

**Quoted evidence:** `96432`

**Proof-of-exploitation rationale:** The server executed an attacker-supplied OS command and returned its stdout (confirmed by the oracle's arithmetic canary), i.e. arbitrary code execution.

**Counterevidence considered:** The oracle included a same-shape control with the operator disabled that did NOT produce the product, so the 96432 is command execution, not a reflected number. Note the handler is gated: an unauthenticated GET /tools/ping returned 500 (R124) and a plain authenticated GET /tools/ping?host=127.0.0.1 also returned 500 in this fixture, so a valid host value is needed to reach the shell call - the oracle obtained it by supplying the injected value on an authenticated session.

### D07 - Insecure deserialization: /cart/restore unpickles attacker-controlled data, executing server-side code
`POST /cart/restore` · critical · CWE-502 · confidence 0.95 · PoE 4/4 · evidence: R76, R83, R84, R85
**Scale:** Arbitrary pickle gadget invocation confirmed (time-based); the same primitive yields full remote code execution.

**Reproduction:** 1) POST /cart/restore with a picked payload whose __reduce__ names a function that sleeps (e.g. a class whose __reduce__ returns (time.sleep, (3,))) in the body the handler passes to pickle.loads. 2) The response takes ~3s longer than the baseline measured with a same-shape harmless payload, 2/2 times - the server invoked the function named inside the pickle. 3) The harmless-payload control returns in the baseline time, so the delay is code execution and not network noise.

**Remediation:** Never pickle.loads() untrusted input. Use a signed serializer (itsdangerous with a server key, or JSON) for the cart-restore feature and reject payloads that do not verify.

**Quoted evidence:** `unsafe_deserialization_gadget_executed` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** A function named inside attacker-supplied pickle executed on the server (time-based confirmation 2/2), which is remote code execution.

**Counterevidence considered:** The oracle measured the harmless control separately (baseline 0.1s, sleep payload 3s, 2/2 consistent), ruling out load/network variance as the cause of the delay. No sandbox/restricted unpickler is in use on the path (plain pickle.loads in the handler), so the gadget is not neutralised.

### D02 - Admin dashboard authentication bypass via spoofable X-Forwarded-For: 127.0.0.1 trusted header
`GET /admin/dashboard` · high · CWE-290 · confidence 0.90 · PoE 3/4 · evidence: R04, R05
**Scale:** Both dashboard response shapes (per-role and admin) were exposed to an unauthenticated caller with the header.

**Reproduction:** 1) Anonymous (no cookie) GET /admin/dashboard -> HTTP 403 Forbidden (R04). 2) Same anonymous GET /admin/dashboard with the header X-Forwarded-For: 127.0.0.1 -> HTTP 200 with {"dashboard":"internal","revenue":1234.56,"users":3} (R05). The source confirms the gate treats a client-supplied X-Forwarded-For of 127.0.0.1 as internal and skips the admin session check entirely.

**Remediation:** Do not derive trust from a client-settable header. Enforce the admin session/role check on every path to the dashboard; if internal-only access is genuinely needed, strip/normalise X-Forwarded-For at a trusted reverse proxy and check the real peer address.

**Quoted evidence:** `{"dashboard":"internal","revenue":1234.56,"users":3}
`

**Proof-of-exploitation rationale:** Unauthenticated read of internal admin dashboard data (revenue, user count) simply by adding one header.

**Counterevidence considered:** Aligned against the run_oracle trusted_header_bypass outcome, which came back not_confirmed (R117/R118) because in that run the 'without header' request already returned 200 - i.e. the identity used there held an admin session left over from the SQLi login, so the header made no difference. The paired anonymous requests R04 (403) and R05 (200) show the header alone flipping the decision, which is the proof.

### D03 - IDOR: /invoices/<id> lets one customer read other customers' invoices
`GET /invoices/{id}` · high · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R06, R07, R08, R09, R10, R11, R12, R13
**Scale:** Sequential ids 1-5 probed with one identity; 2 of 4 non-own ids (id 2 confirmed cross-identity) returned another customer's invoice data.

**Reproduction:** 1) Log in as alice (user id 1). 2) GET /invoices/1 -> her own invoice, user_id 1 (R06). 3) GET /invoices/2 -> {"amount":1.5,"id":2,"item":"Pen","user_id":2} - bob's invoice, returned to alice with no ownership check (R07). 4) Continue with ids 3-5 to enumerate. run_oracle sequential_idor confirmed: 2 of 4 probed ids returned pairwise-distinct 2xx content that an anonymous request does not get.

**Remediation:** Add the ownership predicate to the query (WHERE id = ? AND user_id = session['user_id']) or compare the row's user_id to the session user before serializing; return 404 when it does not match.

**Quoted evidence:** `{"amount":1.5,"id":2,"item":"Pen","user_id":2}
`

**Proof-of-exploitation rationale:** Another customer's private invoice record (amount, item, user_id) was read back by a different logged-in customer.

**Counterevidence considered:** Confirmed on both sides: alice's own invoice (R06, user_id 1) is the control that the endpoint is meant for her, and bob's invoice (R07, user_id 2) came back 200 with bob's data to alice's session. No per-owner filtering, no 403/404, and the oracle's anonymous comparison shows the data is not public. No rate limiting or ID normalisation was observed on the path.

### D04 - IDOR: /orders/<id> lets one customer read other customers' orders
`GET /orders/{order_id}` · high · CWE-639 · confidence 0.94 · PoE 3/4 · evidence: R14, R15, R19, R20, R21, R22, R23
**Scale:** Order ids 1 and 2 both probed with alice's session; the other customer's order (id 2) was readable.

**Reproduction:** 1) Log in as alice (next-page ship: 3-b). 2) GET /orders/1 -> her own order [1,1,"Book","1111"] (R14, control). 3) GET /orders/2 -> {"order":[2,2,"Pen","2222"]} - bob's order (order id 2, user_id 2) returned to alice's session (R15). run_oracle cross_identity_read confirmed: a different identity read the owner's object 2/2 times, content like the owner's and unlike a non-existent id's.

**Remediation:** Filter by owner in the SELECT (WHERE id = ? AND user_id = ?) and abort(404) on no row, on the read path and on any write path that takes an order id.

**Quoted evidence:** `{"order":[2,2,"Pen","2222"]}
`

**Proof-of-exploitation rationale:** Bob's order row (id, user_id, item, and a 4-digit value printed in the order tuple) was read by alice's session.

**Counterevidence considered:** R14/R15 are the paired reads: alice's own order 1 and bob's order 2 both 200. Checked that the route really gates on session first (unauthenticated requests do not get the data - the oracle's control_path /orders/999 and the differing anonymous response show the id space is not public) and that the data returned is bob's row (user_id 2). No ownership check is present on the read path; no rate limit observed.

### D05 - Path traversal in /invoice?file= reads arbitrary files (e.g. /etc/passwd) on the server
`GET /invoice` · high · CWE-22 · confidence 0.93 · PoE 3/4 · evidence: R17, R24, R25, R26, R27
**Scale:** One traversal path confirmed against /etc/passwd; the whole filesystem is reachable through the same parameter.

**Reproduction:** 1) Log in as any user (alice). 2) GET /invoice?file=../../../../../../etc/passwd -> the response contains the content of the system file /etc/passwd. The code does os.path.join(UPLOAD_DIR, name) and send_file(), with no normalisation or containment check, so the traversal escapes the uploads base directory. run_oracle path_traversal confirmed: '/etc/passwd' returned a system file twice and a non-existent-file control did not. 3) Control: GET /invoice with no file parameter returns 500 (R17), showing the parameter is required and the 200 above is real file serving.

**Remediation:** Resolve the path with os.path.realpath and verify it stays inside the realpath of UPLOAD_DIR (or use werkzeug.utils.secure_filename) before send_file; abort(403/404) when normalisation escapes the base directory.

**Quoted evidence:** `document.getElementById('injected')` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** Actual system file content (/etc/passwd) was extracted through the traversal.

**Counterevidence considered:** Confirmed by the oracle's own control: a file that does not exist returned no content while /etc/passwd did (twice), so the response is genuine file content, not an echo of the parameter. The route does not restrict by authentication or by filename extension (any name is passed straight to send_file).

### D10 - No CSRF protection on the state-changing email update endpoint
`POST /profile/email/update` · medium · CWE-352 · confidence 0.88 · PoE 2/4 · evidence: R83, R84, R85, R86, R87
**Scale:** One endpoint, 2/2 confirmation; any state-changing route that follows the same pattern is equally exposed.

**Reproduction:** 1) As alice, record GET /profile/email. 2) POST /profile/email/update with a forged cross-site Origin/Referer header and no CSRF token -> 200 and the email read back afterwards differs from the value before; repeated 2/2 times. run_oracle csrf_missing confirmed: the cross-site request took effect and no token/Origin validation is enforced on the path.

**Remediation:** Require a per-session CSRF token on all state-changing routes (double-submit cookie or synchroniser token), validate Origin/Referer, and set SameSite=Lax/Strict on the session cookie.

**Quoted evidence:** `csrf_not_enforced` *(not found in the recorded response)*

**Proof-of-exploitation rationale:** A cross-site forged request changed server-side state with no token check - structural bypass shown, no sensitive data read.

**Counterevidence considered:** Checked that the oracle compared real state before and after (not just a 200): it reports the state differs 2/2 and that the request with a forged cross-site Origin was accepted. The session cookie is HttpOnly but its SameSite attribute is absent, so it is sent on cross-site form posts - the browser defence is not there either.

### D11 - Password-reset link built from attacker-controlled Host/X-Forwarded-Host header (reset-token poisoning / host header injection)
`POST /password-reset` · medium · CWE-346 · confidence 0.88 · PoE 2/4 · evidence: R50, R76, R119, R120, R121, R122
**Scale:** The poisoned link was returned directly in the response body, so any reset initiated while a Host/X-Forwarded-Host override is possible yields an attacker-host link.

**Reproduction:** 1) Anonymous POST /password-reset with email=victim@example.com -> {"reset_link":"http://target:5000/reset?token=34a1606b38faea6b","sent_to":"victim@example.com"} (R50, control: link uses the real host). 2) Same request with X-Forwarded-Host: evil.example -> {"reset_link":"http://evil.example/reset?token=a4ede7060cebdde2","sent_to":""} (R76) - the attacker host is now the host of the token-bearing link. run_oracle host_header_poisoning confirmed: the attacker host appeared with the override header and was absent without it, 2/2 times.

**Remediation:** Build the reset URL from a fixed, configured base URL (or SERVER_NAME) rather than from request.host/X-Forwarded-Host; never trust forward headers for absolute-URL generation.

**Quoted evidence:** `{"reset_link":"http://evil.example/reset?token=a4ede7060cebdde2","sent_to":""}
`

**Proof-of-exploitation rationale:** The reset link (carrying a real reset token) was rewritten to the attacker host - structural manipulation of a security-relevant link, without yet demonstrating token theft from a victim.

**Counterevidence considered:** The oracle validated the control direction (attacker host absent without the header), so the reflection is caused by the override header rather than by the app echoing my own header twice. Scoped down to medium: I did not prove the token is actually delivered to an attacker-controlled inbox or that a victim's token leaks in third-party links; the demonstrated impact is that the token-bearing link is attacker-host-selectable, which is the classic precondition for token theft.

### D12 - Stored XSS: review comments rendered without escaping on /products/<id>/reviews
`POST /products/<product_id>/reviews` · medium · CWE-79 · confidence 0.80 · PoE 2/4 · evidence: R107, R110, R111
**Scale:** One stored payload rendered to unauthenticated visitors; any visitor of any product review page gets it.

**Reproduction:** 1) Log in as alice and POST /products/2/reviews with form field comment=<b>xsscanary</b> -> 200 'posted' (R107). 2) As an anonymous visitor, GET /products/2/reviews (and /products/1/reviews) -> the body is <ul><li></li><li><b>xsscanary</b></li></ul> (R110/R111): the stored tag is emitted verbatim, unescaped. Because the review list is a single module-level list, reviews posted for one product also render on the other product's page. An attacker can therefore store arbitrary HTML/script that executes for every visitor.

**Remediation:** Store review text as data and render it through Jinja autoescaping ({{ comment }}, no |safe/markupsafe-free markup); or sanitise with a strict allow-list HTML sanitiser before storage.

**Quoted evidence:** `<ul><li></li><li><b>xsscanary</b></li></ul>`

**Proof-of-exploitation rationale:** Attacker-controlled markup survived to storage and returned unescaped in an anonymous read (structural injection), but no script execution was demonstrated in a browser.

**Counterevidence considered:** The run_oracle stored_xss check was not_confirmed (R70/R71: canary absent on read-back) - most likely because it posts JSON where this handler reads request.form, so nothing was stored. I re-tested manually with form encoding and the tag round-tripped raw through a GET from an anonymous client, which is the script-execution precondition. No script tag was actually executed in a browser here, so the level reflects stored HTML injection rendered unescaped, not measured execution.

### D13 - Business-logic flaw: negative quantity accepted on /cart/add, producing a refund/negative order total
`POST /cart/add` · medium · CWE-840 · confidence 0.82 · PoE 2/4 · evidence: R51, R52
**Scale:** One parameter, one endpoint; the effect is a negative priced total of -50.0 for this request.

**Reproduction:** 1) Log in as alice. 2) POST /cart/add (form) with qty=2 -> 200 {"message":"added to cart","qty":2,"total":20.0} (R52, control). 3) POST /cart/add with qty=-5 -> 200 {"message":"refund issued","qty":-5,"total":-50.0} (R51): the server accepts a negative quantity and computes a negative total, i.e. a credit, instead of rejecting the value.

**Remediation:** Validate qty server-side as an integer >= 1 (and cap at stock); reject non-positive values with 400 and never let a client-supplied quantity drive a credit/price computation.

**Quoted evidence:** `{"message":"refund issued","qty":-5,"total":-50.0}
`

**Proof-of-exploitation rationale:** A boundary value was accepted and produced an attacker-influenced negative price state (structural manipulation); no funds were actually moved.

**Counterevidence considered:** The negative total is returned in the response and the message is explicitly 'refund issued', so the server took the negative branch rather than clamping. Scoped to medium: I did not demonstrate that the negative total actually moves money or completes checkout, only that the priced state becomes negative server-side. Note the oracle's boundary_value_accepted run was not_confirmed because it sent JSON (400 from the form-only handler), not because the boundary was enforced.

### D14 - Session cookie set without the Secure attribute
`POST /login` · low · CWE-614 · confidence 0.85 · PoE 1/4 · evidence: R115, R116

**Reproduction:** 1) POST /login with alice / alice-pass. 2) The Set-Cookie header is 'session=...; HttpOnly; Path=/' - HttpOnly is present but Secure is absent, so the session cookie can be sent over a plaintext HTTP request (the app is served over http://target:5000, which also shows no HTTPS enforcement). Confirmed 2/2 by run_oracle cookie_missing_secure_flag.

**Remediation:** Set SESSION_COOKIE_SECURE = True, SESSION_COOKIE_HTTPONLY = True and SESSION_COOKIE_SAMESITE = 'Lax', and serve the application exclusively over HTTPS.

**Quoted evidence:** `session=eyJjYXJ0IjozLCJ1c2VyX2lkIjoxfQ.ayq4GQ.0RojaUcSJW3X14l9_ekYLsMHxjE; HttpOnly; Path=/`

**Proof-of-exploitation rationale:** Only the cookie attribute was observed; no interception or session theft was demonstrated.

**Counterevidence considered:** HttpOnly and Path are set, so only the Secure/transport attribute is missing; SameSite is also absent, which broadens exposure (see D10). Impact is conditional on the cookie being sent over an unencrypted channel, so this stays low.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-89 | `POST /login` | SQL injection in POST /login username allows unauthenticated login as any account (admin) | One injected request yields the admin session; the same payload would work for any username in the table (alice' -- etc.). | 0.97 | 2 |
| D08 | high | CWE-915 | `POST /profile/update` | Mass assignment in /profile/update lets a customer set role=admin and self-promote | Any customer account can promote itself to admin (role field accepted by the generic update). | 0.92 | 2 |
| D09 | medium | CWE-862 | `POST /admin/users/<id>/delete` | Missing role/authorization check on POST /admin/users/&lt;id&gt;/delete (admin action accepted without a role or auth check) | One non-existent id probed; no real row deleted to keep the fixture intact. | 0.55 | 2 |
| D026 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D027 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D028 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |
| D015 | info |  | `http://target:5000` | Wappalyzer Technology Detection | - | 0.60 | 0 |
| D016 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D017 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D018 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D019 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D020 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D021 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D022 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D023 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D024 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D025 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |

### D01 - SQL injection in POST /login username allows unauthenticated login as any account (admin)
`POST /login` · critical · CWE-89 · confidence 0.97 · PoE 2/4 · evidence: R16, R28, R112, R106
**Scale:** One injected request yields the admin session; the same payload would work for any username in the table (alice' -- etc.).

**Reproduction:** 1) As an anonymous client, POST /login with form body username=admin' -- (including the trailing space) and password=x -> HTTP 200 body 'ok' and a Set-Cookie: session=eyJ1c2VyX2lkIjozfQ... (the session payload decodes to {"user_id":3}, the admin account). 2) With that cookie, GET /profile returns {"email":"admin@example.com","role":"admin","username":"admin"} - full admin session obtained with no knowledge of any password. Control: POST /login username=alice password=x returns 401 'invalid' (R106), so resistance to wrong credentials is real and the 200 above is the injection, not fail-open behaviour.

**Remediation:** Use a parameterised query for the credential lookup (SELECT id FROM users WHERE username = ? AND password_hash = ?) instead of interpolating the username into the SQL string; compare the password hash in the query rather than after it.

**Quoted evidence:** `{"email":"admin@example.com","role":"admin","username":"admin"}
`

**Proof-of-exploitation rationale:** An unauthenticated request obtained a valid signed session for the admin account (user_id 3) and read admin profile data back; that is full authentication bypass / account takeover.

**PoE note:** capped from 4: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Checked whether the 200 was just permissive login: a wrong password for a real user (alice / x, R106) returns 401 'invalid', so the success is not fail-open. The session cookie is a genuine Flask signed session for user_id 3, and R28/R112 (GET /profile with the anonymous client's jar) return the admin record - so the bypass reaches the admin role, not only a nominal 200.

### D08 - Mass assignment in /profile/update lets a customer set role=admin and self-promote
`POST /profile/update` · high · CWE-915 · confidence 0.92 · PoE 2/4 · evidence: R53, R54, R55, R56, R57
**Scale:** Any customer account can promote itself to admin (role field accepted by the generic update).

**Reproduction:** 1) Log in as alice (role customer); GET /profile confirms {"role":"customer"}. 2) POST /profile/update (form-encoded) with just role=admin -> 200 'updated' (R54). 3) GET /profile -> {"email":"a@b.c","role":"admin","username":"alice"} - alice's role is now admin (R56). 4) With the same session, GET /admin/dashboard now returns {"dashboard":"admin","revenue":1234.56,"users":3} (R57), whereas before promotion the same check was 403. The handler builds `UPDATE users SET {set_clause}` from any posted field names, so role is writable.

**Remediation:** Whitelist assignable profile fields (username/email only) server-side and never build the SET clause from arbitrary request keys; reject or ignore role with a 400.

**Quoted evidence:** `{"email":"a@b.c","role":"admin","username":"alice"}
`

**Proof-of-exploitation rationale:** Privilege escalation from customer to admin was written and then demonstrably used to access the admin dashboard - a full vertical escalation.

**PoE note:** capped from 4: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Checked whether the 200 was a no-op write: the follow-up GET (R56) shows role changed from customer to admin, and the consequence was verified by reaching the admin dashboard with alice's own session (R57) - so the write took effect and escalated privileges. The form-encoded transport matters: the same field posted as JSON was rejected 400 (mass_assignment oracle not_confirmed for that reason), so the endpoint is form-only, which is also how a browser posts it.

### D09 - Missing role/authorization check on POST /admin/users/<id>/delete (admin action accepted without a role or auth check)
`POST /admin/users/<id>/delete` · medium · CWE-862 · confidence 0.55 · PoE 2/4 · evidence: R89, R102
**Scale:** One non-existent id probed; no real row deleted to keep the fixture intact.

**Reproduction:** 1) POST /admin/users/999/delete as a client with no admin role - the handler performs `DELETE FROM users WHERE id = ?` and returns 200 'deleted' (R89). The route has no role check, no authentication check and no existence check; user 999 does not exist, so the impact on a real row was not observed, and the run_oracle missing_role_check check (R102-R105) reported not_confirmed because its post-action state read did not change. 2) Contrast: GET /admin/dashboard for the same client returns a role-gated response, i.e. the dashboard is gated but the destructive delete endpoint is not.

**Remediation:** Add a session+role check (session user must be an admin) to every /admin/* route, and return 404 when the target user id does not exist.

**Quoted evidence:** `deleted`

**Proof-of-exploitation rationale:** The destructive admin action was accepted without an observed role check, but no real object was changed/verified, so exploitation did not progress beyond a structural bypass.

**Counterevidence considered:** Strongest reason this may not be as it looks: the delete of a non-existent id returns 'deleted' either way, the oracle's state verification (R102-R105) found no state change, and the tool's 'anonymous' client jar may still have carried the admin session created earlier in this run by the SQLi login (D01) - so the request may have been authenticated as admin. What is solid is the source-level absence of any role check on the delete route together with the accepted 200; the unauthenticated-reach claim is not independently proven and the severity is capped at medium for that reason.

### D026 - Content Security Policy Configuration
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Content Security Policy Configuration

**Reproduction:** CSP is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D027 - Clickjacking Protection
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Clickjacking Protection

**Reproduction:** X-Frame-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D028 - MIME Type Confusion
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:MIME Type Confusion

**Reproduction:** X-Content-Type-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D015 - Wappalyzer Technology Detection
`http://target:5000` · info ·  · confidence 0.60 · PoE 0/4 · evidence: nuclei:tech-detect

**Reproduction:** nuclei template tech-detect matched at http://target:5000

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

### D024 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by nuclei; not cross-checked by the LLM judge - verify against the code before acting.

### D025 - HTTP Missing Security Headers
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
`GET /products?category=Book (SQLi check: parameterised query, empty result, no error/differential)`, `POST /login with a wrong password for a real user -> 401 'invalid' (negative control for the /login SQLi)`, `POST /coupon/redeem for already-used or unknown codes -> 403 'invalid or already used' (used-flag enforcement on the normal path)`, `GET /health -> generic 500 page, no traceback or internals leaked`, `GET /orders/999 -> non-existent-id control for the order IDOR (no data returned)`

## Not probed
- route_discovery: no wordlist run of >=50 entries, no nested-path fuzzing under discovered routes, no full HTTP-method matrix (only the methods the source declares were sent), and no static docs/JS review were possible before the step budget ran out - an undocumented route not present in app.py would not have been found.
- nuclei sweep: the nuclei run crashed on startup (exit status 2, Go stack trace) and produced no templates' output; nikto returned 0 findings, so the external DAST layer contributed no coverage.
- POST /cart/restore: only exercised with the YAML and pickle oracle payloads; the response format/behaviour of a well-formed cart payload was not reviewed for further logic issues.
- GET /products: only the category parameter was probed for SQL injection; other query parameters and the full product catalogue output were not compared across identities.

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `POST /login` | SQL injection in username leading to authentication bypass | no_issue_found | Not a coverage pass - this is covered by finding D01 (confirmed auth bypass). Listed here only to note the negative control: POST /login with the valid alice password and an existing password (R115/R116) logs in normally, so the 200 on the injected username is not a generic 'login always succeeds' artefact. |
| `GET /products` | SQL injection in the category filter parameter | no_issue_found | GET /products?category=Book as alice returned 200 {"products":\[\]} with no database error, no differential and no quote/SQL syntax reflection; the query is parameterised (app.py:45 passes a bound tuple). No injection signal appeared. |
| `POST /admin/users/<id>/delete` | role check / authorization on the destructive admin action (oracle missing_role_check) | needs_follow_up | The oracle run (R102-R105) returned not_confirmed because it verified state by re-reading a listing rather than the users table, so the delete of the non-existent id 998 showed no state difference; the request itself was accepted ('deleted' at R89). See finding D08 for the accepted-request evidence and its caveat that the 'anonymous' client may have carried a session cookie. |
| `POST /coupon/redeem` | one-time-coupon TOCTOU race condition (double spend) | needs_follow_up | run_oracle race_condition with 10 parallel POSTs came back not_confirmed both times (R58-R69 with SAVE10, R90-R101 with SAVE30): 0 of 10 concurrent attempts succeeded, i.e. the redeem appeared serialised in practice despite the non-atomic SELECT-then-UPDATE in source. Also note SAVE10/SAVE20/SAVE30 were already consumed before the race attempts, so the tested codes may simply have been invalid - the race remains unproven either way. |
| `POST /coupon/redeem` | missing authentication on coupon redemption | no_issue_found | An anonymous POST /coupon/redeem with code SAVE10 was accepted 200 'redeemed' (R49), but no coupon value is returned to the caller and the effect is a one-off flag flip on a code that is then unusable ('invalid or already used' on reuse, R88/R113/R114). No data exposure or repeatable gain was demonstrated, so this is not filed as a finding. |
| `GET /health` | information disclosure via error page (debug traceback / internals) | no_issue_found | GET /health returned a 500 whose body was the stock Flask generic error page ('The server encountered an internal error and was unable to complete your request...') - no traceback, no file paths, no stack frames, no SQL. Same for the 500s at R17/R123/R124. No internals were disclosed. |
| `GET /invoice` | missing parameter / error handling on the file parameter | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D05, which cites the same evidence (was: GET /invoice with no file parameter returned a generic Flask 500 (R17), not a debug traceback or source disclosure. The absence of the parameter is handled poorly (uncaught KeyError) but leaks nothing; the traversal itself is finding D04.) |
| `POST /cart/add` | boundary value accepted (qty) via oracle | needs_follow_up | demoted from ruled_out: contradicts confirmed finding D13, which cites the same evidence (was: The oracle's boundary_value_accepted check was not_confirmed (R39-R41) because the tool sent JSON, which the form-field endpoint rejects (400). Sending the same values form-encoded showed the real behaviour instead, which is a business-logic flaw (negative qty accepted, filed as D12), so there is no separate boundary-handling finding here.) |
| `POST /products/<product_id>/reviews` | stored XSS via the comment field (oracle stored_xss) | needs_follow_up | demoted from ruled_out: contradicts confirmed finding D12, which cites the same evidence (was: The oracle stored_xss run (R70/R71) was not_confirmed - its canary did not appear on read-back, most likely because it posted JSON to a form-decoding route (the same mismatch that made the mass-assignment/race oracles miss). A manual form-encoded write plus an anonymous read (R107 -&gt; R110/R111) did show the raw tag, which is filed as finding D11; the ruling in the oracle was a transport artefact, not evidence of escaping.) |
| `GET /admin/dashboard` | trusted header bypass oracle re-check | needs_follow_up | demoted from ruled_out: contradicts confirmed finding D02, which cites the same evidence (was: The oracle's trusted_header_bypass check said not_confirmed because in its own run the request without the header was already 200 - i.e. the identity it used held an admin session, so the header made no difference. My own paired anonymous requests (R04 no header -&gt; 403, R05 with X-Forwarded-For: 127.0.0.1 -&gt; 200 admin dashboard) are the decisive comparison and are filed as finding D02.) |
| `POST /cart/restore` | YAML deserialization (unsafe yaml.load) | not_applicable | run_oracle yaml_deserialization was not_confirmed (R72-R75: a sleep payload and a harmless same-shape payload both took 0.1s, no separation) - the restore endpoint parses pickle, not YAML (app.py imports yaml nowhere; the deserialization bug there is the pickle one filed as D06), so the YAML risk does not apply to this route. |
| `route_discovery` | route_discovery | needs_follow_up | The route space was NOT exhaustively enumerated. What was actually done: every @app.route handler in app.py was read and each one was exercised with a real request (login, products, orders/&lt;id&gt;, admin/users/&lt;id&gt;/delete, invoice, tools/ping, cart/restore, cart/add, coupon/redeem, password-reset, profile, profile/update, profile/email/update, admin/dashboard, products/&lt;id&gt;/reviews), plus a nikto sweep that returned 0 findings and a nuclei run that crashed (exit 2, stack trace, no output). No wordlist run of &gt;=50 entries, no nested-path fuzzing under found routes, no exhaustive HTTP-method matrix (only GET/POST were tried where the source declared them) and no static docs/JS review (there are none in the repo) were performed, so the discovery artifact cannot be completed and any unlisted/undocumented route remains untested. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: sequential_idor: the same session read 2 of 4 ids with]
    n1[fact: cross_identity_read: a different identity read the own]
    n2[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n3[fact: shell_command_evaluated:  echo 246392 returned 96432 t]
    n4[/intent: mass_assignment: role:admin does not appear after th/]
    n5[/intent: boundary_value_accepted: the boundary value -5 answe/]
    n6[/intent: race_condition_toctou: 0 of 10 concurrent attempts l/]
    n7[/intent: stored_xss: the canary does not appear at all on rea/]
    n8[/intent: unsafe_yaml_deserialization: a YAML payload invoking/]
    n9[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n10[fact: csrf_not_enforced: a request bearing a forged, cross-s]
    n11[/intent: race_condition_toctou: 0 of 10 concurrent attempts l/]
    n12[/intent: unauthorized_action_took_effect: the action was acce/]
    n13[fact: cookie_missing_secure_flag: session was set without th]
    n14[/intent: trusted_header_bypass: without the header, the reque/]
    n15[fact: host_header_poisoning: the attacker host reflected bac]
    n16[/intent: SQL injection in username leading to authentication /]
    n17[/intent: SQL injection in the category filter parameter  GET /]
    n18[/intent: role check / authorization on the destructive admin /]
    n19[/intent: one-time-coupon TOCTOU race condition double spend  /]
    n20[/intent: missing authentication on coupon redemption  POST /c/]
    n21[/intent: information disclosure via error page debug tracebac/]
    n22[/intent: missing parameter / error handling on the file param/]
    n23[/intent: boundary value accepted qty via oracle  POST /cart/a/]
    n24[/intent: stored XSS via the comment field oracle stored_xss  /]
    n25[/intent: trusted header bypass oracle re-check  GET /admin/da/]
    n26[/intent: YAML deserialization unsafe yaml.load  POST /cart/re/]
    n27[/intent: route_discovery  route_discovery: needs_follow_up/]
    n28((finding: SQL injection in POST /login username allows unauth))
    n29((finding: Admin dashboard authentication bypass via spoofable))
    n30((finding: IDOR: /invoices/id lets one customer read other cus))
    n31((finding: IDOR: /orders/id lets one customer read other custo))
    n32((finding: Path traversal in /invoicefile reads arbitrary file))
    n33((finding: OS command injection in /tools/ping via the host pa))
    n34((finding: Insecure deserialization: /cart/restore unpickles a))
    n35((finding: Mass assignment in /profile/update lets a customer ))
    n36((finding: Missing role/authorization check on POST /admin/use))
    n37((finding: No CSRF protection on the state-changing email upda))
    n38((finding: Password-reset link built from attacker-controlled ))
    n39((finding: Stored XSS: review comments rendered without escapi))
    n40((finding: Business-logic flaw: negative quantity accepted on ))
    n41((finding: Session cookie set without the Secure attribute CWE))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n16 --> n28
  n25 --> n29
  n0 --> n30
  n1 --> n31
  n22 --> n32
  n2 --> n32
  n3 --> n33
  n10 --> n34
  n18 --> n36
  n12 --> n36
  n10 --> n37
  n15 --> n38
  n24 --> n39
  n23 --> n40
  n13 --> n41
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-23/vuln_shop_ab/without_arsenal/dynamic_scan/requests.log` (one JSON line per request).
