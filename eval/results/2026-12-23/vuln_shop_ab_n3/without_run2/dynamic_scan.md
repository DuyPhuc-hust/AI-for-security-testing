# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 13
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 15
- Entry points probed with no finding: 6
- Entry points not probed: 6
- Re-sent by the tool: 3 reproduced, 1 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 4 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-89 | `/login` | SQL injection in POST /login authenticates as admin without knowing the password | - | 0.97 | 4 |
| D04 (shell_command_evaluated) | critical | CWE-78 | `/tools/ping` | OS command injection in GET /tools/ping via the host parameter | - | 0.97 | 4 |
| D08 (mass_assignment) | critical | CWE-915 | `/profile/update` | Mass assignment on POST /profile/update escalates a customer to role=admin and unlocks the admin dashboard | - | 0.97 | 4 |
| D10 (unsafe_deserialization_gadget_executed) | critical | CWE-502 | `/cart/restore` | Insecure pickle deserialization in POST /cart/restore leads to remote code execution | - | 0.95 | 4 |
| D05 (reproduced) | high | CWE-22 | `/invoice` | Arbitrary file read via GET /invoice?file= (absolute paths served outside the application directory) | - | 0.90 | 3 |
| D06 (trusted_header_bypass) | high | CWE-290 | `/admin/dashboard` | Authorization bypass: admin route trusts client-settable X-Forwarded-For header | - | 0.93 | 2 |
| D02 (cross_identity_read) | medium | CWE-639 | `/orders/<int:order_id>` | IDOR: any customer can read another customer's order via GET /orders/&lt;id&gt; | - | 0.96 | 3 |
| D03 (sequential_idor) | medium | CWE-639 | `/invoices/<int:invoice_id>` | Sequential IDOR on GET /invoices/&lt;id&gt; exposes other users' invoices, including the admin credit note | - | 0.95 | 3 |
| D09 (csrf_not_enforced) | medium | CWE-352 | `/profile/email/update` | Missing CSRF protection on POST /profile/email/update - a cross-site form changes the victim's email | - | 0.90 | 2 |
| D12 (reproduced) | medium | CWE-79 | `/products/<int:product_id>/reviews` | Stored XSS: product review comment is stored and rendered unescaped | - | 0.90 | 2 |
| D13 (reproduced) | medium | CWE-306 | `/profile` | Unauthenticated GET /profile and /profile/email return the admin account's profile data | - | 0.88 | 3 |
| D07 (host_header_poisoning) | low | CWE-640 | `/password-reset` | Host header poisoning: password-reset link built from the client-supplied Host/override header | - | 0.85 | 1 |
| D14 (boundary_value_accepted) | low | CWE-20 | `/cart/add` | POST /cart/add accepts a negative quantity, producing a negative line total | - | 0.80 | 2 |

### D01 - SQL injection in POST /login authenticates as admin without knowing the password
`/login` · critical · CWE-89 · confidence 0.97 · PoE 4/4 · evidence: R117, R120

**Reproduction:** POST /login with form body username=admin' --  (note the trailing space) and password=wrong. The response is 200 'ok' with 'Set-Cookie: session=eyJ1c2VyX2lkIjozfQ...' - the session payload base64-decodes to {"user_id":3}, i.e. the admin account, even though the password was a wrong value. Control: POST /login with username=alice and password=wrong-password returns 401 'invalid', so the success is caused by the injected username, not by a permissive login. The handler builds the query with string formatting: "SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'" % (username, pw_hash), so the username field is injectable and the pw_hash comparison is commented out.

**Remediation:** Use a parameterized query (db().execute('SELECT id FROM users WHERE username = ? AND pw_hash = ?', (username, pw_hash))) and drop the string formatting. Do not rely on the password hash comparison being reachable only through SQL.

**Quoted evidence:** `session=eyJ1c2VyX2lkIjozfQ.ayt4-Q.-SSxMjLK5GEXNUFlmkqD_TsMm5o`

**Proof-of-exploitation rationale:** A real admin session cookie (user_id 3) was obtained with a deliberately wrong password, i.e. full account takeover of the admin account, and that session was then used successfully at /admin/dashboard in other probes.

**Counterevidence considered:** Two sql_boolean oracle runs against the same parameter came back not_confirmed, so the injection was not proved by boolean differential - it was proved directly by the successful authentication. The MD5 password hash is still concatenated into the query, so the exploit requires the comment sequence to swallow the AND clause (verified: it does). No rate limiting was observed on /login, so the attack is trivially repeatable, but that was not separately probed.

### D04 - OS command injection in GET /tools/ping via the host parameter
`/tools/ping` · critical · CWE-78 · confidence 0.97 · PoE 4/4 · evidence: R22, R23, R24, R25

**Reproduction:** Send GET /tools/ping?host=127.0.0.1; echo $((459*111)) (the oracle's payload). The response contained 50949 - the arithmetic product computed by the target shell - reproducibly (2/2), while the same syntax with the command separator neutralised did not produce the number. The handler builds the command by string interpolation into subprocess and passes it to a shell.

**Remediation:** Do not invoke a shell. Use subprocess.run(['ping', '-c', '1', host], shell=False) and validate host against a strict hostname/IP allowlist (reject any character outside [A-Za-z0-9.:-]).

**Proof-of-exploitation rationale:** A shell on the server executed an injected command and its output was returned in the HTTP response (arbitrary command execution demonstrated, 2/2).

**Counterevidence considered:** No authentication check was observed on this route in the probes, and no allowlist rejected the metacharacters; the oracle's control (operator disabled) returned without the computed number, so the differential is caused by shell execution rather than by the ping output itself.

### D08 - Mass assignment on POST /profile/update escalates a customer to role=admin and unlocks the admin dashboard
`/profile/update` · critical · CWE-915 · confidence 0.97 · PoE 4/4 · evidence: R57, R58, R59, R60, R61, R86, R114, R115, R116

**Reproduction:** Chain: (1) as alice, GET /admin/dashboard returns 403 Forbidden (R86) - the control showing the privilege boundary. (2) POST /profile/update with form body role=admin returns 200 'updated' (R114). The mass_assignment oracle reports confirmed: the marker '"role":"admin"' is absent before any write and after an ordinary write of the same field, but present after writing the privileged value, 2/2. (3) GET /profile now returns {"email":"alice-csrf@example.com","role":"admin","username":"alice"} (R115) - the privileged value was persisted. (4) GET /admin/dashboard as the same alice session now returns 200 {"dashboard":"admin","revenue":1234.56,"users":3} (R116), where the identical request returned 403 before the write.

**Remediation:** Whitelist the fields the client may change (email, display name) and never interpolate request keys into the SET clause. Update only explicit columns, and never allow 'role' to be set from request data.

**Quoted evidence:** `{"dashboard":"admin","revenue":1234.56,"users":3}`

**Proof-of-exploitation rationale:** A customer escalated her own account to role=admin and then actually retrieved admin-only dashboard data from a route that had returned 403 immediately before the write.

**Counterevidence considered:** The escalation does require an authenticated session (the route rejects anonymous requests with 401), so it is not pre-auth; and the admin dashboard read back only aggregate figures (revenue, user count) rather than user records. The write itself is unrestricted - no server-side role check, no field allowlist, and the UPDATE statement is assembled from the submitted form keys (app.py line 186 builds 'UPDATE users SET {set_clause}').

### D10 - Insecure pickle deserialization in POST /cart/restore leads to remote code execution
`/cart/restore` · critical · CWE-502 · confidence 0.95 · PoE 4/4 · evidence: R123, R124, R125, R126, R127, R128

**Reproduction:** POST a crafted pickle payload to /cart/restore. The insecure_deserialization oracle reports confirmed (unsafe_deserialization_gadget_executed): a pickle payload invoking sleep(3) made the response take 3 seconds longer than the baseline, 2/2 times, while a same-shape harmless payload did not - the server executed a function named inside the attacker-supplied pickle. Only a timing side effect was used, no destructive command.

**Remediation:** Never unpickle client-supplied data. Replace the cart serialization with JSON (json.loads) or a signed, integrity-protected format; if pickle is unavoidable, keep the payload server-side and sign it (itsdangerous).

**Proof-of-exploitation rationale:** A function named in an attacker-supplied pickle was actually executed by the server (3s delay, reproducible 2/2), i.e. code execution.

**Counterevidence considered:** The oracle's proof is a timing differential (sleep) rather than command output, so the demonstration is RCE-by-timing; the payload reached pickle.loads without any integrity check or signature validation on the request body.

### D05 - Arbitrary file read via GET /invoice?file= (absolute paths served outside the application directory)
`/invoice` · high · CWE-22 · confidence 0.90 · PoE 3/4 · evidence: R36, R37

**Reproduction:** Authenticated as alice, GET /invoice?file=/etc/passwd returns 200 with Content-Type application/octet-stream and the body being the real /etc/passwd of the container (starting 'root:x:0:0:root:/root:/bin/bash', followed by daemon/bin/sys/... entries). Control: GET /invoice?file=nonexistent-xyz.txt returns 500, so the endpoint is genuinely opening the path supplied rather than serving a fixed template.

**Remediation:** Do not accept a path from the client. Map an opaque invoice identifier to a server-side filename, resolve it with os.path.realpath and verify the result is inside the intended base directory before send_file; reject absolute paths and any '..' segment.

**Quoted evidence:** `root:x:0:0:root:/root:/bin/bash`

**Proof-of-exploitation rationale:** Real system file content (/etc/passwd with its user list) was returned in the HTTP response to a client-supplied absolute path.

**Counterevidence considered:** The path_traversal_known_file oracle returned not_confirmed with the note that the file is returned when named directly without traversal. That is not a mitigation - it means the endpoint applies no base-directory restriction at all, which is exactly the weakness; the /etc/passwd content in the real response is the proof. The endpoint does require a session (it is reached as alice); no allowlist of permitted filenames was observed.

### D06 - Authorization bypass: admin route trusts client-settable X-Forwarded-For header
`/admin/dashboard` · high · CWE-290 · confidence 0.93 · PoE 2/4 · evidence: R28, R29, R30, R31

**Reproduction:** Send GET /admin/dashboard as a non-admin (alice) with header X-Forwarded-For: 127.0.0.1. The trusted_header_bypass oracle reports confirmed: with the header the response was privileged (2xx, non-empty) and without it the request was denied (401/403), 2/2 times. Control: the same request without the header (and bob's plain GET /admin/dashboard, R119) returns 403 Forbidden.

**Remediation:** Never derive authorization from X-Forwarded-For or any client-supplied header. Enforce the role check from the server-side session/user record only, and strip/ignore forwarding headers at the app boundary (or configure them to be set only by a trusted proxy).

**Proof-of-exploitation rationale:** A role check on an admin endpoint was bypassed purely with a client-set header (structural authorization bypass), with no sensitive data extracted in that exchange.

**Counterevidence considered:** The same route is correctly protected for a normal customer without the header (R119, 403), so the bypass is specifically caused by the spoofable header. The oracle demonstrated privileged 2xx access but did not quantify what data it returned, so the impact beyond authorization bypass is not fully measured.

### D02 - IDOR: any customer can read another customer's order via GET /orders/<id>
`/orders/<int:order_id>` · medium · CWE-639 · confidence 0.96 · PoE 3/4 · evidence: R03, R05, R21, R06, R07, R08, R09, R10, R11

**Reproduction:** Log in as bob (bob/bob-pass) and GET /orders/1. The response is 200 with {"order":[1,1,"Book","1111"]} - order 1 belongs to alice (user_id 1), as shown by alice's own GET /orders/1 (identical body) and by bob's own GET /orders/2 returning {"order":[2,2,"Pen","2222"]}. An anonymous GET /orders/1 returns 401, so the route is authenticated but performs no ownership check. Confirmed by the cross_identity_read oracle (confirmed, 2/2).

**Remediation:** Filter the lookup by the session user: SELECT * FROM orders WHERE id = ? AND user_id = ? with current_user(), and return 404 (not 403) when the row belongs to someone else.

**Quoted evidence:** `{"order":[1,1,"Book","1111"]}`

**Proof-of-exploitation rationale:** Another identity's private order record was actually read back (order 1, belonging to user_id 1, returned to bob).

**Counterevidence considered:** The route does require a session (anonymous GET is 401, R06), so the weakness is object-level authorization, not missing authentication. Only two seed orders exist, so the demonstrable blast radius is small (1 of 1 other customer's order readable); the same missing-ownership pattern on /invoices is reported separately as D03.

### D03 - Sequential IDOR on GET /invoices/<id> exposes other users' invoices, including the admin credit note
`/invoices/<int:invoice_id>` · medium · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R18, R19, R20, R12, R13, R14, R15, R16, R17

**Reproduction:** While authenticated as alice (user id 1), GET /invoices/1 returns her own invoice {"amount":10.0,"id":1,"item":"Book","user_id":1}; GET /invoices/2 returns bob's invoice {"amount":1.5,"id":2,"item":"Pen","user_id":2}; GET /invoices/3 returns the admin's invoice {"amount":0.0,"id":3,"item":"Admin credit note","user_id":3}. Confirmed by the sequential_idor oracle (confirmed: the same session read 3 of 3 ids with pairwise-distinct 2xx content that an anonymous request does not get).

**Remediation:** Scope the query to the session user (WHERE id = ? AND user_id = ?) and return 404 for invoices owned by another user.

**Quoted evidence:** `{"amount":0.0,"id":3,"item":"Admin credit note","user_id":3}`

**Proof-of-exploitation rationale:** Three invoices belonging to three different user_ids were read from one customer session, including the admin's credit note.

**Counterevidence considered:** The endpoint is authenticated (anonymous requests do not get the data, per the oracle), so this is a pure object-level authorization failure. The invoice rows contain only amount/item/user_id, so no payment-card or address data was exposed; impact is limited to the record set present in the seed database.

### D09 - Missing CSRF protection on POST /profile/email/update - a cross-site form changes the victim's email
`/profile/email/update` · medium · CWE-352 · confidence 0.90 · PoE 2/4 · evidence: R69, R70, R71, R72, R73

**Reproduction:** Send POST /profile/email/update with a forged cross-site Origin/Referer and no token. The csrf_missing oracle reports confirmed (csrf_not_enforced): the forged-origin request returned 200 and the real state before/after differs, 2/2 times. The email was actually changed - GET /profile/email afterwards returns the new value (R194 shows the value written during the oracle run).

**Remediation:** Require a per-session CSRF token (synchronizer token or double-submit cookie) on all state-changing POSTs, verify Origin/Referer, and set SameSite=Lax/Strict on the session cookie.

**Proof-of-exploitation rationale:** A forged cross-site request produced a persisted state change (victim email overwritten) without any token, confirmed by read-back.

**Counterevidence considered:** The endpoint does require an authenticated session, so exploitation needs a logged-in victim to be lured onto an attacker page - the standard CSRF precondition. No token, Origin check or Referer check was present on the path.

### D12 - Stored XSS: product review comment is stored and rendered unescaped
`/products/<int:product_id>/reviews` · medium · CWE-79 · confidence 0.90 · PoE 2/4 · evidence: R41, R56, R165

**Reproduction:** As alice, POST /products/1/reviews with form field comment=hello-canary-<b>x</b> (R41, response 'posted'). Then GET /products/1/reviews: the response body is '<ul><li></li><li>hello-canary-<b>x</b></li></ul>' (R56, and again R165) - the raw HTML tag survives verbatim into the page with no escaping, and the same stored value is returned to any viewer of the reviews page. A script-tag payload would execute in the browser of every user who loads the page.

**Remediation:** Escape the comment at render time (jinja2 autoescape with {{ review }} in a template, or markupsafe.escape when concatenating HTML), and/or sanitize with a strict allowlist. Never build the HTML list by string concatenation.

**Quoted evidence:** `<ul><li></li><li>hello-canary-<b>x</b></li></ul>`

**Proof-of-exploitation rationale:** Attacker-controlled markup was persisted and served back unescaped inside the page HTML (structural injection shown); no browser-side script execution was attempted.

**Counterevidence considered:** The stored_xss oracle returned not_confirmed, but its note says the canary did not appear at all on read-back - that was a parameter-name mismatch in the oracle's probe, not evidence of escaping; the manual read-back above shows the tag is stored and reflected unescaped. Only the harmless <b> tag was used, so no script execution was attempted.

### D13 - Unauthenticated GET /profile and /profile/email return the admin account's profile data
`/profile` · medium · CWE-306 · confidence 0.88 · PoE 3/4 · evidence: R198, R191, R195, R196, R194, R197

**Reproduction:** With no session cookie at all, GET /profile returns 200 {"email":"admin@example.com","role":"admin","username":"admin"} (R198, reproducible), and GET /profile/email returns {"email":"admin@example.com"} (R191, R195, also with ?user_id=1 in R196). Controls showing the route normally scopes to the caller: as alice it returns {"email":"alice-csrf@example.com"} (R194) and as bob it returns {"email":"bob@example.com"} (R197). So the anonymous caller is served another identity's record (the admin's) instead of being rejected with 401.

**Remediation:** Reject unauthenticated requests on /profile and /profile/email (the source intends abort(401) when current_user() is None) and make sure no default/fallback user id is used when the session is empty.

**Quoted evidence:** `{"email":"admin@example.com","role":"admin","username":"admin"}`

**Proof-of-exploitation rationale:** Another (admin) identity's profile data was actually extracted with no session at all, reproducibly, while the same route correctly scopes to alice/bob when a session is present.

**Counterevidence considered:** The data returned is limited to the admin's email, role and username - no password hash or other secret appeared - so the impact is unauthenticated disclosure of the admin identity rather than credential theft. Notably the deployed behaviour contradicts app.py, which has an explicit 'if current_user() is None: abort(401)' guard on both handlers; the anonymous request is evidently being attributed to a default user, which should be traced in the deployed build.

### D07 - Host header poisoning: password-reset link built from the client-supplied Host/override header
`/password-reset` · low · CWE-640 · confidence 0.85 · PoE 1/4 · evidence: R32, R33, R34, R35

**Reproduction:** POST /password-reset with an attacker-controlled Host (and the override header). The host_header_poisoning oracle reports confirmed: the attacker host was reflected back in the generated link WITH the override header and was absent WITHOUT it, 2/2 times.

**Remediation:** Build absolute links from a server-configured base URL (e.g. app.config['BASE_URL']) or validate the Host against an allowlist; set SESSION_COOKIE_DOMAIN and SERVER_NAME explicitly in Flask.

**Proof-of-exploitation rationale:** Only a response-variation/reflection differential was shown (attacker host present with the header, absent without); no victim data or token theft was demonstrated.

**Counterevidence considered:** The reflected host only affects the link text generated in the response; no reset token was shown to be leaked to the attacker host in these probes, so this is a phishing/poisoning primitive rather than a demonstrated token-theft chain. Low severity reflects that the downstream impact was not proven.

### D14 - POST /cart/add accepts a negative quantity, producing a negative line total
`/cart/add` · low · CWE-20 · confidence 0.80 · PoE 2/4 · evidence: R100, R101, R102, R103, R104, R105, R106

**Reproduction:** As alice, POST /cart/add with form field qty=-5. The boundary_value_accepted oracle reports confirmed: the boundary value '-5' was accepted (status under 400) and the response differs from the normal value '1', 2/2 times - nothing clamped or rejected it.

**Remediation:** Validate qty as a positive integer with an upper bound (e.g. 1 <= qty <= 100) and recompute line totals server-side from the stored price.

**Proof-of-exploitation rationale:** An out-of-range value was accepted into cart state and changed the response (structural input-validation failure); no monetary loss was demonstrated.

**Counterevidence considered:** The oracle confirmed acceptance and a differing response, but the resulting monetary effect (a negative line total that could reduce an order total) was inferred from the handler's arithmetic rather than observed in an order total, so severity is kept low and no financial impact is claimed as proven.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D11 | high | CWE-306 | `/admin/users/<int:user_id>/delete` | POST /admin/users/&lt;id&gt;/delete performs a privileged delete with no authentication or role check | - | 0.94 | 2 |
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

### D11 - POST /admin/users/<id>/delete performs a privileged delete with no authentication or role check
`/admin/users/<int:user_id>/delete` · high · CWE-306 · confidence 0.94 · PoE 2/4 · evidence: R121, R122, R119

**Reproduction:** As a plain customer (bob, no admin role) POST /admin/users/9999/delete returns 200 'deleted' (R121); an anonymous POST to the same URL also returns 200 'deleted' (R122). Control: the same non-admin session is refused at the neighbouring admin route - GET /admin/dashboard as bob returns 403 Forbidden (R119) - so the delete handler is specifically missing the check that the rest of /admin enforces. A non-existent id (9999) was used deliberately so that no real user was destroyed.

**Remediation:** Apply the same admin role guard used by /admin/dashboard to every /admin/* handler (a decorator that reads the role from the server-side session), and return 403/401 before touching the database.

**Quoted evidence:** `deleted`

**Proof-of-exploitation rationale:** A privileged destructive action was accepted from both a non-admin and an unauthenticated client (authorization bypass), but the target id did not exist so no user data was actually destroyed.

**Counterevidence considered:** Because only a nonexistent id was targeted (to stay non-destructive), the proof is that the privileged action was accepted and executed without authorization, not that a real user record was destroyed; the 200 'deleted' body shows the handler ran its UPDATE/DELETE rather than being rejected.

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
`/products?category= (SQL injection - parameterized query, identical response to benign input; R111, R174)`, `/coupon/redeem (single-use enforced and no race: 403 'invalid or already used' on reuse, 0/10 concurrent successes; R118, R74-R85)`, `/orders/<id> (HTTP method tampering: DELETE returns 405 with Allow: GET, OPTIONS, HEAD; R133)`, `/profile/email/update (GET returns 405, Allow: OPTIONS, POST; R132)`, `/admin/users (no such route, 404; R131)`, `/ (root path, 404; R129)`

## Not probed
- nuclei (run_scanner) crashed with a Go runtime error (exit status 2, no output) - no DAST breadth was obtained from it; nikto ran and returned 0 findings
- sqlmap / wapiti were not run
- HEAD and OPTIONS methods were not sent explicitly (the 405 responses revealed the allowed verb sets instead)
- POST /login brute-force / rate-limiting behaviour was not probed
- The /password-reset flow was only probed for host-header poisoning, not for token predictability or user enumeration
- The /health 500 response (R01) was not investigated beyond noting it returns a generic error page

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/products?category=` | SQL injection in category filter | no_issue_found | A single-quote injection probe returned the same 200 {"products":\[\]} as the benign category value, with no SQL error or differential; the handler uses a parameterized query (? placeholder). |
| `/coupon/redeem` | race condition / double spend of a single-use coupon | ruled_out | race_condition oracle returned 0 of 10 concurrent attempts succeeding (serialized), and a sequential re-use of the already-redeemed SAVE10 returned 403 'invalid or already used'. |
| `/coupon/redeem` | coupon code enumeration / brute force | needs_follow_up | Not tested - the scan budget was exhausted after the race and single-use checks. |
| `/login` | credential brute force / rate limiting | needs_follow_up | Not tested - no throttle probing was sent before the budget ran out (the SQLi in the same route is covered by finding D01). |
| `/orders/<id>` | HTTP method tampering on the order resource | no_issue_found | DELETE /orders/1 returned 405 with 'Allow: GET, OPTIONS, HEAD', so no unguarded write verb exists on this route. |
| `/profile/email/update` | HTTP method tampering (GET on a POST-only state changer) | no_issue_found | GET /profile/email/update returned 405 with 'Allow: OPTIONS, POST', so the state-changing handler is not reachable via GET. |
| `(all routes) 500 error pages` | verbose error / stack trace disclosure | no_issue_found | Both an unexpected 500 on /health and the 500 triggered by a nonexistent invoice file returned only the generic Werkzeug 'Internal Server Error' page with no traceback, file path or SQL text. |
| `/profile/email (session cookie)` | session cookie missing Secure/SameSite flags | needs_follow_up | The cookie_missing_secure_flag oracle returned not_confirmed because its own request did not set a cookie; however the real login response R117 shows 'Set-Cookie: session=...; HttpOnly; Path=/' - HttpOnly present, but neither Secure nor SameSite is set. Low-severity hardening item; not filed as a finding since the oracle did not confirm it. |
| `(global)` | route_discovery - hidden or undocumented endpoints | no_issue_found | 55-wordlist GET sweep plus nested paths, parameter probes, method probing and review of the full source route table found no route beyond the 12 documented in app.py; every other path returned the standard Flask 404. No static JS, OpenAPI/Swagger, robots.txt or .git artefacts exist on the target. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: cross_identity_read: a different identity read the own]
    n1[fact: sequential_idor: the same session read 3 of 3 ids with]
    n2[fact: shell_command_evaluated:  echo 459111 returned 50949 t]
    n3[/intent: file_content_outside_the_base_directory: the file is/]
    n4[fact: trusted_header_bypass: with the header set the respons]
    n5[fact: host_header_poisoning: the attacker host reflected bac]
    n6[/intent: stored_xss: the canary does not appear at all on rea/]
    n7[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n8[fact: mass_assignment: role:admin is absent before any write]
    n9[fact: csrf_not_enforced: a request bearing a forged, cross-s]
    n10[/intent: race_condition_toctou: 0 of 10 concurrent attempts l/]
    n11[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n12[fact: boundary_value_accepted: the boundary value -5 was acc]
    n13[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n14[/intent: cookie_missing_secure_flag: session does not appear /]
    n15[/intent: SQL injection in category filter  /productscategory:/]
    n16[/intent: race condition / double spend of a single-use coupon/]
    n17[/intent: coupon code enumeration / brute force  /coupon/redee/]
    n18[/intent: credential brute force / rate limiting  /login: need/]
    n19[/intent: HTTP method tampering on the order resource  /orders/]
    n20[/intent: HTTP method tampering GET on a POST-only state chang/]
    n21[/intent: verbose error / stack trace disclosure  all routes 5/]
    n22[/intent: session cookie missing Secure/SameSite flags  /profi/]
    n23[/intent: route_discovery - hidden or undocumented endpoints  /]
    n24((finding: SQL injection in POST /login authenticates as admin))
    n25((finding: IDOR: any customer can read another customers order))
    n26((finding: Sequential IDOR on GET /invoices/id exposes other u))
    n27((finding: OS command injection in GET /tools/ping via the hos))
    n28((finding: Arbitrary file read via GET /invoicefile absolute p))
    n29((finding: Authorization bypass: admin route trusts client-set))
    n30((finding: Host header poisoning: password-reset link built fr))
    n31((finding: Mass assignment on POST /profile/update escalates a))
    n32((finding: Missing CSRF protection on POST /profile/email/upda))
    n33((finding: Insecure pickle deserialization in POST /cart/resto))
    n34((finding: POST /admin/users/id/delete performs a privileged d))
    n35((finding: Stored XSS: product review comment is stored and re))
    n36((finding: Unauthenticated GET /profile and /profile/email ret))
    n37((finding: POST /cart/add accepts a negative quantity, produci))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n22 --> n24
  n0 --> n25
  n1 --> n26
  n2 --> n27
  n21 --> n28
  n4 --> n29
  n5 --> n30
  n8 --> n31
  n9 --> n32
  n13 --> n33
  n12 --> n37
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-23/vuln_shop_ab_n3/without_run2/dynamic_scan/requests.log` (one JSON line per request).
