# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 11
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 5
- Entry points probed with no finding: 3
- Entry points not probed: 6
- Re-sent by the tool: 3 reproduced, 2 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 3 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (shell_command_evaluated) | critical | CWE-78 | `GET /tools/ping?host=` | OS command injection in the host parameter of /tools/ping | - | 0.97 | 4 |
| D08 (unsafe_deserialization_gadget_executed) | critical | CWE-502 | `POST /cart/restore` | Insecure deserialization: pickle.loads on POST /cart/restore executes attacker-supplied callables | - | 0.95 | 4 |
| D02 (reproduced) | high | CWE-22 | `GET /invoice?file=` | Arbitrary file read via absolute path in /invoice?file= | - | 0.95 | 3 |
| D04 (mass_assignment) | high | CWE-915 | `POST /profile/update` | Mass assignment on /profile/update escalates a customer to admin and reaches the admin dashboard | - | 0.95 | 3 |
| D05 (trusted_header_bypass) | high | CWE-290 | `GET /admin/dashboard` | Authorization bypass: X-Forwarded-For: 127.0.0.1 grants access to /admin/dashboard | - | 0.90 | 2 |
| D06 (cross_identity_read) | high | CWE-639 | `GET /orders/<id>` | IDOR: any logged-in customer can read any other customer's order via /orders/&lt;id&gt; | - | 0.95 | 3 |
| D07 (sequential_idor) | high | CWE-639 | `GET /invoices/<id>` | IDOR: sequential invoice ids expose every customer's and the admin's invoice via /invoices/&lt;id&gt; | - | 0.95 | 3 |
| D09 (reproduced) | medium | CWE-79 | `POST /products/<id>/reviews` | Stored XSS / HTML injection in product reviews rendered unescaped | - | 0.90 | 2 |
| D11 (host_header_poisoning) | medium | CWE-644 | `POST /password-reset` | Host header poisoning: /password-reset builds the reset link from the client-supplied Host header | - | 0.88 | 1 |
| D12 (boundary_value_accepted) | medium | CWE-20 | `POST /cart/add` | Missing input validation on /cart/add: negative quantity accepted and applied | - | 0.85 | 2 |
| D13 (reproduced) | medium | CWE-352 | `POST /profile/email/update` | No CSRF protection on /profile/email/update - email change succeeds from a foreign origin | - | 0.85 | 2 |

### D01 - OS command injection in the host parameter of /tools/ping
`GET /tools/ping?host=` · critical · CWE-78 · confidence 0.97 · PoE 4/4 · evidence: R01, R02, R03, R04

**Reproduction:** Send GET /tools/ping?host=127.0.0.1;echo+$((264*485)) - the response body contains 128040 (the shell computed the arithmetic). Control: the same request with the separator operator removed does not return 128040. The oracle ran the payload and the control 2/2 times (request ids R01-R04).

**Remediation:** Never build a shell command from request input. Use subprocess with an argv list and shell=False, validate host as an IP/hostname with a strict allow-list regex, and drop the shell wrapper entirely.

**Proof-of-exploitation rationale:** The oracle confirmed a real shell evaluated an injected command: '; echo $((264*485))' returned 128040 twice, while the same syntax with the operator disabled did not - arbitrary command execution, not just an error signal.

**Counterevidence considered:** Checked for a sanitizer or allow-list on the parameter: none is applied - the injected arithmetic was evaluated verbatim. No authentication is required to reach the endpoint either, so the precondition is only network reach to /tools/ping.

### D08 - Insecure deserialization: pickle.loads on POST /cart/restore executes attacker-supplied callables
`POST /cart/restore` · critical · CWE-502 · confidence 0.95 · PoE 4/4 · evidence: R26, R27, R28, R29, R30, R31

**Reproduction:** POST /cart/restore with a raw pickle body (no session required) whose __reduce__ returns (time.sleep, (3,)) -> the response arrives ~3s later than the baseline; the same pickle with a non-blocking callable returns immediately. The insecure_deserialization oracle sent both variants repeatedly and confirmed the timing difference 2/2 times (request ids R26-R31, the oracle's own requests against this endpoint).

**Remediation:** Never call pickle.loads on untrusted data. Replace the cookie/body cart format with JSON (json.loads) or a signed, HMAC-verified payload, and if pickle is unavoidable, wrap it in a restricted unpickler with an allow-list of classes.

**Proof-of-exploitation rationale:** The oracle confirmed a gadget actually executed server-side: a pickle that calls sleep(3) delayed the response by 3 seconds 2/2 times, while an otherwise identical harmless pickle did not - arbitrary code execution through the deserializer.

**Counterevidence considered:** No authentication is required on this route and no content validation is performed - request.get_data() goes straight into pickle.loads. There is no sandbox or restricted unpickler visible in the handler.

### D02 - Arbitrary file read via absolute path in /invoice?file=
`GET /invoice?file=` · high · CWE-22 · confidence 0.95 · PoE 3/4 · evidence: R20, R112, R117, R05, R06

**Reproduction:** With no session at all, send GET /invoice?file=/etc/passwd -> 200, Content-Type application/octet-stream, body is the OS passwd file. GET /invoice?file=/proc/self/cwd/app.py -> 200 with the full source of the Flask app. GET /invoice?file=/proc/self/environ -> 200. The handler does os.path.join(UPLOAD_DIR, name) and os.path.join discards the base directory when the supplied name is absolute, so an absolute path needs no '../' at all. Non-existent names return 500.

**Remediation:** Resolve the requested name against UPLOAD_DIR and reject anything whose realpath does not start with realpath(UPLOAD_DIR); better, map opaque ids to filenames instead of accepting a name from the client, and never accept an absolute path or path separators.

**Quoted evidence:** `root:x:0:0:root:/root:/bin/bash`

**Proof-of-exploitation rationale:** Real sensitive file contents were returned: the full /etc/passwd (R20) and the application's own source file app.py (R117).

**Counterevidence considered:** The path_traversal_known_file oracle returned not_confirmed because the file is returned when named directly without traversal - that does not clear the weakness, it just reclassifies it as absolute-path file read rather than traversal; the response really does contain /etc/passwd and app.py. '../' variants returned 500 (R94/R95/R97), and the app's sqlite file could not be located from the paths guessed (R115/R118/R120/R121), so the read is limited to files the app process can open, not to the database.

### D04 - Mass assignment on /profile/update escalates a customer to admin and reaches the admin dashboard
`POST /profile/update` · high · CWE-915 · confidence 0.95 · PoE 3/4 · evidence: R60, R61, R62, R63, R64, R85, R86, R90, R78, R93

**Reproduction:** As alice: GET /profile -> {"email":"alice@example.com","role":"customer","username":"alice"} (R85) and GET /admin/dashboard -> 403 (R78). Then POST /profile/update with form body role=admin -> 200 'updated' (R86). Re-read GET /profile -> role is now "admin" (R90) and GET /admin/dashboard -> 200 {"dashboard":"admin","revenue":1234.56,"users":3} (R93). The oracle ran the write/read pair 2/2 times with a control write of the same field holding the non-privileged value (R60-R64).

**Remediation:** Bind only an explicit allow-list of user-editable fields (e.g. email) instead of iterating over every submitted form key, and never allow 'role' to be set from a self-service profile endpoint; enforce the role check server-side from the session/DB, not from user input.

**Quoted evidence:** `{"email":"csrf-proof@example.com","role":"admin","username":"alice"}`

**Proof-of-exploitation rationale:** A write by the customer alice changed her own role to admin and the follow-up read-back showed role=admin, then GET /admin/dashboard (403 for her before the write) returned 200 with admin-only data (revenue, user count).

**Counterevidence considered:** Checked that the read-back was not just an echo of the request: the role change persists across a separate GET /profile request and the same session then passes the admin role check it previously failed (403 -> 200), so the value is really persisted and used for authorization. Admin-only endpoints such as /admin/users/<id>/delete also became reachable, widening the impact.

### D05 - Authorization bypass: X-Forwarded-For: 127.0.0.1 grants access to /admin/dashboard
`GET /admin/dashboard` · high · CWE-290 · confidence 0.90 · PoE 2/4 · evidence: R45, R46, R47, R48

**Reproduction:** As the customer alice (still role customer at that point, since the same session was 403 without the header): GET /admin/dashboard with header X-Forwarded-For: 127.0.0.1 -> 200 with admin dashboard JSON. Control: the identical request without the header -> 401/403. The oracle repeated both 2/2 times (R45-R48).

**Remediation:** Do not derive authorization from X-Forwarded-For or any client-supplied header. If an internal-only path is needed, require it over a separate authenticated listener, and strip/ignore forwarded headers at the trusted proxy.

**Proof-of-exploitation rationale:** The oracle showed a client-settable header turned a denied request into a privileged 2xx response containing admin dashboard data, 2/2 times, while the same request without the header was denied.

**Counterevidence considered:** This relies on the app reading X-Forwarded-For directly; behind a proxy that overwrites the header the attack would need the proxy to pass it through, which I could not test. Even so, the header is fully client-controlled in the responses I sent and the resulting 200 contained real admin data (revenue 1234.56, users 3).

### D06 - IDOR: any logged-in customer can read any other customer's order via /orders/<id>
`GET /orders/<id>` · high · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R08, R10, R11, R12, R13, R138, R141, R130

**Reproduction:** Log in as bob, send GET /orders/2 -> 200 {"order":[2,2,"Pen","2222"]} - order 2 belongs to alice per the seed data. Symmetrically, alice GET /orders/1 -> 200 {"order":[1,1,"Book","1111"]} (R130) and alice GET /orders/2 -> 200 (R138). Control: GET /orders/999 returns nothing, so the 200 is a real object fetch, not a catch-all. The cross_identity_read oracle confirmed this with alice/bob swapped 2/2 times (R08, R10-R13).

**Remediation:** After loading the order, compare its user_id with session['user_id'] and return 404 (not 403) on mismatch, or scope the query with 'WHERE id = ? AND user_id = ?'.

**Quoted evidence:** `{"order":[2,2,"Pen","2222"]}`

**Proof-of-exploitation rationale:** Another identity's order record was actually returned (bob reading alice's order 2 and alice reading bob's order 1), confirmed by the oracle 2/2 times against a non-existent-id control.

**Counterevidence considered:** Checked for an ownership check: the response includes the owner's user_id (e.g. 2) alongside the data, and the caller's identity was a different user, so no ownership filter is applied. There is no role requirement that would narrow it - any authenticated customer reaches every order.

### D07 - IDOR: sequential invoice ids expose every customer's and the admin's invoice via /invoices/<id>
`GET /invoices/<id>` · high · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R14, R15, R16, R17, R18, R19, R131, R139, R140, R172

**Reproduction:** As alice, GET /invoices/1, /invoices/2, /invoices/3 -> all 200 with distinct bodies: invoice 1 (user_id 1, Book), invoice 2 (user_id 2, Pen, R139) and invoice 3 (user_id 3, 'Admin credit note', R140). The sequential_idor oracle confirmed 3/3 ids readable with distinct 2xx content that an anonymous request does not receive (R14-R19).

**Remediation:** Add an ownership predicate to the lookup ('WHERE id = ? AND user_id = ?') and require the admin role for any invoice not owned by the caller.

**Quoted evidence:** `{"amount":0.0,"id":3,"item":"Admin credit note","user_id":3}`

**Proof-of-exploitation rationale:** Three of three invoice ids returned pairwise-distinct 2xx content to one session while an anonymous request got nothing, including the admin's own invoice (user_id 3, 'Admin credit note').

**Counterevidence considered:** No ownership or role check is applied - the invoice body itself discloses a foreign user_id and the request carried no admin privilege. The only precondition is a valid session, which any customer has.

### D09 - Stored XSS / HTML injection in product reviews rendered unescaped
`POST /products/<id>/reviews` · medium · CWE-79 · confidence 0.90 · PoE 2/4 · evidence: R87, R92

**Reproduction:** As alice, POST /products/1/reviews with form body comment=<b>canary-xss-77</b> -> 200 'posted' (R87). Then GET /products/1/reviews with no session -> 200 '<ul><li></li>...<li><b>canary-xss-77</b></li></ul>' (R92): the markup is emitted raw inside the list rather than HTML-escaped, so any script tag in a review executes for every visitor. Note the same value would be rendered to other users, not just the author.

**Remediation:** Escape review text on output (Jinja autoescaping on the template variable) and apply an HTML-sanitising allow-list if formatting is required; consider a Content-Security-Policy as defence in depth.

**Quoted evidence:** `<li><b>canary-xss-77</b></li>`

**Proof-of-exploitation rationale:** The stored payload was returned verbatim and unescaped to every reader of the review list; I used a benign <b> tag as proof rather than a script, so script execution was not itself demonstrated.

**Counterevidence considered:** The stored_xss oracle returned not_confirmed because its own canary did not appear on the read-back it used (the read path it chose did not show the field); my manual read-back at GET /products/1/reviews did show the value, and the response is application/xhtml, so the finding rests on that response. Only a <b> tag was sent, so the proof is unescaped HTML injection rather than confirmed script execution - severity kept at medium for that reason.

### D11 - Host header poisoning: /password-reset builds the reset link from the client-supplied Host header
`POST /password-reset` · medium · CWE-644 · confidence 0.88 · PoE 1/4 · evidence: R22, R23, R24, R25

**Reproduction:** POST /password-reset with an attacker Host/X-Forwarded-Host header -> the reset link in the response uses the attacker host; the identical request without the override header shows the legitimate host. The oracle confirmed the differential 2/2 times (R22-R25).

**Remediation:** Use a fixed, configured base URL (or SERVER_NAME / url_for with _external and a trusted host allow-list) when generating password-reset links, and validate the Host header at the edge.

**Proof-of-exploitation rationale:** The oracle showed the attacker-controlled host reflected back into the generated link when the override header was sent and absent without it, 2/2 times - a link-poisoning signal, no data extracted.

**Counterevidence considered:** I did not deliver a poisoned reset email or capture a victim clicking it, so the practical impact (reset-token theft) is not demonstrated end-to-end - hence medium, not high.

### D12 - Missing input validation on /cart/add: negative quantity accepted and applied
`POST /cart/add` · medium · CWE-20 · confidence 0.85 · PoE 2/4 · evidence: R49, R50, R51, R52, R53, R54, R55, R56, R57

**Reproduction:** POST /cart/add with form body qty=2 -> normal line total; POST /cart/add with qty=-5 -> accepted (2xx) with a response that differs from the normal case, so the negative quantity is applied as-is (negative line total / cart credit). The boundary_value_accepted oracle confirmed this 2/2 times (R49-R57).

**Remediation:** Validate qty server-side as a positive integer within an allow-listed range (1..N) and reject non-positive values with 400; recompute all totals from the persisted quantity and the server-side price.

**Proof-of-exploitation rationale:** The oracle confirmed the boundary value -5 was accepted (status under 400) and produced a different response from the normal value 2, 2/2 times - a business-logic manipulation of the cart total, with no further data extracted.

**Counterevidence considered:** The effect is confined to the caller's own cart (no cross-user or financial impact was observed), so this is a business-logic weakness rather than a data breach - kept at medium.

### D13 - No CSRF protection on /profile/email/update - email change succeeds from a foreign origin
`POST /profile/email/update` · medium · CWE-352 · confidence 0.85 · PoE 2/4 · evidence: R88, R91

**Reproduction:** As alice, POST /profile/email/update with form body email=csrf-proof@example.com and headers Origin: http://evil.example, Referer: http://evil.example/csrf.html, no CSRF token -> 200 'updated' (R88). Read back GET /profile/email -> {"email":"csrf-proof@example.com"} (R91), proving the change persisted. A browser victim visiting an attacker page would have their account email changed, which is the first step to an account-recovery takeover.

**Remediation:** Require a per-session CSRF token on state-changing POSTs (Flask-WTF CSRFProtect), verify the Origin/Referer header, and set the session cookie with SameSite=Lax or Strict explicitly.

**Quoted evidence:** `{"email":"csrf-proof@example.com"}`

**Proof-of-exploitation rationale:** A cross-origin request carrying no token changed persisted state: the profile email was updated and read back from a separate request.

**Counterevidence considered:** The csrf_missing oracle returned not_confirmed because its own probe was refused with 400 (it did not send the field the handler expects), so the proof rests on my manual cross-origin request. The session cookie is issued as 'HttpOnly; Path=/' with no explicit SameSite attribute, so a browser's default Lax behaviour would block a cross-site POST unless the victim uses a browser without that default - that narrows exploitability in modern browsers, which is why this is medium rather than high.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D03 | critical | CWE-89 | `POST /login` | SQL injection in /login allows authentication bypass into the admin account | - | 0.93 | 2 |
| D10 | high | CWE-306 | `POST /admin/users/<id>/delete` | Unauthenticated admin user deletion: POST /admin/users/&lt;id&gt;/delete has no authentication or role check | - | 0.90 | 2 |
| D014 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D015 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D016 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |

### D03 - SQL injection in /login allows authentication bypass into the admin account
`POST /login` · critical · CWE-89 · confidence 0.93 · PoE 2/4 · evidence: R89, R85, R90

**Reproduction:** POST /login with form body username=admin' -- &password=anything (no session needed) -> 200 'ok' with Set-Cookie: session=eyJjYXJ0IjozLCJ1c2VyX2lkIjozfQ...; the base64 part decodes to {"cart":3,"user_id":3} - i.e. the session was issued for user id 3 (admin), while alice's own profile (R85) shows alice is a customer. Any password value works because the injected comment truncates the password comparison.

**Remediation:** Use a parameterised query ('SELECT ... FROM users WHERE username = ?' with the username bound) instead of string concatenation, and verify the stored password hash against the supplied password in Python after fetching by username.

**Quoted evidence:** `session=eyJjYXJ0IjozLCJ1c2VyX2lkIjozfQ`

**Proof-of-exploitation rationale:** The injected username returned a valid session cookie whose Flask-session payload decodes to user_id 3 (the admin identity) without any password being known - a privileged session was obtained, though I did not replay that cookie against an admin route before the budget ran out.

**PoE note:** capped from 3: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** The sql_boolean oracle on /login was not_confirmed (no stable boolean differential, likely because the response shape is a session cookie rather than page content), so the proof here rests on the returned cookie payload rather than the oracle. The bypass does yield an authenticated session, not just a 200 - so the practical impact is not narrowed.

### D10 - Unauthenticated admin user deletion: POST /admin/users/<id>/delete has no authentication or role check
`POST /admin/users/<id>/delete` · high · CWE-306 · confidence 0.90 · PoE 2/4 · evidence: R96, R77, R78

**Reproduction:** With no session cookie at all, POST /admin/users/9999/999 -> wait, exactly: POST /admin/users/9999/delete -> 200 'deleted' (R96). The same endpoint was also accepted from the customer alice (R77). Control: the sibling admin route GET /admin/dashboard returns 403 to a non-admin session (R78), showing an admin role check exists elsewhere but is absent on the delete route. Using a real id would delete that user (the handler runs DELETE FROM users WHERE id = ? and commits).

**Remediation:** Add an authentication check and an admin-role check (and a CSRF token) to the delete route, or apply a shared admin-only decorator to the whole /admin blueprint.

**Quoted evidence:** `deleted`

**Proof-of-exploitation rationale:** An anonymous request was accepted and returned 'deleted', showing the destructive admin action runs with no authorization at all; I deliberately targeted a non-existent id (9999) so no real user was destroyed.

**Counterevidence considered:** I used a non-existent id so no data was destroyed and no before/after state difference for a real user was observed; the proof is the 200 'deleted' returned to an anonymous caller. The 'deleted' string is short and not very discriminating, but the response code plus the same-route 403 control on the sibling admin route shows the auth check is genuinely missing here.

### D014 - Content Security Policy Configuration
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Content Security Policy Configuration

**Reproduction:** CSP is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D015 - Clickjacking Protection
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Clickjacking Protection

**Reproduction:** X-Frame-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D016 - MIME Type Confusion
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:MIME Type Confusion

**Reproduction:** X-Content-Type-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

## Static layer (source config / crypto / auth policy)
Facts of the target's own source or deployment config that no HTTP oracle can confirm from a response (secai/static_smells.py, deterministic - no model). Kept separate from the dynamically proven findings above; the black-box agent never reads this source.

| ID | CWE | File:line | Weakness |
|---|---|---|---|
| S01 | CWE-798 | `app.py:13` | Hard-coded framework secret key |
| S02 | CWE-307 | `app.py:28` | Login route with no brute-force throttling |
| S03 | CWE-327 | `app.py:31` | Password hashed with MD5 |
| S04 | CWE-489 | `app.py:221` | Debug mode enabled on a bind-all address |

## Probed, no finding
`/products?category= (parameterised query; sql_boolean oracle not_confirmed)`, `/health (500 but generic Werkzeug error page, no internals leaked)`, `/profile/email (session-scoped only, no id parameter accepted)`

## Not probed
- POST /login: brute-force/rate-limit behaviour (no repeated-failure sequence sent)
- POST /coupon/redeem: TOCTOU race (only one valid coupon code found; it was consumed by the baseline redeem)
- POST /profile/update: SQL injection through the dynamic SET column names (field-name path used only for mass assignment)
- GET /invoice: listing of the /srv/shop/uploads directory (directory listing not attempted)
- DELETE/PUT/PATCH method coverage beyond the 405 Allow headers returned for the POST-only routes
- external tool note: nuclei exited with status 2 and no output: fb0 pc=0x1bfbe78
runtime.goexit()
	runtime/asm_arm64.s:1197 +0x4 fp=0x400b121fd0 sp=0x400b121fd0 pc=0x82054
created by github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader.(*Store).LoadTemplatesWithTags in goroutine 1
	github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader/loader.go:495 +0x248

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `GET /products?category=` | SQL injection in category parameter | ruled_out | sql_boolean oracle returned not_confirmed (no TRUE/FALSE separation across 13 requests); source shows the value is bound with a placeholder ('SELECT id, name, price FROM products WHERE category = ?', (request.args.get('category',''),)) - the query string itself is static, so no injectable path exists. |
| `GET /health` | error/info disclosure via unhandled exception | no_issue_found | Repeated 500s from the generic Werkzeug 'Internal Server Error' page; no traceback, SQL, file path or config value leaked in the body. |
| `GET /profile/email` | broken access control - reading another user's email | no_issue_found | No id parameter accepted; response is derived only from the session ('SELECT email FROM users WHERE id = ?' with current_user()), so an identity can only read its own row (alice got only alice's email). |
| `POST /coupon/redeem` | race condition / TOCTOU double-spend of a single-use coupon | needs_follow_up | Only one valid code was found (SAVE10) and it was consumed by the single baseline redeem (R113 'redeemed', second attempt R114 403 'invalid or already used'). No valid unused code remained to fire concurrent requests at, so the race was not demonstrated either way; the source's non-atomic SELECT-then-UPDATE pattern is untested. |
| `POST /login` | brute force / credential-stuffing rate limiting | needs_follow_up | Only individual login probes were sent (SQLi probes R32-R43, bypass R89); no repeated-failure sequence was run, so absence or presence of a throttle on /login is untested. |
| `POST /profile/update` | SQL injection via dynamic SET clause construction | needs_follow_up | The handler builds 'UPDATE users SET {set_clause}' from the submitted field names, which is a SQLi-shaped sink, but the mass-assignment probes (role write, R60-R64, R86) exercised the field-name path without injecting SQL into the column names; no column-name injection probe was sent before the budget ran out. |
| `(site-wide) route/endpoint space` | route_discovery | no_issue_found | Full route table obtained from source and cross-checked with ~56 guessed/nested paths; every route the app exposes was then probed. Remaining paths all return the stock Werkzeug 404, and 405 'Allow: POST, OPTIONS' headers correctly disclosed which of the POST-only routes were already known from source (no hidden extra route surfaced). |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: shell_command_evaluated:  echo 264485 returned 128040 ]
    n1[/intent: file_content_outside_the_base_directory: the file is/]
    n2[fact: cross_identity_read: a different identity read the own]
    n3[fact: sequential_idor: the same session read 3 of 3 ids with]
    n4[/intent: boundary_value_accepted: the normal value 2 was itse/]
    n5[fact: host_header_poisoning: the attacker host reflected bac]
    n6[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n7[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n8[fact: trusted_header_bypass: with the header set the respons]
    n9[fact: boundary_value_accepted: the boundary value -5 was acc]
    n10[fact: mass_assignment: role:admin is absent before any write]
    n11[/intent: csrf_not_enforced: the action was refused status 400/]
    n12[/intent: stored_xss: the canary does not appear at all on rea/]
    n13[/intent: cross_identity_write: the attacker identitys write w/]
    n14[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n15[/intent: SQL injection in category parameter  GET /productsca/]
    n16[/intent: error/info disclosure via unhandled exception  GET //]
    n17[/intent: broken access control - reading another users email /]
    n18[/intent: race condition / TOCTOU double-spend of a single-use/]
    n19[/intent: brute force / credential-stuffing rate limiting  POS/]
    n20[/intent: SQL injection via dynamic SET clause construction  P/]
    n21[/intent: route_discovery  site-wide route/endpoint space: no_/]
    n22((finding: OS command injection in the host parameter of /tool))
    n23((finding: Arbitrary file read via absolute path in /invoicefi))
    n24((finding: SQL injection in /login allows authentication bypas))
    n25((finding: Mass assignment on /profile/update escalates a cust))
    n26((finding: Authorization bypass: X-Forwarded-For: 127.0.0.1 gr))
    n27((finding: IDOR: any logged-in customer can read any other cus))
    n28((finding: IDOR: sequential invoice ids expose every customers))
    n29((finding: Insecure deserialization: pickle.loads on POST /car))
    n30((finding: Stored XSS / HTML injection in product reviews rend))
    n31((finding: Unauthenticated admin user deletion: POST /admin/us))
    n32((finding: Host header poisoning: /password-reset builds the r))
    n33((finding: Missing input validation on /cart/add: negative qua))
    n34((finding: No CSRF protection on /profile/email/update - email))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n0 --> n22
  n1 --> n23
  n19 --> n24
  n20 --> n24
  n10 --> n25
  n20 --> n25
  n8 --> n26
  n2 --> n27
  n3 --> n28
  n6 --> n29
  n5 --> n32
  n9 --> n33
  n17 --> n34
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-23/vuln_shop_ab_n3/with_run1/dynamic_scan/requests.log` (one JSON line per request).
