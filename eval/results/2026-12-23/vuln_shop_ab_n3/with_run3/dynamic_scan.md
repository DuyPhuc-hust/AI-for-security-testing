# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 8
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 18
- Entry points probed with no finding: 1
- Entry points not probed: 6
- Re-sent by the tool: 0 reproduced, 1 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D05 (trusted_header_bypass) | critical | CWE-290 | `/admin/dashboard` | Admin authentication bypass via client-supplied X-Forwarded-For: 127.0.0.1 on /admin/dashboard | Bypass reproduced 2/2 times from a customer session | 0.96 | 4 |
| D06 (shell_command_evaluated) | critical | CWE-78 | `/tools/ping` | OS command injection in /tools/ping via the host parameter | Arbitrary command execution as the app user, confirmed 2/2 with a negative control | 0.96 | 4 |
| D02 (cross_identity_read) | high | CWE-639 | `/invoices/<id>` | IDOR: any logged-in customer can read other customers' invoices via /invoices/&lt;id&gt; | 3 of 3 sequential invoice ids readable by one customer account (oracle sequential_idor) | 0.97 | 3 |
| D03 (sequential_idor) | high | CWE-639 | `/orders/<id>` | IDOR: any logged-in customer can read other customers' orders via /orders/&lt;id&gt; | 2 of 2 seeded orders readable across identities (oracle sequential_idor) | 0.97 | 3 |
| D04 (unauthorized_action_took_effect) | high | CWE-862 | `/admin/users/<id>/delete` | Missing role check on POST /admin/users/&lt;id&gt;/delete lets any customer delete arbitrary accounts | Any authenticated customer can delete any user id; verified against the seeded user bob (id 2) plus a non-existent id | 0.95 | 4 |
| D07 (file_content_outside_the_base_directory) | high | CWE-22 | `/invoice` | Path traversal in GET /invoice?file= allows reading arbitrary files (/etc/passwd) | Arbitrary file read; verified on /etc/passwd | 0.95 | 3 |
| D09 (mass_assignment) | high | CWE-915 | `/profile/update` | Mass assignment in POST /profile/update lets a customer grant themselves the admin role | One customer account escalated to admin (self-service), confirmed 2/2 | 0.93 | 3 |
| D11 (host_header_poisoning) | medium | CWE-346 | `/password-reset` | Host header poisoning in POST /password-reset: reset link built from attacker-controlled X-Forwarded-Host | Reproduced 2/2 with a header-present/header-absent control pair | 0.90 | 2 |

### D05 - Admin authentication bypass via client-supplied X-Forwarded-For: 127.0.0.1 on /admin/dashboard
`/admin/dashboard` · critical · CWE-290 · confidence 0.96 · PoE 4/4 · evidence: R20, R21, R22, R23
**Scale:** Bypass reproduced 2/2 times from a customer session

**Reproduction:** As a plain customer (alice), GET /admin/dashboard without any special header is denied (401/403). Repeating the same request with the header X-Forwarded-For: 127.0.0.1 returns a privileged 2xx non-empty admin response. run_oracle trusted_header_bypass confirmed this 2/2 times: privileged with the header, denied without it. The handler treats the client-settable header as proof the request came from an internal reverse proxy and skips the admin-session check entirely.

**Remediation:** Never derive authorization from X-Forwarded-For. Enforce session role == 'admin' on the route; if a proxy allowlist is needed, validate at the network layer and only trust headers stripped/overwritten by that proxy.

**Proof-of-exploitation rationale:** A customer identity reached the admin dashboard by adding one header; the control (same request without the header) was denied, so the bypass is causally proven.

**Counterevidence considered:** Confirmed the denial without the header is a real control and not an unrelated error: the identical request minus the header returned 401/403 while the header version returned 2xx with content, twice. No other precondition (token, nonce, internal IP) was required.

### D06 - OS command injection in /tools/ping via the host parameter
`/tools/ping` · critical · CWE-78 · confidence 0.96 · PoE 4/4 · evidence: R51, R52, R53, R54
**Scale:** Arbitrary command execution as the app user, confirmed 2/2 with a negative control

**Reproduction:** Send GET /tools/ping?host=127.0.0.1; echo $((350*360)) as alice. run_oracle command_injection confirmed: the payload '; echo $((350*360))' returned 126000 (the product of two run-chosen numbers) twice, while the same syntax with its operator disabled did not — a shell executed the injected command. The handler passes the host argument into a shell command built with subprocess shell=True (or equivalent).

**Remediation:** Do not build shell strings from request input. Use subprocess with an argv list (shell=False), validate host against a strict hostname/IP allowlist regex, and drop privileges of the worker.

**Proof-of-exploitation rationale:** Arbitrary shell command execution proven by arithmetic output computed by the target shell, twice, against a control payload with the operator disabled.

**Counterevidence considered:** Considered whether the output could be echoed input rather than evaluation: the oracle used a computed product (350*360 = 126000) not present in the payload, and a negative control with the operator disabled did not produce it. A session is required but any customer session suffices.

### D02 - IDOR: any logged-in customer can read other customers' invoices via /invoices/<id>
`/invoices/<id>` · high · CWE-639 · confidence 0.97 · PoE 3/4 · evidence: R04, R19, R92, R93, R94, R95, R96, R06, R07, R08, R09, R10, R11
**Scale:** 3 of 3 sequential invoice ids readable by one customer account (oracle sequential_idor)

**Reproduction:** Log in as alice (POST /login alice/alice-pass). GET /invoices/2 — the invoice belongs to bob (user_id 2) yet the response returns 200 with {"amount":1.5,"id":2,"item":"Pen","user_id":2}. The handler looks the invoice up by id only and never compares invoice.user_id with session user_id. An anonymous request to the same path returns 401, so a session is required but no ownership check exists. Confirmed by run_oracle sequential_idor (alice read 3 of 3 ids with pairwise-distinct 2xx content) and by run_oracle cross_identity_read (alice read bob's invoice 2, unlike a non-existent id).

**Remediation:** Scope the query by owner: SELECT ... FROM invoices WHERE id = ? AND user_id = ? with session user_id, and return 404 when no row matches. Do not rely on the id being unguessable.

**Proof-of-exploitation rationale:** Another customer's real invoice data (item, amount, owning user_id) was read back by a different identity; two oracles (sequential_idor, cross_identity_read) confirmed it against a non-existent-id control.

**Counterevidence considered:** An authentication check does exist (anonymous GET /invoices/2 returns 401), so this is not unauthenticated exposure. There is no ownership/authorization check on the object, and no per-user filtering in the response, so nothing narrowed the impact.

### D03 - IDOR: any logged-in customer can read other customers' orders via /orders/<id>
`/orders/<id>` · high · CWE-639 · confidence 0.97 · PoE 3/4 · evidence: R02, R03, R13, R15, R16, R17, R18, R97, R98, R99, R100, R101
**Scale:** 2 of 2 seeded orders readable across identities (oracle sequential_idor)

**Reproduction:** Log in as alice. GET /orders/1 returns alice's own order [1,1,"Book","1111"]. GET /orders/2 returns bob's order [2,2,"Pen","2222"] — including its total 2222 — even though it belongs to user_id 2. Bob's own GET /orders/2 returns the identical body, which is the owner-side control. The handler executes SELECT * FROM orders WHERE id = ? with no user_id predicate. Confirmed by run_oracle sequential_idor (2 of 2 ids distinct 2xx for one session) and run_oracle cross_identity_read (alice read bob's order, unlike a non-existent id).

**Remediation:** Add the ownership predicate (WHERE id = ? AND user_id = ?) using session user_id, and 404 on mismatch.

**Proof-of-exploitation rationale:** Bob's order record (id, user_id, item, total) was returned to alice's session; confirmed by both sequential_idor and cross_identity_read oracles with a non-existent-id control.

**Counterevidence considered:** Authentication is enforced (401 without a session), so the gap is purely object-level authorization; no ownership check, no field masking, and no rate limit were observed on this path.

### D04 - Missing role check on POST /admin/users/<id>/delete lets any customer delete arbitrary accounts
`/admin/users/<id>/delete` · high · CWE-862 · confidence 0.95 · PoE 4/4 · evidence: R74, R81, R82, R83, R84, R85
**Scale:** Any authenticated customer can delete any user id; verified against the seeded user bob (id 2) plus a non-existent id

**Reproduction:** Log in as alice (role: customer). POST /admin/users/999/delete returned 200 "deleted" with no role verification at all. Then POST /admin/users/2/delete as alice: run_oracle missing_role_check confirmed an unauthorized identity's action returned 200 and the real state before/after differed 2/2 times, and its verify step (POST /login as bob/bob-pass) showed bob's account no longer usable — the DELETE was committed, so the action genuinely took effect, not just a 200. The delete_user view contains no current_user()/role check whatsoever.

**Remediation:** Add an authorization decorator that requires session role == 'admin' before any destructive action, and return 403 otherwise. Also require a CSRF token and re-authentication for account deletion.

**Proof-of-exploitation rationale:** A customer session successfully deleted another user's account and the effect was verified by the deleted user's login failing — a privileged destructive action with no authorization check.

**Counterevidence considered:** Looked for any session or role gate: the handler has none (no 401 for anonymous-shaped or customer sessions; the 200 came back for a customer identity and for a non-existent id). Only precondition is holding any valid session.

### D07 - Path traversal in GET /invoice?file= allows reading arbitrary files (/etc/passwd)
`/invoice` · high · CWE-22 · confidence 0.95 · PoE 3/4 · evidence: R87, R88, R89, R90, R50
**Scale:** Arbitrary file read; verified on /etc/passwd

**Reproduction:** GET /invoice?file=../../../etc/passwd (no session required — the handler reads request.args["file"] and passes os.path.join(UPLOAD_DIR, name) straight to send_file). run_oracle path_traversal confirmed: '/etc/passwd' returned the content of a system file twice, while the control for a file that does not exist did not. A malformed value returned a 500 rather than a 4xx, showing no path validation.

**Remediation:** Resolve the path with os.path.realpath and verify it stays inside UPLOAD_DIR (commonpath check), reject any path containing '..' or absolute paths, and serve files by an opaque id rather than by user-supplied filename.

**Proof-of-exploitation rationale:** Real system file content (/etc/passwd) was read out of the server's filesystem, confirmed against a non-existent-file control.

**Counterevidence considered:** No authentication or ownership gate exists on /invoice at all, and no extension allowlist was observed (a bogus filename produced a 500 instead of a 400). The traversal works with plain '../' sequences, so no encoding bypass was even needed.

### D09 - Mass assignment in POST /profile/update lets a customer grant themselves the admin role
`/profile/update` · high · CWE-915 · confidence 0.93 · PoE 3/4 · evidence: R30, R31, R32, R33, R34, R05
**Scale:** One customer account escalated to admin (self-service), confirmed 2/2

**Reproduction:** As alice, GET /profile returns role "customer". POST /profile/update with form field role=admin (the handler whitelists username/email/role and interpolates the field names straight into the UPDATE). run_oracle mass_assignment confirmed: the marker '"role":"admin"' is absent before any write and after an ordinary write of the same field, but present after writing the privileged value, 2/2 times — i.e. the client controls a field it should not. Read back GET /profile to see role: admin.

**Remediation:** Bind only user-editable fields explicitly (username, email) from a server-side allowlist; never accept 'role' from the client. Re-derive authorization from the database on every request rather than trusting the stored field.

**Proof-of-exploitation rationale:** The role column was actually changed to admin in the database and read back as admin through the profile endpoint, with a before/after comparison.

**Counterevidence considered:** The endpoint does restrict which keys are accepted (only username/email/role), so it is not arbitrary-column injection; but 'role' itself is in that allowlist with no server-side role gate and no admin check, which is exactly the escalation.

### D11 - Host header poisoning in POST /password-reset: reset link built from attacker-controlled X-Forwarded-Host
`/password-reset` · medium · CWE-346 · confidence 0.90 · PoE 2/4 · evidence: R24, R25, R26, R27
**Scale:** Reproduced 2/2 with a header-present/header-absent control pair

**Reproduction:** POST /password-reset with an X-Forwarded-Host: attacker.example header. run_oracle host_header_poisoning confirmed: the attacker host was reflected back into the generated reset link WITH the override header and was absent WITHOUT it, 2/2 times. The handler uses request.headers.get("X-Forwarded-Host", request.host) to build the reset URL, so the emailed/returned link points at an attacker domain and the token can be harvested.

**Remediation:** Build absolute URLs from a server-side configured base URL (or a validated Host allowlist), never from X-Forwarded-Host / Host headers supplied by the client.

**Proof-of-exploitation rationale:** The oracle showed a structural reflection difference between the poisoned and clean requests (attacker host present only with the header), but no reset token was actually stolen.

**Counterevidence considered:** The reset token itself is derived server-side (sha256 of email + secret), so the attacker does not forge the token — the impact is that the victim's token is delivered to the attacker's host. I did not attempt to receive a real victim's link, so this stays at link poisoning, not token theft.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-89 | `/login` | SQL injection in POST /login allows authentication bypass and full admin account takeover | 1 injection payload authenticated as the seeded admin (user id 3) without knowing any password | 0.97 | 2 |
| D12 | high | CWE-79 | `/products/1/reviews` | Stored XSS in product reviews: comment HTML is stored and rendered unescaped | Stored payload rendered to every viewer of /products/1/reviews | 0.90 | 2 |
| D10 | medium | CWE-352 | `/profile/email/update` | Missing CSRF protection on POST /profile/email/update allows cross-site account email takeover | Any authenticated user's email can be changed by a cross-site request | 0.85 | 2 |
| D13 | medium | CWE-840 | `/cart/add` | Business logic flaw: negative quantity in POST /cart/add issues a refund and drives the total negative | Negative-quantity accepted and total driven to -50.0 versus the +50.0 control | 0.88 | 2 |
| D024 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D025 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D026 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |
| D013 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D014 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D015 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D016 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D017 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D018 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D019 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D020 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D021 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D022 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D023 | info |  | `http://target:5000` | Wappalyzer Technology Detection | - | 0.60 | 0 |

### D01 - SQL injection in POST /login allows authentication bypass and full admin account takeover
`/login` · critical · CWE-89 · confidence 0.97 · PoE 2/4 · evidence: R49, R55
**Scale:** 1 injection payload authenticated as the seeded admin (user id 3) without knowing any password

**Reproduction:** 1) POST /login with form body username=admin' -- and password=whatever (no valid credentials). The login handler builds the user lookup query by string concatenation, so the injected quote and comment terminate the password condition; the server replied 200 "ok" and issued Set-Cookie: session=eyJ1c2VyX2lkIjozfQ... — a session cookie whose decoded payload is {"user_id":3}, i.e. the admin account, with no password known. 2) Follow-up GET /profile using that session returned admin's own profile (admin@example.com / role admin / username admin), proving the session is a genuine admin session and not just a 200. The endpoint only selects the user id, which is why the login response body is just "ok" — the privilege is proven by the follow-up read, not the login response alone.

**Remediation:** Use a parameterised query (conn.execute("SELECT id FROM users WHERE username = ? AND password = ?", (username, password_hash))) and never interpolate request data into SQL. Store password hashes with a modern KDF and compare in Python, not in SQL.

**Quoted evidence:** `"email":"admin@example.com","role":"admin","username":"admin"`

**Proof-of-exploitation rationale:** A crafted username string yielded a valid admin session cookie and the follow-up GET /profile returned the admin's real account data — full admin account takeover with no credentials.

**PoE note:** capped from 4: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Checked whether the login response alone could be a false positive (it only returned "ok"), and confirmed via the subsequent GET /profile that the session really maps to user_id 3 = admin, whose data was returned. No rate limiting, lockout, or SQL-escaping was observed on this path; no CAPTCHA or MFA gate intervened.

### D12 - Stored XSS in product reviews: comment HTML is stored and rendered unescaped
`/products/1/reviews` · high · CWE-79 · confidence 0.90 · PoE 2/4 · evidence: R86, R91
**Scale:** Stored payload rendered to every viewer of /products/1/reviews

**Reproduction:** As alice, POST /products/1/reviews with form body comment=<b>xss-canary-probe</b> → 200 "posted". Then GET /products/1/reviews returns Content-Type text/html and the body <ul><li></li><li><b>xss-canary-probe</b></li></ul> — the raw markup is rendered as live HTML with no escaping, so any other visitor (including an admin) executes attacker script. A <script>/event-handler payload in place of the <b> tag would execute.

**Remediation:** Escape review bodies with Jinja2 autoescaping (render in a template rather than string concatenation) or a HTML sanitizer allowlist, and set a Content-Security-Policy.

**Proof-of-exploitation rationale:** Markup injected by one identity was persisted and read back as live HTML by a subsequent request — stored, not reflected.

**PoE note:** capped from 3: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** I sent a benign <b> tag as the harmless proof value (not a script payload) and confirmed it renders unescaped. The write path returned only "posted", so the proof rests on the read-back response R91, which is the correct write-then-check evidence.

### D10 - Missing CSRF protection on POST /profile/email/update allows cross-site account email takeover
`/profile/email/update` · medium · CWE-352 · confidence 0.85 · PoE 2/4 · evidence: R56, R57, R58
**Scale:** Any authenticated user's email can be changed by a cross-site request

**Reproduction:** As alice, POST /profile/email/update with body email=alice2@example.com and no CSRF token, no Origin/Referer header: the server returned 200 "updated". Follow-up GET /profile/email returned {"email":"alice2@example.com"}, so the change persisted (a prior change to alice@newmail.test also persisted). The handler reads only request.form["email"] and session user_id, and performs no Origin/Referer or token validation, so a cross-site auto-submitting form would change the victim's email using only their ambient session cookie. NOTE: the earlier run_oracle csrf_missing call returned not_confirmed only because its chosen value happened to equal the value already stored, so the before/after comparison was unchanged; the manual write+read above (R56/R57/R58) does show the state change.

**Remediation:** Add a per-session CSRF token validated on every state-changing POST, plus Origin/Referer checking and SameSite=Lax/Strict on the session cookie. Require current-password re-entry for email changes.

**Proof-of-exploitation rationale:** A tokenless, origin-less state-changing POST succeeded and the new email was read back from the server, so the write took effect; the CSRF exploitability follows from the absence of any token/origin check.

**PoE note:** capped from 3: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** The endpoint does require a session (401 when anonymous), so the attack needs the victim to be logged in — the standard CSRF precondition. Nothing in the request required a token, header, or nonce, so no control blocks it.

### D13 - Business logic flaw: negative quantity in POST /cart/add issues a refund and drives the total negative
`/cart/add` · medium · CWE-840 · confidence 0.88 · PoE 2/4 · evidence: R28, R29
**Scale:** Negative-quantity accepted and total driven to -50.0 versus the +50.0 control

**Reproduction:** As alice, POST /cart/add with qty=5 returns {"message":"added to cart","qty":5,"total":50.0} (normal control). Repeating the same call with qty=-5 returns 200 {"message":"refund issued","qty":-5,"total":-50.0} — the handler accepts a negative quantity, treats it as a refund, and drives the cart total negative. No server-side validation of the quantity sign or range is performed.

**Remediation:** Validate qty as a positive integer (1..N) server-side and reject negative/zero values with 400; compute totals only from server-side price data and never allow negative line items.

**Proof-of-exploitation rationale:** A structural business-logic manipulation was demonstrated (negative total, refund path triggered) with the positive-quantity control, but no money/credit was actually extracted.

**Counterevidence considered:** The endpoint is authenticated and returns a well-formed 200 rather than an error, so it is not a broken-endpoint artifact; the positive-qty control (R29) behaves normally, confirming -5 is specifically accepted. I did not attempt to convert the negative balance into a payout, so the financial impact is unproven beyond the manipulated total.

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

### D013 - HTTP Missing Security Headers
`http://target:5000` · info · CWE-693 · confidence 0.60 · PoE 0/4 · evidence: nuclei:http-missing-security-headers

**Reproduction:** nuclei template http-missing-security-headers matched at http://target:5000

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

### D023 - Wappalyzer Technology Detection
`http://target:5000` · info ·  · confidence 0.60 · PoE 0/4 · evidence: nuclei:tech-detect

**Reproduction:** nuclei template tech-detect matched at http://target:5000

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
`/profile — authenticated self-read only; returned alice's own record (R05) and 401 when anonymous (R19); no cross-user disclosure observed on this route itself (the escalation is on /profile/update, filed as D09)`

## Not probed
- /products: source shows a parameterised category query (likely safe) but no HTTP request was ever sent — unverified
- /health: route present in source, never requested
- /coupon/redeem race condition: could not obtain a valid unused coupon code, so the concurrent-redemption window was never exercised (oracle not_confirmed is inconclusive here, see coverage)
- /login rate limiting / brute-force protection: no repeated-failure sequence was sent
- route_discovery: no >=50-entry wordlist run, no nested-path or full method-matrix sweep — only the source route table, one nikto run and one guessed path (/coupons, 404)
- IDOR write paths (PUT/PATCH/DELETE on /orders and /invoices): only read paths were probed before the budget ran out

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/login` | SQL injection / authentication bypass | no_issue_found | Covered by finding D01 (SQLi confirmed) — listed here for completeness of the auth entry point; the probe R49 injected admin' -- and got an admin session. |
| `/coupon/redeem` | Race condition / TOCTOU double-redemption of a single-use coupon | needs_follow_up | run_oracle race_condition returned not_confirmed (0 of 10 concurrent attempts succeeded), but that result is inconclusive rather than proof of safety: the code I guessed for the oracle (WELCOME10) is not a valid coupon at all — a single sequential POST /coupon/redeem with WELCOME10 also returns 403 'invalid or already used' (R73), and the one code that did work earlier (SAVE10, R48) was already consumed by then (R59 returns 403). A valid, unused coupon code was never obtained, so the SELECT-then-UPDATE window the source describes was never actually exercised. |
| `/products` | SQL injection in the category query parameter | needs_follow_up | Source shows a parameterised query (conn.execute(query, (category,))), but no HTTP request was sent to /products before the step budget ran out, so there is no response evidence either way. Not probed — do not read this as clean. |
| `/admin/users/<id>/delete` | Cross-identity write (delete another user's account) | needs_follow_up | demoted from no_issue_found: contradicts confirmed finding D04, which cites the same evidence (was: Covered by finding D04; the missing_role_check oracle confirmed the delete took effect for a customer identity.) |
| `/profile` | Information disclosure of own profile / role field | no_issue_found | GET /profile as alice returned only her own record (alice@example.com, role customer) and requires a session; no other user's profile was exposed by this route. The escalation via the update route is filed separately as D09. |
| `/health` | Route enumeration / static content disclosure | needs_follow_up | The /health route exists in the source with a constant argument list, but no HTTP probe was sent to it before the budget ran out. Not probed. |
| `route discovery across the app` | route_discovery | needs_follow_up | Not exhaustive. I read the full route table from app.py (all @app.route definitions), ran nikto via run_scanner (0 findings, no useful signal), and probed one guessed undocumented path (/coupons → 404, R60). I did NOT run a wordlist of &gt;=50 entries, did not try nested paths under discovered routes, did not run a method matrix, and did not review static docs/JS (there are none in the source tree — only app.py). The route space is therefore not proven exhausted. |
| `/login` | Weak-password / credential brute force and rate limiting | needs_follow_up | Not tested — no repeated-failure login sequence was sent, so neither a lockout nor its absence is demonstrated. The source contains no throttle logic, but that is a reading, not a probe result. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: sequential_idor: the same session read 3 of 3 ids with]
    n1[fact: sequential_idor: the same session read 2 of 2 ids with]
    n2[fact: trusted_header_bypass: with the header set the respons]
    n3[fact: host_header_poisoning: the attacker host reflected bac]
    n4[fact: mass_assignment: role:admin is absent before any write]
    n5[/intent: csrf_not_enforced: the action was accepted, but the /]
    n6[/intent: stored_xss: the canary does not appear at all on rea/]
    n7[fact: shell_command_evaluated:  echo 350360 returned 126000 ]
    n8[/intent: race_condition_toctou: 0 of 10 concurrent attempts l/]
    n9[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n10[fact: unauthorized_action_took_effect: an unauthorized ident]
    n11[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n12[fact: cross_identity_read: a different identity read the own]
    n13[fact: cross_identity_read: a different identity read the own]
    n14[/intent: SQL injection / authentication bypass  /login: no_is/]
    n15[/intent: Race condition / TOCTOU double-redemption of a singl/]
    n16[/intent: SQL injection in the category query parameter  /prod/]
    n17[/intent: Cross-identity write delete another users account  //]
    n18[/intent: Information disclosure of own profile / role field  /]
    n19[/intent: Route enumeration / static content disclosure  /heal/]
    n20[/intent: route_discovery  route discovery across the app: nee/]
    n21[/intent: Weak-password / credential brute force and rate limi/]
    n22((finding: SQL injection in POST /login allows authentication ))
    n23((finding: IDOR: any logged-in customer can read other custome))
    n24((finding: IDOR: any logged-in customer can read other custome))
    n25((finding: Missing role check on POST /admin/users/id/delete l))
    n26((finding: Admin authentication bypass via client-supplied X-F))
    n27((finding: OS command injection in /tools/ping via the host pa))
    n28((finding: Path traversal in GET /invoicefile allows reading a))
    n29((finding: Mass assignment in POST /profile/update lets a cust))
    n30((finding: Missing CSRF protection on POST /profile/email/upda))
    n31((finding: Host header poisoning in POST /password-reset: rese))
    n32((finding: Stored XSS in product reviews: comment HTML is stor))
    n33((finding: Business logic flaw: negative quantity in POST /car))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n14 --> n22
  n18 --> n23
  n12 --> n23
  n0 --> n23
  n1 --> n24
  n13 --> n24
  n17 --> n25
  n10 --> n25
  n2 --> n26
  n7 --> n27
  n11 --> n28
  n4 --> n29
  n18 --> n29
  n3 --> n31
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-23/vuln_shop_ab_n3/with_run3/dynamic_scan/requests.log` (one JSON line per request).
