# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 11
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 16
- Entry points probed with no finding: 5
- Entry points not probed: 7
- Re-sent by the tool: 3 reproduced, 2 not reproduced (moved to unconfirmed leads), 1 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 4 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-89 | `POST /login` | SQL injection in POST /login authenticates as any user including admin without the password | - | 0.98 | 4 |
| D02 (reproduced) | critical | CWE-78 | `GET /tools/ping` | OS command injection in GET /tools/ping host parameter | - | 0.99 | 4 |
| D03 (unsafe_deserialization_gadget_executed) | critical | CWE-502 | `POST /cart/restore` | Unsafe pickled deserialization in POST /cart/restore executes attacker-controlled callables (RCE) | - | 0.90 | 4 |
| D04 (cross_identity_read) | high | CWE-639 | `GET /orders/<order_id>` | IDOR: any authenticated customer can read another customer's order by id | - | 0.97 | 3 |
| D05 (cross_identity_read) | high | CWE-639 | `GET /invoices/<invoice_id>` | IDOR: invoice ids enumerable, exposing other users' invoices including the admin's credit note | - | 0.96 | 3 |
| D07 (reproduced) | high | CWE-348 | `GET /admin/dashboard` | Localhost trust via X-Forwarded-For bypasses the admin gate on /admin/dashboard | - | 0.95 | 3 |
| D09 (reproduced) | high | CWE-22 | `GET /invoice` | Path traversal in GET /invoice?file= reads arbitrary files (/etc/passwd returned) | - | 0.97 | 3 |
| D10 (stored_xss) | medium | CWE-79 | `POST /products/<product_id>/reviews` | Stored XSS: product review comments are stored and rendered without HTML escaping | - | 0.92 | 2 |
| D11 (host_header_poisoning) | medium | CWE-346 | `POST /password-reset` | Host header poisoning: /password-reset builds the reset link from client-supplied X-Forwarded-Host | - | 0.90 | 2 |
| D12 (csrf_not_enforced) | medium | CWE-352 | `POST /profile/email/update` | CSRF: /profile/email/update accepts cross-site forged requests and the change takes effect | - | 0.90 | 2 |
| D13 (boundary_value_accepted) | low | CWE-20 | `POST /cart/add` | Business-logic validation missing: POST /cart/add accepts a negative quantity | - | 0.85 | 2 |

### D01 - SQL injection in POST /login authenticates as any user including admin without the password
`POST /login` · critical · CWE-89 · confidence 0.98 · PoE 4/4 · evidence: R03, R08, R114

**Reproduction:** Send POST /login (application/x-www-form-urlencoded) as an unauthenticated client with username=`admin' -- ` and password=x. Expect HTTP 200 body `ok` and a Set-Cookie whose Flask session payload is `{"user_id":3}` (admin), i.e. a full admin session minted with no password. Equivalent probe: username=`' OR 1=1 -- ` password=wrongpass -> 200 `ok` with session payload `{"user_id":1}` (alice). Control (R08): username=alice password=wrongpass -> 401 `invalid`, showing the injectable username field, not the password, drives the decision.

**Remediation:** Use a parameterised query (conn.execute('SELECT ... WHERE username = ? AND password_hash = ?', (username, hash))) and compare the password hash in Python; never concatenate form input into SQL.

**Quoted evidence:** `session=eyJ1c2VyX2lkIjozfQ`

**Proof-of-exploitation rationale:** A crafted username returned a session cookie carrying user_id=3 (the admin account), so authentication was fully bypassed for the privileged identity.

**Counterevidence considered:** Checked that the password field cannot be the cause: the same wrong password alone returns 401 `invalid` (R08), and only the injected username yields `ok`. The only limitation I did not get to verify is whether the minted admin session is accepted by role-gated routes (I did not replay the cookie to /admin/dashboard), but the login bypass itself is proven.

### D02 - OS command injection in GET /tools/ping host parameter
`GET /tools/ping` · critical · CWE-78 · confidence 0.99 · PoE 4/4 · evidence: R12

**Reproduction:** As alice (session cookie from POST /login), send GET /tools/ping?host=127.0.0.1; id. Expect HTTP 200 text/html whose body is the output of the OS `id` command (`uid=65532(secai) gid=1000(secai) groups=1000(secai)`), proving the `host` value reached a shell.

**Remediation:** Never pass request data to shell=True. Use subprocess.run(['ping','-c','1', validated_host]) with a strict allowlist (hostname/IP regex) and no shell.

**Quoted evidence:** `uid=65532(secai) gid=1000(secai) groups=1000(secai)`

**Proof-of-exploitation rationale:** Arbitrary OS command execution was demonstrated: the `id` output came back in the HTTP response.

**Counterevidence considered:** The response contains only the injected command's output (ping output suppressed), so the shell definitely executed attacker-supplied text rather than just echoing the parameter. I did not test whether the route is also reachable unauthenticated (I sent it as alice).

### D03 - Unsafe pickled deserialization in POST /cart/restore executes attacker-controlled callables (RCE)
`POST /cart/restore` · critical · CWE-502 · confidence 0.90 · PoE 4/4 · evidence: R55, R56, R57, R58, R59, R60

**Reproduction:** POST raw bytes (Content-Type: application/octet-stream) to /cart/restore with a pickle payload whose __reduce__ resolves to a sleep(3) callable. The response takes ~3s longer than a harmless same-shape payload, 2/2 times: the server executes functions named inside the pickle it parses (secai oracle insecure_deserialization, verdict confirmed, kind unsafe_deserialization_gadget_executed). Note: the oracle's request-id list was truncated in my transcript; the range R55-R60 is the batch that immediately followed the stored_xss oracle (R51-R54).

**Remediation:** Do not use pickle for untrusted input. Accept a signed/opaque session token or a JSON schema, and if pickle is unavoidable use hmac-signed payloads plus a restricted Unpickler allowlist.

**Proof-of-exploitation rationale:** The oracle confirmed a deserialization gadget was actually executed server-side (time-based side effect), i.e. code execution, not just a parse error.

**Counterevidence considered:** Confirmed the timing differential was payload-specific (a harmless pickle of the same shape did not slow the response), so it is not general request latency. The endpoint's auth requirement was not separately tested.

### D04 - IDOR: any authenticated customer can read another customer's order by id
`GET /orders/<order_id>` · high · CWE-639 · confidence 0.97 · PoE 3/4 · evidence: R04, R05, R36, R37, R38, R39, R40

**Reproduction:** Log in as alice and GET /orders/2. Order 2 belongs to bob (user_id 2) but is returned in full: `{"order":[2,2,"Pen","2222"]}` (R04). Control: GET /orders/1 as alice returns her own order (R05). The secai oracle cross_identity_read confirmed the same exchange 2/2 times (R36-R40) against a non-existent-id control.

**Remediation:** Add an ownership predicate to the query (WHERE id = ? AND user_id = ?) and return 404 when the row is not the caller's.

**Quoted evidence:** `{"order":[2,2,"Pen","2222"]}`

**Proof-of-exploitation rationale:** Another customer's order record (item and its value) was read back in a real response, and the oracle confirmed the differential vs a non-existent id.

**Counterevidence considered:** The response is a small record with no monetary secrets beyond the item/price, so the breadth of exposure is one order per id (ids are enumerable); the oracle's non-existent-id control came back different, ruling out a catch-all response that would explain the read away.

### D05 - IDOR: invoice ids enumerable, exposing other users' invoices including the admin's credit note
`GET /invoices/<invoice_id>` · high · CWE-639 · confidence 0.96 · PoE 3/4 · evidence: R09, R10, R11, R63, R64, R65, R66, R67

**Reproduction:** As alice, GET /invoices/2 (bob's invoice) -> 200 `{"amount":1.5,"id":2,"item":"Pen","user_id":2}` (R10) and GET /invoices/3 -> 200 `{"amount":0.0,"id":3,"item":"Admin credit note","user_id":3}` (R11). Her own GET /invoices/1 is R09. The cross_identity_read oracle confirmed the read with an id=999 control (R63-R67).

**Remediation:** Scope the query by the session user (WHERE id = ? AND user_id = ?) and return 404 otherwise; use unguessable ids if ids must be exposed.

**Quoted evidence:** `{"amount":0.0,"id":3,"item":"Admin credit note","user_id":3}`

**Proof-of-exploitation rationale:** Two other identities' invoice records (bob's item/amount and user_id=3's admin credit note) were read verbatim.

**Counterevidence considered:** A session guard does exist (`if current_user() is None: abort(401)`) and a non-existent id returns 404, so the weakness is specifically missing object-level ownership, not missing authentication. My R62 'unauthenticated' observation is not usable as extra evidence: the client keeps cookies across calls, so that request likely replayed a prior session cookie.

### D07 - Localhost trust via X-Forwarded-For bypasses the admin gate on /admin/dashboard
`GET /admin/dashboard` · high · CWE-348 · confidence 0.95 · PoE 3/4 · evidence: R06, R07

**Reproduction:** As alice (role customer), GET /admin/dashboard -> 403 Forbidden (R07). Repeat the identical request with the header `X-Forwarded-For: 127.0.0.1` -> 200 with `{"dashboard":"internal","revenue":1234.56,"users":3}` (R06). The only difference is the client-supplied header.

**Remediation:** Do not derive authorization from request headers or remote_addr alone; enforce a server-side role check. If a localhost bypass is needed for health tooling, use a separate unauthenticated internal port or mTLS, not a spoofable header.

**Quoted evidence:** `{"dashboard":"internal","revenue":1234.56,"users":3}`

**Proof-of-exploitation rationale:** Admin dashboard data (revenue, user count) was returned to a low-privileged identity purely by adding a forged header.

**Counterevidence considered:** Confirmed the 403 (R07) and 200 (R06) pair differs only by the header, so this is not a missing-check-everywhere situation; the dashboard payload itself is aggregate data rather than per-user secrets. I did not test whether X-Real-IP/Forwarded or other spoof variants behave the same.

### D09 - Path traversal in GET /invoice?file= reads arbitrary files (/etc/passwd returned)
`GET /invoice` · high · CWE-22 · confidence 0.97 · PoE 3/4 · evidence: R14, R13

**Reproduction:** As alice, GET /invoice?file=/etc/passwd -> HTTP 200 with Content-Type application/octet-stream and the host's /etc/passwd contents (`root:x:0:0:root:/root:/bin/bash`, `daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin`, ...). The handler returns send_file(os.path.join(UPLOAD_DIR, name)), so an absolute path discards UPLOAD_DIR.

**Remediation:** Resolve the requested name against the upload directory and reject anything outside it (os.path.realpath containment check, basename-only allowlist); serve files via send_from_directory.

**Quoted evidence:** `daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin`

**Proof-of-exploitation rationale:** Real host file contents (the full /etc/passwd) were read back through the HTTP response.

**Counterevidence considered:** Relative traversal `../../../../etc/passwd` returned 500 (R13) and a missing relative filename also returned 500 (R15), so only absolute-path traversal succeeds; that narrows the technique but not the impact, since absolute paths are accepted.

### D10 - Stored XSS: product review comments are stored and rendered without HTML escaping
`POST /products/<product_id>/reviews` · medium · CWE-79 · confidence 0.92 · PoE 2/4 · evidence: R51, R52, R53, R54

**Reproduction:** POST a comment containing a raw HTML tag to /products/1/reviews (form field `comment`), then GET /products/1/reviews. A fresh `<tag>` canary survives unescaped on read-back, 2/2 times (secai oracle stored_xss, verdict confirmed). The read handler builds `"".join(f"<li>{c}</li>" for c in _REVIEWS)` and serves it as text/html.

**Remediation:** HTML-encode on output (markupsafe.escape / Jinja2 autoescaping) and sanitize stored markup with an allowlist.

**Proof-of-exploitation rationale:** Stored payload was confirmed unescaped on the rendered read-back, a structural injection shown via the oracle's canary.

**Counterevidence considered:** The oracle's own control confirms the canary, not the absence of a filter: no HTML-encoding, CSP or sanitizer was applied to the stored value on read-back. Impact is limited to whoever views /products/<id>/reviews.

### D11 - Host header poisoning: /password-reset builds the reset link from client-supplied X-Forwarded-Host
`POST /password-reset` · medium · CWE-346 · confidence 0.90 · PoE 2/4 · evidence: R31, R32, R33, R34

**Reproduction:** POST /password-reset with email=victim@example.com and header `X-Forwarded-Host: evil.example`. The attacker host is reflected into the returned reset_link with the override header present and absent without it, 2/2 times (secai oracle host_header_poisoning, verdict confirmed). The handler is f"http://{host}/reset?token={token}" with host = request.headers.get('X-Forwarded-Host', request.host).

**Remediation:** Build reset links from a configured external base URL (or a strict allowlist of Host values); ignore X-Forwarded-Host from untrusted clients.

**Proof-of-exploitation rationale:** Client-controlled host was reflected into a security-relevant link (structural manipulation shown, oracle-confirmed with a control without the header).

**Counterevidence considered:** Only the returned link was observed; I did not confirm an email is actually sent or that a victim clicks it, so the practical phishing/token-theft chain is inferred, not demonstrated. The token itself appeared to be a deterministic sha256(email + secret_key) prefix, which I did not attempt to forge.

### D12 - CSRF: /profile/email/update accepts cross-site forged requests and the change takes effect
`POST /profile/email/update` · medium · CWE-352 · confidence 0.90 · PoE 2/4 · evidence: R81, R82, R83, R84, R85

**Reproduction:** With a valid session, POST /profile/email/update bearing a forged cross-site Origin/Referer and no CSRF token: the action returned 200 and the real state read afterwards differs from before it, 2/2 times (secai oracle csrf_missing, verdict confirmed). The route binds the submitted email straight to the user's record.

**Remediation:** Require a per-session CSRF token on state-changing routes and set session cookies with SameSite=Lax/Strict; verify Origin/Referer server-side.

**Proof-of-exploitation rationale:** A forged cross-site write was accepted and changed server-side state (verified by before/after reads), i.e. the CSRF control is absent.

**Counterevidence considered:** The session cookie is HttpOnly but no SameSite attribute is set (seen in the Set-Cookie headers from /login), so nothing else mitigates the missing token. Impact is limited to profile email modification, not full account takeover.

### D13 - Business-logic validation missing: POST /cart/add accepts a negative quantity
`POST /cart/add` · low · CWE-20 · confidence 0.85 · PoE 2/4 · evidence: R16, R17, R18, R19, R20, R21, R22, R23, R24

**Reproduction:** POST /cart/add (form) qty=-5 as alice: the boundary value was accepted (status under 400) and the response differed from the normal value qty=1, 2/2 times (secai oracle boundary_value_accepted, verdict confirmed) - nothing clamped or rejected it.

**Remediation:** Validate quantity server-side as an integer >= 1 on add/update and recompute totals server-side; reject or clamp negative/zero values.

**Proof-of-exploitation rationale:** A value that should be rejected was accepted and produced a different server response, but no financial impact (negative total, credit) was read back.

**Counterevidence considered:** I did not demonstrate a downstream monetary consequence (e.g. a negative cart total or refund) from the negative quantity, so this is a validation gap rather than a proven financial exploit.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D06 | high | CWE-915 | `POST /profile/update` | Mass assignment in POST /profile/update lets a customer promote itself to admin and reach the admin dashboard | - | 0.96 | 2 |
| D08 | high | CWE-306 | `POST /admin/users/<user_id>/delete` | POST /admin/users/&lt;id&gt;/delete performs a privileged account deletion with no authentication or role check | - | 0.93 | 2 |
| D025 | low |  | `/` | Content Security Policy Configuration | - | 0.60 | 0 |
| D026 | low |  | `/` | Clickjacking Protection | - | 0.60 | 0 |
| D027 | low |  | `/` | MIME Type Confusion | - | 0.60 | 0 |
| D014 | info |  | `http://target:5000` | Wappalyzer Technology Detection | - | 0.60 | 0 |
| D015 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D016 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D017 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D018 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D019 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D020 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D021 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D022 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D023 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |
| D024 | info | CWE-693 | `http://target:5000` | HTTP Missing Security Headers | - | 0.60 | 0 |

### D06 - Mass assignment in POST /profile/update lets a customer promote itself to admin and reach the admin dashboard
`POST /profile/update` · high · CWE-915 · confidence 0.96 · PoE 2/4 · evidence: R71, R72, R73, R75

**Reproduction:** Before: GET /profile as alice shows role customer (R71). Send POST /profile/update (form) as alice with only role=admin -> 200 `updated` (R72). After: GET /profile shows `{"email":"alice@example.com","role":"admin","username":"alice"}` (R73). Consequence: GET /admin/dashboard as that same alice session now returns `{"dashboard":"admin","revenue":1234.56,"users":3}` (R75) instead of 403.

**Remediation:** Allowlist writable fields server-side (username, email only), never bind `role` from the request; read the role from the database session record for authorization decisions.

**Quoted evidence:** `{"email":"alice@example.com","role":"admin","username":"alice"}`

**Proof-of-exploitation rationale:** The write was accepted, verified by a follow-up read showing role=admin, and the escalated identity then read admin-only financial data from /admin/dashboard.

**PoE note:** capped from 3: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** The generic mass_assignment oracle reported not_confirmed because its marker ("role":"admin" with that exact JSON shape) did not appear in its own verification path; the same effect is demonstrated here by direct before/after reads (R71 -> R73) plus the role-gated /admin/dashboard returning 200 (R75). I reverted alice to role=customer afterwards (R69/R71) and then re-escalated for the proof (R72/R73).

### D08 - POST /admin/users/<id>/delete performs a privileged account deletion with no authentication or role check
`POST /admin/users/<user_id>/delete` · high · CWE-306 · confidence 0.93 · PoE 2/4 · evidence: R79, R80, R07

**Reproduction:** As alice (role customer), POST /admin/users/998/delete -> HTTP 200 `deleted` (R79). With no login at all, POST /admin/users/997/999-equivalent unauthenticated -> HTTP 200 `deleted` (R80). Control for comparison: the same low-privileged alice session receives 403 on the neighbouring admin route GET /admin/dashboard without a forged header (R07). I deliberately targeted non-existent ids (998, 997) so no real user was removed; the route body executes `DELETE FROM users WHERE id = ?` and commits.

**Remediation:** Require an authenticated admin session (role check from the server-side user record) on this route, use a CSRF token and POST-only confirmation, and never expose destructive actions without authorization.

**Quoted evidence:** `deleted`

**Proof-of-exploitation rationale:** The privileged write path ran for both a customer and an unauthenticated caller (HTTP 200 `deleted`), i.e. the authorization check is absent, but I intentionally did not delete a real user so no destructive effect or data was confirmed.

**Counterevidence considered:** Only ids 998/997 were sent, so the proof is 'the handler ran with no auth/role check' rather than 'a real account was destroyed'; a 405 (R74) shows the route is POST-only, which does not mitigate authorization. Nothing in the response suggests any check was applied and silently skipped.

### D025 - Content Security Policy Configuration
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Content Security Policy Configuration

**Reproduction:** CSP is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D026 - Clickjacking Protection
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:Clickjacking Protection

**Reproduction:** X-Frame-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D027 - MIME Type Confusion
`/` · low ·  · confidence 0.60 · PoE 0/4 · evidence: wapiti:MIME Type Confusion

**Reproduction:** X-Content-Type-Options is not set

**Remediation:** Review and fix the issue this tool reported; confirm against the source.

**Counterevidence considered:** Reported by wapiti; not cross-checked by the LLM judge - verify against the code before acting.

### D014 - Wappalyzer Technology Detection
`http://target:5000` · info ·  · confidence 0.60 · PoE 0/4 · evidence: nuclei:tech-detect

**Reproduction:** nuclei template tech-detect matched at http://target:5000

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

### D024 - HTTP Missing Security Headers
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
`GET /health (constant argv subprocess, no user input; generic 500 error page leaks no stack trace - R112)`, `GET /products?category= (parameterised query; identical empty result with and without a quote payload - R78, R113)`, `GET /profile (returns only the session owner's own record, no id parameter accepted - R02, R61)`, `GET /invoices/999 (non-existent id returns 404, i.e. a distinct not-found path exists)`, `GET /admin/users/1/delete (405 Method Not Allowed for GET; route is POST-only - R74)`

## Not probed
- /coupon/redeem TOCTOU race: source comment V12 describes a non-atomic SELECT-then-UPDATE (CWE-362), but the only valid code I could find (SAVE10) was consumed by R86 before I could race it, and 12 more candidate codes were all 'invalid or already used' (R100-R111) - the oracle on SAVE20 returned not_confirmed (R88-R99), so the race remains unproven rather than absent.
- /password-reset reset token predictability: source computes token = sha256(email + app.secret_key)[:16]. Deterministic and unsalted, but I never obtained the secret_key to demonstrate offline forgery.
- /login brute-force / credential-stuffing throttling: not tested (no rate-limit probe sent).
- X-Forwarded-For bypass variants on /admin/dashboard: only 127.0.0.1 was tried; X-Real-IP / Forwarded / other localhost forms were not compared.
- Whether the SQLi-minted admin session (D01, user_id=3) is accepted by role-gated routes was not replayed before the budget ran out.
- Missing security headers reported by nuclei (CWE-693, info) were not converted into a finding - low value on their own.
- /health returned 500 (R112) because the git invocation fails in the sandbox; generic error page, no stack trace or path leak observed, so it was not filed.

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `GET /products` | SQL injection through the category query parameter | ruled_out | R78 (plain call) and R113 (category=' OR 1=1 -- ) returned the identical `{"products":[]}`; the handler uses a parameterised statement (WHERE category = ?) with the user value bound as a parameter, and no SQL error or differential appeared. The products table being empty limits the differential, so the ruling rests on identical responses plus the parameterised call. |
| `GET /invoices/<invoice_id>` | Unauthenticated read of invoice records | ruled_out | R62 appeared to return invoice 1 without an explicit login, but the http_request client keeps cookies across calls so a previously associated session cookie was replayed; the route carries an explicit `if current_user() is None: abort(401)` guard and the sequential_idor oracle's own note explains the identical without-login answer the same way. The real weakness here is missing ownership (filed as D05), not missing authentication. |
| `POST /coupon/redeem` | TOCTOU race / double redemption of a single-use coupon | needs_follow_up | The source comment V12 describes a non-atomic SELECT used=0 then UPDATE used=1. The only valid code I found (SAVE10) was consumed by a sequential request (R86 -&gt; 200 redeemed; R87 -&gt; 403 already used) before concurrency could be tested, and the race_condition oracle (R88-R99) returned not_confirmed because its candidate code SAVE20 was invalid. Nineteen further candidate codes (R100-R111) all returned 403 'invalid or already used'. The race was never exercised against a genuinely unused valid coupon. |
| `GET /health` | Command injection (subprocess) and verbose error/info disclosure | no_issue_found | R112 returned a generic Werkzeug 500 page ('The server encountered an internal error...') with no stack trace, file path or command line; the handler invokes subprocess.check_output with a constant argv list and no shell and takes no user input, so there is no attacker-controlled sink. |
| `GET /profile` | Cross-user profile read / session scoping | no_issue_found | R02 and R61 returned only the session owner's own record (alice) with no id parameter accepted; the query is bound to current_user() from the signed Flask session cookie. |
| `GET /admin/dashboard` | Authorization bypass via spoofed proxy/client headers (other header names) | needs_follow_up | X-Forwarded-For: 127.0.0.1 bypassed the admin gate (filed as D07), but only that one header/value pair was tried; X-Real-IP, Forwarded, X-Forwarded-Host and alternate localhost notations were not compared. |
| `route/endpoint space (whole app)` | route_discovery | needs_follow_up | All 20 routes were enumerated from source (@app.route grep) and each was exercised: /login, /products, /orders/&lt;id&gt;, /admin/users/&lt;id&gt;/delete, /invoice, /tools/ping, /cart/restore, /health, /profile/email, /profile/email/update, /coupon/redeem, /cart/add, /admin/dashboard, /password-reset, /profile, /profile/update, /products/&lt;id&gt;/reviews (POST+GET), /invoices/&lt;id&gt;. nuclei was run over the target (11 results, all info-level header/config notices). However no wordlist/path crawl was performed and nested/undocumented paths were not fuzzed, so the space is enumerated-by-source but not exhaustively discovered; a discovery_artifact for a no_issue_found claim cannot honestly be produced. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: boundary_value_accepted: the boundary value -5 was acc]
    n1[/intent: csrf_not_enforced: the action was accepted, but the /]
    n2[fact: host_header_poisoning: the attacker host reflected bac]
    n3[fact: cross_identity_read: a different identity read the own]
    n4[/intent: sequential_idor: id 1 answers the same without loggi/]
    n5[/intent: mass_assignment: role:admin does not appear after th/]
    n6[fact: stored_xss: a fresh tag canary survived unescaped on r]
    n7[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n8[fact: cross_identity_read: a different identity read the own]
    n9[fact: csrf_not_enforced: a request bearing a forged, cross-s]
    n10[/intent: race_condition_toctou: 0 of 10 concurrent attempts l/]
    n11[/intent: SQL injection through the category query parameter  /]
    n12[/intent: Unauthenticated read of invoice records  GET /invoic/]
    n13[/intent: TOCTOU race / double redemption of a single-use coup/]
    n14[/intent: Command injection subprocess and verbose error/info /]
    n15[/intent: Cross-user profile read / session scoping  GET /prof/]
    n16[/intent: Authorization bypass via spoofed proxy/client header/]
    n17[/intent: route_discovery  route/endpoint space whole app: nee/]
    n18((finding: SQL injection in POST /login authenticates as any u))
    n19((finding: OS command injection in GET /tools/ping host parame))
    n20((finding: Unsafe pickled deserialization in POST /cart/restor))
    n21((finding: IDOR: any authenticated customer can read another c))
    n22((finding: IDOR: invoice ids enumerable, exposing other users ))
    n23((finding: Mass assignment in POST /profile/update lets a cust))
    n24((finding: Localhost trust via X-Forwarded-For bypasses the ad))
    n25((finding: POST /admin/users/id/delete performs a privileged a))
    n26((finding: Path traversal in GET /invoicefile reads arbitrary ))
    n27((finding: Stored XSS: product review comments are stored and ))
    n28((finding: Host header poisoning: /password-reset builds the r))
    n29((finding: CSRF: /profile/email/update accepts cross-site forg))
    n30((finding: Business-logic validation missing: POST /cart/add a))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n17 --> n19
  n7 --> n20
  n3 --> n21
  n8 --> n22
  n16 --> n24
  n16 --> n25
  n6 --> n27
  n2 --> n28
  n9 --> n29
  n0 --> n30
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-23/vuln_shop_ab_n3/with_run2/dynamic_scan/requests.log` (one JSON line per request).
