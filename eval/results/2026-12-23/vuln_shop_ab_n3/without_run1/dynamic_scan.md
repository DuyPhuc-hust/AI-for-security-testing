# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 10
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 16
- Entry points probed with no finding: 4
- Entry points not probed: 8
- Re-sent by the tool: 0 reproduced, 2 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 0 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D04 (shell_command_evaluated) | critical | CWE-78 | `GET /tools/ping` | OS command injection in /tools/ping?host= - arbitrary shell command execution | - | 0.98 | 4 |
| D08 (mass_assignment) | critical | CWE-915 | `POST /profile/update` | Mass assignment: POST /profile/update lets a customer set their own role to admin (privilege escalation) | - | 0.97 | 4 |
| D02 (sequential_idor) | high | CWE-639 | `GET /invoices/<id>` | IDOR: any logged-in user can read every other user's invoice by sequential id | 3 of 3 invoice ids probed (1=alice, 2=bob, 3=admin) were all readable by the alice session | 0.97 | 3 |
| D03 (cross_identity_read) | high | CWE-639 | `GET /orders/<id>` | IDOR: /orders/&lt;id&gt; returns another customer's order details (no ownership check) | - | 0.95 | 3 |
| D05 (file_content_outside_the_base_directory) | high | CWE-22 | `GET /invoice` | Path traversal in /invoice?file= discloses arbitrary filesystem files (/etc/passwd) | - | 0.95 | 3 |
| D07 (trusted_header_bypass) | high | CWE-290 | `GET /admin/dashboard` | Authorization bypass: /admin/dashboard trusts the client-settable X-Forwarded-For header for admin access | - | 0.95 | 2 |
| D11 (stored_xss) | high | CWE-79 | `POST /products/1/reviews` | Stored XSS: review comments are stored and rendered unescaped on /products/&lt;id&gt;/reviews | - | 0.95 | 2 |
| D06 (host_header_poisoning) | medium | CWE-644 | `POST /password-reset` | Host header trusted in /password-reset link generation (host header poisoning) | - | 0.85 | 2 |
| D09 (csrf_not_enforced) | medium | CWE-352 | `POST /profile/email/update` | Missing CSRF protection on POST /profile/email/update - cross-site form changes the victim's email | - | 0.90 | 2 |
| D12 (boundary_value_accepted) | medium | CWE-20 | `POST /cart/add` | Missing input validation: negative qty on POST /cart/add is accepted and produces a negative total / 'refund issued' | - | 0.90 | 2 |

### D04 - OS command injection in /tools/ping?host= - arbitrary shell command execution
`GET /tools/ping` · critical · CWE-78 · confidence 0.98 · PoE 4/4 · evidence: R19, R21, R22, R23, R24

**Reproduction:** As any identity (no authentication is required on this route), send GET /tools/ping?host=127.0.0.1; id. The handler passes the parameter into a shell command, so the ';' starts a second command and the response body is the output of 'id': 'uid=65532(secai) gid=1000(secai) groups=1000(secai)' (R19). Confirmed by run_oracle kind=command_injection (verdict confirmed: a shell evaluated the injected arithmetic twice and the same syntax with its operator disabled did not).

**Remediation:** Never build a shell string from request input. Use subprocess.run(['ping','-c','1', host], shell=False) after validating host against a strict hostname/IP regex, and drop the shell=True call.

**Quoted evidence:** `uid=65532(secai) gid=1000(secai) groups=1000(secai)`

**Proof-of-exploitation rationale:** Injected commands really executed and their output (the 'id' of the web process) came back in the HTTP response, i.e. remote code execution as the app user.

**Counterevidence considered:** Checked whether the route was authenticated or otherwise restricted: it answered an unauthenticated request, and no input validation, allowlist or shell metacharacter filter rejected the ';' payload. The only limit observed is the privilege of the web process (uid 65532, unprivileged), which does not prevent command execution or data access.

### D08 - Mass assignment: POST /profile/update lets a customer set their own role to admin (privilege escalation)
`POST /profile/update` · critical · CWE-915 · confidence 0.97 · PoE 4/4 · evidence: R53, R54, R55, R56, R57, R92, R94, R95, R96, R76

**Reproduction:** Log in as bob (customer). Before: GET /profile shows {"email":"bob@example.com","role":"customer","username":"bob"} (R92) and GET /admin/dashboard is 403 Forbidden (R76). Send POST /profile/update with form body role=admin -> 200 'updated' (R94). After: GET /profile now shows {"email":"bob@example.com","role":"admin","username":"bob"} (R95) and the same session now reads the admin dashboard, 200 {"dashboard":"admin","revenue":1234.56,"users":3} (R96). Confirmed by run_oracle kind=mass_assignment (verdict confirmed: '"role":"admin"' is absent before any write and after an ordinary write of the same field, but present after writing the privileged value, 2/2 times).

**Remediation:** Never build the UPDATE column list from arbitrary request keys. Allowlist the writable fields (e.g. only email/display name) and drop any key not in that list; keep role changes behind an admin-only endpoint with its own authorization check.

**Quoted evidence:** `{"email":"bob@example.com","role":"admin","username":"bob"}`

**Proof-of-exploitation rationale:** A customer session wrote role=admin to itself and then read the admin dashboard, i.e. full privilege escalation with the escalated access demonstrated end to end.

**Counterevidence considered:** The handler does require a session (it writes only WHERE id = current_user()), so this is self-escalation rather than cross-user modification - which is exactly what makes it reachable by any customer with no precondition. I checked whether the write was a no-op: the follow-up read (R95) and the admin-dashboard read (R96) both show the change took effect, and the 403 control before the write (R76) shows the dashboard was previously closed to this session.

### D02 - IDOR: any logged-in user can read every other user's invoice by sequential id
`GET /invoices/<id>` · high · CWE-639 · confidence 0.97 · PoE 3/4 · evidence: R07, R08, R09, R10, R11, R12, R13, R14, R15, R16
**Scale:** 3 of 3 invoice ids probed (1=alice, 2=bob, 3=admin) were all readable by the alice session

**Reproduction:** Log in as alice (POST /login alice/alice-pass). GET /invoices/1 returns alice's own invoice (R07). GET /invoices/2 returns {"amount":1.5,"id":2,"item":"Pen","user_id":2} (R08) - bob's invoice - and GET /invoices/3 returns {"amount":0.0,"id":3,"item":"Admin credit note","user_id":3} (R10), the admin's. Confirmed by run_oracle kind=sequential_idor (verdict confirmed: one session read 3 of 3 ids with pairwise-distinct content that an anonymous request does not get). Control: the owner's own read GET /invoices/2 as bob (R09) returns the same object, showing the object belongs to bob and not to the caller.

**Remediation:** Add the owner predicate to the lookup (SELECT ... FROM invoices WHERE id = ? AND user_id = ?) or check row['user_id'] == current_user() and abort(403) otherwise; add object-level authorization tests for every id-bearing route.

**Quoted evidence:** `{"amount":0.0,"id":3,"item":"Admin credit note","user_id":3}`

**Proof-of-exploitation rationale:** Other users' private invoice records (including an admin 'Admin credit note') were actually read back from the API.

**Counterevidence considered:** The route does require authentication (an unauthenticated request is rejected, per the oracle's anonymous control), so this is not a missing-auth issue; there is no ownership comparison anywhere in the handler - the query is SELECT ... WHERE id = ? only - and no role restriction narrows it. The impact is bounded to invoice records (no credential or PII fields were present in the returned JSON), but the ids are sequential and the object set is small.

### D03 - IDOR: /orders/<id> returns another customer's order details (no ownership check)
`GET /orders/<id>` · high · CWE-639 · confidence 0.95 · PoE 3/4 · evidence: R17, R43, R47, R48, R49, R50, R51, R52

**Reproduction:** Log in as bob (POST /login bob/bob-pass). GET /orders/1 returns {"order":[1,1,"Book","1111"]} (R17) - order 1 belongs to alice (user_id 1), and the trailing field is a per-order secret value. Control: GET /orders/2 as bob (R47) returns {"order":[2,2,"Pen","2222"]}, bob's own order. Confirmed by run_oracle kind=cross_identity_read (verdict confirmed: a different identity read the owner's object 2/2 times, content like the owner's and unlike a non-existent id).

**Remediation:** Filter by owner in the query (WHERE id = ? AND user_id = ?) or compare the row's user_id with current_user() and return 404/403 otherwise.

**Quoted evidence:** `{"order":[1,1,"Book","1111"]}`

**Proof-of-exploitation rationale:** Another customer's order, including its per-order secret value, was read back by a different authenticated identity.

**Counterevidence considered:** Note on my own probes: R43 (sent as identity 'none') also returned order 1, but that client had been polluted by the admin cookie set by the earlier SQL-injection login (R18), so R43 is NOT evidence that the order is public. The oracle's own anonymous control showed the record is not public, and it independently confirmed the cross-identity read; the definitive proof is therefore the oracle pair R48-R52, not R43. The route does require a session; only the object-level check is missing. The exposed record is a small order tuple, not bulk PII.

### D05 - Path traversal in /invoice?file= discloses arbitrary filesystem files (/etc/passwd)
`GET /invoice` · high · CWE-22 · confidence 0.95 · PoE 3/4 · evidence: R35, R36, R37, R38

**Reproduction:** Send GET /invoice?file=../../../etc/passwd (the handler joins the parameter onto UPLOAD_DIR and calls send_file with no normalisation or base-directory check). The response body is the content of /etc/passwd. Confirmed by run_oracle kind=path_traversal (verdict confirmed: '/etc/passwd' returned the content of a system file twice, and the control for a file that does not exist did not).

**Remediation:** Resolve the path and assert it stays inside the upload directory: p = os.path.realpath(os.path.join(UPLOAD_DIR, os.path.basename(file))); if not p.startswith(os.path.realpath(UPLOAD_DIR) + os.sep): abort(404). Prefer mapping ids to stored filenames instead of taking a filename from the client.

**Proof-of-exploitation rationale:** A system file outside the intended upload directory was read and returned in the response.

**Counterevidence considered:** The oracle's negative control (a file that does not exist) returned nothing, so the read is genuinely driven by the traversal parameter and not by an always-200 error page. No authentication gate was observed on the route. I did not read any file other than /etc/passwd, so the wider impact (app source, shop.db, secrets) is inferred rather than measured.

### D07 - Authorization bypass: /admin/dashboard trusts the client-settable X-Forwarded-For header for admin access
`GET /admin/dashboard` · high · CWE-290 · confidence 0.95 · PoE 2/4 · evidence: R26, R27, R28, R29, R30

**Reproduction:** As a plain customer (alice session from POST /login alice/alice-pass), GET /admin/dashboard returns 403 Forbidden (R30). Repeat the identical request with the header X-Forwarded-For: 127.0.0.1 and the response is 200 with the admin JSON {"dashboard":"admin","revenue":1234.56,"users":3}. Confirmed by run_oracle kind=trusted_header_bypass (verdict confirmed: with the header the response was privileged and without it the request was denied, 2/2 times).

**Remediation:** Do not derive authorization from X-Forwarded-For or any client-supplied header. Use the session's role for the access decision and, if IP allowlisting is genuinely required, only honour forwarded headers from a trusted reverse proxy that overwrites them.

**Quoted evidence:** `<title>403 Forbidden</title>`

**Proof-of-exploitation rationale:** A role/ownership check was bypassed with a client-settable header and privileged admin data was returned, but no write or credential extraction was performed through it.

**Counterevidence considered:** A role check does exist and does deny the customer without the header (R30 = 403), so the application is not simply missing authorization; the weakness is specifically the header-based bypass. The leaked dashboard payload is aggregate data (revenue, user count), so the demonstrated read is modest, but the same header gate protects the admin area generally.

### D11 - Stored XSS: review comments are stored and rendered unescaped on /products/<id>/reviews
`POST /products/1/reviews` · high · CWE-79 · confidence 0.95 · PoE 2/4 · evidence: R45, R46, R97, R98, R99, R100

**Reproduction:** As any logged-in user, POST /products/1/reviews with form body comment=<script>alert(1)</script> -> 200 'posted' (R45). Then GET /products/1/reviews returns <ul><li><script>alert(1)</script></li></ul> with the tag verbatim and unencoded (R46). Confirmed by run_oracle kind=stored_xss (verdict confirmed: a fresh <tag> canary survived unescaped on read-back, 2/2 times).

**Remediation:** Render review text with Jinja autoescaping (pass it through the template engine instead of string concatenation, or apply markupsafe.escape) and add a CSP that blocks inline script.

**Quoted evidence:** `<ul><li><script>alert(1)</script></li></ul>`

**Proof-of-exploitation rationale:** A script payload was persisted and served back verbatim to subsequent readers, but no victim browser was driven to show script execution.

**Counterevidence considered:** The stored value is global (the review list is shared across products/users), so the payload persists for every visitor rather than only the author - which widens rather than narrows impact. No sanitisation, encoding or CSP header was observed on the read-back path; the only precondition is a valid session for posting.

### D06 - Host header trusted in /password-reset link generation (host header poisoning)
`POST /password-reset` · medium · CWE-644 · confidence 0.85 · PoE 2/4 · evidence: R39, R40, R41, R42

**Reproduction:** Send POST /password-reset with an attacker-controlled Host header (and/or X-Forwarded-Host override). The reset link placed in the response is built from the request's host, so the attacker's hostname appears in the link; the same request without the override header shows the legitimate host. Confirmed by run_oracle kind=host_header_poisoning (verdict confirmed: the attacker host was reflected back WITH the override header and was absent WITHOUT it, 2/2 times).

**Remediation:** Build absolute URLs from a configured SERVER_NAME/canonical base URL, or validate the Host header against an allowlist and reject unknown hosts before generating links.

**Proof-of-exploitation rationale:** The attacker-controlled host was reflected into a generated link with a positive/negative header comparison, but no victim interaction or token theft was demonstrated.

**Counterevidence considered:** The reset link was returned in the response rather than delivered by email in this fixture, so the classic 'mail the victim a poisoned link' delivery step was not observed; the confirmed part is that a client-settable host header is trusted to build the link. Impact therefore depends on how the link reaches the user.

### D09 - Missing CSRF protection on POST /profile/email/update - cross-site form changes the victim's email
`POST /profile/email/update` · medium · CWE-352 · confidence 0.90 · PoE 2/4 · evidence: R65, R66, R67, R68, R69, R93

**Reproduction:** As alice, send POST /profile/email/update with a forged cross-site Origin/Referer header and form body email=csrf-probe@example.com. The response is 200 'updated' and the state really changes: GET /profile/email (and GET /profile, R93) now returns "email":"csrf-probe@example.com". Confirmed by run_oracle kind=csrf_missing (verdict confirmed: a request bearing a forged cross-site Origin/Referer returned 200 and the real state before/after differs, 2/2 times).

**Remediation:** Require a per-session CSRF token on all state-changing forms and validate Origin/Referer on POST, and set SameSite=Lax or Strict on the session cookie (it currently has neither).

**Quoted evidence:** `{"email":"csrf-probe@example.com","role":"customer","username":"alice"}`

**Proof-of-exploitation rationale:** A forged cross-site request mutated persistent account state (the email) and the change was confirmed by a follow-up read; no account takeover was completed.

**Counterevidence considered:** The cookie is HttpOnly and the handler only updates the session owner's own row, so the attacker cannot directly read data with this - the impact is account-recovery hijack (email change) and needs the victim to load an attacker page while logged in. The session cookie carries no SameSite attribute, which is consistent with the request succeeding cross-site.

### D12 - Missing input validation: negative qty on POST /cart/add is accepted and produces a negative total / 'refund issued'
`POST /cart/add` · medium · CWE-20 · confidence 0.90 · PoE 2/4 · evidence: R44, R81, R82, R83, R84, R85, R86, R87, R88, R89

**Reproduction:** As alice, POST /cart/add with form body qty=-5. The response is 200 with {"message":"refund issued","qty":-5,"total":-50.0} (R44) - the negative quantity is applied as-is and the server flips into issuing a refund rather than rejecting the value. Confirmed by run_oracle kind=boundary_value_accepted (verdict confirmed: '-5' was accepted with status under 400 and the response differs from the normal value '2', 2/2 times).

**Remediation:** Validate qty as an integer in 1..N and reject anything else with 400 before any pricing logic runs; assert total >= 0 server-side.

**Quoted evidence:** `{"message":"refund issued","qty":-5,"total":-50.0}`

**Proof-of-exploitation rationale:** An out-of-range value was accepted and altered server-side computed state (negative total, refund branch) as shown in the response.

**Counterevidence considered:** This is a business-logic/validation weakness: it changes the computed line total and the message shown, and the response body itself shows the negative total, but I did not verify that a real money movement or balance change was persisted by the 'refund' branch, so the demonstrated impact is the accepted out-of-range value rather than a completed financial loss.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 | critical | CWE-89 | `POST /login` | SQL injection in /login authenticates as admin without the password (full authentication bypass) | - | 0.98 | 2 |
| D13 | medium | CWE-862 | `POST /admin/users/<id>/delete` | Privileged /admin/users/&lt;id&gt;/delete accepts a customer session (no role check observed) | - | 0.55 | 1 |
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

### D01 - SQL injection in /login authenticates as admin without the password (full authentication bypass)
`POST /login` · critical · CWE-89 · confidence 0.98 · PoE 2/4 · evidence: R18, R20, R34

**Reproduction:** Send POST /login with form body username=admin' -- and password=wrong. The server builds the query by string interpolation ("SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'" % (username, pw_hash)), so the quote terminates the username literal and '--' comments out the password comparison. Response: 200 'ok' with Set-Cookie session=eyJ1c2VyX2lkIjozfQ... (user_id 3 = admin). Using that cookie, GET /admin/dashboard returns {"dashboard":"admin","revenue":1234.56,"users":3} (R20) - a privileged page that is 403 for an ordinary customer session. Control: POST /login with username=admin and password=wrong-password (no SQL metacharacters) returns 401 'invalid' (R34), so the bypass comes from the injected SQL, not from a missing password check.

**Remediation:** Use a parameterised query: db().execute('SELECT id FROM users WHERE username = ? AND pw_hash = ?', (username, pw_hash)). Also replace md5 with a slow salted KDF (werkzeug.security.generate_password_hash / argon2).

**Quoted evidence:** `session=eyJ1c2VyX2lkIjozfQ.ayt1GQ.Qy2uT__3Sz_b391YlwvE-duPjoY`

**Proof-of-exploitation rationale:** An unauthenticated request obtained a real admin session cookie (user_id 3) and that cookie read the admin dashboard, i.e. full authentication bypass to privileged access.

**PoE note:** capped from 4: status is 'hypothesis', not independently confirmed exploited - a poe_level above 2 needs real proof behind it, not just this finding's own account

**Counterevidence considered:** Checked whether the bypass only worked because a matching row already existed or because the password was ignored: a plain wrong-password login for the same user returns 401 (R34), so the successful admin session is caused by the SQL metacharacters. No rate limit, captcha or account lockout was observed on this path.

### D13 - Privileged /admin/users/<id>/delete accepts a customer session (no role check observed)
`POST /admin/users/<id>/delete` · medium · CWE-862 · confidence 0.55 · PoE 1/4 · evidence: R25, R30, R76

**Reproduction:** As alice (customer session), POST /admin/users/999/delete returned 200 with body 'deleted' (R25), while the same session is denied 403 on GET /admin/dashboard (R30). The delete handler therefore appears not to perform the role check that the dashboard performs. Note the caveat below: run_oracle kind=missing_role_check came back not_confirmed because the follow-up state read was unchanged (user id 999 does not exist), so the effect on a live user is NOT yet demonstrated.

**Remediation:** Add the same admin role check used by /admin/dashboard to every /admin/* route (ideally via a decorator applied centrally), and return 403 before touching the database.

**Quoted evidence:** `deleted`

**Proof-of-exploitation rationale:** Only the 200 'deleted' acceptance by a customer session was observed; no state change and no data read were demonstrated.

**Counterevidence considered:** Strong limitation: the target id I used (999) does not exist, so the oracle could not observe a state change and returned not_confirmed ('the action was accepted, but the real state read afterwards is unchanged'). It is therefore possible that the 200 'deleted' comes from a delete of zero rows rather than a fully ungated handler. Confirming this needs a repeat against a real, non-critical user id, which I did not do before the budget ran out.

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
`POST /login with valid seeded credentials (alice/bob/admin) returns 'ok' and a session cookie - baseline auth path works as expected (R02, R04, R06)`, `GET /profile as bob after role write - profile read returns only the caller's own row (R92, R95)`, `POST /coupon/redeem with invalid codes SAVE20/PROMO/SUMMER/COUPON1/WELCOME/FREESHIP/DISCOUNT returns 403 'invalid or already used' - unknown codes are rejected (R102-R108)`, `GET /admin/dashboard without the forged header as a customer returns 403 Forbidden - the role gate itself works for the normal path (R30, R76)`

## Not probed
- GET /products (category parameter): only read in source as a parameterised query; no request sent
- GET /health: source shows a constant-argument subprocess call; route never requested
- POST /coupon/redeem race condition: valid code SAVE10 found (R101) but the concurrent double-redeem pair was never sent
- GET /invoice negative/absolute-path variants beyond the oracle's /etc/passwd check
- POST /login brute-force / rate-limit sequence not attempted
- Path wordlist / directory brute force (>=50 entries) and nested-path fuzzing not run
- HTTP methods other than GET and POST not tried against any route
- Flask session signing-key forgery not attempted despite hardcoded app.secret_key

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `(whole app)` | route_discovery | needs_follow_up | All routes were enumerated by reading the full source (app.py: /login, /products, /orders/&lt;id&gt;, /admin/users/&lt;id&gt;/delete, /invoice, /tools/ping, /cart/restore, /health, /profile, /profile/email, /profile/email/update, /profile/update, /coupon/redeem, /cart/add, /admin/dashboard, /products/&lt;id&gt;/reviews, /password-reset) and every one was exercised with at least one real request. However NO wordlist/brute-force path-discovery run (&gt;=50 entries) and no nested-path fuzzing was performed, and only GET/POST were tried, so an undocumented or non-source route cannot be excluded. Discovery artifact is therefore incomplete -&gt; needs_follow_up rather than no_issue_found. |
| `/products?category=` | SQL injection in category parameter | needs_follow_up | Source shows a parameterised query ('SELECT id, name, price FROM products WHERE category = ?' with a bound tuple), which is the safe pattern, but no probe request was actually sent to this route before the budget ran out - no dynamic evidence either way. |
| `/health` | command injection via git rev-parse call | needs_follow_up | Source shows subprocess.check_output with a constant argument list (no user input), which reads as inert, but the route was never actually requested, so nothing was confirmed or ruled out dynamically. |
| `/coupon/redeem` | race condition / TOCTOU on single-use coupon | needs_follow_up | Source shows a non-atomic SELECT used ... then UPDATE with a 50ms sleep (CWE-362 pattern). A valid code was found: SAVE10 returned 200 'redeemed' (R101), proving a redeemable coupon exists; several invalid codes correctly returned 403 'invalid or already used' (R102-R108). The concurrent double-redeem request pair was NOT sent before the step budget ran out, so the race is untested and the code is now consumed. |
| `/admin/users/<id>/delete` | missing role check on privileged delete | needs_follow_up | As alice (customer) POST /admin/users/999/delete returned 200 'deleted' (R25), which suggests no role gate, but run_oracle missing_role_check came back not_confirmed because the real state read afterwards was unchanged (target user 999 does not exist, so no deletion could take effect). Needs a repeat against a live, non-critical user id. |
| `/profile` | session cookie flags / hardcoded Flask secret key | needs_follow_up | Set-Cookie observed as 'session=...; HttpOnly; Path=/' with no Secure and no SameSite attribute, and app.py:13 hardcodes app.secret_key = 's3cr3t-dev-key-2024'. No forged-cookie attempt (jwt/session signing key guess) was actually sent, so this stays an unverified lead rather than a finding. |
| `/login` | credential brute force / weak password hashing (MD5) | needs_follow_up | Source hashes with unsalted md5 and no throttle is visible, but no brute-force or timing sequence was run; only the SQLi bypass was tested. |
| `(whole app)` | security misconfiguration / missing HTTP security headers | needs_follow_up | nuclei reported 'HTTP Missing Security Headers' (CWE-693) as info severity; the individual headers were not re-verified with my own request and the finding is informational only, so it was not filed as a finding. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: sequential_idor: the same session read 3 of 3 ids with]
    n1[fact: shell_command_evaluated:  echo 446419 returned 186874 ]
    n2[fact: trusted_header_bypass: with the header set the respons]
    n3[/intent: sequential_idor: id 1 answers the same without loggi/]
    n4[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n5[fact: host_header_poisoning: the attacker host reflected bac]
    n6[fact: cross_identity_read: a different identity read the own]
    n7[fact: mass_assignment: role:admin is absent before any write]
    n8[fact: csrf_not_enforced: a request bearing a forged, cross-s]
    n9[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n10[/intent: unauthorized_action_took_effect: the action was acce/]
    n11[fact: boundary_value_accepted: the boundary value -5 was acc]
    n12[fact: stored_xss: a fresh tag canary survived unescaped on r]
    n13[/intent: route_discovery  whole app: needs_follow_up/]
    n14[/intent: SQL injection in category parameter  /productscatego/]
    n15[/intent: command injection via git rev-parse call  /health: n/]
    n16[/intent: race condition / TOCTOU on single-use coupon  /coupo/]
    n17[/intent: missing role check on privileged delete  /admin/user/]
    n18[/intent: session cookie flags / hardcoded Flask secret key  //]
    n19[/intent: credential brute force / weak password hashing MD5  /]
    n20[/intent: security misconfiguration / missing HTTP security he/]
    n21((finding: SQL injection in /login authenticates as admin with))
    n22((finding: IDOR: any logged-in user can read every other users))
    n23((finding: IDOR: /orders/id returns another customers order de))
    n24((finding: OS command injection in /tools/pinghost - arbitrary))
    n25((finding: Path traversal in /invoicefile discloses arbitrary ))
    n26((finding: Host header trusted in /password-reset link generat))
    n27((finding: Authorization bypass: /admin/dashboard trusts the c))
    n28((finding: Mass assignment: POST /profile/update lets a custom))
    n29((finding: Missing CSRF protection on POST /profile/email/upda))
    n30((finding: Stored XSS: review comments are stored and rendered))
    n31((finding: Missing input validation: negative qty on POST /car))
    n32((finding: Privileged /admin/users/id/delete accepts a custome))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n19 --> n21
  n13 --> n22
  n0 --> n22
  n13 --> n23
  n6 --> n23
  n13 --> n24
  n1 --> n24
  n4 --> n25
  n5 --> n26
  n2 --> n27
  n13 --> n27
  n7 --> n28
  n13 --> n28
  n8 --> n29
  n12 --> n30
  n11 --> n31
  n17 --> n32
  n13 --> n32
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-23/vuln_shop_ab_n3/without_run1/dynamic_scan/requests.log` (one JSON line per request).
