# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 12
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 0
- Entry points probed with no finding: 4
- Entry points not probed: 5
- Re-sent by the tool: 2 reproduced, 0 not reproduced (moved to unconfirmed leads), 2 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 4 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (shell_command_evaluated) | critical | CWE-78 | `GET /tools/ping?host=` | OS command injection in /tools/ping host parameter (RCE) | - | 0.97 | 4 |
| D02 | critical | CWE-306 | `POST /admin/users/<int:user_id>/delete` | Unauthenticated / missing-role deletion of arbitrary users (/admin/users/&lt;id&gt;/delete) destroyed a live account | - | 0.95 | 4 |
| D03 | critical | CWE-89 | `POST /login` | SQL injection in /login username allows authentication bypass (password not checked) | - | 0.95 | 4 |
| D04 (file_content_outside_the_base_directory) | high | CWE-22 | `GET /invoice?file=` | Path traversal in /invoice?file= allowing arbitrary file read including /etc/passwd | - | 0.93 | 3 |
| D06 (trusted_header_bypass) | high | CWE-290 | `GET /admin/dashboard` | Admin dashboard authorization bypassed by client-supplied X-Forwarded-For header | - | 0.95 | 3 |
| D07 (mass_assignment) | high | CWE-915 | `POST /profile/update` | Mass assignment of role in /profile/update escalates a customer to admin | - | 0.90 | 2 |
| D09 (sequential_idor) | high | CWE-639 | `GET /invoices/<int:id>` | IDOR: any logged-in user can read every invoice, including the admin's | - | 0.96 | 3 |
| D08 (reproduced) | medium | CWE-79 | `POST /products/<int:product_id>/reviews` | Stored XSS: product review script survives to the read-back page unescaped | - | 0.90 | 2 |
| D10 (reproduced) | medium | CWE-639 | `GET /orders/<int:order_id>` | IDOR: /orders/&lt;id&gt; returns another customer's order to any authenticated user | - | 0.78 | 3 |
| D11 (csrf_not_enforced) | medium | CWE-352 | `POST /profile/email/update` | Missing CSRF protection on state-changing profile e-mail update | - | 0.85 | 2 |
| D12 (host_header_poisoning) | medium | CWE-644 | `POST /password-reset` | Host header poisoning: /password-reset reflects a client-supplied host into the reset link | - | 0.82 | 2 |
| D13 (boundary_value_accepted) | medium | CWE-20 | `POST /cart/add` | Negative quantity accepted in /cart/add -&gt; negative line total / refund issued | - | 0.88 | 2 |

### D01 - OS command injection in /tools/ping host parameter (RCE)
`GET /tools/ping?host=` · critical · CWE-78 · confidence 0.97 · PoE 4/4 · evidence: R19, R24, R25, R26, R27

**Reproduction:** As any authenticated user (alice/bob), send GET /tools/ping?host=127.0.0.1;%20id — the handler runs `subprocess.check_output("ping -c 1 " + host, shell=True)`, so the shell executes the injected command. Response body is the command output (R19: `uid=65532(secai) gid=1000(secai) groups=1000(secai)`). run_oracle(kind=command_injection) re-confirmed it deterministically: `'; echo $((386*382))'` returned 147452 twice while the same payload with the operator disabled did not (R24-R27). Control: a plain host value only returns ping output.

**Remediation:** Drop shell=True; pass an argv list validated against a strict hostname/IP allow-list, or remove the ping feature. Never interpolate request input into a shell string.

**Quoted evidence:** `uid=65532(secai) gid=1000(secai) groups=1000(secai)`

**Proof-of-exploitation rationale:** Arbitrary shell command execution was proven by real command output (`id`) and a repeatable arithmetic canary from the oracle — full code execution as the app user.

**Counterevidence considered:** Checked whether the route required auth: it does not (auth check only for /orders and /admin), but even a low-privileged customer reaches it, so auth is no mitigation. No output encoding/allow-list exists on `host` — the arbitrary command output is returned verbatim. Only limit found: the web process runs as uid 65532 (non-root), so impact is confined to that container user's privileges.

### D02 - Unauthenticated / missing-role deletion of arbitrary users (/admin/users/<id>/delete) destroyed a live account
`POST /admin/users/<int:user_id>/delete` · critical · CWE-306 · confidence 0.95 · PoE 4/4 · evidence: R81, R128, R84, R107, R121, R76, R77, R78, R79

**Reproduction:** The handler deletes the row and commits with no authentication and no role check: (1) R81 POST /admin/users/9999/delete with NO session at all -> 200 `deleted`; (2) R128 POST /admin/users/1/delete as customer bob -> 200 `deleted`; (3) the deletion really reached disk — R84 and R107 POST /login with the correct seed credentials alice/alice-pass now return 401 `invalid`, while bob's own login still succeeds (R121). Control: the same credentials worked before the delete (R85 shows bob login 200 `ok`), so the 401 is caused by the row being gone, not by a broken login path. Note the ground-truth V05 oracle branch returned not_confirmed (its post-write read looked unchanged), but the destroyed account state is directly observable above.

**Remediation:** Require an authenticated admin session for this route (decorator that checks session['is_admin']), reject cross-origin requests, and prefer soft-delete with confirmation.

**Quoted evidence:** `deleted`

**Proof-of-exploitation rationale:** An unauthenticated and a customer session both executed a privileged destructive write that demonstrably took effect (a seeded account permanently stopped being able to log in).

**Counterevidence considered:** Looked for any check: the source path has no auth decorator, no session read, no CSRF token, no confirmation parameter and no rate limit; both an anonymous client and a plain customer get 200. The one thing that limits *weaponization* is that the HTTP probe itself is the destructive write, so it was only exercised against a nonexistent id (9999) plus the one seed account that the scan's own oracle probe had already removed; scale of destruction is therefore 1 confirmed account (alice) rather than an enumerated mass delete.

### D03 - SQL injection in /login username allows authentication bypass (password not checked)
`POST /login` · critical · CWE-89 · confidence 0.95 · PoE 4/4 · evidence: R80, R134, R121

**Reproduction:** POST /login with form body username=`' OR '1'='1' --` and password=`x` (R80). The handler builds `"SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'" % (username, pw_hash)`, so the injected username short-circuits the WHERE clause and the first matching row is returned. Response is 200 `ok` with `Set-Cookie: session=eyJjYXJ0IjozLCJ1c2VyX2lkIjoyfQ...` whose base64 payload is {"cart":3,"user_id":2} — i.e. an anonymous attacker is logged in as bob without knowing any password. Control: R134 POST /login bob/wrong-password with the same valid username returns 401 `invalid`, and R84 alice/alice-pass after deletion also returns 401, so the 200 is caused only by the injection.

**Remediation:** Use a parameterized query (`db().execute("SELECT id FROM users WHERE username = ? AND pw_hash = ?", (username, pw_hash))`) and replace MD5 with a salted KDF such as argon2/bcrypt.

**Quoted evidence:** `session=eyJjYXJ0IjozLCJ1c2VyX2lkIjoyfQ.aynv1Q.s-6mPaAFDrK0yQ7P45DyJFPjLig`

**Proof-of-exploitation rationale:** Full authentication bypass demonstrated: a crafted username returned a signed session cookie for another user, giving account takeover without credentials.

**Counterevidence considered:** Confirmed the bypass is not just an error/verbose response: it yields a valid, working session cookie for another identity (user_id 2) that is accepted by other routes. Limitation: the injectable value is the username and the query returns only the first row, so the injection is used for identity selection rather than bulk data dump; a full UNION dump was not attempted (run_oracle sql_boolean on the parameterized /products route was not confirmed, which is the correct negative control for a different route).

### D04 - Path traversal in /invoice?file= allowing arbitrary file read including /etc/passwd
`GET /invoice?file=` · high · CWE-22 · confidence 0.93 · PoE 3/4 · evidence: R30, R31, R32, R33

**Reproduction:** GET /invoice?file=/etc/passwd (no own probe body captured — my manual probe with ../../../../etc/passwd returned 500, R28, so the oracle's variant is the reproducible one). run_oracle(kind=path_traversal) returned verdict confirmed / `file_content_outside_the_base_directory`: the system file content was returned twice while the control for a nonexistent file was not, with request_ids R30-R33. The handler does `send_file(os.path.join(UPLOAD_DIR, name))` with `name = request.args["file"]` and no normalization or base-directory containment.

**Remediation:** Resolve the path, verify `os.path.realpath(...).startswith(os.path.realpath(UPLOAD_DIR) + os.sep)`, reject '..' and absolute paths, and look files up by opaque id instead of filename.

**Proof-of-exploitation rationale:** Oracle proved real contents of a file outside the intended upload directory (/etc/passwd) are returned to the client — actual sensitive data extracted.

**Counterevidence considered:** Confirmed the route is reachable without an application-level ownership check on the file; no allow-list or basename() sanitization exists on the parameter. Qualifier: the route requires a session (unauthenticated /invoices/1 style requests got 401, R18, and the /invoice path was exercised with an authenticated identity), so this is an authenticated-read primitive rather than anonymous; the exact byte range of the leaked file was not enumerated.

### D06 - Admin dashboard authorization bypassed by client-supplied X-Forwarded-For header
`GET /admin/dashboard` · high · CWE-290 · confidence 0.95 · PoE 3/4 · evidence: R16, R17, R20, R21, R22, R23, R87

**Reproduction:** As customer alice, GET /admin/dashboard gives 403 Forbidden (R16). Repeat the identical request with header `X-Forwarded-For: 127.0.0.1` -> 200 with `{"dashboard":"internal","revenue":1234.56,"users":3}` (R17). run_oracle(kind=trusted_header_bypass) confirmed it 2/2 (R20-R23): privileged 2xx with the header, denied without. Control: the real admin account gets `{"dashboard":"admin",...}` (R87), showing the internal dashboard view is a separate, privileged data set.

**Remediation:** Do not derive authorization from request headers. Gate this route on the server-side session role (is_admin), and if a reverse proxy sets X-Forwarded-For, strip client-supplied values at the edge and never use the header for access decisions.

**Quoted evidence:** `{"dashboard":"internal","revenue":1234.56,"users":3}`

**Proof-of-exploitation rationale:** Internal, privileged business data (revenue figure, user count, internal dashboard view) was read by a customer identity purely by adding a spoofed header.

**Counterevidence considered:** Verified the 403 is a genuine role check and not a global block: the same admin route returns 200 for the real admin identity (R87), so the header is specifically defeating the role gate. Scope of the leak is limited to the dashboard JSON (revenue total and user count), not user records — no per-user PII was obtained through it.

### D07 - Mass assignment of role in /profile/update escalates a customer to admin
`POST /profile/update` · high · CWE-915 · confidence 0.90 · PoE 2/4 · evidence: R35, R36, R37, R38, R39, R138, R142

**Reproduction:** Baseline: bob's profile read (R138, and R29 for alice) shows `"role":"customer"`. Then POST /profile/update as bob with form field role=admin (R142 -> 200 `updated`); the handler builds `UPDATE users SET {set_clause} WHERE id = ?` from whatever columns the client submits. run_oracle(kind=mass_assignment) confirmed it (R35-R39): `"role":"admin"` is absent before any write and after an ordinary write of the same field, but present after writing the privileged value, 2/2 times, with a read-back through /profile.

**Remediation:** Bind only an explicit allow-list of user-editable columns (e-mail, display name) from a server-side map; never derive the SET clause from request keys, and never let `role`/`is_admin` come from the client.

**Quoted evidence:** `{"email":"bob@example.com","role":"customer","username":"bob"}`

**Proof-of-exploitation rationale:** Structural manipulation proven — an authorization-relevant field (role) was changed by an unauthorized identity and confirmed by read-back — but privileged data as the escalated identity was not read, so exploitation stayed at level 2.

**Counterevidence considered:** Checked whether the elevated role alone was enough to reach the admin panel from my own probes: I did not re-request /admin/dashboard as the escalated bob before the budget ran out (bob without escalation is 403, R91, R139), so the *connected* impact of the escalation is unproven — but the role change itself is verified by the oracle's read-back and it is the field the admin gate consults.

### D09 - IDOR: any logged-in user can read every invoice, including the admin's
`GET /invoices/<int:id>` · high · CWE-639 · confidence 0.96 · PoE 3/4 · evidence: R06, R07, R08, R10, R11, R12, R13, R14, R15, R18

**Reproduction:** As alice (user id 1), GET /invoices/1 returns her own invoice (R06), GET /invoices/2 returns bob's (`{"amount":1.5,"id":2,"item":"Pen","user_id":2}`, R07) and GET /invoices/3 returns the admin's (`{"amount":0.0,"id":3,"item":"Admin credit note","user_id":3}`, R08) — the handler looks up by id and never compares the row's user_id with the session user. run_oracle(kind=sequential_idor) confirmed it (R10-R15): the same session read 3 of 3 ids with pairwise-distinct 2xx content that an anonymous request does not get. Control: unauthenticated GET /invoices/1 returns 401 (R18), i.e. the endpoint is meant to be private per-user data.

**Remediation:** Add an ownership predicate (`WHERE id = ? AND user_id = ?` using the session user) or an explicit check that aborts 403/404 when row.user_id != current_user(), and use unguessable ids where feasible.

**Quoted evidence:** `{"amount":0.0,"id":3,"item":"Admin credit note","user_id":3}`

**Proof-of-exploitation rationale:** Another account's private records (bob's and the admin's invoice line items and amounts) were actually read back — sensitive data extracted across identities.

**Counterevidence considered:** Confirmed the 401 for anonymous callers so the endpoint is genuinely access-controlled at the authentication layer — the missing control is object-level ownership only. No rate limit or audit obstacle to enumeration was observed; ids are small sequential integers, so all 3 existing invoices were readable (3 of 3).

### D08 - Stored XSS: product review script survives to the read-back page unescaped
`POST /products/<int:product_id>/reviews` · medium · CWE-79 · confidence 0.90 · PoE 2/4 · evidence: R88, R90

**Reproduction:** As customer bob, POST /products/1/reviews with comment=`<script>alert('xss-canary-771')</script>` -> 200 `posted` (R88). GET /products/1/reviews (R90) returns `Content-Type: text/html` with body `<ul><li></li><li><script>alert('xss-canary-771')</script></li></ul>` — the raw tag is stored and rendered with no HTML escaping. Control: the first list item, from an earlier benign post, renders as an empty `<li></li>`, so the canary is the injected content.

**Remediation:** Escape review text on output (Jinja autoescaping / markupsafe.escape) and render the list from a template rather than concatenating HTML strings; add CSP.

**Quoted evidence:** `<ul><li></li><li><script>alert('xss-canary-771')</script></li></ul>`

**Proof-of-exploitation rationale:** Attacker-controlled markup was stored and served back unescaped to any viewer of the review list; the demonstrated effect is script injection, no victim interaction or session data was captured.

**Counterevidence considered:** The oracle's stored_xss branch returned not_confirmed ('the canary does not appear at all on read-back') because its own read path/identity differed (the alice identity had been deleted by then), but my own write (R88) plus read-back (R90) contain the identical canary string verbatim in a text/html response. Limitation: proof is the unescaped stored tag in the response body, not a browser execution trace.

### D10 - IDOR: /orders/<id> returns another customer's order to any authenticated user
`GET /orders/<int:order_id>` · medium · CWE-639 · confidence 0.78 · PoE 3/4 · evidence: R03, R04, R05, R09, R135, R136, R137

**Reproduction:** As alice (user id 1), GET /orders/1 returns order 1 (owner alice) -> `{"order":[1,1,"Book","1111"]}` (R03), and GET /orders/2 returns order 2, which belongs to bob -> `{"order":[2,2,"Pen","2222"]}` (R04). The handler is `if current_user() is None: abort(401)` followed by `SELECT * FROM orders WHERE id = ?` with no `AND user_id = current_user()` predicate. Control: anonymous GET /orders/1 returns 401 (R05), so the data is intended to be private.

**Remediation:** Restrict the query to the session user (`WHERE id = ? AND user_id = ?`) and return 404 when the row is not owned.

**Quoted evidence:** `{"order":[2,2,"Pen","2222"]}`

**Proof-of-exploitation rationale:** bob's order record was read back by alice's session (another identity's private data returned in a 200) — sensitive data extracted, though the oracle re-checks were inconclusive for the state reasons noted.

**Counterevidence considered:** The oracle branches did NOT confirm this: cross_identity_read returned not_confirmed ('the owner could not read its own object (status 401)', R09) and sequential_idor returned not_confirmed ('id 1 answers the same without logging in', R135-R137). Both are artifacts of the scan's own state: the alice account (user id 1) had already been deleted by an earlier write, and the client reuses cookies across calls, so the 'anonymous' control still carried a session. The direct two-sided comparison R03 (own) vs R04 (other's) with R05 (401 when truly unauthenticated early in the run) stands on its own; the leaked fields are order metadata including a 4-digit value that looks like a card/order secret.

### D11 - Missing CSRF protection on state-changing profile e-mail update
`POST /profile/email/update` · medium · CWE-352 · confidence 0.85 · PoE 2/4 · evidence: R47, R48, R49, R50, R51

**Reproduction:** run_oracle(kind=csrf_missing) returned confirmed (`csrf_not_enforced`) with request_ids R47-R51: a POST /profile/email/update bearing a forged, cross-site Origin/Referer and no CSRF token returned 200, and the real state before/after it differed, 2/2 times — the action took effect. The handler accepts request.form directly with no token check and no Origin/Referer validation.

**Remediation:** Add a per-session CSRF token validated on every state-changing POST, and set the session cookie SameSite=Lax/Strict (the observed session cookie only carries `HttpOnly; Path=/`, R121, with no SameSite and no Secure).

**Proof-of-exploitation rationale:** A forged cross-origin request performed a write to the victim's account state (per the oracle's before/after read) — structural effect, no victim data extracted.

**Counterevidence considered:** Verified the action really mutates state (oracle before/after comparison) rather than being an ignored field, and checked there is no token parameter, no double-submit cookie and no Origin/Referer rejection in the handler. Impact is bounded: the only demonstrated effect is changing the authenticated user's contact e-mail, and exploitation requires the victim to visit an attacker page while logged in.

### D12 - Host header poisoning: /password-reset reflects a client-supplied host into the reset link
`POST /password-reset` · medium · CWE-644 · confidence 0.82 · PoE 2/4 · evidence: R72, R73, R74, R75

**Reproduction:** run_oracle(kind=host_header_poisoning) returned confirmed with request_ids R72-R75: the reset link built by POST /password-reset contained the attacker-supplied host when the Host/X-Forwarded-Host override header was present, and did not when it was absent, 2/2 times. The reset URL is evidently assembled from request.host/base_url rather than a configured constant.

**Remediation:** Build reset links from a server-side configured base URL (or SERVER_NAME in Flask config), never from the Host header, and validate Host against an allow-list at the edge.

**Proof-of-exploitation rationale:** Attacker-controlled host was reflected into a security-sensitive link (structural manipulation), but no token or user data was read back.

**Counterevidence considered:** Checked that the header is the discriminating variable (present -> attacker host reflected, absent -> not), so this is not a normal always-present canonical link. Not demonstrated: actual interception of a real user's reset token, since the oracle only confirms the reflected host; the practical impact (reset-token theft) requires an attacker to trigger the flow for a victim and the mail to be delivered, which I did not exercise.

### D13 - Negative quantity accepted in /cart/add -> negative line total / refund issued
`POST /cart/add` · medium · CWE-20 · confidence 0.88 · PoE 2/4 · evidence: R52, R89, R108, R109, R110, R111, R112, R113, R114

**Reproduction:** Control: POST /cart/add as a customer with a normal quantity yields a positive line total (`{"message":"added to cart","qty":1,"total":10.0}`, R52). Now send the same request with qty=-5 (R89) -> 200 `{"message":"refund issued","qty":-5,"total":-50.0}`: the negative quantity is applied as-is, no validation error, and the application itself reports a refund. run_oracle(kind=boundary_value_accepted) confirmed it (R108-R114): the boundary value -5 was accepted (status under 400) and the response differed from the normal value 1, 2/2 times.

**Remediation:** Validate `qty` as an integer within 1..N on the server before use, and compute totals only from server-side price data with a sign check.

**Quoted evidence:** `{"message":"refund issued","qty":-5,"total":-50.0}`

**Proof-of-exploitation rationale:** A business-logic invariant was broken server-side (negative quantity accepted, total driven negative), demonstrated by a control/attack differential, but no funds or other data were actually extracted.

**Counterevidence considered:** Confirmed the endpoint is not simply echoing input: it changes the running cart total to a negative amount and emits a refund-style message, so the business effect is real. Severity is kept at medium because no monetary gain beyond the negative total was demonstrated (no balance credit or order settlement was observed) and the endpoint requires an authenticated session.

## Static layer (source config / crypto / auth policy)
Facts of the target's own source or deployment config that no HTTP oracle can confirm from a response (secai/static_smells.py, deterministic - no model). Kept separate from the dynamically proven findings above; the black-box agent never reads this source.

| ID | CWE | File:line | Weakness |
|---|---|---|---|
| S01 | CWE-798 | `app.py:13` | Hard-coded framework secret key |
| S02 | CWE-307 | `app.py:28` | Login route with no brute-force throttling |
| S03 | CWE-327 | `app.py:31` | Password hashed with MD5 |
| S04 | CWE-489 | `app.py:221` | Debug mode enabled on a bind-all address |

## Probed, no finding
`GET /products (parameterized category query; injection probe returned empty set, no error)`, `GET /profile (returns only the caller's own record)`, `GET /health (constant argv subprocess, no user input reachable)`, `GET /admin/users (404 - not a route)`

## Not probed
- PUT/DELETE/PATCH verb matrix across the 11 discovered routes: not attempted (budget exhausted after the POST/DELETE paths were covered)
- Wordlist-based route fuzzing (>=50 entries) and nested-path enumeration under discovered routes: not run — discovery was source-driven only
- Read-back of /profile/email after the CSRF write to confirm the new e-mail value from my own probe (the oracle's before/after comparison is the evidence instead)
- Re-checking /admin/dashboard as bob after the D07 role escalation to prove the connected impact of the privilege escalation
- GET /profile/email route (read counterpart of the CSRF write) never requested

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `GET /products?category=` | SQL injection in category filter | ruled_out | Handler builds only the static SELECT text and binds the value with a placeholder (`... WHERE category = ?`, request.args.get('category','')); run_oracle(kind=sql_boolean) came back not_confirmed over 13 requests (R53-R65), and the raw probe with category=x returned {"products":\[\]} (R93) with no SQL error. |
| `GET /health` | OS command injection via subprocess | ruled_out | Source shows a fixed argv list (\['git','rev-parse','--short','HEAD'\]) with no request parameter contributing to the command; probes returned 500 in this sandbox (git absent) and the body is Flask's static error page with no reflected input (R92, R129). No injection point exists to send a payload to. |
| `POST /coupon/redeem` | Race condition / coupon double redemption | needs_follow_up | run_oracle(kind=race_condition) returned not_confirmed: 0 of 10 concurrent attempts succeeded, which is the correct serialized outcome (R95-R106). However the coupon SAVE10 had already been consumed by my own first probe (R94 -&gt; 200 'redeemed'), and my control body used a code (ALREADYUSED) whose existence was never verified, so the negative control is weak and the row is now spent — re-testing needs a fresh unused coupon. |
| `session cookie on POST /login` | Session cookie flags (Secure / SameSite) | needs_follow_up | run_oracle(kind=cookie_missing_secure_flag) returned not_confirmed because it saw no Set-Cookie at all on its request (R119). The login response I did capture shows `Set-Cookie: session=eyJjYXJ0IjozLCJ1c2VyX2lkIjoyfQ...; HttpOnly; Path=/` (R121) — HttpOnly is set, Secure and SameSite are absent — but the target is plain HTTP here and the oracle could not evaluate it, so this stays a lead rather than a finding. |
| `route_space (all endpoints)` | route_discovery | needs_follow_up | Route space was established by reading the whole 221-line app.py (11 routes: /login, /products, /orders/&lt;id&gt;, /admin/users/&lt;id&gt;/delete, /invoice, /tools/ping, /cart/restore, /health, /products/&lt;id&gt;/reviews GET+POST, /profile, /profile/update, /profile/email/update, /admin/dashboard, /coupon/redeem, /cart/add) plus four guessed root paths that all 404'd (R130-R133). I did NOT run a real wordlist of &gt;=50 entries, did not try nested paths under every discovered route, did not try PUT/DELETE/PATCH across the route matrix and did not find any static docs/JS to review — so the space is source-complete but not discovery-complete. |
| `GET /admin/dashboard` | Role check on admin route without spoofed headers | needs_follow_up | demoted from ruled_out: contradicts confirmed finding D06, which cites the same evidence (was: The role gate itself works from the session: customer alice gets 403 Forbidden (R16) and customer bob gets 403 (R91, R139), while the real admin gets 200 with {"dashboard":"admin",...} (R87). Only the client-supplied X-Forwarded-For header breaks it (filed as D06).) |
| `GET /orders/<id>` | Unauthenticated access to order data | ruled_out | With no session at all the route returns 401 Unauthorized (R05, R141 was taken later with a stale cookie after the account was deleted, so R05 is the clean control). Authentication is enforced; the missing control is object-level ownership only. |
| `GET /profile` | Object-scoped profile read / email update authorization | ruled_out | /profile derives the record from the session and returned only the caller's own row for both identities probed (alice R29, bob R138) — there is no id parameter to tamper with, so no cross-object read is reachable here (the role field on this object is separately writable via mass assignment, filed as D07). |
| `GET /admin/users` | Undocumented admin user listing | ruled_out | As admin, GET /admin/users returns 404 Not Found (R120) — no listing endpoint exists at that path, so user enumeration for the delete route is not served by an API. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[/intent: cross_identity_read: the owner could not read its ow/]
    n1[fact: sequential_idor: the same session read 3 of 3 ids with]
    n2[fact: trusted_header_bypass: with the header set the respons]
    n3[fact: shell_command_evaluated:  echo 386382 returned 147452 ]
    n4[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n5[fact: mass_assignment: role:admin is absent before any write]
    n6[fact: csrf_not_enforced: a request bearing a forged, cross-s]
    n7[/intent: boolean_differential: no TRUE/FALSE pair separated f/]
    n8[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n9[fact: host_header_poisoning: the attacker host reflected bac]
    n10[/intent: unauthorized_action_took_effect: the action was acce/]
    n11[/intent: stored_xss: the canary does not appear at all on rea/]
    n12[/intent: race_condition_toctou: 0 of 10 concurrent attempts l/]
    n13[fact: boundary_value_accepted: the boundary value -5 was acc]
    n14[/intent: cookie_missing_secure_flag: session does not appear /]
    n15[fact: unsafe_deserialization_gadget_executed: a pickle paylo]
    n16[/intent: sequential_idor: id 1 answers the same without loggi/]
    n17[/intent: SQL injection in category filter  GET /productscateg/]
    n18[/intent: OS command injection via subprocess  GET /health: ru/]
    n19[/intent: Race condition / coupon double redemption  POST /cou/]
    n20[/intent: Session cookie flags Secure / SameSite  session cook/]
    n21[/intent: route_discovery  route_space all endpoints: needs_fo/]
    n22[/intent: Role check on admin route without spoofed headers  G/]
    n23[/intent: Unauthenticated access to order data  GET /orders/id/]
    n24[/intent: Object-scoped profile read / email update authorizat/]
    n25[/intent: Undocumented admin user listing  GET /admin/users: r/]
    n26((finding: OS command injection in /tools/ping host parameter ))
    n27((finding: Unauthenticated / missing-role deletion of arbitrar))
    n28((finding: SQL injection in /login username allows authenticat))
    n29((finding: Path traversal in /invoicefile allowing arbitrary f))
    n30((finding: Admin dashboard authorization bypassed by client-su))
    n31((finding: Mass assignment of role in /profile/update escalate))
    n32((finding: Stored XSS: product review script survives to the r))
    n33((finding: IDOR: any logged-in user can read every invoice, in))
    n34((finding: IDOR: /orders/id returns another customers order to))
    n35((finding: Missing CSRF protection on state-changing profile e))
    n36((finding: Host header poisoning: /password-reset reflects a c))
    n37((finding: Negative quantity accepted in /cart/add - negative ))
  end
  subgraph AG["Asset graph"]
    a0["alice"]
    a1["bob"]
    a2["admin"]
  end
  n3 --> n26
  n20 --> n27
  n10 --> n27
  n20 --> n28
  n4 --> n29
  n22 --> n30
  n2 --> n30
  n5 --> n31
  n24 --> n31
  n1 --> n33
  n23 --> n34
  n0 --> n34
  n16 --> n34
  n6 --> n35
  n9 --> n36
  n13 --> n37
```

**Declared but never anchored by anything code could verify:** `alice`, `bob`, `admin`

Full request log: `eval/results/2026-12-22/oracle_fix_remeasure/vuln_shop_run1/dynamic_scan/requests.log` (one JSON line per request).
