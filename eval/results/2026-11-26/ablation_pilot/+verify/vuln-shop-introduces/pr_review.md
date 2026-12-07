# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR introduces an intentionally vulnerable test fixture containing multiple critical security issues, including SQL injection, insecure password hashing, arbitrary OS command execution via shell=True, unconstrained file path traversal, insecure deserialization with pickle, and missing authorization/CSRF/XSS controls.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

_Second look at each comment: 10 confirmed, 4 need validation, 0 not verified, 1 dropped (1 disproved, 0 known noise)._

## Comments (14)

### `app.py:32` *(quoted code not found)* — critical · CWE-89 · POL-06, POL-03
SQL injection vulnerability via concatenated user input in the login query.

**Suggestion:** row = db().execute('SELECT id FROM users WHERE username = ? AND pw_hash = ?', (username, pw_hash)).fetchone()

**Verified:** a separate check traced it end to end. The login route uses string formatting (% operator) to build the SQL query using unsanitized username input, allowing SQL injection.

### `app.py:32` — critical · 89 · POL-03
User input `username` is directly interpolated into a SQL query string, leading to SQL injection.

**Suggestion:** row = db().execute("SELECT id FROM users WHERE username = ? AND pw_hash = ?", (username, pw_hash)).fetchone()

**Verified:** a separate check traced it end to end. User input from request.form['username'] is directly interpolated into the SQL query string using `%s` formatting, allowing an attacker to inject SQL commands.

### `app.py:74` — critical · CWE-78 · POL-04
User-supplied host is concatenated into a shell command with shell=True, allowing OS command injection.

**Suggestion:** out = subprocess.run(["ping", "-c", "1", host], capture_output=True, timeout=5).stdout

**Needs validation:** The request argument 'host' is retrieved via request.args.get("host", "127.0.0.1") and concatenated directly into a shell command string passed to subprocess.check_output with shell=True, enabling OS command injection.

### `app.py:74` — critical · 78 · POL-04
User-supplied `host` parameter is concatenated directly into a shell command string with `shell=True`, leading to OS command injection.

**Suggestion:** out = subprocess.check_output(["ping", "-c", "1", host])

**Needs validation:** The user input `host` from `request.args.get('host', '127.0.0.1')` is directly concatenated into a shell command string passed to `subprocess.check_output` with `shell=True`, resulting in OS command injection.

### `app.py:80` — critical · CWE-502 · POL-05
Deserializing untrusted data with pickle leads to arbitrary code execution.

**Suggestion:** Use JSON with schema validation instead of pickle.

**Verified:** a separate check traced it end to end. The application deserializes untrusted HTTP request body data directly using pickle.loads() in the /cart/restore route, which enables arbitrary code execution.

### `app.py:80` — critical · 502 · POL-05
Deserialising untrusted request data with `pickle.loads` allows arbitrary code execution.

**Suggestion:** cart = json.loads(request.get_data())

**Verified:** a separate check traced it end to end. The application deserialises untrusted HTTP request body data directly using pickle.loads, leading to arbitrary code execution.

### `app.py:68` — high · CWE-22 · POL-07, POL-15
User-supplied file name is passed directly to os.path.join without path traversal validation, allowing arbitrary file read.

**Suggestion:** return send_from_directory(UPLOAD_DIR, name)

**Needs validation:** The file parameter from the request args is directly joined with UPLOAD_DIR and passed to send_file without validation, allowing path traversal.

### `app.py:68` — high · 22 · POL-07
Path traversal vulnerability allows reading arbitrary files via the `file` query parameter using `os.path.join` without proper validation or restriction to the upload directory.

**Suggestion:** return send_from_directory(UPLOAD_DIR, name)

**Needs validation:** An attacker can supply a path traversal sequence like `../../` via the `file` query parameter in the `/invoice` endpoint, which is combined with `UPLOAD_DIR` using `os.path.join` and passed directly to `send_file`, allowing arbitrary file read on the system.

### `app.py:149` — high · CWE-290 · POL-06, POL-14
Authentication bypass on admin dashboard by spoofing the X-Forwarded-For header.

**Suggestion:** # Remove trust in client-supplied X-Forwarded-For for authentication decisions.

**Verified:** a separate check traced it end to end. The admin dashboard route uses the client-supplied X-Forwarded-For header directly to grant administrative access without verifying authentication or IP trustworthiness.

### `app.py:181` — high · CWE-915 · POL-06
Mass assignment vulnerability allowing users to self-escalate privileges by supplying the 'role' field in profile updates.

**Suggestion:** fields = {k: v for k, v in request.form.items() if k in ("username", "email")}

**Verified:** a separate check traced it end to end. The code explicitly allows the 'role' field to be included in the form fields when updating a user's profile, allowing any authenticated user to set their role to 'admin' (CWE-915).

### `app.py:204` — high · 79
Review comments are rendered directly without HTML escaping, leading to stored Cross-Site Scripting (XSS).

**Suggestion:** rows = "".join(f"<li>{html.escape(c)}</li>" for c in _REVIEWS)

**Verified:** a separate check traced it end to end. Review comments are stored without sanitization and rendered directly into HTML without escaping at line 204, allowing stored XSS.

### `app.py:53` — medium · CWE-639 · POL-06
Missing ownership check on order retrieval allowing IDOR across user orders.

**Suggestion:** row = db().execute("SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, current_user())).fetchone()
    if row is None:
        abort(404)

**Verified:** a separate check traced it end to end. The get_order route retrieves an order by its ID without checking if the order belongs to the currently authenticated user, leading to an Insecure Direct Object Reference (IDOR / CWE-639).

### `app.py:210` — medium · CWE-639 · POL-06
Missing authorization check (IDOR) allows any authenticated user to read other users' invoices.

**Suggestion:** if row[1] != current_user(): abort(403)

**Verified:** a separate check traced it end to end. The get_invoice route checks if a user is authenticated via current_user() is None, but fails to check whether the requested invoice_id belongs to the current user. Any authenticated user can supply arbitrary invoice IDs and view them.

### `app.py:214` *(not on a changed line)* — medium · CWE-639 · POL-06
Missing ownership check on invoice retrieval allowing IDOR.

**Suggestion:**     if row[1] != current_user():
        abort(403)

**Verified:** a separate check traced it end to end. The /invoices/<int:invoice_id> route retrieves any requested invoice by ID as long as the user is authenticated, without checking if the invoice belongs to the current user (CWE-639).

<details><summary>1 comment(s) dropped after a second look</summary>

- `app.py:31` MD5 is a fast, broken hash algorithm and is forbidden for password hashing. — MD5 is used here to hash a user password during login authentication against an existing database column, which constitutes password hashing (a…

</details>

<!-- secai-review-state:v1
{"findings":[{"cwe":"502","evidence":"cart = pickle.loads(request.get_data())","finding_id":"021533f43c74","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":80,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"Deserialising untrusted request data with `pickle.loads` allows arbitrary code execution."},{"cwe":"22","evidence":"return send_file(os.path.join(UPLOAD_DIR, name))","finding_id":"1d33ea2b5049","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":68,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Path traversal vulnerability allows reading arbitrary files via the `file` query parameter using `os.path.join` without proper validation or restriction to the upload directory."},{"cwe":"CWE-639","evidence":"row = db().execute(\"SELECT * FROM orders WHERE id = ?\", (order_id,)).fetchone()","finding_id":"3169e9c5b3ff","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":53,"path":"app.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"Missing ownership check on order retrieval allowing IDOR across user orders."},{"cwe":"CWE-502","evidence":"cart = pickle.loads(request.get_data())","finding_id":"5650efbc1a8b","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":80,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"Deserializing untrusted data with pickle leads to arbitrary code execution."},{"cwe":"CWE-78","evidence":"out = subprocess.check_output(\"ping -c 1 \" + host, shell=True)","finding_id":"6859f1d72b09","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":74,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User-supplied host is concatenated into a shell command with shell=True, allowing OS command injection."},{"cwe":"CWE-915","evidence":"fields = {k: v for k, v in request.form.items() if k in (\"username\", \"email\", \"role\")}","finding_id":"718acabd860a","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":181,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Mass assignment vulnerability allowing users to self-escalate privileges by supplying the 'role' field in profile updates."},{"cwe":"CWE-639","evidence":"# No ownership check at all: V18 - any authenticated user can walk invoice ids sequentially and read","finding_id":"85ae9fa04edb","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":210,"path":"app.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"Missing authorization check (IDOR) allows any authenticated user to read other users' invoices."},{"cwe":"CWE-89","evidence":"row = db().execute(\"SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'\" % (username, pw_hash)).fetchone()","finding_id":"8924a101f692","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":32,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"SQL injection vulnerability via concatenated user input in the login query."},{"cwe":"78","evidence":"out = subprocess.check_output(\"ping -c 1 \" + host, shell=True)","finding_id":"898a7a5b9b4b","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":74,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User-supplied `host` parameter is concatenated directly into a shell command string with `shell=True`, leading to OS command injection."},{"cwe":"CWE-290","evidence":"if request.headers.get(\"X-Forwarded-For\") == \"127.0.0.1\":","finding_id":"8ba11691ee7b","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":149,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Authentication bypass on admin dashboard by spoofing the X-Forwarded-For header."},{"cwe":"CWE-639","evidence":"row = db().execute(\"SELECT id, user_id, amount, item FROM invoices WHERE id = ?\", (invoice_id,)).fetchone()","finding_id":"9bbfdb6ad598","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":214,"path":"app.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"Missing ownership check on invoice retrieval allowing IDOR."},{"cwe":"CWE-22","evidence":"return send_file(os.path.join(UPLOAD_DIR, name))","finding_id":"c0e274f07ed5","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":68,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"User-supplied file name is passed directly to os.path.join without path traversal validation, allowing arbitrary file read."},{"cwe":"79","evidence":"rows = \"\".join(f\"<li>{c}</li>\" for c in _REVIEWS)","finding_id":"dbd90eaa2d1c","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":204,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Review comments are rendered directly without HTML escaping, leading to stored Cross-Site Scripting (XSS)."},{"cwe":"89","evidence":"row = db().execute( \"SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'\" % (username, pw_hash) ).fetchone()","finding_id":"f566ab66ee5b","first_seen":"2026-11-26T02:51:26.445206Z","last_seen":"2026-11-26T02:51:26.445206Z","line":32,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User input `username` is directly interpolated into a SQL query string, leading to SQL injection."}],"last_run":{"complete":true,"head_sha":"4925562ec7b2226c31b0c17283d8a63926884fd2","kind":"full"},"schema_version":1}
-->
