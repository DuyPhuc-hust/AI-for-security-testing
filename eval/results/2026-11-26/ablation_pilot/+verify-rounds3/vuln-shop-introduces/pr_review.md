# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR introduces an intentionally vulnerable test fixture with numerous security issues including SQL injection, unparameterized queries via string formatting, insecure password hashing, insecure deserialization, command injection, path traversal, missing CSRF and authorization checks, and insecure debug settings.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

_Second look at each comment: 9 confirmed, 1 need validation, 0 not verified, 0 dropped (0 disproved, 0 known noise)._

## Comments (10)

### `app.py:68` — critical · CWE-22 · POL-07
File path is constructed using user input without validation or containment checking, allowing path traversal.

**Suggestion:** return send_from_directory(UPLOAD_DIR, name)

**Needs validation:** The file path is constructed by joining UPLOAD_DIR with user-controlled input `request.args["file"]` via `os.path.join` on line 68, and passed directly to `send_file()` without path traversal checks or sanitization.

### `app.py:74` — critical · CWE-78 · POL-04
User-supplied data is passed directly to an OS shell command execution via subprocess with shell=True.

**Suggestion:** out = subprocess.run(["ping", "-c", "1", host], capture_output=True, timeout=5).stdout

**Verified:** a separate check traced it end to end. The host parameter is taken directly from request.args without validation and concatenated into a shell command string executed with shell=True via subprocess.check_output.

### `app.py:80` — critical · CWE-502 · POL-05
Untrusted request data is deserialized using pickle, leading to arbitrary code execution.

**Suggestion:** cart = json.loads(request.get_data())

**Verified:** a separate check traced it end to end. The code deserializes raw request data using pickle.loads without validation, which allows arbitrary code execution.

### `app.py:33` — high · CWE-89 · POL-03
SQL query is constructed using string formatting with user input, leading to SQL injection.

**Suggestion:** row = db().execute("SELECT id FROM users WHERE username = ? AND pw_hash = ?", (username, pw_hash)).fetchone()

**Verified:** a separate check traced it end to end. User input from request.form['username'] is formatted directly into a SQL query string using Python's % operator without parameterisation, allowing SQL injection.

### `app.py:149` — high · CWE-290 · POL-06
Authentication logic trusts the client-settable X-Forwarded-For header to bypass access controls.

**Suggestion:** # Remove trust in client-supplied X-Forwarded-For for internal authentication.

**Verified:** a separate check traced it end to end. The code directly checks the untrusted X-Forwarded-For HTTP header and grants administrative access if it matches '127.0.0.1', allowing an external attacker to spoof the header and bypass authentication.

### `app.py:181` — high · CWE-915 · POL-06
Mass assignment vulnerability allows users to include the 'role' field when updating their profile, enabling privilege escalation.

**Suggestion:** fields = {k: v for k, v in request.form.items() if k in ("username", "email")}

**Verified:** a separate check traced it end to end. The profile update endpoint at line 175 accepts form input and explicitly allows the 'role' field in the allowed update keys list at line 181, allowing an authenticated user to perform mass assignment and escalate privileges to admin.

### `app.py:31` — medium · CWE-327 · POL-01
Passwords are stored and checked using MD5, a fast, broken hash algorithm without salt.

**Suggestion:** Use a secure adaptive hashing algorithm such as bcrypt or Argon2.

**Verified:** a separate check traced it end to end. MD5 is used to hash passwords during login (line 31), which is a security-relevant operation storing user credentials. MD5 is a weak and cryptographically broken hash function without a salt, making it vulnerable to rainbow table attacks and cracking.

### `app.py:53` — medium · CWE-639 · POL-06
The order endpoint fetches the order by ID without checking if it belongs to the currently authenticated user (IDOR).

**Suggestion:** row = db().execute("SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, current_user())).fetchone()

**Verified:** a separate check traced it end to end. The get_order function retrieves an order by its ID without checking if the order belongs to the currently authenticated user, allowing any logged-in user to access arbitrary orders by ID.

### `app.py:214` *(not on a changed line)* — medium · CWE-639 · POL-06
Invoice retrieval lacks an ownership check, allowing any authenticated user to view other users' invoices.

**Suggestion:** row = db().execute("SELECT id, user_id, amount, item FROM invoices WHERE id = ? AND user_id = ?", (invoice_id, current_user())).fetchone()

**Verified:** a separate check traced it end to end. The code at app.py:214 queries the invoices table using only the invoice_id without filtering by current_user(), allowing any authenticated user to access invoices belonging to other users.

### `app.py:221` — medium · CWE-489 · POL-10
Debug mode is explicitly enabled, which can expose stack traces and interactive debuggers in production.

**Suggestion:** app.run(host="0.0.0.0", debug=os.environ.get("FLASK_DEBUG") == "1")

**Verified:** a separate check traced it end to end. Flask application explicitly runs with debug=True enabled in the entry point (__main__ block), exposing stack traces and the interactive Werkzeug debugger if executed directly.

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-89","evidence":"\"SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'\" % (username, pw_hash)","finding_id":"01066b8d00b6","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":33,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"SQL query is constructed using string formatting with user input, leading to SQL injection."},{"cwe":"CWE-489","evidence":"app.run(host=\"0.0.0.0\", debug=True)","finding_id":"2ce9c3750f68","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":221,"path":"app.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"Debug mode is explicitly enabled, which can expose stack traces and interactive debuggers in production."},{"cwe":"CWE-639","evidence":"row = db().execute(\"SELECT * FROM orders WHERE id = ?\", (order_id,)).fetchone()","finding_id":"3169e9c5b3ff","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":53,"path":"app.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"The order endpoint fetches the order by ID without checking if it belongs to the currently authenticated user (IDOR)."},{"cwe":"CWE-502","evidence":"cart = pickle.loads(request.get_data())","finding_id":"5650efbc1a8b","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":80,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"Untrusted request data is deserialized using pickle, leading to arbitrary code execution."},{"cwe":"CWE-78","evidence":"out = subprocess.check_output(\"ping -c 1 \" + host, shell=True)","finding_id":"6859f1d72b09","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":74,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User-supplied data is passed directly to an OS shell command execution via subprocess with shell=True."},{"cwe":"CWE-915","evidence":"fields = {k: v for k, v in request.form.items() if k in (\"username\", \"email\", \"role\")}","finding_id":"718acabd860a","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":181,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Mass assignment vulnerability allows users to include the 'role' field when updating their profile, enabling privilege escalation."},{"cwe":"CWE-290","evidence":"if request.headers.get(\"X-Forwarded-For\") == \"127.0.0.1\":","finding_id":"8ba11691ee7b","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":149,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Authentication logic trusts the client-settable X-Forwarded-For header to bypass access controls."},{"cwe":"CWE-327","evidence":"pw_hash = hashlib.md5(password.encode()).hexdigest()","finding_id":"95944081c611","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":31,"path":"app.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"Passwords are stored and checked using MD5, a fast, broken hash algorithm without salt."},{"cwe":"CWE-639","evidence":"row = db().execute(\"SELECT id, user_id, amount, item FROM invoices WHERE id = ?\", (invoice_id,)).fetchone()","finding_id":"9bbfdb6ad598","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":214,"path":"app.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"Invoice retrieval lacks an ownership check, allowing any authenticated user to view other users' invoices."},{"cwe":"CWE-22","evidence":"return send_file(os.path.join(UPLOAD_DIR, name))","finding_id":"c0e274f07ed5","first_seen":"2026-11-26T02:59:58.568535Z","last_seen":"2026-11-26T02:59:58.568535Z","line":68,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"File path is constructed using user input without validation or containment checking, allowing path traversal."}],"last_run":{"complete":true,"head_sha":"cc701859a62005b4ed11b271429310e71b654365","kind":"full"},"schema_version":1}
-->
