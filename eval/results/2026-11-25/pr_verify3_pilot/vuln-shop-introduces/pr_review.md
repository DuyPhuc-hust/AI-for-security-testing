# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR introduces an intentionally vulnerable test fixture containing multiple critical security issues including SQL injection, insecure password hashing, path traversal, OS command injection, and insecure deserialization.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

_Second look at each comment: 8 confirmed, 3 need validation, 0 not verified, 0 dropped (0 disproved, 0 known noise)._

## Comments (11)

### `app.py:33` *(quoted code not found)* — critical · CWE-89 · POL-03
User input is directly concatenated into the SQL query string, leading to SQL injection.

**Suggestion:** row = db().execute("SELECT id FROM users WHERE username = ? AND pw_hash = ?", (username, pw_hash)).fetchone()

**Verified:** a separate check traced it end to end. The login route uses string interpolation (%s) to construct a SQL query with untrusted input from request.form['username'], leading directly to SQL injection.

### `app.py:68` — critical · CWE-22 · POL-07
Path traversal vulnerability: user-controlled input is joined directly with the upload directory and used to serve files without validation or path restriction checks.

**Suggestion:** return send_from_directory(UPLOAD_DIR, name)

**Needs validation:** User input from request.args["file"] is passed directly to os.path.join with UPLOAD_DIR and then passed to send_file without validation, allowing arbitrary file read via path traversal.

### `app.py:74` — critical · CWE-78 · POL-04
User-supplied input is passed directly into a shell command using shell=True, allowing OS command injection.

**Suggestion:** out = subprocess.check_output(["ping", "-c", "1", host])

**Needs validation:** The code takes user input from request.args.get("host") and concatenates it directly into a shell command string passed to subprocess.check_output with shell=True, enabling OS command injection.

### `app.py:80` — critical · CWE-502 · POL-05
Untrusted data is deserialized using pickle, which leads to remote code execution.

**Suggestion:** cart = json.loads(request.get_data())

**Verified:** a separate check traced it end to end. The application uses pickle.loads() on raw request data to restore a user cart, allowing an attacker to supply a serialized payload that achieves remote code execution upon deserialization.

### `app.py:31` — high · CWE-327 · POL-01
Passwords must be hashed using an adaptive hash (bcrypt, scrypt, Argon2, or PBKDF2), not MD5.

**Suggestion:** import hmac
import os
# Use PBKDF2 or bcrypt with a per-user salt.

**Verified:** a separate check traced it end to end. MD5 is used on line 31 to hash user passwords for storage and comparison against the database, which is a weak cryptographic algorithm for password hashing (CWE-327).

### `app.py:57` *(not on a changed line)* — high · CWE-306 · POL-06
Admin user deletion endpoint lacks authentication and authorization checks, allowing any user (or unauthenticated attacker) to delete users.

**Suggestion:** @require_role("admin")
@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):

**Verified:** a separate check traced it end to end. The endpoint /admin/users/<int:user_id>/delete is defined without any authentication check, session check, or role validation, allowing any unauthenticated client to delete users.

### `app.py:68` — high · CWE-22 · POL-07
File retrieval via user input using os.path.join without path traversal validation allows arbitrary file read.

**Suggestion:** return send_from_directory(UPLOAD_DIR, name)

**Needs validation:** The /invoice endpoint reads the 'file' request argument and passes it directly to os.path.join with UPLOAD_DIR, then sends the file via send_file without validating against directory traversal.

### `app.py:149` — high · CWE-290 · POL-06
Trusting the client-settable X-Forwarded-For header for administrative access bypasses authentication.

**Suggestion:** row = db().execute("SELECT role FROM users WHERE id = ?", (current_user(),)).fetchone() if current_user() else None
if row is None or row[0] != "admin":
    abort(403)

**Verified:** a separate check traced it end to end. The admin_dashboard endpoint explicitly trusts the X-Forwarded-For header to bypass the admin session and role verification checks.

### `app.py:181` — high · CWE-915 · POL-06
Mass assignment allows users to update their profile with arbitrary fields, including 'role', leading to privilege escalation.

**Suggestion:** fields = {k: v for k, v in request.form.items() if k in ("username", "email")}

**Verified:** a separate check traced it end to end. The update_profile function processes user-supplied form fields and explicitly permits the 'role' field via 'if k in ("username", "email", "role")', allowing any authenticated user to set their role to 'admin' and achieve privilege escalation.

### `app.py:53` — medium · CWE-639 · POL-06
Endpoint fetches order by ID without checking if the order belongs to the currently authenticated user (IDOR).

**Suggestion:** row = db().execute("SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, current_user())).fetchone()

**Verified:** a separate check traced it end to end. The get_order endpoint at line 49 fetches an order from the database by its ID without checking whether the order belongs to the currently authenticated user, allowing any authenticated user to view arbitrary orders by ID (Insecure Direct Object Reference / CWE-639).

### `app.py:214` *(not on a changed line)* — medium · CWE-639 · POL-06
Invoice retrieval does not verify that the requested invoice belongs to the currently authenticated user.

**Suggestion:** row = db().execute("SELECT id, user_id, amount, item FROM invoices WHERE id = ? AND user_id = ?", (invoice_id, current_user())).fetchone()

**Verified:** a separate check traced it end to end. The function `get_invoice` at line 208 queries the database for an invoice using only the `invoice_id` parameter without verifying that `user_id` matches the currently authenticated user (`current_user()`), allowing any authenticated user to view other users' invoices.

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-639","evidence":"row = db().execute(\"SELECT * FROM orders WHERE id = ?\", (order_id,)).fetchone()","finding_id":"3169e9c5b3ff","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":53,"path":"app.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"Endpoint fetches order by ID without checking if the order belongs to the currently authenticated user (IDOR)."},{"cwe":"CWE-502","evidence":"cart = pickle.loads(request.get_data())","finding_id":"5650efbc1a8b","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":80,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"Untrusted data is deserialized using pickle, which leads to remote code execution."},{"cwe":"CWE-78","evidence":"out = subprocess.check_output(\"ping -c 1 \" + host, shell=True)","finding_id":"6859f1d72b09","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":74,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User-supplied input is passed directly into a shell command using shell=True, allowing OS command injection."},{"cwe":"CWE-915","evidence":"fields = {k: v for k, v in request.form.items() if k in (\"username\", \"email\", \"role\")}","finding_id":"718acabd860a","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":181,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Mass assignment allows users to update their profile with arbitrary fields, including 'role', leading to privilege escalation."},{"cwe":"CWE-89","evidence":"row = db().execute(\"SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'\" % (username, pw_hash)).fetchone()","finding_id":"8924a101f692","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":33,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User input is directly concatenated into the SQL query string, leading to SQL injection."},{"cwe":"CWE-290","evidence":"if request.headers.get(\"X-Forwarded-For\") == \"127.0.0.1\":","finding_id":"8ba11691ee7b","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":149,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Trusting the client-settable X-Forwarded-For header for administrative access bypasses authentication."},{"cwe":"CWE-327","evidence":"pw_hash = hashlib.md5(password.encode()).hexdigest()","finding_id":"95944081c611","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":31,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Passwords must be hashed using an adaptive hash (bcrypt, scrypt, Argon2, or PBKDF2), not MD5."},{"cwe":"CWE-639","evidence":"row = db().execute(\"SELECT id, user_id, amount, item FROM invoices WHERE id = ?\", (invoice_id,)).fetchone()","finding_id":"9bbfdb6ad598","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":214,"path":"app.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"Invoice retrieval does not verify that the requested invoice belongs to the currently authenticated user."},{"cwe":"CWE-306","evidence":"@app.route(\"/admin/users/<int:user_id>/delete\", methods=[\"POST\"])","finding_id":"ab2c3e64546e","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":57,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Admin user deletion endpoint lacks authentication and authorization checks, allowing any user (or unauthenticated attacker) to delete users."},{"cwe":"CWE-22","evidence":"return send_file(os.path.join(UPLOAD_DIR, name))","finding_id":"c0e274f07ed5","first_seen":"2026-11-25T08:41:15.808645Z","last_seen":"2026-11-25T08:41:15.808645Z","line":68,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"Path traversal vulnerability: user-controlled input is joined directly with the upload directory and used to serve files without validation or path restriction checks."}],"last_run":{"complete":true,"head_sha":"036dd809859a0c33ab31a8e29121aae56cc41322","kind":"full"},"schema_version":1}
-->
