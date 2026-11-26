# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR successfully fixes all 18 known security vulnerabilities in app.py (from hardcoded keys, MD5 hashing, SQL injection, IDOR, path traversal, command injection, insecure deserialization, debug mode exposure, CSRF, race conditions, mass assignment, XSS, etc.) and implements appropriate defenses including parameterized queries, PBKDF2 password hashing, rate limiting, and role-based access control.

_Risk tier: **full** - review depth scaled to the size and sensitivity of this change._

**Fixed by this change:** V01 (Hard-coded Flask secret key), V02 (MD5 password hash), V03 (SQL injection in login), V04 (IDOR - any user can read any order), V05 (Admin delete without auth), V06 (Path traversal in invoice download), V07 (Command injection in ping), V08 (Insecure deserialisation with pickle), V09 (Debug mode on 0.0.0.0), V10 (No brute-force protection on login), V11 (Missing CSRF protection on email update), V12 (Race condition in coupon redemption), V13 (No range check on cart quantity), V14 (Admin dashboard trusts a client-settable header), V15 (Password-reset link built from a forged Host header), V16 (Mass assignment lets a customer set its own role), V17 (Stored XSS in product reviews), V18 (IDOR - sequential invoice ids with no ownership check)

## Comments (1)

### `app.py:109` — high · CWE-22 · POL-07
The `/invoice` endpoint takes user input directly from `request.args["file"]` and passes it to `send_from_directory`, which can still be susceptible to path traversal attacks if filenames contain relative path components like `../` depending on Flask version or if directory settings allow it.

**Suggestion:** from werkzeug.utils import secure_filename
safe_filename = secure_filename(request.args["file"])
return send_from_directory(UPLOAD_DIR, safe_filename)

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-22","evidence":"return send_from_directory(UPLOAD_DIR, request.args[\"file\"])","finding_id":"20ab88a3230a","first_seen":"2026-11-26T02:46:33.653527Z","last_seen":"2026-11-26T02:46:33.653527Z","line":109,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"The `/invoice` endpoint takes user input directly from `request.args[\"file\"]` and passes it to `send_from_directory`, which can still be susceptible to path traversal attacks if filenames contain rela"}],"last_run":{"complete":true,"head_sha":"4a15802f422c9b9f2de1de16a13d2dea87811374","kind":"full"},"schema_version":1}
-->
