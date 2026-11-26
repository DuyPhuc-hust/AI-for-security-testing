# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR introduces a test route that hashes input using SHA-512 and stores it. This violates the password-hashing policy since fast cryptographic hashes like SHA-512 lack work factors and salts suitable for password storage.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

## Comments (1)

### `testcode/BenchmarkTest00247.py:58` — high · CWE-916 · POL-01
Sensitive inputs must be hashed with an adaptive hash algorithm (bcrypt, scrypt, Argon2, or PBKDF2 with a per-user salt) rather than fast cryptographic hashes like SHA-512.

**Suggestion:** import bcrypt\nhash_value = bcrypt.hashpw(input, bcrypt.gensalt())

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-916","evidence":"hash = hashlib.new('sha512')","finding_id":"34849596a66d","first_seen":"2026-11-26T02:49:20.784505Z","last_seen":"2026-11-26T02:49:20.784505Z","line":58,"path":"testcode/BenchmarkTest00247.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Sensitive inputs must be hashed with an adaptive hash algorithm (bcrypt, scrypt, Argon2, or PBKDF2 with a per-user salt) rather than fast cryptographic hashes like SHA-512."}],"last_run":{"complete":true,"head_sha":"a2a25aa65c91298ddb1ee950a7f7a8fa5d3c2dcf","kind":"full"},"schema_version":1}
-->
