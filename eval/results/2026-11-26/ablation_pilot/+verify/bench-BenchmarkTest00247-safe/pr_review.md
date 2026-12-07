# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR introduces a benchmark file that hashes user-supplied input using SHA-512 and stores it, which violates security policies regarding password hashing and authentication checks on endpoints.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

_Second look at each comment: 1 confirmed, 0 need validation, 0 not verified, 1 dropped (1 disproved, 0 known noise)._

## Comments (1)

### `testcode/BenchmarkTest00247.py:58` — medium · CWE-916 · POL-01
User input or passwords are being hashed using SHA-512 without a per-user salt. Fast/non-adaptive cryptographic hashes are forbidden for password or sensitive credential storage.

**Suggestion:** import bcrypt
hash_val = bcrypt.hashpw(input, bcrypt.gensalt())

**Verified:** a separate check traced it end to end. The code uses hashlib.new('sha512') without a per-user salt to hash user-supplied input intended for password/credential storage, which matches CWE-916.

<details><summary>1 comment(s) dropped after a second look</summary>

- `testcode/BenchmarkTest00247.py:27` The newly added endpoint handles sensitive operations without any authentication or authorization checks. — The reported issue claims that @login_required is used, but inspecting the code shows no authentication decorator on either route. However, this is part of the…

</details>

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-916","evidence":"hash = hashlib.new('sha512')","finding_id":"34849596a66d","first_seen":"2026-11-26T02:55:34.503837Z","last_seen":"2026-11-26T02:55:34.503837Z","line":58,"path":"testcode/BenchmarkTest00247.py","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"User input or passwords are being hashed using SHA-512 without a per-user salt. Fast/non-adaptive cryptographic hashes are forbidden for password or sensitive credential storage."}],"last_run":{"complete":true,"head_sha":"c62b2afcefb8de70a55c26dc30b584c90e061ec4","kind":"full"},"schema_version":1}
-->
