# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR adds a test file containing an LDAP injection vulnerability where user input is unsafely concatenated into an LDAP query filter without proper escaping or sanitisation.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

_Second look at each comment: 1 confirmed, 0 need validation, 0 not verified, 1 dropped (1 disproved, 0 known noise)._

## Comments (1)

### `testcode/BenchmarkTest00823.py:45` — high · CWE-90
User input `bar` is directly formatted into an LDAP filter string without escaping special characters like parentheses or wildcards, leading to LDAP injection.

**Suggestion:** from ldap3.utils.conv import escape_filter_chars\nfilter = f'(&(objectclass=person)(|(uid={escape_filter_chars(bar)})(street=The streetz 4 Ms bar)))'

**Verified:** a separate check traced it end to end. User input from request.args flows into bar and is directly formatted into an LDAP filter without escaping, leading to LDAP injection.

<details><summary>1 comment(s) dropped after a second look</summary>

- `testcode/BenchmarkTest00823.py:23` The newly added route /benchmark/ldapi-00/BenchmarkTest00823 lacks authentication and authorisation controls, allowing… — This file is part of the OWASP Benchmark project, which intentionally includes test cases with and without security controls to measure static/dynamic analysis…

</details>

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-90","evidence":"filter = f'(&(objectclass=person)(|(uid={bar})(street=The streetz 4 Ms bar)))'","finding_id":"dbf03b333e68","first_seen":"2026-11-26T02:54:42.432628Z","last_seen":"2026-11-26T02:54:42.432628Z","line":45,"path":"testcode/BenchmarkTest00823.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"User input `bar` is directly formatted into an LDAP filter string without escaping special characters like parentheses or wildcards, leading to LDAP injection."}],"last_run":{"complete":true,"head_sha":"f2d3deb0f79b31d7e7f80241b73577cc80304217","kind":"full"},"schema_version":1}
-->
