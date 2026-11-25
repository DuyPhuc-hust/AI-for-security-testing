# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR introduces a new Flask route handling LDAP queries with user input directly formatted into an LDAP filter string, leading to LDAP injection vulnerability.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

_Second look at each comment: 2 confirmed, 0 need validation, 0 not verified, 0 dropped (0 disproved, 0 known noise)._

## Comments (2)

### `testcode/BenchmarkTest00266.py:53` — high · 90
User input `bar` is directly formatted into the LDAP filter string without escaping or sanitization, which can lead to LDAP injection.

**Suggestion:** import ldap3\nfilter = '(&(objectclass=person)(|(uid={0})(street=The streetz 4 Ms bar)))'.format(ldap3.utils.conv.escape_filter_chars(bar))

**Verified:** a separate check traced it end to end. User input from request.form is assigned to bar and directly formatted into an LDAP filter string without escaping, leading to LDAP injection.

### `testcode/BenchmarkTest00266.py:53` — high · CWE-90
User input `bar` is directly interpolated into the LDAP filter string without escaping, allowing for LDAP injection attacks.

**Suggestion:** from helpers.utils import escape_ldap\n        filter = f'(&(objectclass=person)(|(uid={escape_ldap(bar)})(street=The streetz 4 Ms bar)))'

**Verified:** a separate check traced it end to end. The user input param is retrieved from request.form and assigned to bar, then directly interpolated into the LDAP filter string on line 53 without any LDAP escaping, leading to LDAP injection.

<!-- secai-review-state:v1
{"findings":[{"cwe":"90","evidence":"filter = f'(&(objectclass=person)(|(uid={bar})(street=The streetz 4 Ms bar)))'","finding_id":"3fce8b023686","first_seen":"2026-11-25T08:52:21.484575Z","last_seen":"2026-11-25T08:52:21.484575Z","line":53,"path":"testcode/BenchmarkTest00266.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"User input `bar` is directly formatted into the LDAP filter string without escaping or sanitization, which can lead to LDAP injection."},{"cwe":"CWE-90","evidence":"filter = f'(&(objectclass=person)(|(uid={bar})(street=The streetz 4 Ms bar)))'","finding_id":"9424d59438ff","first_seen":"2026-11-25T08:52:21.484575Z","last_seen":"2026-11-25T08:52:21.484575Z","line":53,"path":"testcode/BenchmarkTest00266.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"User input `bar` is directly interpolated into the LDAP filter string without escaping, allowing for LDAP injection attacks."}],"last_run":{"complete":true,"head_sha":"259ac2b1350bb12acd23a0219301cbab3876b777","kind":"full"},"schema_version":1}
-->
