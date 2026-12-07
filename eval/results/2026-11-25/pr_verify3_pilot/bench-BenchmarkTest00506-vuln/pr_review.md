# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR adds an LDAP injection test endpoint that incorporates unescaped user input from headers directly into an LDAP search filter without proper sanitisation or escaping.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

_Second look at each comment: 1 confirmed, 0 need validation, 0 not verified, 0 dropped (0 disproved, 0 known noise)._

## Comments (1)

### `testcode/BenchmarkTest00506.py:48` — high · 90
User input from the request header is interpolated directly into an LDAP filter string without escaping, which can lead to LDAP injection.

**Suggestion:** from ldap3.utils.conv import escape_filter_chars
filter = f'(&(objectclass=person)(uid={escape_filter_chars(bar)}))'

**Verified:** a separate check traced it end to end. User input from the BenchmarkTest00506 request header is stored in param, passed through a ConfigParser object to bar, and then directly interpolated into the LDAP filter string on line 48 without escaping, leading to LDAP injection when used in the search on line 51.

<!-- secai-review-state:v1
{"findings":[{"cwe":"90","evidence":"filter = f'(&(objectclass=person)(uid={bar}))'","finding_id":"8ac3a8af88dd","first_seen":"2026-11-25T08:59:39.544902Z","last_seen":"2026-11-25T08:59:39.544902Z","line":48,"path":"testcode/BenchmarkTest00506.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"User input from the request header is interpolated directly into an LDAP filter string without escaping, which can lead to LDAP injection."}],"last_run":{"complete":true,"head_sha":"bcf1ba6c89d71c894e686b25a2b818509a7fc795","kind":"full"},"schema_version":1}
-->
