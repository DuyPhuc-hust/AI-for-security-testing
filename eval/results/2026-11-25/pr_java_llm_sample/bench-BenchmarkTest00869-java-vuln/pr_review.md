# Security review of main...pr

**Verdict: COMMENT**

The PR introduces a new test servlet that implements a hashing mechanism using SHA-1, which violates security policies regarding secure hashing algorithms.

_Risk tier: **full** - review depth scaled to the size and sensitivity of this change._

## Comments (2)

### `testcode/BenchmarkTest00869.java:74` — medium · 328 · POL-01
SHA-1 is a weak, broken cryptographic hash function and is forbidden for sensitive operations.

**Suggestion:** md = java.security.MessageDigest.getInstance("SHA-256", provider[0]);

### `testcode/BenchmarkTest00869.java:76` — medium · CWE-328 · POL-01
SHA-1 is a weak cryptographic hash function and should not be used.

**Suggestion:** md = java.security.MessageDigest.getInstance("SHA-256", provider[0]);

<!-- secai-review-state:v1
{"findings":[{"cwe":"328","evidence":"md = java.security.MessageDigest.getInstance(\"SHA1\", provider[0]);","finding_id":"20d98667742d","first_seen":"2026-11-25T09:55:32.274380Z","last_seen":"2026-11-25T09:55:32.274380Z","line":74,"path":"testcode/BenchmarkTest00869.java","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"SHA-1 is a weak, broken cryptographic hash function and is forbidden for sensitive operations."},{"cwe":"CWE-328","evidence":"md = java.security.MessageDigest.getInstance(\"SHA1\", \"SUN\");","finding_id":"6c5b8bae4264","first_seen":"2026-11-25T09:55:32.274380Z","last_seen":"2026-11-25T09:55:32.274380Z","line":76,"path":"testcode/BenchmarkTest00869.java","reopened_count":0,"severity":"medium","state":"ACTIVE","title":"SHA-1 is a weak cryptographic hash function and should not be used."}],"last_run":{"complete":true,"head_sha":"aec0bcafea7fa0439c6795ed72c215c2e8755d54","kind":"full"},"schema_version":1}
-->
