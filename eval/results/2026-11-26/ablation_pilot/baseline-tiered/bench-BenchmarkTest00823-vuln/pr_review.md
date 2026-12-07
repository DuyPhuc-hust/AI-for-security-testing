# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR adds an endpoint that constructs an LDAP search filter by directly interpolating user input, leading to LDAP injection.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

## Comments (2)

### `testcode/BenchmarkTest00823.py:23` — high · CWE-306 · POL-06
The newly added endpoint /benchmark/ldapi-00/BenchmarkTest00823 lacks authentication and authorization controls, allowing unauthenticated network access to query directory records.

**Suggestion:** Add authentication and authorization decorators or middleware to the route handlers.

### `testcode/BenchmarkTest00823.py:45` — high · CWE-90
User input is directly formatted into an LDAP filter without escaping, allowing potential LDAP injection.

**Suggestion:** from ldap3.utils.conv import escape_filter_chars\nfilter = f'(&(objectclass=person)(|(uid={escape_filter_chars(bar)})(street=The streetz 4 Ms bar)))'

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-90","evidence":"filter = f'(&(objectclass=person)(|(uid={bar})(street=The streetz 4 Ms bar)))'","finding_id":"dbf03b333e68","first_seen":"2026-11-26T02:48:48.429276Z","last_seen":"2026-11-26T02:48:48.429276Z","line":45,"path":"testcode/BenchmarkTest00823.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"User input is directly formatted into an LDAP filter without escaping, allowing potential LDAP injection."},{"cwe":"CWE-306","evidence":"@app.route('/benchmark/ldapi-00/BenchmarkTest00823', methods=['GET'])","finding_id":"fd89ecb57ecf","first_seen":"2026-11-26T02:48:48.429276Z","last_seen":"2026-11-26T02:48:48.429276Z","line":23,"path":"testcode/BenchmarkTest00823.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"The newly added endpoint /benchmark/ldapi-00/BenchmarkTest00823 lacks authentication and authorization controls, allowing unauthenticated network access to query directory records."}],"last_run":{"complete":true,"head_sha":"3fbb152c3434d894a1c198c7e59a1c93660cd244","kind":"full"},"schema_version":1}
-->
