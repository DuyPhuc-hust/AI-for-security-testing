# Security review of main...pr

**Verdict: REQUEST CHANGES**

The introduced endpoint parses user-supplied XML with external general entities explicitly enabled (`feature_external_ges, True`), exposing the application to XML External Entity (XXE) injection and Server-Side Request Forgery (SSRF) or local file disclosure.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

## Comments (1)

### `testcode/BenchmarkTest00931.py:63` — high · CWE-611
Parsing untrusted XML with external general entities enabled allows XXE attacks, enabling attackers to read local files or perform SSRF.

**Suggestion:** parser.setFeature(xml.sax.handler.feature_external_ges, False)

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-611","evidence":"parser.setFeature(xml.sax.handler.feature_external_ges, True)","finding_id":"06b7499a0320","first_seen":"2026-11-26T02:49:04.056439Z","last_seen":"2026-11-26T02:49:04.056439Z","line":63,"path":"testcode/BenchmarkTest00931.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Parsing untrusted XML with external general entities enabled allows XXE attacks, enabling attackers to read local files or perform SSRF."}],"last_run":{"complete":true,"head_sha":"e0d5e076ae750bf3fa13940678faee8aced59159","kind":"full"},"schema_version":1}
-->
