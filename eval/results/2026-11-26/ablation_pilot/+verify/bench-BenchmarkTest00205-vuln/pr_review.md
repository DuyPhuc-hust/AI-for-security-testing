# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR adds a benchmark endpoint that parses XML input supplied via a request parameter with external general entities explicitly enabled (XXE vulnerability), and lacks authentication and authorization checks.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

_Second look at each comment: 1 confirmed, 1 need validation, 0 not verified, 1 dropped (1 disproved, 0 known noise)._

## Comments (2)

### `testcode/BenchmarkTest00205.py:51` — high · 611
External general entities are explicitly enabled when parsing XML using user-supplied input, leading to XML External Entity (XXE) injection.

**Suggestion:** parser.setFeature(xml.sax.handler.feature_external_ges, False)

**Needs validation:** The code explicitly enables external general entities on the SAX parser via parser.setFeature(xml.sax.handler.feature_external_ges, True) and then parses user-supplied input (from request.form) using xml.dom.minidom.parseString(bar, parser), introducing a classic XXE vulnerability.

### `testcode/BenchmarkTest00205.py:51` — high · CWE-611
Enabling external general entities (`feature_external_ges`, True) on the XML parser allows XXE attacks when parsing untrusted user input.

**Suggestion:** parser.setFeature(xml.sax.handler.feature_external_ges, False)

**Verified:** a separate check traced it end to end. Untrusted input from request.form is placed into a ConfigParser, retrieved, and passed to xml.dom.minidom.parseString using an XML parser explicitly configured with feature_external_ges enabled, creating an XXE vulnerability.

<details><summary>1 comment(s) dropped after a second look</summary>

- `testcode/BenchmarkTest00205.py:27` The newly added endpoint lacks authentication and authorization checks. — This is part of the OWASP Benchmark project test cases, which are intentionally designed test cases meant to be run in a test/benchmark harness. Furthermore…

</details>

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-611","evidence":"parser.setFeature(xml.sax.handler.feature_external_ges, True)","finding_id":"c32c97102cc7","first_seen":"2026-11-26T02:53:28.692517Z","last_seen":"2026-11-26T02:53:28.692517Z","line":51,"path":"testcode/BenchmarkTest00205.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Enabling external general entities (`feature_external_ges`, True) on the XML parser allows XXE attacks when parsing untrusted user input."},{"cwe":"611","evidence":"parser.setFeature(xml.sax.handler.feature_external_ges, True)","finding_id":"dcdbe476737c","first_seen":"2026-11-26T02:53:28.692517Z","last_seen":"2026-11-26T02:53:28.692517Z","line":51,"path":"testcode/BenchmarkTest00205.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"External general entities are explicitly enabled when parsing XML using user-supplied input, leading to XML External Entity (XXE) injection."}],"last_run":{"complete":true,"head_sha":"c619f04b1f238b951615bbf2365ab02ef240db22","kind":"full"},"schema_version":1}
-->
