# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR introduces an endpoint parsing user-supplied XML with external general entities enabled (XXE vulnerability), without proper authentication or authorization checks.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

## Comments (3)

### `testcode/BenchmarkTest00205.py:27` — high · CWE-306 · POL-06
New endpoint /benchmark/xxe-00/BenchmarkTest00205 lacks authentication and authorization controls.

**Suggestion:** # Add authentication/authorization decorator or check

### `testcode/BenchmarkTest00205.py:51` — high · CWE-611
XML parser is configured with feature_external_ges set to True, which exposes the application to XML External Entity (XXE) attacks when parsing untrusted user input.

**Suggestion:** parser.setFeature(xml.sax.handler.feature_external_ges, False)

### `testcode/BenchmarkTest00205.py:53` — high · CWE-611
XML parsing is performed with external entities explicitly enabled (`parser.setFeature(xml.sax.handler.feature_external_ges, True)`) on untrusted user input from the request, leading to potential XML External Entity (XXE) injection.

**Suggestion:** parser.setFeature(xml.sax.handler.feature_external_ges, False)

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-306","evidence":"@app.route('/benchmark/xxe-00/BenchmarkTest00205', methods=['POST'])","finding_id":"98e3e4da3554","first_seen":"2026-11-26T02:47:13.239775Z","last_seen":"2026-11-26T02:47:13.239775Z","line":27,"path":"testcode/BenchmarkTest00205.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"New endpoint /benchmark/xxe-00/BenchmarkTest00205 lacks authentication and authorization controls."},{"cwe":"CWE-611","evidence":"parser.setFeature(xml.sax.handler.feature_external_ges, True)","finding_id":"c32c97102cc7","first_seen":"2026-11-26T02:47:13.239775Z","last_seen":"2026-11-26T02:47:13.239775Z","line":51,"path":"testcode/BenchmarkTest00205.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"XML parser is configured with feature_external_ges set to True, which exposes the application to XML External Entity (XXE) attacks when parsing untrusted user input."},{"cwe":"CWE-611","evidence":"doc = xml.dom.minidom.parseString(bar, parser)","finding_id":"c82f69961b42","first_seen":"2026-11-26T02:47:13.239775Z","last_seen":"2026-11-26T02:47:13.239775Z","line":53,"path":"testcode/BenchmarkTest00205.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"XML parsing is performed with external entities explicitly enabled (`parser.setFeature(xml.sax.handler.feature_external_ges, True)`) on untrusted user input from the request, leading to potential XML "}],"last_run":{"complete":true,"head_sha":"a7a4199a27c785cc2ed58c509d1ec6ea65609851","kind":"full"},"schema_version":1}
-->
