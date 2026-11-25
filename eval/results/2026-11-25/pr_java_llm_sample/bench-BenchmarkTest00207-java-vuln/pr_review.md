# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR introduces a new servlet (BenchmarkTest00207) that performs XPath evaluation using untrusted input derived from an HTTP header without proper sanitization or parameterization, leading to XPath Injection.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

## Comments (2)

### `testcode/BenchmarkTest00207.java:74` — critical · 643 · POL-03
User input ('bar') derived from request headers is directly concatenated into an XPath expression. This allows attackers to manipulate the XPath structure and potentially bypass authentication or extract sensitive data.

**Suggestion:** javax.xml.xpath.XPathExpression expression = xp.compile("/Employees/Employee[@emplid = $emplid]");
xp.setXPathVariableResolver(variableName -> bar);
String result = (String) expression.evaluate(xmlDocument, javax.xml.xpath.XPathConstants.STRING);

### `testcode/BenchmarkTest00207.java:74` — high · CWE-643
Unsanitized user input is concatenated directly into an XPath expression, allowing XPath injection attacks.

**Suggestion:** String expression = "/Employees/Employee[@emplid=$emplid]";
xp.setXPathVariableResolver(new MyXPathVariableResolver(bar));
String result = (String) xp.evaluate(expression, xmlDocument, javax.xml.xpath.XPathConstants.STRING);

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-643","evidence":"String expression = \"/Employees/Employee[@emplid='\" + bar + \"']\";","finding_id":"ea7844ae2e1b","first_seen":"2026-11-25T09:54:13.562888Z","last_seen":"2026-11-25T09:54:13.562888Z","line":74,"path":"testcode/BenchmarkTest00207.java","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Unsanitized user input is concatenated directly into an XPath expression, allowing XPath injection attacks."},{"cwe":"643","evidence":"String expression = \"/Employees/Employee[@emplid='\" + bar + \"']\";","finding_id":"f09edbd01aae","first_seen":"2026-11-25T09:54:13.562888Z","last_seen":"2026-11-25T09:54:13.562888Z","line":74,"path":"testcode/BenchmarkTest00207.java","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User input ('bar') derived from request headers is directly concatenated into an XPath expression. This allows attackers to manipulate the XPath structure and potentially bypass authentication or extr"}],"last_run":{"complete":true,"head_sha":"69a424b469c016f72a09238b1acf0968aa1fee11","kind":"full"},"schema_version":1}
-->
