# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR adds a benchmark route that executes shell commands using user-supplied input via subprocess.run with shell=True, introducing a critical command injection vulnerability.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

_Second look at each comment: 2 confirmed, 0 need validation, 0 not verified, 0 dropped (0 disproved, 0 known noise)._

## Comments (2)

### `testcode/BenchmarkTest00167.py:53` — critical · CWE-78 · POL-04
User-controlled input from request.form flows directly into a shell command string executed with shell=True, leading to OS command injection.

**Suggestion:** proc = subprocess.run(["echo", bar], capture_output=True, encoding="utf-8")

**Verified:** a separate check traced it end to end. User input from request.form flows into bar, which is concatenated into a shell command string executed with shell=True in subprocess.run.

### `testcode/BenchmarkTest00167.py:53` — high · 78 · POL-04
User input from the request form is passed directly into a shell command string and executed with shell=True, leading to OS command injection.

**Suggestion:** proc = subprocess.run(["echo", bar], capture_output=True, encoding="utf-8")

**Verified:** a separate check traced it end to end. User input from request.form flows into bar, is concatenated into argStr, and is passed to subprocess.run with shell=True, leading to OS command injection.

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-78","evidence":"proc = subprocess.run(argStr, shell=True, capture_output=True, encoding=\"utf-8\")","finding_id":"082ab05316a8","first_seen":"2026-11-25T08:48:42.030608Z","last_seen":"2026-11-25T08:48:42.030608Z","line":53,"path":"testcode/BenchmarkTest00167.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User-controlled input from request.form flows directly into a shell command string executed with shell=True, leading to OS command injection."},{"cwe":"78","evidence":"proc = subprocess.run(argStr, shell=True, capture_output=True, encoding=\"utf-8\")","finding_id":"0e4ff4c295ec","first_seen":"2026-11-25T08:48:42.030608Z","last_seen":"2026-11-25T08:48:42.030608Z","line":53,"path":"testcode/BenchmarkTest00167.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"User input from the request form is passed directly into a shell command string and executed with shell=True, leading to OS command injection."}],"last_run":{"complete":true,"head_sha":"dbd4aef39b04ecd1520417f129154cdaf0168a72","kind":"full"},"schema_version":1}
-->
