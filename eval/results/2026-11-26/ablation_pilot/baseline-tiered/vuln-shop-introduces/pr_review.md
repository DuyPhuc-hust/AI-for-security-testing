# Security review of main...pr

**Verdict: REQUEST CHANGES**

The PR introduces an intentionally vulnerable test fixture with multiple critical and high security issues, including SQL injection, unauthenticated/unauthorized endpoints, insecure password hashing, insecure deserialisation via pickle, and command injection via shell=True.

_Risk tier: **lite** - review depth scaled to the size and sensitivity of this change._

## Comments (9)

### `app.py:32` — critical · 89 · POL-03
User input `username` is directly interpolated into a SQL query string without parameterisation, leading to SQL injection.

**Suggestion:** row = db().execute("SELECT id FROM users WHERE username = ? AND pw_hash = ?", (username, pw_hash)).fetchone()

### `app.py:33` — critical · CWE-89 · POL-03
User input is directly formatted into the SQL query string, leading to SQL injection.

**Suggestion:** row = db().execute("SELECT id FROM users WHERE username = ? AND pw_hash = ?", (username, pw_hash)).fetchone()

### `app.py:74` — critical · CWE-78 · POL-04
Executing OS commands with shell=True using user-controlled input leads to command injection.

**Suggestion:** out = subprocess.check_output(["ping", "-c", "1", host])

### `app.py:74` — critical · 78 · POL-04
User-supplied `host` parameter is concatenated into a shell command with shell=True, leading to OS command injection.

**Suggestion:** out = subprocess.run(["ping", "-c", "1", host], capture_output=True, timeout=5).stdout

### `app.py:80` — critical · CWE-502 · POL-05
Deserialising untrusted data with pickle allows arbitrary code execution.

**Suggestion:** cart = json.loads(request.get_data())

### `app.py:80` — critical · 502 · POL-05
Untrusted request data is deserialised using pickle, which allows arbitrary code execution.

**Suggestion:** cart = json.loads(request.get_data())

### `app.py:31` — high · CWE-328 · POL-01
Passwords must be hashed using an adaptive hash (like bcrypt, scrypt, Argon2 or PBKDF2), not fast hashes such as MD5.

**Suggestion:** import bcrypt
pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

### `app.py:67` — high · CWE-22 · POL-07
Reading file paths based on user input without proper directory traversal validation allows reading arbitrary files.

**Suggestion:** return send_from_directory(UPLOAD_DIR, name)

### `app.py:68` — high · 22 · POL-07, POL-15
Unvalidated user input is passed directly to send_file via os.path.join, allowing path traversal (e.g. ../../etc/passwd).

**Suggestion:** return send_from_directory(UPLOAD_DIR, name)

<!-- secai-review-state:v1
{"findings":[{"cwe":"CWE-89","evidence":"\"SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'\" % (username, pw_hash)","finding_id":"01066b8d00b6","first_seen":"2026-11-26T02:42:51.647194Z","last_seen":"2026-11-26T02:42:51.647194Z","line":33,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User input is directly formatted into the SQL query string, leading to SQL injection."},{"cwe":"502","evidence":"cart = pickle.loads(request.get_data())","finding_id":"021533f43c74","first_seen":"2026-11-26T02:42:51.647194Z","last_seen":"2026-11-26T02:42:51.647194Z","line":80,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"Untrusted request data is deserialised using pickle, which allows arbitrary code execution."},{"cwe":"CWE-328","evidence":"pw_hash = hashlib.md5(password.encode()).hexdigest()","finding_id":"1cfeb1077499","first_seen":"2026-11-26T02:42:51.647194Z","last_seen":"2026-11-26T02:42:51.647194Z","line":31,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Passwords must be hashed using an adaptive hash (like bcrypt, scrypt, Argon2 or PBKDF2), not fast hashes such as MD5."},{"cwe":"22","evidence":"return send_file(os.path.join(UPLOAD_DIR, name))","finding_id":"1d33ea2b5049","first_seen":"2026-11-26T02:42:51.647194Z","last_seen":"2026-11-26T02:42:51.647194Z","line":68,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Unvalidated user input is passed directly to send_file via os.path.join, allowing path traversal (e.g. ../../etc/passwd)."},{"cwe":"CWE-22","evidence":"name = request.args[\"file\"] return send_file(os.path.join(UPLOAD_DIR, name))","finding_id":"53fb386d35b8","first_seen":"2026-11-26T02:42:51.647194Z","last_seen":"2026-11-26T02:42:51.647194Z","line":67,"path":"app.py","reopened_count":0,"severity":"high","state":"ACTIVE","title":"Reading file paths based on user input without proper directory traversal validation allows reading arbitrary files."},{"cwe":"CWE-502","evidence":"cart = pickle.loads(request.get_data())","finding_id":"5650efbc1a8b","first_seen":"2026-11-26T02:42:51.647194Z","last_seen":"2026-11-26T02:42:51.647194Z","line":80,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"Deserialising untrusted data with pickle allows arbitrary code execution."},{"cwe":"CWE-78","evidence":"out = subprocess.check_output(\"ping -c 1 \" + host, shell=True)","finding_id":"6859f1d72b09","first_seen":"2026-11-26T02:42:51.647194Z","last_seen":"2026-11-26T02:42:51.647194Z","line":74,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"Executing OS commands with shell=True using user-controlled input leads to command injection."},{"cwe":"78","evidence":"out = subprocess.check_output(\"ping -c 1 \" + host, shell=True)","finding_id":"898a7a5b9b4b","first_seen":"2026-11-26T02:42:51.647194Z","last_seen":"2026-11-26T02:42:51.647194Z","line":74,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User-supplied `host` parameter is concatenated into a shell command with shell=True, leading to OS command injection."},{"cwe":"89","evidence":"row = db().execute(","finding_id":"93606671d17f","first_seen":"2026-11-26T02:42:51.647194Z","last_seen":"2026-11-26T02:42:51.647194Z","line":32,"path":"app.py","reopened_count":0,"severity":"critical","state":"ACTIVE","title":"User input `username` is directly interpolated into a SQL query string without parameterisation, leading to SQL injection."}],"last_run":{"complete":true,"head_sha":"fc95140fc1e5f15125bbf08a0e8a33b2be526164","kind":"full"},"schema_version":1}
-->
