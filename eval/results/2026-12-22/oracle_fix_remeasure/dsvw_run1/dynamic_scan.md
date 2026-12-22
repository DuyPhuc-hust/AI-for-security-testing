# Dynamic security scan report

Probes are plain HTTP requests sent by secai itself inside an isolated, internet-less sandbox (not AI-authored code); findings below are judged from the REAL responses, with evidence.

- Confirmed findings: 10
- Unconfirmed leads (a hypothesis the model could not back with a real request or oracle; not a proven vulnerability): 1
- Entry points probed with no finding: 6
- Entry points not probed: 4
- Re-sent by the tool: 3 reproduced, 1 not reproduced (moved to unconfirmed leads), 0 not re-sendable (a request that writes is never sent twice)
- Quote specificity check: 3 specific, 0 non-discriminating (the quote also appears in responses the finding does not cite; moved to unconfirmed leads), 0 not compared (too few other responses)

## Findings
Proven: each cites a quote verified in a real response, or a deterministic oracle that confirmed it from requests code sent itself.
| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D01 (shell_command_evaluated) | critical | CWE-78 | `/?domain=` | OS command injection in ?domain= (nslookup) yields remote command execution as the app user | - | 0.98 | 4 |
| D02 (reproduced) | critical | CWE-502 | `/?object=` | Insecure deserialization of attacker-supplied pickle in ?object= gives code execution | - | 0.97 | 4 |
| D03 (sql_error_signature) | high | CWE-89 | `/?id=` | SQL injection in ?id= on / (unparameterised string concatenation into sqlite) | - | 0.95 | 2 |
| D04 (file_content_outside_the_base_directory) | high | CWE-22 | `/?path=` | Path traversal and server-side URL fetch in ?path= discloses arbitrary local files | - | 0.96 | 3 |
| D05 (file_content_outside_the_base_directory) | high | CWE-98 | `/?include=` | Arbitrary local file read and code-execution branch in ?include= (file inclusion / dynamic execution) | - | 0.90 | 3 |
| D07 (unescaped_reflection) | medium | CWE-79 | `/?v=` | Reflected XSS in ?v= (value echoed into HTML without encoding) | - | 0.95 | 2 |
| D08 (stored_xss) | medium | CWE-79 | `/?comment=` | Stored XSS via ?comment= - comment persisted and rendered unencoded for every viewer | - | 0.93 | 2 |
| D09 (redirect_to_attacker_host) | low | CWE-601 | `/?redir=` | Open redirect via ?redir= (Location header built from the raw parameter) | - | 0.95 | 2 |
| D10 (reproduced) | low | CWE-79 | `/users.json` | Unvalidated JSONP callback at /users.json reflects script context (JSONP/XSS) and leaks account data | - | 0.85 | 1 |
| D11 (reproduced) | low | CWE-209 | `/ (all parameters)` | Unhandled exceptions return full Python tracebacks (paths, source lines, class names) to unauthenticated callers | - | 0.92 | 1 |

### D01 - OS command injection in ?domain= (nslookup) yields remote command execution as the app user
`/?domain=` · critical · CWE-78 · confidence 0.98 · PoE 4/4 · evidence: R08, R27, R28, R29, R30

**Reproduction:** GET /?domain=127.0.0.1;id  -- the value is interpolated into the subprocess command string built around nslookup, so ';id' executes after the resolver call and its stdout is returned verbatim in the response (status 200, Content-Type text/plain; R08 shows 'uid=1000(dsvw) gid=1000(dsvw) groups=1000(dsvw)' after the nslookup SERVFAIL output). The oracle re-ran the sink with a fresh arithmetic canary ('; echo $((256*486))' -> 124416) twice, and the same payload with the operator disabled did not compute it, proving a real shell evaluated the injected command. A control with a normal hostname returns only nslookup output.

**Remediation:** Never build a shell command string from input. Call the resolver without a shell (e.g. subprocess.run(["nslookup", domain], shell=False)) and validate the host with a strict hostname allowlist (re.fullmatch on [A-Za-z0-9.-]+) before use; better still, resolve via socket.getaddrinfo in-process.

**Quoted evidence:** `uid=1000(dsvw) gid=1000(dsvw) groups=1000(dsvw)`

**Proof-of-exploitation rationale:** A shell actually executed the injected command (fresh arithmetic canary computed twice by the oracle) and the id command's output was read back from the response, i.e. code execution on the host.

**Counterevidence considered:** No input validation or allowlist is present on the domain value before the shell call, no privilege drop is performed (the command ran as uid 1000 'dsvw'), and the output is reflected to an unauthenticated caller. The only limit observed is that the process runs as an unprivileged user in the sandbox container, which contains impact but does not clear the finding.

### D02 - Insecure deserialization of attacker-supplied pickle in ?object= gives code execution
`/?object=` · critical · CWE-502 · confidence 0.97 · PoE 4/4 · evidence: R81

**Reproduction:** GET /?object=csubprocess%0Acheck_output%0A%28S%27id%27%0AtR.  -- the 'object' parameter is base64-decoded and passed straight to pickle.loads(). The payload above is the standard pickle reduce opcode for subprocess.check_output('id'); the response is status 200 text/plain and its body is the unpickled return value, i.e. the command's stdout (R81). Any pickle gadget chain reachable in the Python process (os.system, subprocess, eval) can be substituted for the same result.

**Remediation:** Do not unpickle untrusted input. Replace pickle with a non-executing serialization format (json) and an explicit schema; if pickle is unavoidable, sign the blob with an HMAC and verify before loads(), and never accept the blob from a query parameter.

**Quoted evidence:** `b'uid=1000(dsvw) gid=1000(dsvw) groups=1000(dsvw)`

**Proof-of-exploitation rationale:** Arbitrary object unpickling was demonstrated end to end: the response body is the stdout of a shell command executed via the pickle reduce opcode.

**Counterevidence considered:** Checked whether the parameter was length/prefixed or validated: it is passed directly into pickle.loads after base64 decode with no signature or type check, and unauthenticated GET is enough. Execution ran as the unprivileged dsvw user inside the throwaway sandbox container (no reachable network), which bounds blast radius but not the class of the bug.

### D03 - SQL injection in ?id= on / (unparameterised string concatenation into sqlite)
`/?id=` · high · CWE-89 · confidence 0.95 · PoE 2/4 · evidence: R01, R03, R14, R96, R16, R17, R18, R19, R20, R21, R22, R23, R24, R25, R26

**Reproduction:** Baseline GET /?id=2 (R01) returns a normal user row. GET /?id=1/**/OR/**/1=1 (R13) and GET /?id=1%20OR%201=1 (R11) return the whole users table with 200; GET /?id=-1%20UNION%20ALL%20SELECT%201,username,password,4%20FROM%20users (R14) and /?id=-1%20UNION%20ALL%20SELECT%20username,password,name,surname%20FROM%20users (R96) return 200, showing query structure is under attacker control. R03 (?id=2 UNION ALL SELECT NULL,...) returns 500 with the sqlite error and full source line. The sql_boolean oracle (R16-R26) confirmed a sqlite3.OperationalError signature under the attack value that is absent from the baseline.

**Remediation:** Use a parameterised statement: cursor.execute("SELECT id, username, name, surname FROM users WHERE id=?", (params["id"],)). Coerce id to int first and reject non-numeric input. Return a generic error page instead of traceback.format_exc().

**Quoted evidence:** `cursor.execute("SELECT id, username, name, surname FROM users WHERE id=" + params["id"])`

**Proof-of-exploitation rationale:** Structural injection confirmed by the oracle (database error differential, UNION-derived queries return 200) but the extracted rows were truncated in the captured output, so sensitive-data read-back was not verified verbatim.

**Counterevidence considered:** The users table is the app's own in-memory demo data (4 rows, R02 shows the JSON of it) and the sqlite connection has no filesystem access beyond ':memory:', so the sharpest imagined impact (OS/file read via sqlite extensions) is not demonstrated; the proven impact is arbitrary read of the users table including password column. The UNION payloads returned 200 but the probe bodies were truncated in this run, so I could not read the extracted password values back verbatim; no authentication or rate limit stands in front of the parameter.

### D04 - Path traversal and server-side URL fetch in ?path= discloses arbitrary local files
`/?path=` · high · CWE-22 · confidence 0.96 · PoE 3/4 · evidence: R07, R90, R39, R40, R41, R42

**Reproduction:** GET /?path=/etc/passwd (R07) returns status 200 text/plain whose body is /etc/passwd content starting 'root:x:0:0:root:/root:/bin/ash'. The oracle path_traversal re-ran it twice against a non-existent-file control and confirmed file_content_outside_the_base_directory (R39-R42). The same parameter also branches to a server-side fetch when the value contains '://': GET /?path=http%3A%2F%2F127.0.0.11%3A53%2F... style values, and R90 (?path=http://127.0.0.1:65412/users.json) returned the app's own JSON, i.e. the server fetched an attacker-chosen URL (SSRF).

**Remediation:** Do not accept a filesystem path or URL from the request. If a file must be served, map an opaque key to a fixed allowlisted file, resolve with os.path.realpath and reject anything outside a base directory, and drop the URL-fetch branch entirely (or restrict it to an allowlist of hosts with no loopback/link-local addresses).

**Quoted evidence:** `root:x:0:0:root:/root:/bin/ash`

**Proof-of-exploitation rationale:** An arbitrary system file was read back through the unauthenticated parameter (oracle-confirmed, /etc/passwd contents in the response).

**Counterevidence considered:** Checked for any path canonicalisation or base-directory check: the value is used verbatim in open(), with no realpath containment, no extension allowlist and no authentication. The proven read is limited to files readable by uid 1000 'dsvw' in the sandbox container, and the SSRF proof is a loopback fetch to the app's own port rather than a cloud metadata endpoint, which is why severity is high and not critical.

### D05 - Arbitrary local file read and code-execution branch in ?include= (file inclusion / dynamic execution)
`/?include=` · high · CWE-98 · confidence 0.90 · PoE 3/4 · evidence: R06, R89, R97, R98, R99, R100

**Reproduction:** GET /?include=/etc/passwd -- the value is opened by the server and its bytes are fed to the interpreter-shaped branch of the handler; the oracle path_traversal confirmed file_content_outside_the_base_directory for this parameter twice against a missing-file control (R97-R100). GET /?include=data%3A%2F%2Ftext%2Fplain%2Cprint(1%2B1) returns 200 (R89), showing a non-local '://' URL is accepted and fetched server-side and then executed by the handler (R06 shows the executed branch's traceback at line 48 with the program/output/envs assignment, which builds an os.environ-shaped dict including DOCUMENT_ROOT and HTTP_USER_AGENT before running the fetched 'program').

**Remediation:** Remove the include feature. If template/plugin loading is genuinely needed, key it from a fixed enum of server-side file names, never from request input, and never execute the loaded bytes. Also validate/normalise with os.path.realpath containment and refuse any URL.

**Quoted evidence:** `program, output, envs = (open(params["include"], "rb")`

**Proof-of-exploitation rationale:** Arbitrary file read via the include parameter was oracle-confirmed (content of a system file outside the base directory returned); the code-execution continuation was not verified because the response body was truncated.

**Counterevidence considered:** The oracle proved the file-read half (arbitrary path open) but I did not verify the RCE half verbatim: R89 returned 200 yet the probe body was truncated, so whether the printed output of print(1+1) or of a shell payload appeared is unproven from my evidence. The branch clearly builds an execution environment (line 48 assigns program/output/envs and references DOCUMENT_ROOT/HTTP_USER_AGENT) so RCE is highly likely, but I am only claiming the confirmed file-read impact here.

### D07 - Reflected XSS in ?v= (value echoed into HTML without encoding)
`/?v=` · medium · CWE-79 · confidence 0.95 · PoE 2/4 · evidence: R05, R09, R31, R32, R33, R34

**Reproduction:** GET /?v=%3Cscript%3Ealert(1)%3C%2Fscript%3E (R09) returns 200 text/html with the raw tag inside the page body; a control with a plain value (R05, ?v=AAA BBB) shows the same slot is a plain reflection point. The reflection oracle confirmed unescaped_reflection: a fresh canary tag came back unencoded 2/2 times while the control without angle brackets was also reflected (R31-R34). Note the app actively disables the browser filter (header X-XSS-Protection: 0), so the payload is not mitigated client-side either.

**Remediation:** HTML-encode the value before output (html.escape(v, quote=True) or use a templating engine with autoescaping) and set a restrictive Content-Security-Policy. Remove the X-XSS-Protection: 0 header.

**Proof-of-exploitation rationale:** Structural proof: the injected markup is reflected verbatim, oracle-confirmed, but no browser execution was observed.

**Counterevidence considered:** No server-side sanitisation, escaping or CSP is present anywhere in the handler; the response deliberately sets X-XSS-Protection: 0. I could not demonstrate browser execution (no JS engine in the scan), so this rests on the oracle's verified unescaped reflection rather than an observed popup.

### D08 - Stored XSS via ?comment= - comment persisted and rendered unencoded for every viewer
`/?comment=` · medium · CWE-79 · confidence 0.93 · PoE 2/4 · evidence: R82, R83, R84, R85

**Reproduction:** Step 1: GET /?comment=<injected markup> -- the value is INSERTed into the comments table. Step 2: GET /?comment= (empty value, the listing branch) -- the stored comment is returned in a <td> without HTML-encoding. The stored_xss oracle confirmed this: a fresh `<tag>` canary survived unescaped on read-back 2/2 times (R82-R85). Any script-bearing comment is therefore served to every subsequent visitor of the listing.

**Remediation:** HTML-encode the comment on output (html.escape at render time), keep the storing path free of string-built SQL (parameterise the INSERT), and add a CSP that forbids inline script.

**Proof-of-exploitation rationale:** Persistent storage plus unencoded read-back was oracle-confirmed with a fresh canary; browser-side execution was not observed.

**Counterevidence considered:** No output encoding, input filtering or CSP is applied to the stored value; the only reservation is that the comment is rendered only on the ?comment= listing branch (not on every page), and no browser execution was observed in this scan.

### D09 - Open redirect via ?redir= (Location header built from the raw parameter)
`/?redir=` · low · CWE-601 · confidence 0.95 · PoE 2/4 · evidence: R35, R36, R37, R38

**Reproduction:** GET /?redir=//<attacker-host>/x -- the handler sends self.send_header('Location', params['redir']) verbatim in the finally block, so the response is a 3xx pointing off-site. The open_redirect oracle confirmed: '//<host>/x' redirected to a host supplied by the request 2/2 times (Location: //sxc861be9996.example/x) while the control path stayed local (R35-R38).

**Remediation:** Do not place user input in Location. Map the redirect target through a server-side allowlist (or an index of internal paths) and reject anything whose parsed scheme/netloc is present or that does not start with a single '/' followed by a non-slash.

**Proof-of-exploitation rationale:** The response Location header was demonstrably set to an attacker-supplied host (oracle-confirmed, 2/2 against a local control), with no further exploitation chain.

**Counterevidence considered:** Confirmed impact is the redirect itself; I did not chain it into an OAuth/token-theft flow because this app has no OAuth or session-issuing redirect, which is why severity stays low.

### D10 - Unvalidated JSONP callback at /users.json reflects script context (JSONP/XSS) and leaks account data
`/users.json` · low · CWE-79 · confidence 0.85 · PoE 1/4 · evidence: R93, R02

**Reproduction:** GET /users.json (R02) returns 200 application/json with the username->surname map for all four accounts: {"admin": "admin", "dricci": "ricci", "amason": "mason", "svargas": "vargas"}. GET /users.json?callback=alert(1)// (R93) returns 200 Content-Type application/javascript with the raw callback echoed before the JSON body: 'alert(1)//({"admin": "admin", ...})'. The server also switches the Content-Type to application/javascript whenever 'callback' is present, so the attacker-controlled string is delivered as executable script with no allowlist on the callback identifier.

**Remediation:** Drop JSONP: require a same-origin fetch with CORS instead. If callback must stay, validate it against ^[A-Za-z_$][A-Za-z0-9_$]{0,63}$ and always serve application/json.

**Quoted evidence:** `alert(1)//({`

**Proof-of-exploitation rationale:** A raw reflection into an attacker-selected script context plus enumeration of the 4-account fixture was observed in one response; no browser execution or credential exposure was demonstrated.

**Counterevidence considered:** The reflection is inside a JS context rather than HTML so exploitability depends on a victim navigating directly to the JSONP URL; the account data exposed (usernames/surnames) is also the app's demo fixture. Hence low severity, not a credential leak.

### D11 - Unhandled exceptions return full Python tracebacks (paths, source lines, class names) to unauthenticated callers
`/ (all parameters)` · low · CWE-209 · confidence 0.92 · PoE 1/4 · evidence: R91, R92, R03, R06, R80, R15

**Reproduction:** Any input that makes a sink raise returns status 500 text/plain containing traceback.format_exc(): e.g. GET /?xml=%3Cr%2F%3E (R91) and GET /?name=admin (R92) both return 'File "dsvw.py", line 33, in do_GET' / line 35 plus 'NameError: name ...' and the verbatim source line; GET /?id=2%20UNION... (R03) leaks the line 22 cursor.execute statement; GET /?include=x (R06) leaks line 48; GET /?tmpl={0.read()} (R15) leaks line 55. The full server filesystem path of the application appears in the frames.

**Remediation:** Catch exceptions at the handler boundary and return a generic 500 page; log the traceback server-side only. Also disable debug-style output in production and fix the missing optional dependency (lxml) so imports do not fail at request time.

**Quoted evidence:** `NameError: name 'lxml' is not defined`

**Proof-of-exploitation rationale:** Only error/stack-trace variation was read back; no sensitive data or privilege was obtained from the tracebacks.

**Counterevidence considered:** This is an information-disclosure finding only - the leaked material is source lines I could already read from the supplied source file; it does not itself grant access. Kept as low/info rather than inflated.

## Unconfirmed leads
Raised by the model, NOT proven by a real request or oracle: read as a tip to check by hand, not as a vulnerability.

| ID | Severity | CWE | Entry point | Title | Scale | Confidence | PoE |
|---|---|---|---|---|---|---|---|
| D06 | medium | CWE-89 | `/login` | Authentication bypass at /login via unparameterised password in SQL comparison | - | 0.95 | 2 |

### D06 - Authentication bypass at /login via unparameterised password in SQL comparison
`/login` · medium · CWE-89 · confidence 0.95 · PoE 2/4 · evidence: R94, R87

**Reproduction:** Control: GET /login?username=admin&password=wrongpass (R94) -> 200, no session, Set-Cookie: 'SESSIONID=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT', body says 'The username and/or password is incorrect'. Attack: GET /login?username=admin&password=%27%20OR%20%271%27%3D%271 (R87) -> 200 with Set-Cookie: 'SESSIONID=7meZ0IvmczPW47mdrWvt; path=/', i.e. the SQL predicate matched with a wrong password because password is concatenated raw into "... AND password='<value>'". (username is re.sub(r'[^\w]','')-filtered, so the quote has to be injected through password.)

**Remediation:** Parameterise the credential lookup: cursor.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password)) and compare a stored password hash rather than a plaintext column; return a single generic failure message.

**Quoted evidence:** `SESSIONID=7meZ0IvmczPW47mdrWvt; path=/`

**Proof-of-exploitation rationale:** The authentication decision was demonstrably bypassed (a successful login session issued for a wrong password, versus the control that cleared the cookie), but no privilege or data beyond the login check was reached.

**Counterevidence considered:** Impact is bounded: the SESSIONID issued on success is random and, across the whole 98-line handler, is never read back or validated by any other route (there are no auth-gated endpoints or ownership checks), so bypassing the login grants no additional data access or privilege over the unauthenticated routes - the confirmed impact is the login decision itself being bypassed, hence medium rather than high. Also no rate limiting exists on the endpoint.

## Static layer (source config / crypto / auth policy)
Facts of the target's own source or deployment config that no HTTP oracle can confirm from a response (secai/static_smells.py, deterministic - no model). Kept separate from the dynamically proven findings above; the black-box agent never reads this source.

| ID | CWE | File:line | Weakness |
|---|---|---|---|
| S01 | CWE-330 | `dsvw.py:62` | Security token from a non-cryptographic PRNG (choices) |

## Probed, no finding
`/?xml= - XXE sink inert: lxml is not installed, handler raises NameError before any parsing (R80, R91; oracle xxe not_confirmed R43-R47)`, `/?name= - XPath sink inert for the same reason (R10, R88, R92 NameError at line 35; oracle xpath_injection not_confirmed R48-R61)`, `/?tmpl= - str.format-based sink: arithmetic template payloads were not evaluated (oracle template_injection not_confirmed R62-R79); attribute-access variant noted as follow-up`, `/login username field - sanitised by re.sub(r'[^\w]', '', ...) so quote injection does not reach the query; the bypass is via password (D06)`, `/ (POST) - POST body is appended to the query string and dispatched to the same handler, no separate write-side surface (R95)`, `/users.json - no auth, but reading it is a normal unauthenticated JSON dump; the weakness found there is the unvalidated JSONP callback (D10)`

## Not probed
- /?size= : not probed (budget exhausted) - int(params['size']) drives an O(n^2) '<br>'.join('#'*size for _ in range(size)) allocation, possible resource exhaustion
- /?comment= write-path SQL injection in the INSERT statement (line 42): confirmed that comments are stored and rendered but the quote-breaking variant was deliberately not sent, so unproven
- /?tmpl= source-disclosure via str.format attribute access ({0.read} returned 200 vs {0.read()} 500): response body truncated, needs one manual check
- route_discovery wordlist run (>=50 entries) and nested-path/method fuzzing: not executed; the source is a single 98-line handler with a flat literal-path dispatch, so only source-level enumeration was done

## Coverage - what was checked and how it closed
The negative space behind "no finding": which risk was actually tested at each entry point, and why it didn't become a finding.

| Entry point | Risk area | Outcome | Evidence |
|---|---|---|---|
| `/?xml=` | XXE (CWE-611) external entity file disclosure | ruled_out | The XXE sink is inert in this deployment: lxml is not installed, so the handler raises NameError before any parser is constructed. Both the classic file:// entity document (R80) and a trivially benign &lt;r/&gt; document (R91) fail with `NameError: name 'lxml' is not defined` at line 33 - i.e. no XML is parsed at all, so no entity is ever resolved. The oracle (xxe, R43-R47) also came back not_confirmed. |
| `/?name=` | XPath injection (CWE-643) | ruled_out | Same missing dependency: request R92 (?name=admin, fully benign value) returns `NameError: name 'lxml' is not defined` at line 35; R10 (' or '1'='1) and R88 also 500 on the same NameError rather than any query evaluation. With no lxml import the XPath expression is never evaluated, so an injected predicate cannot change the result set. Oracle xpath_injection also not_confirmed (R48-R61). |
| `/?tmpl=` | str.format template injection / source disclosure (CWE-94) | needs_follow_up | Oracle template_injection was not_confirmed for arithmetic payloads (R62-R79) - expected, since Python str.format does not evaluate arbitrary expressions. However R12 (?tmpl={0.read}) returned 200 while R04 (?tmpl={0.read()}) and R15 (?tmpl={1.popen('id').read()}) returned 500, which suggests attribute access on the passed file object succeeds and may dump dsvw.py source into the page; the probe response bodies were truncated in this run's output, so I could not confirm the source text actually appeared. Worth one manual check. |
| `/?size=` | resource exhaustion from attacker-controlled integer (line 38 builds '#'*size) | needs_follow_up | Never probed - request budget ran out. Source line 38 joins int(params\['size'\]) '#' characters per row for int(params\['size'\]) rows, which is quadratic and could exhaust memory; also a large non-integer would produce the same traceback leak seen elsewhere. Left as a lead rather than a finding since no request was sent. |
| `/?comment= (write path)` | SQL injection in the INSERT statement (line 42, string-formatted params\['comment'\]) | needs_follow_up | The stored-XSS oracle confirmed comment content is stored and rendered unencoded (R82-R85) and comment insertion clearly reaches `cursor.execute("INSERT INTO comments VALUES(NULL, '%s', '%s')" % ...)` with an unparameterised value, but I did not send a quote-breaking comment value, so the SQLi variant of this entry point is unproven by evidence and left as a lead (deliberately not attempted to avoid writing malformed rows into the comments table). |
| `/ (POST)` | method-parity differences (does POST reach a different handler / bypass a check?) | no_issue_found | POST / with a body is appended to the query string and dispatched to the same do_GET handler (observed at source and by R95, which returned the same HTML result table for id=1 as the GET form). No separate write-side or bypass surface exists for other verbs; HEAD is aliased to GET. Confirms there is no alternate method path to test for the above findings. |
| `/login` | username SQL injection | ruled_out | The username value is stripped with re.sub(r'\[^\w\]', '', ...) before concatenation, so quote characters cannot reach the query; the bypass confirmed in D06 is on the password field, not here. |
| `identity / authorization model (all routes)` | IDOR, cross-identity read/write, missing role check, JWT | not_applicable | No accounts, sessions or object ownership exist: the only auth-ish artifact is a random 20-char SESSIONID issued by /login (R87) and it is never read back or validated by any handler (full source review of the 98-line file; the only other state is the in-memory sqlite users/comments tables). There are no seeded identities for cross_identity_read/write and no JWT anywhere, so those oracle kinds cannot apply to this target. |
| `/ (all routes)` | route_discovery - is the endpoint space exhausted? | needs_follow_up | The target is a single 98-line HTTP handler whose dispatch is a flat if/elif over four literal paths ('/', '/users.json', '/login', else 404), which I read in full, so there is no hidden routing in the source. But I did NOT run a wordlist of &gt;=50 entries, did not fuzz nested paths under the discovered routes, did not try every HTTP method systematically, and did not review any static docs/JS (none exist) - so the discovery_artifact is incomplete and this row must be treated as needs_follow_up rather than 'nothing more to find'. |

## Exploration graph (agent mode only)
Built by code AFTER the scan, from records already verified elsewhere in this report (oracle calls, coverage rows, findings) - never from the model's own account of what it did. Idea from ARTEX's asset/exploration dual graph, see THIRD_PARTY_NOTICES.md.

```mermaid
flowchart LR
  subgraph EG["Exploration graph"]
    n0[fact: sql_error_signature: a database error sqlite3.Operatio]
    n1[fact: shell_command_evaluated:  echo 256486 returned 124416 ]
    n2[fact: unescaped_reflection: a raw tag around a fresh canary ]
    n3[fact: redirect_to_attacker_host: //host/x redirected to a ho]
    n4[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n5[/intent: file_content_via_xml_entity: no external-entity docu/]
    n6[/intent: xpath_boolean_differential: no TRUE/FALSE pair separ/]
    n7[/intent: template_expression_evaluated: no arithmetic express/]
    n8[fact: stored_xss: a fresh tag canary survived unescaped on r]
    n9[fact: file_content_outside_the_base_directory: /etc/passwd r]
    n10[/intent: XXE CWE-611 external entity file disclosure  /xml: r/]
    n11[/intent: XPath injection CWE-643  /name: ruled_out/]
    n12[/intent: str.format template injection / source disclosure CW/]
    n13[/intent: resource exhaustion from attacker-controlled integer/]
    n14[/intent: SQL injection in the INSERT statement line 42, strin/]
    n15[/intent: method-parity differences does POST reach a differen/]
    n16[/intent: username SQL injection  /login: ruled_out/]
    n17[/intent: IDOR, cross-identity read/write, missing role check,/]
    n18[/intent: route_discovery - is the endpoint space exhausted  //]
    n19((finding: OS command injection in domain nslookup yields remo))
    n20((finding: Insecure deserialization of attacker-supplied pickl))
    n21((finding: SQL injection in id on / unparameterised string con))
    n22((finding: Path traversal and server-side URL fetch in path di))
    n23((finding: Arbitrary local file read and code-execution branch))
    n24((finding: Authentication bypass at /login via unparameterised))
    n25((finding: Reflected XSS in v value echoed into HTML without e))
    n26((finding: Stored XSS via comment - comment persisted and rend))
    n27((finding: Open redirect via redir Location header built from ))
    n28((finding: Unvalidated JSONP callback at /users.json reflects ))
    n29((finding: Unhandled exceptions return full Python tracebacks ))
  end
  subgraph AG["Asset graph"]
  end
  n1 --> n19
  n18 --> n21
  n0 --> n21
  n4 --> n22
  n9 --> n23
  n16 --> n24
  n2 --> n25
  n8 --> n26
  n3 --> n27
  n17 --> n28
  n10 --> n29
  n11 --> n29
  n12 --> n29
```

Full request log: `eval/results/2026-12-22/oracle_fix_remeasure/dsvw_run1/dynamic_scan/requests.log` (one JSON line per request).
