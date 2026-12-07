"""A scan that works on any language: dangerous-API patterns for the languages that have no Semgrep rules of their own.

Semgrep rules (rules/, rules-candidates/) exist for Python, JavaScript/TypeScript and Java. A project in Go, PHP, Ruby, C#, C/C++, Rust
or Kotlin used to produce NO static finding at all, and the report did not say so. This module closes that gap with line patterns written
from public knowledge of each language's standard library, no rule text taken from any rule set. They are HIGH RECALL, LOW PRECISION:
a call is reported when its first argument is not a plain string literal, never proved to carry request data, so the findings are leads for
the model (or for a reader) to confirm, not verdicts. Each finding says so in its message.

`coverage()` tells the user, per language found in the project, how deeply it was analysed, so "scanned" never means "scanned a few
languages and silently skipped the rest".
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from .languages import Detected, classify_files, detect_file
from .models import Finding

# The language of a file is read from the file (secai/languages.py, Pygments: 600 languages by name and by content), not from a table of suffixes. A language is "deep" when a Semgrep rule file
# in rules/ or rules-candidates/ names it, so adding a rule file for a new language changes the coverage report with no edit here.
_DEEP_CACHE: frozenset[str] | None = None


def deep_languages() -> frozenset[str]:
    """The lower-case names Semgrep rule files give in their `languages:` lists (python, javascript, typescript, java, ...)."""
    global _DEEP_CACHE
    if _DEEP_CACHE is None:
        import yaml
        from .paths import DATA_ROOT
        names: set[str] = set()
        for folder in ("rules", "rules-candidates"):
            for f in (DATA_ROOT / folder).glob("*.yaml"):
                try:
                    for r in yaml.safe_load(f.read_text(encoding="utf-8")).get("rules", []):
                        names |= {str(x).lower() for x in r.get("languages", [])}
                except (OSError, yaml.YAMLError, AttributeError):
                    continue
        _DEEP_CACHE = frozenset(names)
    return _DEEP_CACHE


def is_deep(det: Detected) -> bool:
    return det.is_in(deep_languages())


_COMMENT = re.compile(r"^\s*(?://|#|/\*|\*|--|;|%)")
# the first argument is not a plain string literal (a constant is not a lead)
_VAR = r"\(\s*(?![\"'`][^\"'`]*[\"'`]\s*[,)])"
SQL_BUILT = r"(?:\+|\.format\(|fmt\.Sprintf|String\.Format|sprintf|#\{|\$\{|\"\s*\.\s*\$|%s|\bf\")"

# (id, cwe, severity, message, languages or None for all non-deep ones, regex)
_R = []
_CHECKS = {}


_FALLBACK: set[str] = set()


def rule(rid: str, cwe: str, sev: str, msg: str, langs: set[str] | None, rx: str, flags: int = 0, check=None, fallback: bool = False) -> None:
    """`check(match)` may veto a regex match (used where a number must be compared, e.g. a file mode). `fallback`: a rule on the NAMES of well-known risky APIs, used only for a language that no rule
    names, so that a language nobody wrote rules for is still read (see the fallback block below)."""
    _R.append((rid, cwe, sev, msg, langs, re.compile(rx, flags)))
    if check:
        _CHECKS[rid] = check
    if fallback:
        _FALLBACK.add(rid)


# Two structural vetoes, applied to the call-shaped rules (a call is something that is run: `system(...)`, `fopen(...)`, `md5(...)`). They read the shape of the line, not the language,
# the folder or the file name. Found on a CMS scan (351 findings, 297 from these rules): the match sat inside a quoted message ('system() failed', a translated label holding
# `<code>proc_open()</code>') or was a method of an object (`Form::file(...)`, `$request->file(...)`) that merely shares a name with a global function.
CODE_ONLY = {"cmd-go", "cmd-php", "cmd-ruby", "cmd-csharp", "cmd-c", "cmd-rust", "cmd-jvm", "cmd-script", "eval-php", "eval-ruby", "eval-csharp", "eval-script",
             "path-php", "path-go", "path-ruby", "path-csharp", "path-c", "path-rust", "weak-random"}      # not weak-hash: it also matches an import path, "crypto/md5", which is code inside quotes
FUNCTION_NAMES = {"cmd-php", "path-php", "eval-php"}          # a bare function name: when an object's method carries the name, it is another function


def inside_text(line: str, pos: int) -> bool:
    """True when `pos` is inside a quoted string on this line, after its opening quote. An unterminated quote (a Rust lifetime, an apostrophe) makes the answer False: not knowing is not a reason to hide a finding."""
    quote, start, i = "", -1, 0
    inside_at_pos = False
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\":
                if pos - 1 in (i, i + 1):      # a match starting right on, or right after, an escaped character
                    inside_at_pos = True       # is still inside the string - checking only once we land on i again misses it
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "\"'`":
            quote, start = c, i
        if i == pos - 1 and quote:
            inside_at_pos = True
        i += 1
    return inside_at_pos and not quote


def member_call(line: str, pos: int) -> bool:
    """The match is written right after `->`, `?->` or `::`: a method or static call, not the global function of the same name."""
    return line[max(0, pos - 2):pos] in ("->", "::")


# Ranking, not dropping. A line-pattern rule sees a dangerous call with a variable; whether the variable is attacker data is a question of data flow it cannot answer. Two cheap structural signals
# lower the severity to `low` (the finding stays, with the reason in its message) when they are absent:
#  * the call families (command, file path, eval/include, SQL, SSRF) need data that comes from outside: a file that reads no request input at all can only be reached through another file;
#  * a weak hash or weak random generator matters when it protects a secret: the line has to say password, token, key, session... A cache key or a seed row does not.
# Measured on a CMS scan (200 line-pattern findings): about half were file handles, cache keys, seed data and internal paths. The word lists are API and vocabulary names of request input and of credentials,
# not names of folders, files or projects.
INPUT_SOURCES = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$request\b|\bRequest::|\brequest\s*\(|\binput\s*\(|php://input|\bgetParameter\b|\bparams\b|\bFormValue\b|\br\.(?:URL|Form|Body|Header)\b|\bHttpContext\b"
                           r"|\bRequest\.(?:Query|Form|Params|QueryString|Headers)\b|\bARGV\b|\bargv\b|\bstdin\b|\bgetenv\b|\bos\.Args\b|\bReadLine\s*\(|\bcgi\b|\bformData\b|\bGET\[|\bPOST\[", re.I)
SOURCE_GATED = ("cmd-", "path-", "eval-", "sql-", "ssrf")
CREDENTIAL_WORDS = re.compile(r"pass(?:word|wd)?|pwd|secret|token|credential|api[_-]?key|private|signature|hmac|otp|nonce|\bsalt\b", re.I)
CONTEXT_GATED = {"weak-hash": CREDENTIAL_WORDS, "weak-random": CREDENTIAL_WORDS}
LEAD_SUFFIX = " (pattern lead, not a proved flow)"      # every finding says it: a JSON or SARIF consumer has no report introduction to read it in
NEAR_LINES = 40
NOT_NEAR_NOTE = " · request input not read near this call"
NO_INPUT_NOTE = " · no request input in this file"
NO_SECRET_NOTE = " · nothing here says it protects a secret"


def numeric_only(lines: list[str], no: int, line: str, window: int = 40) -> bool:
    """True when every variable on a PHP line was made a number (an int/float cast, intval, absint, a clamp of itself, or an `int $x` parameter) in the lines just above.
    A number cannot carry SQL: `$d = (int) $request->input('d'); ... DB::raw('duration + ' . $d)` is not an injection. Found by reading a CMS scan."""
    names = [v for v in re.findall(r"\$(\w+)", line) if v not in ("this", "wpdb", "request", "query", "table", "db", "conn", "pdo")]
    if not names:
        return False
    above = "\n".join(lines[max(0, no - 1 - window):no - 1])
    def is_number(v: str) -> bool:
        q = re.escape(v)
        return bool(re.search(r"\$" + q + r"\s*=\s*(?:\((?:int|integer|float|double)\)|(?:intval|floatval|absint)\s*\(|(?:min|max)\s*\(\s*\$" + q + r"\b)|\b(?:int|float)\s+\$" + q + r"\b", above))
    return all(is_number(v) for v in names)


def constant_assigned(lines: list[str], no: int, call: str, window: int = 40) -> bool:
    """True when every variable in a PHP call was last assigned, in the lines just above, from an expression that holds no variable at all (`$p = base_path('x')`, `$m = __DIR__ . '/a.php'`).
    Such a value cannot carry request data, so `unlink($p . '/f')` is not a path traversal. Found by reading a CMS scan: six hits were `$bootstrapCachePath = base_path('bootstrap/cache')`."""
    names = [v for v in re.findall(r"\$(\w+)", call) if v != "this"]
    if not names:
        return False
    above = lines[max(0, no - 1 - window):no - 1]

    def constant(v: str) -> bool:
        for line in reversed(above):
            m = re.search(r"\$" + re.escape(v) + r"\s*=(?!=)\s*([^;]*);", line)
            if m:
                return "$" not in m.group(1)
        return False
    return all(constant(v) for v in names)


def call_text(line: str, start: int, limit: int = 70) -> str:
    """The call or expression the rule matched, from `start` to its closing parenthesis (or the end of the statement), on one line: what a reader needs to see which function and which variable."""
    seg, depth = line[start:], 0
    for i, c in enumerate(seg):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth <= 0:
                seg = seg[:i + 1]
                break
        elif c == ";" and depth == 0:
            seg = seg[:i]
            break
    seg = re.sub(r"\s+", " ", seg).strip()
    return seg if len(seg) <= limit else seg[:limit - 1].rstrip() + "…"


# What to do about it, by family (an exact rule id wins over a prefix). Written for secai; shown in the report's "Issue details" under Fix.
FIXES = {
    "cmd-": "Do not build a shell command from a variable. Call the process API with an argument list and no shell, check each argument against an allowlist, and never let request data choose the program.",
    "path-": "Resolve the path against one fixed base directory, reject absolute paths and '..' after normalising (realpath, then check the prefix), or map a user-supplied id to a stored file name instead of using the name itself. If the value is a URL, also see SSRF.",
    "eval-": "Do not run or include a name held in a variable: use a fixed allowlist of files or functions, or a data format such as JSON instead of code.",
    "sql-": "Bind values as parameters (placeholders, prepared statements, the framework's binding) instead of building SQL text; allowlist any column or table name, which cannot be bound.",
    "ssrf-": "Fetch only URLs whose scheme and host match an allowlist, resolve the host once and connect to that address, refuse private, loopback and link-local addresses, and do not follow redirects (or check each hop).",
    "ssrf": "Fetch only URLs whose scheme and host match an allowlist, and refuse private, loopback and link-local addresses, including after redirects.",
    "html-marked-safe": "Escape output for its context. If HTML must be shown, run it through an allowlist sanitiser first and mark it safe only after that.",
    "xss": "Escape the value for the context it is printed in (HTML body, attribute, script) with the framework's escaping; never print request data raw.",
    "weak-hash": "Passwords: use password_hash / bcrypt / argon2. Integrity or signatures: SHA-256 or stronger. MD5 and SHA-1 are acceptable only for non-security identifiers such as cache keys.",
    "weak-random": "For tokens, ids, salts and secrets use the cryptographically secure generator (random_bytes, secrets, SecureRandom, crypto/rand); a plain rand() is fine only for non-security choices.",
    "redirect-php": "Redirect only to a named route, or to a URL whose host is checked against an allowlist.",
    "mass-assignment-php": "Pass only validated, named fields ($request->validated(), ->only([...])) and set $fillable explicitly instead of an empty $guarded.",
    "unserialize-request": "Do not unserialize request data: exchange JSON. If objects are unavoidable pass ['allowed_classes' => false] or a strict class allowlist.",
    "deser": "Do not deserialise data from outside: use a data format (JSON) and rebuild objects yourself; if a native format is required, restrict the allowed classes.",
    "variable-injection-php": "Read the request fields you need by name; never turn the whole request into variables (extract, $$name).",
    "dynamic-call-php": "Map the request value to a fixed allowlist of callable names; never call a name taken from the request.",
    "session-fixation-php": "Never accept a session id from the request; let the session handler issue it and regenerate it after login.",
}


def fix_for(rid: str) -> str | None:
    if rid in FIXES:
        return FIXES[rid]
    if rid.endswith("-name") and rid[:-5] in FIXES:                  # the fallback rule of a family says the same thing about it
        return FIXES[rid[:-5]]
    return next((v for k, v in FIXES.items() if k.endswith("-") and rid.startswith(k)), None)


def _loose_mode(limit: int):
    """A veto function for 'a file or directory mode more permissive than `limit`' (an octal literal like 0755 or 0o644)."""
    def check(m: re.Match) -> bool:
        mode = int(m.group("mode"), 8)
        return bool(mode & ~limit & 0o777)
    return check


# --- OS command execution (CWE-78)
rule("cmd-go", "CWE-78", "high", "os/exec call with a non-literal command or a shell (`sh -c`) - command injection if any part is request data.", {"Go"},
     r"\bexec\.Command(?:Context)?\(\s*(?:\"(?:sh|bash|cmd(?:\.exe)?|powershell)\"|[A-Za-z_]\w*)")
rule("cmd-php", "CWE-78", "high", "Shell function called with a non-literal - command injection if any part is request data.", {"PHP"},
     r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)" + _VAR)
rule("cmd-ruby", "CWE-78", "high", "Shell call with interpolation or a variable - command injection if any part is request data.", {"Ruby"},
     r"""(?:(?<![\w"'])(?:system|exec|spawn|popen|popen3|capture2|capture3)\s*\(\s*["'A-Za-z_@$]|^\s*(?:system|exec|spawn)\s+["'#A-Za-z@$]|%x[\[{(]|`[^`]*#\{)""")
rule("cmd-csharp", "CWE-78", "high", "Process.Start / ProcessStartInfo with a non-literal - command injection if any part is request data.", {"C#", "VB.NET"},
     r"\bProcess\.Start" + _VAR + r"|\bnew\s+ProcessStartInfo" + _VAR + r"|\.FileName\s*=\s*[A-Za-z_]")
rule("cmd-c", "CWE-78", "high", "system()/popen()/exec*() with a non-literal - command injection if any part is user input.", {"C", "C++", "Objective-C"},
     r"(?<![\w.>])(?:system|popen|execl|execlp|execv|execvp|execve)" + _VAR)
rule("cmd-rust", "CWE-78", "high", "std::process::Command with a non-literal program or a shell - command injection if any part is request data.", {"Rust"},
     r"\bCommand::new\(\s*(?:\"(?:sh|bash|cmd|powershell)\"|[A-Za-z_]\w*)")
rule("cmd-jvm", "CWE-78", "high", "Runtime.exec / ProcessBuilder with a non-literal - command injection if any part is request data.", {"Kotlin", "Scala", "Groovy"},
     r"\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder)" + _VAR)
rule("cmd-script", "CWE-78", "high", "Command run through a shell with a variable (eval, backticks, `sh -c`) - command injection if any part is untrusted.", {"Shell", "Perl", "Lua", "PowerShell", "Elixir", "Dart", "Swift"},
     r"\beval\s+[\"'$]|\bInvoke-Expression\b|\biex\b|\bos\.execute" + _VAR + r"|\bsystem\s*\(\s*[\$\"'][^)]*[\$@]|\bProcess\.run|\bNSTask\b|\bSystem\.cmd" + _VAR + r"|\bProcess\.run")

# --- code evaluation / dynamic include (CWE-95, CWE-98)
rule("eval-php", "CWE-95", "high", "eval()/assert()/create_function() or an include of a variable path - code execution / file inclusion if request data reaches it.", {"PHP"},
     r"\b(?:eval|assert|create_function)\s*\(\s*[^\"')\s]|\b(?:include|include_once|require|require_once)\s*\(?\s*\$")
rule("eval-ruby", "CWE-95", "high", "eval/instance_eval/class_eval/send/constantize on a non-literal - code execution if request data reaches it.", {"Ruby"},
     r"\b(?:eval|instance_eval|class_eval|module_eval)\b\s*\(?\s*[^\"'\s)]|\.(?:constantize|safe_constantize)\b|\bpublic_send\s*\(\s*params|\bsend\s*\(\s*params")
rule("eval-csharp", "CWE-95", "medium", "Dynamic compilation or script evaluation of a non-literal.", {"C#"},
     r"\bCSharpScript\.Evaluate|\bCSharpCodeProvider\b|\bCompileAssemblyFromSource\b")
rule("eval-script", "CWE-95", "medium", "Dynamic evaluation of a non-literal (eval/load/loadstring).", {"Lua", "Perl", "Elixir", "Dart"},
     r"\b(?:loadstring|load|dofile|Code\.eval_string|Code\.eval_quoted)" + _VAR + r"|\beval\s*[\"'$(]")

# --- SQL built from strings (CWE-89)
rule("sql-go", "CWE-89", "high", "SQL built with fmt.Sprintf or `+` and passed to a query call - SQL injection if any part is request data.", {"Go"},
     r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext|Raw|Where)\([^)]*(?:fmt\.Sprintf|\"\s*\+|\+\s*\")|\bfmt\.Sprintf\(\s*\"\s*(?i:select|insert|update|delete)\b")
_SQL_STMT = r"(?:select\b[^\"']*?\bfrom\b|insert\s+into\b|update\s+\S+\s+set\b|delete\s+from\b)"      # a statement, not a sentence that holds the word "update"
rule("sql-php", "CWE-89", "high", "SQL text built with a variable or request data - SQL injection if request data reaches it.", {"PHP"},
     r"(?i:\"\s*" + _SQL_STMT + r"[^\"]*\$)|(?i:[\"']\s*" + _SQL_STMT + r"[^\"']*[\"']\s*\.\s*\$)|->(?:query|exec|multi_query)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\"[^\"]*\$_(?:GET|POST|REQUEST|COOKIE))")
rule("sql-ruby", "CWE-89", "high", "ActiveRecord SQL fragment with interpolation - SQL injection if request data reaches it.", {"Ruby"},
     r"\b(?:find_by_sql|where|order|group|having|joins|pluck|select|exists\?|execute|delete_all|update_all)\s*\(?\s*\"[^\"]*#\{")
rule("sql-csharp", "CWE-89", "high", "SQL text built by concatenation or interpolation - SQL injection if request data reaches it.", {"C#", "VB.NET"},
     r"\bnew\s+(?:Sql|MySql|Npgsql|Oracle|SQLite)Command\(\s*(?:\$\"|\"[^\"]*\"\s*\+|[A-Za-z_]\w*\s*[,)])|\b(?:ExecuteSqlRaw|FromSqlRaw|ExecuteSqlCommand|SqlQuery)\(\s*(?:\$\"|\"[^\"]*\"\s*\+)")
rule("sql-jvm", "CWE-89", "high", "SQL built by concatenation or string templates - SQL injection if request data reaches it.", {"Kotlin", "Scala", "Groovy"},
     r"\.(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery|rawQuery|execSQL)\(\s*(?:\"[^\"]*(?:\$|\"\s*\+)|[A-Za-z_]\w*\s*\+|s\")")
rule("sql-rust", "CWE-89", "high", "sqlx/rusqlite/diesel query from format! - SQL injection if request data reaches it.", {"Rust"},
     r"\b(?:sqlx::query|query_as|query_scalar|execute|prepare|sql_query)\s*(?:::<[^>]*>)?\(\s*&?format!")
rule("sql-c", "CWE-89", "high", "SQL text built with sprintf/strcat - SQL injection if user input reaches it.", {"C", "C++"},
     r"\b(?:mysql_query|mysql_real_query|sqlite3_exec|PQexec)\s*\(|\bsprintf\([^;]*(?i:select|insert|update|delete)\b")
rule("sql-script", "CWE-89", "high", "SQL built from a string with a variable - SQL injection if untrusted data reaches it.", {"Perl", "Lua", "Elixir", "Dart", "Swift", "Shell"},
     r"(?i:\b(?:select|insert|update|delete)\b[^\"']*[\"']\s*(?:\.|\+|\|\|)\s*\$|->do\(\s*\"[^\"]*\$|->prepare\(\s*\"[^\"]*\$|Repo\.query!?\(\s*[A-Za-z_]\w*\s*[,)]|rawQuery\(\s*\"[^\"]*\$)")

# --- PHP constructs added 2026-11-06 (module 4 research round): written for secai from the public behaviour of PHP and of the Laravel / WordPress APIs; no rule text copied.
# `unserialize` on request data goes before the general `deser` rule, which would claim the same line first (one finding per line, first rule wins).
rule("unserialize-request", "CWE-502", "high", "unserialize() on request data - arbitrary object injection, and code execution through any gadget class.", {"PHP"},
     r"\bunserialize\s*\(\s*(?:\$_(?:GET|POST|COOKIE|REQUEST)\b|base64_decode\(\s*\$_|[^;]*->(?:input|get|cookie|query)\s*\()",
     check=lambda m: "allowed_classes" not in m.string)
rule("sql-php-builder", "CWE-89", "high", "Raw SQL built from a variable in a query-builder or $wpdb call - SQL injection if request data reaches it; bind the value instead (?, prepare()).", {"PHP"},
     r"(?:\bDB::(?:select|statement|unprepared|raw)|->(?:whereRaw|selectRaw|orderByRaw|groupByRaw|havingRaw|fromRaw|joinRaw)|\$wpdb->(?:query|get_results|get_row|get_var|get_col))"
     r"\s*\(\s*(?:[\"'][^\"']*(?:\$|[\"']\s*\.)|\$\w)",
     check=lambda m: "prepare(" not in m.string and not re.search(r"\{?\$(?:wpdb->prefix|table\w*)\b", m.group(0)))
rule("mass-assignment-php", "CWE-915", "medium", "The whole request is passed to a model create/update/fill (or $guarded is empty) - a client can set fields it was never meant to, such as roles or ownership.", {"PHP"},
     r"\b(?:create|update|fill|forceFill|firstOrCreate|updateOrCreate)\(\s*\$(?:request|req|input)\w*->(?:all|input)\(\s*\)|\$guarded\s*=\s*\[\s*\]")
rule("variable-injection-php", "CWE-473", "high", "Request data is turned into variables (extract, $$name) - a client can overwrite any variable in scope, including ones that guard access.", {"PHP"},
     r"\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\bforeach\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\s+as\s+\$\w+\s*=>\s*\$\w+\s*\)\s*\{?\s*\$\$\w+")
rule("dynamic-call-php", "CWE-470", "high", "A function or class name taken from the request is called - arbitrary function execution.", {"PHP"},
     r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(|\b(?:call_user_func(?:_array)?|array_map|usort|array_filter)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b|\bnew\s+\$_(?:GET|POST|REQUEST)\b")
rule("redirect-php", "CWE-601", "medium", "Redirect to an address taken from the request - open redirect (phishing, token leakage); check it against an allowlist or use a named route.", {"PHP"},
     r"\bheader\s*\(\s*[\"']Location:[^)]*\$_(?:GET|POST|REQUEST|COOKIE)|\bredirect\s*\(\s*\$request->(?:input|get|query)\s*\(|\bredirect\(\)->(?:to|away)\(\s*\$request->|\bwp_redirect\s*\(\s*\$_(?:GET|POST|REQUEST)",
     check=lambda m: "wp_safe_redirect" not in m.string)
rule("ssrf-php-client", "CWE-918", "medium", "An outbound HTTP request to a URL held in a variable - server-side request forgery if the URL comes from the request. A check made before the call (scheme, IP) does not cover a redirect or a DNS answer that changes.", {"PHP"},
     r"\bHttp::(?:get|post|put|patch|delete|head|send)\s*\(\s*\$\w|\bwp_remote_(?:get|post|request|head)\s*\(\s*\$\w|->request\s*\(\s*[\"'][A-Za-z]+[\"']\s*,\s*\$\w")
rule("session-fixation-php", "CWE-384", "high", "The session id is taken from the request - session fixation.", {"PHP"},
     r"\bsession_id\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b")

# --- unsafe deserialization (CWE-502)
rule("deser", "CWE-502", "high", "Deserialisation of data that may be attacker-controlled executes code or builds arbitrary objects.", None,
     r"\bunserialize\s*\(|\bMarshal\.load\b|\bYAML\.load\b|\bBinaryFormatter\b|\bNetDataContractSerializer\b|\bSoapFormatter\b|\bLosFormatter\b|\bObjectStateFormatter\b"
     r"|TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)|\bObjectInputStream\b|\bXMLDecoder\b|\bXStream\b|\bgob\.NewDecoder\b|\bunsafe_load\b"
     r"|\bCode\.eval_string\b|\bbinary_to_term\b|\bunpickle\b|\bNSKeyedUnarchiver\.unarchiveObject\b|\bYaml\.load\b",
     check=lambda m: not (m.group(0).startswith("unserialize") and "allowed_classes" in m.string))      # unserialize($s, ['allowed_classes' => false]) builds no objects

# --- path traversal / arbitrary file access (CWE-22)
rule("path-php", "CWE-22", "high", "File function called with a variable path - path traversal if request data reaches it.", {"PHP"},
     r"\b(?:file_get_contents|file_put_contents|fopen|readfile|file|unlink|move_uploaded_file|copy|rename|highlight_file|show_source)\s*\(\s*\$")
rule("path-go", "CWE-22", "high", "File opened or served from a non-literal path - path traversal if request data reaches it.", {"Go"},
     r"\b(?:os\.(?:Open|OpenFile|ReadFile|Create|Remove|RemoveAll)|ioutil\.(?:ReadFile|WriteFile)|http\.ServeFile|filepath\.Join)\(\s*(?:[A-Za-z_]\w*\.?\w*\(?|r\.)")
rule("path-ruby", "CWE-22", "high", "File access with a variable path (params) - path traversal if request data reaches it.", {"Ruby"},
     r"\b(?:File\.(?:read|open|write|delete|readlines|new)|send_file|send_data|IO\.read|FileUtils\.\w+|render\s+file:)\s*\(?\s*(?:[^\"'\s)]*params|[A-Za-z_@]\w*)")
rule("path-csharp", "CWE-22", "high", "File access with a non-literal path - path traversal if request data reaches it.", {"C#", "VB.NET"},
     r"\b(?:File\.(?:ReadAllText|ReadAllBytes|ReadAllLines|OpenRead|WriteAllText|Delete|Open|Copy|Move)|Directory\.\w+|new\s+(?:FileStream|StreamReader|StreamWriter)|Path\.Combine|PhysicalFile|Server\.MapPath)" + _VAR)
rule("path-c", "CWE-22", "medium", "fopen/open of a non-literal path - path traversal if user input reaches it.", {"C", "C++"},
     r"(?<![\w.>])(?:fopen|open|freopen|unlink|remove|rename)" + _VAR)
rule("path-rust", "CWE-22", "medium", "std::fs call with a non-literal path - path traversal if request data reaches it.", {"Rust"},
     r"\b(?:fs::(?:read|read_to_string|write|remove_file|remove_dir_all|File::open|File::create)|File::(?:open|create))" + _VAR)

# --- outbound request built from input (CWE-918)
rule("ssrf", "CWE-918", "medium", "Outbound HTTP request to a non-literal URL - SSRF if request data chooses the host.", None,
     r"\bhttp\.(?:Get|Post|NewRequest(?:WithContext)?|Head)\(\s*[A-Za-z_]|\bcurl_init\(\s*\$|\bcurl_setopt\([^,]+,\s*CURLOPT_URL\s*,\s*\$|\bfile_get_contents\(\s*\$\w*(?:url|uri|link)"
     r"|\bNet::HTTP\.(?:get|post|start|get_response)\(\s*[A-Za-z_]|\bURI\.open\(|\bopen\(\s*params|\b(?:HttpClient|WebClient|HttpWebRequest)\b[^;\n]*\.(?:GetAsync|GetStringAsync|PostAsync|DownloadString|Create)\(\s*[A-Za-z_]"
     r"|\breqwest::(?:get|Client)|\.get\(\s*[A-Za-z_]\w*\s*\)\.send\(|\bURL\(\s*[A-Za-z_]\w*\s*\)\.openStream|\bURLSession\.shared\.dataTask\(with:\s*[A-Za-z_]", re.I)

# --- weak cryptography and randomness (CWE-327, CWE-328, CWE-330)
rule("weak-hash", "CWE-328", "medium", "MD5 or SHA-1 - not collision resistant, and unfit for passwords at any strength.", None,
     r"\bcrypto/(?:md5|sha1)\b|\bmd5\.(?:New|Sum)\b|\bsha1\.(?:New|Sum)\b|\bMD5\.Create\b|\bSHA1\.Create\b|\bSHA1CryptoServiceProvider\b|\bMD5CryptoServiceProvider\b|\bmd5\s*\(|\bsha1\s*\("
     r"|\bDigest::(?:MD5|SHA1)\b|\bOpenSSL::Digest(?:::|\.new\(\s*[\"'])(?i:md5|sha1)|\bMessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|\bMD5_Init\b|\bSHA1_Init\b|\bMD5\(|\bSHA1\(|\bCC_MD5\b|\bCC_SHA1\b")
rule("weak-cipher", "CWE-327", "medium", "DES/3DES/RC4/Blowfish or ECB mode - broken or risky cipher.", None,
     r"\bcrypto/(?:des|rc4)\b|\bdes\.New(?:TripleDES)?Cipher\b|\brc4\.NewCipher\b|\bDESCryptoServiceProvider\b|\bTripleDESCryptoServiceProvider\b|\bRC2CryptoServiceProvider\b|\bCipherMode\.ECB\b"
     r"|\bMCRYPT_(?:DES|3DES|RC4|BLOWFISH)\b|\bOpenSSL::Cipher(?:::|\.new\(\s*[\"'])(?i:des|rc4|bf|aes-\d+-ecb)|\bEVP_(?:des|rc4|bf)_|\bEVP_aes_\d+_ecb\b|\b(?:AES|DES)/ECB\b|\bECB\b[^\n]*\bmode\b")
rule("weak-random", "CWE-330", "medium", "Non-cryptographic random generator; use the platform's secure generator for tokens, ids, salts and secrets.", None,
     r"\bmath/rand\b|\brand\.(?:Seed|Intn|Int63|Int31|Float64)\b|\bmt_rand\s*\(|\brand\s*\(\s*\)|\bsrand\s*\(|\barray_rand\s*\(|\buniqid\s*\(|\bnew\s+Random\s*\(|\bRandom\.new\b|\brand\(\s*\d"
     r"|\bKernel\.rand\b|\b(?:rand_r|drand48|lrand48)\b|\brand::thread_rng\b|\bkotlin\.random\.Random\b|\bkotlin\.random\b|\barc4random\b|\bmath\.random\b", re.I)

# --- TLS / certificate verification switched off (CWE-295)
rule("tls-off", "CWE-295", "high", "TLS certificate or host-name verification is switched off - the connection can be intercepted.", None,
     r"InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|VERIFY_NONE|ServerCertificateValidationCallback\s*[+=]|ServicePointManager\.ServerCertificateValidationCallback"
     r"|DangerousAcceptAnyServerCertificateValidator|danger_accept_invalid_certs\(\s*true\s*\)|danger_accept_invalid_hostnames\(\s*true\s*\)|SSL_VERIFY_NONE|CURLOPT_SSL_VERIFYPEER\s*=\s*0|verify_mode\s*=\s*OpenSSL::SSL::VERIFY_NONE"
     r"|TrustAllCerts|trustAllCerts|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|badCertificateCallback|--insecure|curl\s[^\n]*\s-k\s")

# --- HTML output built from input (CWE-79)
# Output marked as already-safe HTML (Laravel HtmlString, Razor Html.Raw, Rails raw/html_safe, Angular bypassSecurityTrust, Django SafeString): the escaping is skipped on purpose, and whether it is a flaw depends on where
# the content came from, which a line cannot tell. A lead of medium severity, kept apart from the request-data-straight-to-page rule below. The word `raw` counts only as a call (`raw(x)`, `<%= raw x %>`):
# measured on a CMS scan, the earlier `raw` + any word matched prose in 48 translated labels ('Full Iframe Code (raw HTML)').
rule("html-marked-safe", "CWE-79", "medium", "Output is marked as already-safe HTML, so escaping is skipped - cross-site scripting if any part of it is attacker data.", None,
     r"\bnew\s+HtmlString\s*\(|\bHtml\.Raw\s*\(|\bMvcHtmlString\.Create\s*\(|\bhtml_safe\b|\bSafeString\b|\bBypassSecurityTrust\w+|(?<![\w$>.:'\"])raw\s*\(|<%=\s*raw\s+[@\w]")
rule("xss", "CWE-79", "high", "Request data is written to the page raw, or escaping is bypassed - cross-site scripting.", None,
     r"\becho\s+\$_(?:GET|POST|REQUEST|COOKIE)|\bprint\s+\$_(?:GET|POST|REQUEST)|template\.(?:HTML|JS|URL)\s*\(|"
     r"\bResponse\.Write\s*\(\s*(?:Request|[A-Za-z_])|\bhtmlspecialchars_decode\b|\bv-html\b|\|\s*safe\b")

# --- XML external entities (CWE-611)
rule("xxe", "CWE-611", "high", "XML parsing with external entities or DTD processing enabled - XXE.", None,
     r"LIBXML_NOENT|libxml_disable_entity_loader\s*\(\s*false|DtdProcessing\s*=\s*DtdProcessing\.Parse|XmlResolver\s*=\s*new\s+XmlUrlResolver|ProhibitDtd\s*=\s*false|\bNokogiri::XML\([^)]*(?:noent|NOENT|dtdload)"
     r"|\bXML_PARSE_NOENT\b|\bXML_PARSE_DTDLOAD\b")

# --- memory-unsafe C/C++ functions (CWE-120 / 676 / 134)
rule("unsafe-c", "CWE-676", "high", "Function that cannot bound its output (gets, strcpy, strcat, sprintf, scanf %s) - buffer overflow if the input is longer than the buffer.", {"C", "C++", "Objective-C"},
     r"(?<![\w.>])(?:gets|strcpy|strcat|sprintf|vsprintf|stpcpy|wcscpy|wcscat|mktemp|tmpnam|getwd)\s*\(|\bscanf\s*\(\s*\"[^\"]*%s|(?<![\w.>])(?:printf|fprintf|syslog|snprintf)\s*\([^\"]*,?\s*[a-z_]\w*\s*\)\s*;")

# --- rules added from the rule list of gosec (securego/gosec, Apache-2.0, (c) 2016 Hewlett Packard Enterprise Development LP and contributors): which Go
# constructs it audits. The patterns are written here; gosec's code is AST/SSA based and is not copied.
rule("go-dir-perms", "CWE-276", "medium", "Directory created with a mode wider than 0750.", {"Go"},
     r"\b(?:os\.)?(?:Mkdir|MkdirAll)\([^;\n]*,\s*(?:os\.FileMode\()?(?P<mode>0o?[0-7]{3,4})\b", check=_loose_mode(0o750))
rule("go-file-perms", "CWE-276", "medium", "File created or chmod'ed with a mode wider than 0600.", {"Go"},
     r"\b(?:os\.(?:OpenFile|Chmod|WriteFile|Create)|ioutil\.WriteFile)\([^;\n]*,\s*(?:os\.FileMode\()?(?P<mode>0o?[0-7]{3,4})\b", check=_loose_mode(0o600))
rule("go-tmp-predictable", "CWE-377", "medium", "Temporary file created at a predictable path under /tmp.", {"Go"},
     r"\b(?:os\.(?:Create|OpenFile)|ioutil\.WriteFile|os\.WriteFile)\(\s*\"/tmp/")
rule("go-bind-all", "CWE-605", "medium", "Listening on all network interfaces.", {"Go"},
     r"\b(?:net\.Listen|tls\.Listen)\(\s*\"[a-z0-9]+\"\s*,\s*\"(?:0\.0\.0\.0)?:\d+\"|\bAddr\s*:\s*\"(?:0\.0\.0\.0)?:\d+\"")
rule("go-http-no-timeouts", "CWE-400", "medium", "http.ListenAndServe/Serve has no way to set timeouts (slowloris); use an http.Server with ReadHeaderTimeout.", {"Go"},
     r"\bhttp\.(?:ListenAndServe|ListenAndServeTLS|Serve|ServeTLS)\(")
rule("go-pprof", "CWE-200", "medium", "net/http/pprof imported: the profiling endpoints are exposed on the default mux.", {"Go"},
     r"[\"]net/http/pprof[\"]")
rule("go-http-dir-root", "CWE-22", "high", "http.Dir(\"/\") serves the whole file system.", {"Go"},
     r"\bhttp\.Dir\(\s*\"/\"\s*\)")
rule("go-weak-rsa", "CWE-326", "high", "RSA key shorter than 2048 bits.", {"Go"},
     r"\brsa\.GenerateKey\([^,]+,\s*(?P<bits>\d+)\s*\)", check=lambda m: int(m.group("bits")) < 2048)
rule("go-tls-weak", "CWE-326", "high", "TLS configured with an old protocol version or a weak cipher suite.", {"Go"},
     r"MinVersion\s*:\s*(?:tls\.VersionTLS1[01]|tls\.VersionSSL30)\b|\btls\.TLS_(?:RSA|ECDHE_RSA|ECDHE_ECDSA)_WITH_(?:RC4|3DES|DES)\w*|\btls\.TLS_RSA_WITH_AES_\w+")
rule("go-ssh-no-hostkey", "CWE-322", "high", "SSH host key verification is switched off.", {"Go"},
     r"\bssh\.InsecureIgnoreHostKey\(\)")
rule("go-blocked-import", "CWE-327", "medium", "Import of a broken or deprecated primitive (crypto/md5, sha1, des, rc4, x/crypto/md4, ripemd160) or net/http/cgi.", {"Go"},
     r"^\s*(?:import\s+)?(?:\w+\s+)?\"(?:crypto/(?:md5|sha1|des|rc4)|golang\.org/x/crypto/(?:md4|ripemd160)|net/http/cgi)\"")
rule("hardcoded-cred", "CWE-798", "medium", "A credential-like name assigned a string literal.", {"Go"},
     r"(?i)\b\w*(?:passwd|password|pwd|secret|token|apikey|api_key|bearer|credential)\w*\s*(?::=|=|:)\s*\"[^\"\s]{6,}\"")

# --- debug / permissive configuration (CWE-489, CWE-942)
rule("debug-on", "CWE-489", "medium", "Debug mode or detailed error output left on.", None,
     r"display_errors\s*=\s*(?:On|1|true)|ini_set\(\s*['\"]display_errors['\"]\s*,\s*['\"]?(?:1|On|true)|APP_DEBUG\s*=\s*true|\bconfig\.consider_all_requests_local\s*=\s*true|\bapp\.UseDeveloperExceptionPage\b|\bgin\.SetMode\(\s*gin\.DebugMode|\bDEBUG\s*=\s*True\b|\bdebug:\s*true\b", re.I)
rule("cors-any", "CWE-942", "medium", "CORS allows any origin (optionally with credentials).", None,
     r"Access-Control-Allow-Origin['\"]?\s*[:,=]\s*['\"]?\*|AllowAnyOrigin\s*\(|AllowAllOrigins\s*[:=]\s*true|origins?\s*['\"]?\*['\"]|\.allowedOrigins\(\s*\"\*\"|cors\.AllowAll\(|allow_origin_any|Access-Control-Allow-Origin:\s*\*")

# --- cookies without flags (CWE-614 / CWE-1004)
rule("cookie-flags", "CWE-614", "low", "Cookie set without the Secure flag.", {"PHP", "Go", "Ruby", "C#"},
     r"\bsetcookie\s*\(|\bhttp\.Cookie\{|\bcookies\[[^\]]+\]\s*=|\bnew\s+HttpCookie\(|\bResponse\.Cookies\.Append\(|\bSecure\s*=\s*false|\bsecure:\s*false|\bHttpOnly\s*=\s*false|\bhttponly:\s*false")


# --- Language-independent fallback (names, not syntax). A language that no rule above names (Zig, Haskell, Erlang, Julia, OCaml, Nim, Lisp, COBOL, ... anything Pygments recognises) used to be skipped; it
# is now read, and these rules look for the NAME of a well-known risky API as an identifier, whatever the call syntax (`Md5.init`, `md5 "x"`, `crypto:hash(md5, X)`, `Sys.command`, `os:cmd`).
# They are leads of low severity: a name is not a call, and nothing here knows the language. They never run for a language that has rules of its own, where the precise ones apply.
_ID_BEFORE = r"(?<![A-Za-z0-9_-])"            # a hyphen joins words in CSS and Lisp (`-apple-system`, `system-ui`): not an identifier boundary
_ID_AFTER = r"(?![A-Za-z0-9_-])"
rule("weak-hash-name", "CWE-328", "low", "A weak hash function (MD5, SHA-1) is named - not collision resistant; check what it protects.", None,
     r"(?:(?<![A-Za-z])|(?<=[a-z]))(?:MD5|Md5|md5|MD4|Md4|md4|SHA1|Sha1|sha1|SHA-1|sha-1)(?![A-Za-z0-9])", fallback=True)
rule("weak-cipher-name", "CWE-327", "low", "A broken cipher or mode (DES, 3DES, RC4, Blowfish, ECB) is named - check what it protects.", None,
     _ID_BEFORE + r"(?:DES|3DES|TripleDES|DESede|RC2|RC4|ARCFOUR|Blowfish|ECB)" + _ID_AFTER, fallback=True)
rule("tls-off-name", "CWE-295", "low", "Certificate or host-name verification looks switched off - the connection can be intercepted.", None,
     r"(?i)insecure[_-]?skip[_-]?verify|verify[_-]?(?:peer|host|ssl|tls|cert\w*)[\"']?\s*[:=,(]\s*(?:false|0|no|off|none)\b|accept[_-]?invalid[_-]?(?:cert|hostname)\w*|\bCERT_NONE\b|trust[_-]?all[_-]?(?:cert|hosts)\w*|disable[_-]?(?:ssl|tls|cert)[_-]?verif\w*", fallback=True)
rule("deser-name", "CWE-502", "low", "A deserialiser for native objects is named - code execution if the data is untrusted.", None,
     _ID_BEFORE + r"(?:unserialize|deserialize|deserialise|unpickle|binary_to_term|readObject|ObjectInputStream|BinaryFormatter|Marshal\.load|YAML\.load|yaml\.load|from_binary|undump)" + _ID_AFTER, fallback=True)
rule("cmd-name", "CWE-78", "low", "A function that runs an operating-system command is named - command injection if any part of the command is attacker data.", None,
     _ID_BEFORE + r"(?:system|popen|shell_exec|passthru|callCommand|readProcess|readCreateProcess|createProcess|spawnCommand|execCmd|execShell|exec_command|execute_command_line|Sys\.command|os:cmd|os\.execute|io\.popen"
     r"|run_command|ShellExecute|WinExec|posix_spawn|executeShell|execute_shell|System\.cmd|ExecuteProcess|Process\.(?:run|start|launch|spawn)|launchPath|Runtime\.getRuntime|ProcessBuilder|execve?|execvp|execlp?)" + _ID_AFTER, fallback=True)
rule("eval-name", "CWE-95", "low", "A function that evaluates text as code is named - code injection if any part of it is attacker data.", None,
     _ID_BEFORE + r"(?:eval|evalString|eval_string|loadstring|dostring|instance_eval|class_eval|execfile)" + _ID_AFTER + r"\s*[(\"' ]", fallback=True)
CODE_ONLY |= {"weak-hash-name", "weak-cipher-name", "tls-off-name", "deser-name", "cmd-name", "eval-name"}      # a name inside a quoted message is not a use of it

# Strong constants are not leads; keep the worst noise out
_SKIP_PATH = re.compile(r"(?:^|/)environments/(?:development|test)\.rb$|(?:^|/)(?:vendor|node_modules|third_party|\.git|dist|build|target|bin|obj|testdata|__pycache__)/|_test\.(?:go|rb|php|cs)$|\.min\.|(?:^|/)tests?/|Tests?\.cs$|Spec\.rb$|_spec\.rb$|Test\.java$", re.I)
MAX_FILE_BYTES = 400_000
MAX_PER_FILE = 25


def language_of(path: Path) -> str | None:
    det = detect_file(path)
    return det.name if det else None


def is_code(det: Detected) -> bool:
    """Code that runs: judged from the language's files (secai/languages.py), or a language some rule file already names (a settings module or a table of constants has no keyword, and is still Python)."""
    return det.executable or is_deep(det) or has_own_rules(det)


def candidate_files(root: Path) -> list[Path]:
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if _SKIP_PATH.search(rel) or any(part in {".git", ".venv", "venv", "node_modules"} for part in p.parts):
            continue
        out.append(p)
    return out


def iter_files(root: Path):
    """(path, relative path, Detected) for every file that is code in some language; data, markup, prose and binary files are not claimed."""
    detected = classify_files(candidate_files(root))
    for p, det in detected.items():
        if is_code(det):
            yield p, p.relative_to(root).as_posix(), det


def scan_polyglot(root: Path, include_deep: bool = False) -> tuple[list[Finding], dict]:
    """Findings from the line patterns, for every language without deep rules (or all with `include_deep`), and the coverage report."""
    root = root.resolve()
    findings: list[Finding] = []
    files_by_lang: Counter = Counter()
    hits_by_lang: Counter = Counter()
    own_langs: dict[str, bool] = {}
    n = 0
    for path, rel, det in iter_files(root):
        lang = det.name
        files_by_lang[lang] += 1
        own = has_own_rules(det)
        own_langs.setdefault(lang, own)
        if is_deep(det) and not include_deep and not own:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        per_file = 0
        has_input = bool(INPUT_SOURCES.search(text))
        lines = text.split("\n")
        for no, line in enumerate(lines, 1):
            if len(line) > 1500 or _COMMENT.match(line):
                continue
            for rid, cwe, sev, msg, langs, rx in _R:
                if rid in _FALLBACK and own:
                    continue
                if langs is not None and not det.is_in(langs):
                    continue
                m = rx.search(line)
                if m and rid in CODE_ONLY and inside_text(line, m.start()):
                    continue
                if m and rid in FUNCTION_NAMES and member_call(line, m.start()):
                    continue
                if m and (rid not in _CHECKS or _CHECKS[rid](m)):
                    n += 1
                    per_file += 1
                    hits_by_lang[lang] += 1
                    shown_sev, note = sev, ""
                    if (rid in ("sql-php", "sql-php-builder") and numeric_only(lines, no, line[m.start():])) or (
                            rid in ("path-php", "cmd-php", "eval-php") and constant_assigned(lines, no, line[m.start():])):
                        n -= 1
                        per_file -= 1
                        hits_by_lang[lang] -= 1
                        continue
                    if rid.startswith(SOURCE_GATED) and not has_input:
                        shown_sev, note = "low", NO_INPUT_NOTE
                    elif rid.startswith(SOURCE_GATED) and sev == "high" and not INPUT_SOURCES.search("\n".join(lines[max(0, no - 1 - NEAR_LINES):no])):
                        shown_sev, note = "medium", NOT_NEAR_NOTE
                    elif rid in CONTEXT_GATED and not CONTEXT_GATED[rid].search(line):
                        shown_sev, note = "low", NO_SECRET_NOTE
                    findings.append(Finding(id=f"PG{n:04d}", source="pattern", rule_id=f"polyglot.{rid}", file=rel, line=no, severity=shown_sev,
                                            message=msg + LEAD_SUFFIX, detail=f"`{call_text(line, m.start())}`" + note, cwe=cwe, snippet=line.strip()[:240], fix=fix_for(rid)))
                    break      # one finding per line is enough
            if per_file >= MAX_PER_FILE:
                break
    deep_found = {l for l in files_by_lang if is_deep(Detected(l, frozenset({l.lower()}), True))}
    return findings, coverage(files_by_lang, hits_by_lang, deep_found, {l for l, o in own_langs.items() if o})


def has_own_rules(det: Detected) -> bool:
    """True when some line-pattern rule names this language (by name or alias); the others get only the fallback rules."""
    return any(langs is not None and det.is_in(langs) for _, _, _, _, langs, _ in _R)


def coverage(files_by_lang: Counter, hits_by_lang: Counter | None = None, deep: set[str] | None = None, specific: set[str] | None = None) -> dict:
    """language -> {files, depth, findings}: how deeply each language found in the project was analysed. Depth is `deep` (Semgrep rules), `specific` (line patterns written for the language) or `generic`
    (only the fallback patterns that name risky APIs of any language). Every code language the project has appears here; none is skipped without a word."""
    out = {}
    for lang, count in sorted(files_by_lang.items(), key=lambda kv: -kv[1]):
        depth = "deep" if deep and lang in deep else "specific" if specific and lang in specific else "generic"
        out[lang] = {"files": count, "depth": depth, "findings": (hits_by_lang or {}).get(lang, 0)}
    return out


def coverage_note(cov: dict) -> str:
    """One line for the report: what was analysed how, so a language with no deep rules is never silently skipped."""
    if not cov:
        return ""
    group = lambda depth: [f"{k} ({v['files']})" for k, v in cov.items() if v["depth"] == depth]      # noqa: E731
    parts = []
    if group("deep"):
        parts.append("deep rules: " + ", ".join(group("deep")))
    if group("specific"):
        parts.append("line patterns written for the language (leads, not proved flows): " + ", ".join(group("specific")))
    if group("generic"):
        parts.append("only the language-independent patterns (leads, not proved flows): " + ", ".join(group("generic")))
    return "language coverage - " + "; ".join(parts)
