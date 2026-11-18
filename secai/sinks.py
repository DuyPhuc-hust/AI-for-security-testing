"""A sink inventory taken by code, so a code-review agent has to account for every dangerous call before it submits.

Idea from VulnHunter (capitalone/VulnHunter, Apache-2.0, `phase1_recon.md` step 1a and `phase2b_verify.md`: a candidate manifest whose
verdict rows must equal the candidates, nothing dropped silently) and llm-sast-scanner (SunWeb3Sec, no LICENSE file: idea only, a pass
that must account for 100% of the sinks as tainted, constant or unreached). Written here from scratch.

Why: the agent reads what SAST flagged and what it chooses to open, so a sink in a file it never looked at is simply absent from the
report ("a miss is silent"). Here code lists every call of a dangerous kind, the agent gives each one a disposition and a reason, and the
gate refuses a submission that leaves one out. The list is a net, not a verdict: a call the regex catches that is harmless is answered
`constant` or `safe` in one line.

The list also holds the SITES where a control belongs (a credential endpoint, a logout, a cookie write), after Visa's `missing-controls`
lens (Apache-2.0, third_party/visa-vulnerability-agentic-harness): a weakness that is an absent control has no line a scanner can flag,
so code lists the sites and the agent answers `missing_control` or `safe` for each. An absence claim is then checked by code: if the
control exists anywhere in the project (`control_present`) the claim is refuted and no finding is made from it.
"""

from __future__ import annotations

import re
from pathlib import Path

from .code_scan import iter_source_files
from .evidence import COMMENT_PREFIXES, split_lines
from .file_rank import rank_files

MAX_SINKS = 80
# kind -> pattern. Calls whose argument is a plain string literal are not listed (a constant query is not a lead); a call with a variable,
# an f-string, a concatenation or a format call is.
_ARG = r"\(\s*(?:f['\"]|[^'\"\s)])"
_ROUTE = r"""(?:@\w+\.(?:route|get|post|put|patch|delete)|\b(?:app|router)\.(?:get|post|put|patch|delete|all))\(\s*['"]"""
KINDS: dict[str, re.Pattern] = {
    "sql": re.compile(r"\.(?:execute|executemany|executescript|raw|query)" + _ARG, re.I),
    "command": re.compile(r"\b(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call)|child_process\.(?:exec|execSync|spawn)|"
                          r"Runtime\.getRuntime\(\)\.exec)" + _ARG),
    "code-exec": re.compile(r"(?<![\w.])(?:eval|exec)" + _ARG + r"|\bnew Function\("),
    "deserialization": re.compile(r"\b(?:pickle\.loads?|cPickle\.loads?|marshal\.loads?|yaml\.load|jsonpickle\.decode|unserialize|"
                                  r"ObjectInputStream)\b"),
    "file": re.compile(r"\b(?:send_file|send_from_directory)" + _ARG + r"|(?<![\w.])open" + _ARG + r"|\bos\.(?:remove|unlink|rename)" + _ARG
                       + r"|\bshutil\.(?:rmtree|copy|move)" + _ARG),
    "outbound-request": re.compile(r"\b(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|urlopen|httpx\.(?:get|post)|"
                                   r"axios\.(?:get|post)|fetch)" + _ARG),
    "template": re.compile(r"\b(?:render_template_string|Markup|mark_safe)\(|\.innerHTML\s*=|dangerouslySetInnerHTML"),
    "redirect": re.compile(r"\b(?:redirect|sendRedirect|res\.redirect)" + _ARG),
    "weak-crypto": re.compile(r"\bhashlib\.(?:md5|sha1)\(|\bmd5\(|\brandom\.(?:random|randint|choice)\(|\bMath\.random\(", re.I),
    "cookie": re.compile(r"\bset_cookie\(|\bres\.cookie\(", re.I),
    # control sites: where a control belongs, not a dangerous call
    "credential-endpoint": re.compile(r"""(?:@\w+\.(?:route|get|post|put|patch)|\b(?:app|router)\.(?:get|post|put|patch|all)|\bpath|\burl)\(\s*['"][^'"]*"""
                                      r"(?:login|signin|sign-in|register|signup|reset|forgot|password|otp|2fa|mfa|verify|token|payment|checkout)", re.I),
    "logout": re.compile(r"""(?:@\w+\.(?:route|get|post)|\b(?:app|router)\.(?:get|post|all))\(\s*['"][^'"]*logout|\bdef\s+(?:log_?out|signout)\b""", re.I),
    # a route that names an object (`<int:order_id>`, `/:id`, `/{id}`) or an action only some users may take: where an ownership or role check belongs
    "authz-endpoint": re.compile(_ROUTE + r"""[^'"]*(?:<[^>]+>|/:\w+|\{\w+\}|admin|delete|remove|destroy|promote|grant|impersonate|/roles?\b)""", re.I),
}

# the control that makes a site safe, searched in the whole project: anti-automation for a credential endpoint, session termination for a
# logout, cookie flags on the write itself. A match anywhere refutes "the control is absent" (the claim is the agent's, the search is code).
CONTROLS: dict[str, re.Pattern] = {
    "credential-endpoint": re.compile(r"\b(?:limiter|ratelimit\w*|rate_limit\w*|throttl\w*|slowapi|express-rate-limit|bucket4j|lockout|"
                                      r"failed_(?:attempts|login\w*)|login_attempts|captcha|recaptcha)\b", re.I),
    "logout": re.compile(r"\bsession\.(?:clear|pop)\(|\.flush\(|\binvalidate\w*\(|\brevoke\w*|\bblacklist\w*|\blogout_user\(|\bdestroy\(|\bjti\b|"
                         r"\btoken_version\b", re.I),
}
# an ownership, role or permission check (a mere login check is authentication: it does not stop one user reading another's object), or a
# check applied to every request (a before_request hook, an auth middleware)
_AUTHZ = re.compile(r"\b(?:is_admin|admin_required|require_admin|requires?_(?:role|permission)\w*|roles?_required|permission\w*|has_perm\w*|"
                    r"authoriz\w+|\w*\.can\(|\bcan\(|\bowner\w*|\w*\.role\b|\brole\s*(?:==|!=|in)|\buser_id\s*(?:==|!=)|\w+\.user_id\b|"
                    r"\bAND\s+(?:user_id|owner\w*|customer_id|account_id)\s*=|current_user\w*(?:\(\))?\.\w+\s*(?:==|!=)|(?:==|!=)\s*current_user|"
                    r"abort\(\s*403|\bForbidden\b|PermissionDenied|status\(\s*403\)|@preauthorize|@secured|before_request|before_action)", re.I)
_ROUTE_LINE = re.compile(_ROUTE, re.I)
CWE_OF = {"credential-endpoint": "CWE-307", "logout": "CWE-613", "cookie": "CWE-614", "authz-endpoint": "CWE-862"}
HANDLER_LINES = 25
COOKIE_LINES = 8        # a cookie call's options may be written under it

# What to check before calling a site of this kind a flaw, one sentence a kind, given to the agent only for the kinds the inventory found. The idea
# is vercel-labs/deepsec's per-class "slug notes" (Apache-2.0, `processor/src/prompt/slug-notes.ts`: inject the checks for the classes a batch hit,
# not a general checklist); the sentences are written here.
CLASS_NOTES = {
    "authz-endpoint": "A login check is not an ownership check: the handler must compare the object's owner with the authenticated identity (not a "
                      "user id taken from the request), or check a role; a check that lives in a caller, a decorator or a middleware counts, so look "
                      "there (call_context) before you answer.",
    "credential-endpoint": "A limiter configured for the app but never applied to this route does not protect it; look for the decorator, the "
                           "middleware order or the per-account lockout.",
    "logout": "Clearing the client cookie is not logout if the server keeps the session or token valid: look for server-side invalidation.",
    "cookie": "Flags may be set globally (app config) rather than on this call: check the config before you report missing flags.",
    "sql": "Parameter placeholders make a value safe, but a table, column or ORDER BY name built from input is not covered by them.",
    "command": "A list of arguments without a shell is safe from injection, but an argument that begins with '-' can still be an option; a shell=True "
               "call with any input is not safe.",
    "file": "A join with a base directory is not a confinement: check that the resolved path is still under the base (resolve, then compare), and "
            "that the name cannot be absolute.",
    "outbound-request": "Check the host the request goes to: a fixed host with a variable path is not SSRF, a variable host or scheme is.",
    "deserialization": "pickle, yaml.load and marshal on data an attacker can influence execute code; json does not.",
    "redirect": "A redirect target must be checked against an allow-list or be relative; a prefix check on a string is bypassable.",
    "template": "Autoescaping protects values, not a template string built from input or a value marked safe.",
    "code-exec": "eval and exec of anything derived from input is a flaw; a constant or a literal_eval of a literal is not.",
    "weak-crypto": "md5/sha1/random are only a flaw where the value protects something (a password, a token, a signature); a cache key or a checksum is not.",
}


def class_notes(sinks: list[dict]) -> str:
    """The notes for the kinds present in `sinks`, as a block for the task ('' when none)."""
    kinds = list(dict.fromkeys(x["kind"] for x in sinks))
    return "\n".join(f"- {k}: {CLASS_NOTES[k]}" for k in kinds if k in CLASS_NOTES)


def handler_text(root: Path, site: dict) -> str:
    """The route line, the decorators stacked above it and the handler under it: down to the next route, at most HANDLER_LINES lines."""
    p = (root / site["file"]).resolve()
    if not p.is_file() or not p.is_relative_to(root):
        return ""
    lines = split_lines(p.read_text(encoding="utf-8", errors="replace"))
    i = site["line"] - 1
    start = i
    while start > 0 and lines[start - 1].lstrip().startswith("@"):
        start -= 1
    end = i + 1
    while end < min(len(lines), i + HANDLER_LINES) and not _ROUTE_LINE.search(lines[end]):
        end += 1
    return "\n".join(lines[start:end])


def control_present(kind: str, root: Path, site: dict | None = None) -> str:
    """'file:line' where the control that belongs at this kind of site exists ('' when none is found): anti-automation or session
    termination anywhere in the project, cookie flags on the write itself (HttpOnly and Secure or SameSite on that line)."""
    root = root.resolve()
    if kind == "authz-endpoint":
        # the check must be in the handler (or a decorator on it); a before_request hook anywhere in the project also counts
        if site and _AUTHZ.search(handler_text(root, site)):
            return f"{site['file']}:{site['line']}"
        for p in iter_source_files(root) if root.is_dir() else []:
            for n, line in enumerate(split_lines(p.read_text(encoding="utf-8", errors="replace")), 1):
                if re.search(r"\bbefore_request\b|\bbefore_action\b", line) and not line.strip().startswith(COMMENT_PREFIXES):
                    return f"{p.relative_to(root)}:{n}"
        return ""
    if kind == "cookie":
        # the flags are often on the lines under the call (`res.cookie("a", v, {` then `httpOnly: true,`): read the call's own lines, up to COOKIE_LINES, to the closing parenthesis
        code = (site or {}).get("code", "").lower()
        if site:
            p = (root / site["file"]).resolve()
            if p.is_file() and p.is_relative_to(root):
                lines = split_lines(p.read_text(encoding="utf-8", errors="replace"))[site["line"] - 1:site["line"] - 1 + COOKIE_LINES]
                depth, taken = 0, []
                for ln in lines:
                    taken.append(ln)
                    depth += ln.count("(") - ln.count(")")
                    if depth <= 0:
                        break
                code = " ".join(taken).lower()
        return f"{site['file']}:{site['line']}" if site and "httponly" in code and ("secure" in code or "samesite" in code) else ""
    rx = CONTROLS.get(kind)
    if rx is None or not root.is_dir():
        return ""
    for p in iter_source_files(root):
        for n, line in enumerate(split_lines(p.read_text(encoding="utf-8", errors="replace")), 1):
            if not line.strip().startswith(COMMENT_PREFIXES) and rx.search(line):
                return f"{p.relative_to(root)}:{n}"
    return ""


def arg_shape(code: str) -> str:
    """How the argument of a dangerous call is built: fstring, percent (`"..." % x`), format, concat or var. Two sites of one kind and one shape
    are built the same way, so a flaw in one is a lead for the other."""
    if re.search(r"\bf['\"]", code):
        return "fstring"
    if re.search(r"['\"]\s*%\s*[\w(]", code):
        return "percent"
    if re.search(r"\.format\(", code):
        return "format"
    if re.search(r"['\"]\s*\+|\+\s*['\"]", code):
        return "concat"
    return "var"


def variant_leads(sinks: list[dict], dispositions: dict, findings: list) -> list[dict]:
    """Sites the agent called constant, safe or unreachable although a site of the same kind and the same argument shape has a finding: [{"site",
    "like", "why"}]. A lead to look at again, not a finding. The idea is variant analysis after a confirmed bug (Trail of Bits variant-analysis,
    CC BY-SA, idea only; raptor `hunt.md`, MIT): search for the same pattern elsewhere. Here the pattern is the code-made one (kind, shape) and the
    candidates are the inventory, so nothing can be invented."""
    def covered(x):
        return next((f for f in findings if f.file == x["file"] and abs(f.line - x["line"]) <= 3 and f.verdict not in ("false_positive",)), None)
    bad = [(x, covered(x)) for x in sinks if x["kind"] not in CWE_OF and covered(x) is not None]
    out = []
    for x in sinks:
        d = dispositions.get(x["id"])
        if d is None or d.disposition not in ("constant", "safe", "unreachable") or x["kind"] in CWE_OF or covered(x) is not None:
            continue
        for y, f in bad:
            if y["kind"] == x["kind"] and arg_shape(y["code"]) == arg_shape(x["code"]) and arg_shape(x["code"]) != "var":
                out.append({"site": f"{x['id']} {x['file']}:{x['line']}", "like": f"{f.id} at {y['file']}:{y['line']}",
                            "why": f"called {d.disposition} ({d.reason[:100]}) but built the same way ({arg_shape(x['code'])}) as a {x['kind']} site with a finding"})
                break
    return out


def sink_inventory(root: Path, limit: int = MAX_SINKS) -> list[dict]:
    """[{"id": "S001", "kind", "file", "line", "code"}] for every call of a dangerous kind outside comments, the files of highest priority
    first (secai.file_rank), at most `limit`. Empty for a single file that cannot be read."""
    root = root.resolve()
    order = {r["file"]: i for i, r in enumerate(rank_files(root))}
    found = []
    for p in iter_source_files(root) if root.is_dir() else []:
        rel = str(p.relative_to(root))
        for n, line in enumerate(split_lines(p.read_text(encoding="utf-8", errors="replace")), 1):
            code = line.strip()
            if not code or code.startswith(COMMENT_PREFIXES):
                continue
            kinds = [k for k, rx in KINDS.items() if rx.search(line)]
            if kinds:
                found.append((order.get(rel, 10**6), rel, n, kinds[0], code[:160]))
    found.sort()
    # a route decorator and the `def` under it name one handler: keep the decorator
    found = [f for i, f in enumerate(found) if not (f[3] == "logout" and i and found[i - 1][1] == f[1] and found[i - 1][3] == "logout"
                                                    and found[i - 1][2] == f[2] - 1)]
    return [{"id": f"S{i:03d}", "kind": k, "file": f, "line": n, "code": c} for i, (_, f, n, k, c) in enumerate(found[:limit], 1)]


# The first patterns above grew out of Python, JavaScript and Java. These add the calls and sites of Go, PHP, Ruby, C#, Rust and Kotlin, so the
# inventory (and the coverage gate built on it) is not empty for a project in any of them. A name that is only a call with a variable argument
# is a lead, not a verdict, exactly as above; case-sensitive names (`Query`, `Exec`) sit in a (?-i:) group because the base patterns ignore case.
_ARGX = r"(?:" + _ARG + r"|\(\s*[\"'][^\"']*[\"']\s*(?:\+|\.\s*\$))"      # a variable argument, or a literal with something concatenated to it
_MORE = {
    "sql": r"|\.(?-i:Query|QueryRow|Exec|QueryContext|ExecContext|Raw|ExecuteSqlRaw|FromSqlRaw|ExecuteNonQuery|ExecuteReader|ExecuteScalar|find_by_sql)" + _ARGX
           + r"|\b(?:mysqli_query|mysql_query|pg_query|sqlite_query)\s*\(|\.(?:where|find_by_sql|order|joins|pluck|select|exists\?)\(\s*\"[^\"]*#\{",
    "command": r"|\bexec\.Command(?:Context)?\(\s*\"(?:sh|bash|cmd(?:\.exe)?|powershell)\"|\b(?:exec\.Command(?:Context)?|Process\.Start|Command::new|shell_exec|passthru|proc_open|Kernel\.system|Open3\.\w+|ProcessBuilder)" + _ARGX
               + r"|(?<![\w.])(?:system|popen)" + _ARGX + r"|(?<![\w\"'])(?:system|exec|spawn)\s*\(?\s*[\"'][^\"']*#\{",
    "code-exec": r"|\b(?:instance_eval|class_eval|module_eval|create_function|CSharpScript\.Evaluate\w*|CompileAssemblyFromSource)\b",
    "deserialization": r"|\b(?:Marshal\.load|YAML\.load|BinaryFormatter|NetDataContractSerializer|XMLDecoder|gob\.NewDecoder|TypeNameHandling\.(?:All|Auto|Objects))\b",
    "file": r"|\b(?:File\.(?:read|open|write|delete|ReadAll\w+|OpenRead|WriteAll\w+)|os\.(?:Open|OpenFile|ReadFile|Create|RemoveAll)|ioutil\.ReadFile|"
            r"http\.ServeFile|file_get_contents|fopen|readfile|move_uploaded_file|fs::(?:read|read_to_string|write|remove_file))" + _ARGX,
    "outbound-request": r"|\b(?:http\.(?:Get|Post|NewRequest)|curl_init|Net::HTTP\.\w+|URI\.open|reqwest::get|HttpClient\.\w*Async|WebClient\.Download\w+)" + _ARGX,
    "template": r"|\btemplate\.HTML\(|\.html_safe\b|\bHtml\.Raw\(|\bMvcHtmlString\.Create\(",
    "redirect": r"|\b(?:http\.Redirect|redirect_to|Redirect|RedirectPermanent|header)\(\s*(?:[^'\"\s)]|['\"]Location)",
    "weak-crypto": r"|\bcrypto/(?:md5|sha1|des|rc4)\b|\b(?:md5|sha1)\.(?:New|Sum)\b|\bMD5\.Create\b|\bDigest::(?:MD5|SHA1)\b|\bmt_rand\(|\bmath/rand\b|\brand\.Intn\b",
    "cookie": r"|\bsetcookie\(|\bhttp\.Cookie\{|\bResponse\.Cookies\.Append\(|\bnew\s+HttpCookie\(|\bcookies\[",
}
for _kind, _extra in _MORE.items():
    KINDS[_kind] = re.compile(KINDS[_kind].pattern + _extra, KINDS[_kind].flags)
