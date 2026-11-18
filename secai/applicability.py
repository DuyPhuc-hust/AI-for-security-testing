"""Which policies apply to a project - decided by code first, by the LLM only where code cannot say.

A policy may declare `requires_any` (project features, any one of which makes it apply), `system_types` and a `level`.
`detect_profile` reads the design text and ALL source files (not the short excerpt the LLM sees) and records which
features occur, with a snippet of evidence. `classify` then sorts every policy into:

- applicable: needs nothing, or a required feature was found (the reason cites the evidence);
- uncertain:  it requires a feature the detector did not find - the detector is a keyword lexicon, so this is
              "ask the LLM", not "does not apply";
- excluded:   above the target level, or for another kind of system.

This makes the selection reproducible and explainable, and spends LLM tokens only on the uncertain remainder (none at
all when nothing is uncertain). ASVS levels are cumulative: targeting level 2 keeps level 1 and 2 policies.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .models import Policy

# feature -> regex over source code, config and design prose. Deliberately plain; a miss falls to the LLM.
FEATURES: dict[str, str] = {
    "login": r"\b(log[- ]?in|sign[- ]?in|authenticate|authenticated|login_required|logon)\b",
    "passwords": r"\b(password|passwd|pwd|bcrypt|argon2|pbkdf2|scrypt)\b",
    "password_reset": r"\b(reset[_ -]?(password|token|link)|forgot[_ -]?password|password[_ -]?reset)\b",
    "jwt": r"\b(jwt|json web token|jsonwebtoken|pyjwt)\b",
    "sessions": r"(\bsession[_-]?start|\bsession[_-]?id|\bsessionid|\bset[_-]cookie|\bflask_login|\bexpress-session|\$_SESSION|\bsession\[|\b(req|request|ctx)\.session|\bsession_regenerate_id|\bhttpsession|\bsessionstore|\bsession (cookie|fixation|token))",
    "cookies": r"\b(cookie|set_cookie|set-cookie|httponly|samesite)\b",
    "web_forms": r"<form\b|\bcsrf|render_template|csrf_token",
    "html_output": r"render_template|innerhtml|text/html|<html|jinja2?\b|markup\(|mark_safe|v-html|dangerouslysetinnerhtml",
    "database": r"\b(sql|sqlite|mysql|mariadb|postgres(ql)?|psycopg|sqlalchemy|select\s+.+\s+from|insert\s+into|cursor\(|mongodb|"
                r"dynamodb|cassandra|redis|s3|database|orm)\b",
    "os_commands": r"\b(os\.system|subprocess|popen|shell=true|child_process|exec\(|runtime\.exec)\b",
    "deserialization": r"\b(pickle|yaml\.load|marshal|objectinputstream|unserialize|jsonpickle|readobject)\b",
    "xml": r"\b(xml|lxml|etree|saxparser|documentbuilder|xxe)\b",
    "http_client": r"\b(requests\.(get|post)|urllib|httpx|axios|fetch\(|http\.client|urlopen|webclient)\b",
    "redirects": r"\b(redirect\(|sendredirect|redirect_to|redirect_uri|redirecturl|location:|return_to|returnurl|next=)",
    "file_access": r"\b(open\(|send_file|send_from_directory|readfile|file_get_contents|os\.path|pathlib|fileinputstream)\b",
    "file_upload": r"\b(upload|multipart|request\.files|filestorage|secure_filename|multer)\b",
    "cors": r"\b(cors|access-control-allow)\b",
    "webhooks": r"\b(webhook|callback url|hmac|x-signature|signature header)\b",
    "payments": r"\b(payment|invoice|refund|credit card|card number|stripe|paypal|billing|wallet|coupon)\b",
    "business_logic": r"\b(discount|coupon|inventory|withdraw(al)?|transfer funds|shopping cart|approval workflow|loyalty points)\b",
    "pii": r"\b(personal data|pii|gdpr|ssn|date of birth|passport|medical record|health record|phone number|email address|home address)\b",
    "logging": r"\b(logging|logger|log\.(info|warn|error)|console\.log|audit log|syslog)\b",
    "secrets": r"\b(api[_-]?key|secret[_-]?key|client[_-]?secret|private[_ -]?key|access[_-]?token|vault|\.env|dotenv|os\.environ|getenv|hardcoded (password|secret))\b",
    "crypto": r"\b(encrypt\w*|decrypt\w*|cipher\w*|aes|rsa|hashlib|hmac|md5|sha-?\d+|ecdsa|bcrypt|pbkdf2|scrypt|argon2)\b",
    "tokens": r"\b(nonce|otp|csrf[_-]?token|reset[_-]?code|secrets\.token\w*|token_(hex|urlsafe|bytes)|generate_token|random_bytes|randombytes|securerandom|random\.(random|randint|choice|seed)|math\.random|mt_rand)\b",
    "container": r"\b(dockerfile|docker-compose|kubernetes|k8s|helm|container|from\s+python|from\s+node)\b",
    "microservices": r"\b(microservice|service mesh|grpc|message queue|rabbitmq|apache kafka|kafka[- ]?(consumer|producer|topic|broker)|inter-service|service-to-service)\b",
    "backup": r"\b(backups?|db[_ ]dump|pg_dump|mysqldump|disaster recovery)\b",
    "ci_cd": r"\b(ci/cd|github actions|\.github/workflows|gitlab[- ]ci|jenkins|jenkinsfile|circleci|travis|azure pipelines|build pipeline|deploy(?:ment)? pipeline|release (?:process|pipeline)|sbom|artifact (?:signing|registry))\b",
    "admin": r"\b(admin|administrator|superuser|back[- ]?office|/admin)\b",
    "llm": r"\b(llm|openai|anthropic|gpt-?\d|langchain|chatbot|embedding|large language model|system prompt|prompt injection|llama-?\d|ollama)\b",
}

# A system type needs evidence that the project IS that kind of system (it serves requests, it is run from a shell), not
# that it mentions one: an HTTP client such as httpie is full of "request", "session" and "cookie" and is not a server.
SYSTEM_TYPES: dict[str, str] = {
    "web": r"(\bflask\(|\bimport flask|\bfrom flask\b|\bdjango\b|\bfastapi\b|require\(['\"]express['\"]\)|\bexpress\(\)|"
           r"\bspringframework\b|@(request|get|post)mapping|\blaravel\b|\bcreateserver\b|@app\.route|\bweb (app|application|site|server)\b|"
           r"\bwsgi\b|\bhttpservlet\b)",
    "api": r"(\bopenapi\b|\bswagger\b|\bgraphql\b|@app\.route|@restcontroller|\bapirouter\b|\brest_framework\b|"
           r"express\.router|\bREST(ful)? API\b)",
    "mobile": r"(\bandroidx?\.|\bandroidmanifest\b|\bcom\.android\b|\bUIKit\b|\bSwiftUI\b|\bkotlin\b|\breact[- ]native\b|\bflutter\b|\bmobile app\b)",
    "cli": r"(\bargparse\b|\bclick\.command|\bsys\.argv\b|\bgetopt\b|command[- ]line (tool|interface|app)|\bcli tool\b)",
}


# A framework import or a route declaration is direct evidence that this kind of system is here, so ONE file is enough
# (a Flask backend can be a single app.py next to an Android client). Looser words ("web server", "android.") are
# only counted when they occur in MIN_FILES files, which keeps a stray mention from deciding what the system is.
STRONG_TYPES: dict[str, str] = {
    "web": r"(\bfrom flask\b|\bimport flask\b|\bfrom django\b|\bimport django\b|\bfrom fastapi\b|require\(['\"]express['\"]\)|"
           r"\bfrom ['\"]express['\"]|\borg\.springframework\b|@app\.route\(|@(Request|Get|Post)Mapping\b|Illuminate\\|"
           r"\bhttp\.ListenAndServe\b|\bfrom aiohttp\b|\bimport aiohttp\b|\bfrom tornado\b|\bimport tornado\b|\bfrom bottle\b|"
           r"\bimport bottle\b|\bfrom pyramid\b|\bfrom starlette\b|\bfrom sanic\b|\bimport sanic\b|\bfrom quart\b|\bfrom falcon\b|"
           r"\bimport falcon\b|\bimport cherrypy\b|require\(['\"](koa|hapi|@hapi/hapi|fastify|restify)['\"]\)|"
           r"\bgin\.(Default|New)\(\)|\becho\.New\(\))",
    "mobile": r"(\bimport android\.|\bimport androidx\.|\bimport UIKit\b|\bimport SwiftUI\b|\breact-native\b)",
}


def _plural(rx: str) -> str:
    """`\\b(a|b)\\b` also matches "as" / "bs": a word list written in the singular finds the plural too."""
    return rx[:-3] + r")s?\b" if rx.endswith(r")\b") else rx


# A design document is prose: "Sessions expire after 30 minutes" names the feature in plain words. Source code is read
# with the stricter patterns above (a bare "session" is Streamlit state, "secret" a sample record name, "crypto" a lab title).
_PROSE_WORDS: dict[str, str] = {
    "login": r"\b(log(s|ged|ging)?[- ]?in|sign(s|ed|ing)?[- ]?in|single sign[- ]on|sso|oauth2?|openid|oidc|saml|okta|"
             r"authenticate|authentication|bearer|api[- ]?keys?|user accounts?)\b",
    "sessions": r"\b(session|set[_-]cookie|session_id|sessionid|flask_login|express-session)\b",
    "secrets": r"\b(api[_-]?key|secret|token|private[_ -]?key|vault|\.env|credentials?)\b",
    "tokens": r"\b(token|nonce|otp|csrf[_-]?token|reset[_-]?code|random|secrets\.token|uuid)\b",
    "crypto": r"\b(encrypt|decrypt|cipher|aes|rsa|hashlib|hmac|crypto|sha-?\d+|md5|ecdsa)\b",
    "redirects": r"\b(redirect|location:|sendredirect|next=|return_to|returnurl)\b",
}
_PROSE_TYPES: dict[str, str] = {
    "web": r"\b(flask|django|fastapi|express(\.js)?|spring( boot)?|rails|laravel|symfony|asp\.net|web (app|application|site|server|shop)|"
           r"storefront|website|frontend|single[- ]page (app|application)s?|spa)\b",
    "api": r"\b(rest(ful)? apis?|openapi|swagger|graphql|api gateway|json api|public api|endpoints?)\b",
    "mobile": r"\b(android|ios|swift|kotlin|react native|flutter|mobile app)\b",
    "cli": r"\b(command[- ]line|cli tool|batch (job|tool)|argparse|scheduled job)\b",
}
PROSE_FEATURES = {k: _plural(_PROSE_WORDS.get(k, v)) for k, v in FEATURES.items()}
FEATURES = {k: _plural(v) for k, v in FEATURES.items()}
SYSTEM_TYPES = {k: _plural(v) for k, v in SYSTEM_TYPES.items()}

_CONTEXT = 50
_SKIP_NAMES = {"package-lock.json", "yarn.lock", "poetry.lock"}


@dataclass
class Profile:
    features: dict[str, list[str]] = field(default_factory=dict)     # feature -> up to 2 evidence snippets
    system_types: set[str] = field(default_factory=set)
    files: dict[str, set[str]] = field(default_factory=dict)         # feature -> labels of the files it occurs in
    type_files: dict[str, set[str]] = field(default_factory=dict)    # system type -> labels of the files it occurs in
    strong_types: set[str] = field(default_factory=set)              # types shown by a framework import or a route

    def present(self, name: str, min_files: int = 1) -> bool:
        """Found in at least `min_files` files (a design document counts as two: it is written about the system)."""
        if not self.files:                                   # a hand-built profile carries no file information
            return name in self.features
        return len(self.files.get(name, ())) >= min_files

    def evidence(self, names: list[str]) -> str:
        found = [f"{n} ({self.features[n][0]})" for n in names if n in self.features]
        return "; ".join(found)


_NEGATOR = re.compile(r"\b(no(?!\s+longer)|not|without|never|neither|nor|none|cannot|can't|isn't|aren't|doesn't|don't|does not|do not|"
                      r"is not|are not|nothing)\b", re.I)
_NEGATION_REACH = 45          # characters before the match that may hold the negator, never across a sentence break
# A word that turns to something else ends the reach of a negator: "no login at the moment, BUT users sign in", "no login EXCEPT for admins".
_CONTRAST = re.compile(r"\b(but|however|except|yet|although|though|whereas|while|instead|apart from|other than|besides)\b", re.I)


_DOUBLE_NEGATIVE = re.compile(rf"(?:{_NEGATOR.pattern})\s+(?:{_NEGATOR.pattern})", re.I)


def _negated(text: str, start: int) -> bool:
    """The match is mentioned only to say it is absent ("no login", "does not use cookies", "stores no credentials"). A contrast
    word between the negator and the match ends the negation, "no longer" is not one, and a double negative is not absence."""
    before = text[max(start - _NEGATION_REACH, 0):start]
    before = re.split(r"[.;:!?\n]", before)[-1]
    before = _CONTRAST.split(before)[-1]
    before = _DOUBLE_NEGATIVE.sub(" ", before)        # "not no login" cancels itself; "no users, no login" is a list, not a double
    return bool(_NEGATOR.search(before))


def _first_present(rx: str, text: str):
    return next((m for m in re.finditer(rx, text, re.I) if not _negated(text, m.start())), None)


def _scan(text: str, label: str, profile: Profile, prose: bool = False) -> None:
    # identifiers carry meaning (run_backup, refund_payment): also look at the text with underscores read as spaces
    lexicon = PROSE_FEATURES if prose else FEATURES
    for variant in (text, text.replace("_", " ")):
        for name, rx in lexicon.items():
            m = _first_present(rx, variant)
            if not m:
                continue
            profile.files.setdefault(name, set()).add(label)
            if len(profile.features.get(name, [])) < 2:
                start, end = max(m.start() - _CONTEXT // 2, 0), min(m.end() + _CONTEXT // 2, len(variant))
                snippet = " ".join(variant[start:end].split())
                if not any(snippet == e.split(": ...", 1)[-1].rstrip(".") for e in profile.features.get(name, [])):
                    profile.features.setdefault(name, []).append(f"{label}: ...{snippet}...")
        for name, rx in (_PROSE_TYPES if prose else SYSTEM_TYPES).items():
            if re.search(rx, variant, re.I):
                profile.type_files.setdefault(name, set()).add(label)
        if not prose:
            for name, rx in STRONG_TYPES.items():
                if re.search(rx, variant):
                    profile.strong_types.add(name)
                    profile.type_files.setdefault(name, set()).add(label)


def _minified(path: Path, code: str) -> bool:
    """Bundled or minified code (modernizr.min.js, a vendored editor): it names every platform it can run on."""
    if path.name.endswith((".min.js", ".min.css", ".bundle.js")):
        return True
    return len(code) > 4000 and len(code) / (code.count("\n") + 1) > 300


def _strip_comments(text: str, suffix: str) -> str:
    """Source without its comments: "# TODO add jwt later" is not evidence that the project uses JWT. String literals stay
    (SQL and HTML live in them)."""
    if suffix == ".py":
        import io
        import tokenize
        try:
            lines = text.splitlines(keepends=True)
            for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                if tok.type == tokenize.COMMENT:                 # blank the comment in place: everything else is untouched
                    row, col = tok.start[0] - 1, tok.start[1]
                    lines[row] = lines[row][:col] + " " * (len(lines[row]) - col - len(lines[row].rstrip("\n"))) \
                        + ("\n" if lines[row].endswith("\n") else "")
            return "".join(lines)
        except (tokenize.TokenError, IndentationError, SyntaxError):
            return re.sub(r"(?m)^\s*#.*$", "", text)
    if suffix in {".js", ".ts", ".java", ".go", ".cs", ".php"}:
        text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
        text = re.sub(r"(?<![:\"'])//[^\n]*", " ", text)
        if suffix == ".php":
            text = re.sub(r"(?m)^\s*#.*$", "", text)
    elif suffix == ".rb":
        text = re.sub(r"(?m)^\s*#.*$", "", text)
    return text


_TEST_DIRS = {"test", "tests", "spec", "specs", "__tests__", "docs", "doc", "examples", "example", "samples", "fixtures"}


def detect_profile(design: Path | None = None, source: Path | None = None, max_file_chars: int = 200_000) -> Profile:
    """Features and system types found in the design document and in the project's own source/config files
    (tests, docs and examples are left out: they mention things the product does not do)."""
    from .code_scan import iter_source_files
    profile = Profile()
    if design and design.is_file():
        # the visible text only: an HTML comment or zero-width text is not part of what the design says, and must not
        # decide what kind of system this is (the same text the design reviewer reads)
        from .design_input import DesignInputError, read_design_file_checked
        try:
            text = read_design_file_checked(design)[0]
        except DesignInputError:
            text = ""
        _scan(text, design.name, profile, prose=True)
        for labels in [*profile.files.values(), *profile.type_files.values()]:
            labels.add(design.name + " (design)")              # a design is written about the system: counts as two files
    if source and source.exists():
        root = source if source.is_dir() else source.parent
        files = list(iter_source_files(source)) if source.is_dir() else [source]
        for dep in ("requirements.txt", "package.json", "pom.xml", "go.mod", "Gemfile", "composer.json", "Dockerfile"):
            if (root / dep).is_file():
                files.append(root / dep)
        for path in files:
            rel = path.relative_to(root) if root in path.parents else Path(path.name)
            if path.name in _SKIP_NAMES or (_TEST_DIRS & {part.lower() for part in rel.parts[:-1]}):
                continue
            code = path.read_text(encoding="utf-8", errors="replace")[:max_file_chars]
            if _minified(path, code):
                continue
            _scan(_strip_comments(code, path.suffix), str(rel), profile)
    profile.system_types = {t for t, labels in profile.type_files.items() if len(labels) >= MIN_FILES} | profile.strong_types
    return profile


def effective_level(p: Policy) -> int:
    """Explicit level, else an ASVS tag (asvs-l2), else the convention the ASVS import uses: high/critical -> 1,
    medium -> 2, low -> 3."""
    if p.level:
        return p.level
    for t in p.tags:
        if re.fullmatch(r"asvs-l[123]", t):
            return int(t[-1])
    return {"critical": 1, "high": 1, "medium": 2, "low": 3}.get(p.severity, 2)


# A single mention in one file is weak evidence (a comment, a sample string, a constant). A feature must show up in at
# least this many of the project's own files to count; below that the policy is "uncertain" and goes to the LLM.
MIN_FILES = 2


def _serves_clients(profile: Profile) -> bool:
    """A project that shows login, sessions, cookies, CORS, HTML output or JWTs is not excluded from web/API policies, whatever
    type words were found: the type words are a short list (a design that says "a nightly job exports reports" and "customers
    sign in with a password" is not only a command-line tool, and "mobile clients talk to our servers" has servers), and a
    miss must go to the judge, not be dropped. A mention that denies the feature ("no login") does not count; see _negated."""
    return any(profile.present(f) for f in ("login", "sessions", "cookies", "cors", "html_output", "web_forms", "jwt"))


def classify(p: Policy, profile: Profile, level: int | None = None, min_files: int = MIN_FILES) -> tuple[str, str]:
    """(status, reason): applicable | uncertain | excluded."""
    if level is not None and effective_level(p) > level:
        return "excluded", f"level {effective_level(p)} is above the target level {level}"
    if p.system_types and profile.system_types and not (set(p.system_types) & profile.system_types) \
            and not (set(p.system_types) & {"web", "api"} and _serves_clients(profile)):
        return "excluded", f"for {'/'.join(p.system_types)} systems; this project looks like {'/'.join(sorted(profile.system_types))}"
    if not p.requires_any:
        return "applicable", "applies to every project"
    hit = [f for f in p.requires_any if profile.present(f, min_files)]
    if hit:
        return "applicable", "detected " + profile.evidence(hit)
    return "uncertain", "not found in enough of the project text: " + ", ".join(p.requires_any)


def classify_all(policies: list[Policy], profile: Profile, level: int | None = None,
                 min_files: int = MIN_FILES) -> dict[str, list[tuple[Policy, str]]]:
    out: dict[str, list[tuple[Policy, str]]] = {"applicable": [], "uncertain": [], "excluded": []}
    for p in policies:
        status, reason = classify(p, profile, level, min_files)
        out[status].append((p, reason))
    return out
