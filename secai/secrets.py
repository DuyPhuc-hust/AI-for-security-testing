"""Deterministic secret detection driven by Gitleaks' rule set (third_party/gitleaks/gitleaks.toml, MIT,
(c) 2019 Zachary Rice - see THIRD_PARTY_NOTICES.md). No LLM, no network: 222 provider-specific patterns
(cloud keys, tokens, private keys, ...) plus a generic high-entropy key rule.

The rule file is Gitleaks' own, unmodified. What is ours is this interpreter, written for Python: keyword
pre-filter, regex, secret-group extraction, Shannon-entropy floor, and the global / per-rule allowlists
(regex on the secret, the whole match or the line; stop-words; paths) with Gitleaks' OR / AND condition.
Go (RE2) regex syntax differs from Python in two places that matter here, handled in `_go_to_py`:
`\\z` and flags that switch on in the middle of a pattern.
"""

from __future__ import annotations

import math
import re
import warnings
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

try:  # Python >= 3.11
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib

from .paths import DATA_ROOT
from .models import Finding

RULES_FILE = DATA_ROOT / "third_party" / "gitleaks" / "gitleaks.toml"
MAX_FILE_BYTES = 512_000
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "vendor", "site-packages"}
CWE_HARDCODED_CREDENTIAL = "CWE-798"


_BARE_FLAGS = re.compile(r"\(\?[a-zA-Z]+(?:-[a-zA-Z]+)?\)")


def _scan(pattern: str, start: int):
    """Yield (index, char) for the structural characters of `pattern` from `start`, skipping escapes and
    anything inside a character class, so a `(`/`)`/`[` in `[^)]` or `\\(` is never mistaken for syntax."""
    i, n, in_class = start, len(pattern), False
    while i < n:
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            if pattern[i + 1:i + 2] == "^":
                i += 1
            if pattern[i + 1:i + 2] == "]":     # a leading ] is a literal
                i += 1
        else:
            yield i, c
        i += 1


def _go_to_py(pattern: str) -> str:
    r"""Go regexp -> Python re. `\z` is Go's end-of-text. A bare flag group such as `(?i)` in the MIDDLE of a
    pattern applies to the rest of the enclosing group in Go, but Python only accepts it at the very start, so
    it becomes the equivalent scoped group `(?i:...)`, closed where the enclosing group closes."""
    pattern = pattern.replace(r"\z", r"\Z")
    while True:
        hit = next(((i, m) for i, c in _scan(pattern, 0) if c == "(" and i > 0
                    and (m := _BARE_FLAGS.match(pattern, i))), None)
        if hit is None:
            return pattern
        i, m = hit
        depth, end = 0, len(pattern)
        for k, c in _scan(pattern, m.end()):
            if c == "(":
                depth += 1
            elif c == ")":
                if depth == 0:
                    end = k
                    break
                depth -= 1
        pattern = pattern[:i] + m.group(0)[:-1] + ":" + pattern[m.end():end] + ")" + pattern[end:]


def _compile(pattern: str) -> re.Pattern | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)   # "possible nested set" from a few upstream patterns
            return re.compile(_go_to_py(pattern))
    except re.error:
        return None


@dataclass
class Allow:
    regexes: list[re.Pattern] = field(default_factory=list)
    target: str = "secret"            # secret | match | line
    paths: list[re.Pattern] = field(default_factory=list)
    stopwords: list[str] = field(default_factory=list)
    all_of: bool = False              # condition = "AND"

    def covers(self, rel: str, secret: str, match: str, line: str) -> bool:
        checks = []
        if self.regexes:
            subject = {"secret": secret, "match": match, "line": line}[self.target]
            checks.append(any(r.search(subject) for r in self.regexes))
        if self.paths:
            checks.append(any(p.search(rel) for p in self.paths))
        if self.stopwords:
            checks.append(any(w in secret.lower() for w in self.stopwords))
        if not checks:
            return False
        return all(checks) if self.all_of else any(checks)


@dataclass
class SecretRule:
    id: str
    description: str
    regex: re.Pattern | None
    keywords: list[str]
    entropy: float
    secret_group: int | None
    path: re.Pattern | None
    allows: list[Allow]


@dataclass
class RuleSet:
    rules: list[SecretRule]
    global_allow: Allow
    skipped: list[str]                # rule ids whose pattern Python could not compile


def _allow_from(d: dict) -> Allow:
    return Allow(regexes=[c for c in (_compile(r) for r in d.get("regexes", [])) if c],
                 target=d.get("regexTarget", "secret"),
                 paths=[c for c in (_compile(p) for p in d.get("paths", [])) if c],
                 stopwords=[w.lower() for w in d.get("stopwords", [])],
                 all_of=str(d.get("condition", "OR")).upper() == "AND")


@lru_cache(maxsize=4)
def load_rules(path: Path = RULES_FILE) -> RuleSet:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    rules, skipped = [], []
    for r in data.get("rules", []):
        rx = _compile(r["regex"]) if "regex" in r else None
        if "regex" in r and rx is None:
            skipped.append(r["id"])
            continue
        rules.append(SecretRule(
            id=r["id"], description=r.get("description", r["id"]), regex=rx,
            keywords=[k.lower() for k in r.get("keywords", [])], entropy=float(r.get("entropy", 0)),
            secret_group=r.get("secretGroup"), path=_compile(r["path"]) if "path" in r else None,
            allows=[_allow_from(a) for a in r.get("allowlists", [])]))
    return RuleSet(rules, _allow_from(data.get("allowlist", {})), skipped)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def looks_like_text(secret: str) -> bool:
    """True when the matched value is written in a script, not encoded: it holds a letter outside ASCII (a Japanese, German, Cyrillic... word).

    Found on a CMS with 36 interface languages: the generic rule matched `'password' => 'パスワード'` and 30 more translated labels, because the key name says
    password and a Unicode `\\w` accepts any letter. An entropy floor does not separate them (a short Japanese phrase scores 3.8, above gitleaks' 3.5). What does: every credential
    format (provider token, base64 or hex key, UUID, JWT, PEM body) is ASCII by construction, so a value with a non-ASCII letter is prose. The test is a Unicode property, not a
    list of languages, folders or file names. Known cost: a password a person chose in a non-Latin script is not reported by a rule that has only the key name to go on."""
    return any(ord(c) > 127 and c.isalpha() for c in secret)


def is_firebase_web_config(text: str, line_no: int, window: int = 12) -> bool:
    """True when a Google API key sits in a Firebase web-app configuration object (an `authDomain` on firebaseapp.com or a `firebaseConfig` beside it). Firebase documents that key as a public
    client identifier, protected by key restrictions and security rules, so it is not a leaked secret. Read from the content around the key, not from a file name."""
    lines = text.split("\n")
    near = "\n".join(lines[max(0, line_no - 1 - window):line_no + window])
    return bool(re.search(r"authDomain\s*[:=]\s*[\"'][^\"']*firebaseapp\.com|\bfirebaseConfig\b|\bmessagingSenderId\b", near))


def redact(secret: str) -> str:
    """Never put a live credential into a report: keep a short prefix so a human can recognise which one."""
    return secret[:4] + "***" if len(secret) > 8 else "***"


@dataclass
class SecretHit:
    rule_id: str
    description: str
    file: str
    line: int
    redacted: str
    entropy: float


def scan_text(rel: str, text: str, rs: RuleSet | None = None, shape_gate: bool = True) -> list[SecretHit]:
    rs = rs or load_rules()
    if rs.global_allow.paths and any(p.search(rel) for p in rs.global_allow.paths):
        return []
    lowered, hits = text.lower(), []
    for rule in rs.rules:
        if rule.path is not None and rule.regex is None and rule.path.search(rel):
            # a path-only rule has no secret/match/line text, but its own allowlist (typically a narrower `paths`
            # override, e.g. "except under fixtures/") must still be consulted - found by review, 2026-11-17: this
            # used to `continue` straight past both the rule's own `allows` and the global allowlist
            if not (rs.global_allow.covers(rel, "", "", "") or any(a.covers(rel, "", "", "") for a in rule.allows)):
                hits.append(SecretHit(rule.id, rule.description, rel, 1, "(file)", 0.0))
            continue
        if rule.regex is None or (rule.path is not None and not rule.path.search(rel)):
            continue
        if rule.keywords and not any(k in lowered for k in rule.keywords):
            continue                                       # the cheap pre-filter Gitleaks relies on for speed
        for m in rule.regex.finditer(text):
            if rule.secret_group is not None:
                secret = m.group(rule.secret_group) or ""
            else:
                secret = next((g for g in m.groups() if g), m.group(0))
            if not secret or (rule.entropy and shannon_entropy(secret) < rule.entropy):
                continue
            if shape_gate and looks_like_text(secret):
                continue
            start = text.rfind("\n", 0, m.start()) + 1
            end = text.find("\n", m.end())
            line = text[start:end if end != -1 else len(text)]
            if rs.global_allow.covers(rel, secret, m.group(0), line) or any(
                    a.covers(rel, secret, m.group(0), line) for a in rule.allows):
                continue
            hits.append(SecretHit(rule.id, rule.description, rel, text.count("\n", 0, m.start()) + 1,
                                  redact(secret), shannon_entropy(secret)))
    return hits


def _is_text(path: Path) -> bool:
    """Text, judged from the bytes: no NUL in the first 2 KB and not mostly undecodable (a PNG or a compiled object fails both). A source file in another encoding still passes."""
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(2048)
    except OSError:
        return False
    if b"\0" in chunk:
        return False
    decoded = chunk.decode("utf-8", errors="replace")
    return decoded.count("\ufffd") <= 0.1 * max(1, len(decoded))


def iter_scannable(root: Path, too_large: list[str] | None = None) -> list[Path]:
    """Files worth scanning. A file over MAX_FILE_BYTES is not scanned; when `too_large` is given its path is added there,
    so the caller can say so instead of reporting a clean result for it."""
    root = root.resolve()
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or SKIP_DIRS & set(p.relative_to(root).parts):
            continue
        if not _is_text(p):                        # a credential can sit in any text file, in any language or format: only binaries are left out
            continue
        if p.stat().st_size <= MAX_FILE_BYTES:
            out.append(p)
        elif too_large is not None:
            too_large.append(str(p.relative_to(root)))
    return out


def scan_secrets(root: Path, rs: RuleSet | None = None) -> tuple[list[Finding], list[str]]:
    """Run the rule set over a project. Returns normalised Findings (source `gitleaks-rules`, CWE-798, secret
    redacted) and a list of notes (rules Python could not compile)."""
    rs, root = rs or load_rules(), root.resolve()
    findings: list[Finding] = []
    too_large: list[str] = []
    for p in iter_scannable(root, too_large):
        rel = str(p.relative_to(root))
        try:
            text = p.read_text(encoding="utf-8", errors="replace")     # a stray non-UTF-8 byte must not hide a key beside it
        except OSError:
            continue
        for h in scan_text(rel, text, rs):
            firebase = "api-key" in h.rule_id and is_firebase_web_config(text, h.line)
            findings.append(Finding(
                id="", source="gitleaks-rules", rule_id=h.rule_id, file=h.file, line=h.line, severity="low" if firebase else "high",
                message=f"{h.description} ({h.redacted})" + (" This sits in a Firebase web-app configuration: Firebase documents that key as a public client identifier, not a secret. "
                                                             "Check that it is restricted (allowed domains/apps) and that the database and storage are protected by security rules." if firebase else ""),
                cwe=CWE_HARDCODED_CREDENTIAL))
    notes = [f"secret rules not usable in Python regex and skipped: {', '.join(rs.skipped)}"] if rs.skipped else []
    if too_large:
        notes.append(f"not scanned for secrets (over {MAX_FILE_BYTES // 1024} KB): " + ", ".join(too_large[:20])
                     + (f" and {len(too_large) - 20} more" if len(too_large) > 20 else ""))
    return findings, notes
