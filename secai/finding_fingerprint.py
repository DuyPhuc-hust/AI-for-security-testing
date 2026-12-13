"""Deterministic finding identity, independent of any one run's own id numbering (`D01`, `D02`...) - so two
separate `secai scan` runs against the same target (a re-scan after a fix, a weekly re-run) can recognize "this
is the SAME underlying weakness" rather than only ever comparing ids that are meaningless across runs.

Idea: ARTEX's `FindingFingerprint` (agent/finding_fingerprint.go, AGPL-3.0 - BaaRai/ARTEX, see
THIRD_PARTY_NOTICES.md): three required axes (normalized vulnerability class, a canonical asset/host key,
normalized endpoint + parameter), SHA-256 hashed, returning "" (never a guessed/partial fingerprint) the
instant any axis cannot be extracted unambiguously, so a caller falls back to ordinary comparison instead of
risking a false collision.

Adapted, not literally ported: ARTEX extracts all three axes from FREE TEXT with an elaborate set of regexes,
because its findings are LLM prose with no structured route or asset fields. secai's `ScanFinding` already
carries `cwe` and `entry_point` as STRUCTURED fields (set by the agent itself, every oracle/comparison
discipline already applies to them) - porting ARTEX's URL/path-extraction regex machinery to re-derive what is
already a plain field would add risk (a regex miss would silently produce a WORSE fingerprint than the field
secai already has) for no benefit. Only the third axis - a parameter name - has no dedicated field here, so a
best-effort regex hint (adapted from ARTEX's own `fpParamRe`) is kept for that one case."""

from __future__ import annotations

import hashlib
import re

from .models import ScanFinding, ScanReport

# Adapted from ARTEX's fpParamRe: a "param/field/query parameter = NAME" (or ": NAME") mention in prose.
# Best-effort only, and a FALLBACK to the entry_point's own query string (_entry_param, preferred). An "="/":"
# is required: an earlier bare-whitespace alternative wrongly captured the next word ("path parameter\nSend.."
# -> "send"), which split what was one weakness into several fingerprints. Missing it just means the
# fingerprint has two axes instead of three, never a wrong one.
_PARAM_HINT_RE = re.compile(
    r"\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*[=:]\s*[\"'`]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})[\"'`]?", re.I)

# First query-parameter NAME inside the entry_point's own query string ("/?path=.." -> "path").
_ENTRY_PARAM_RE = re.compile(r"\A\s*([a-zA-Z_][a-zA-Z0-9_.-]{0,63})\s*=")


def _normalize_entry_point(entry_point: str) -> str:
    p = entry_point.strip().lower()
    if not p:                        # an unknown/empty endpoint stays unfingerprintable (not silently promoted to "/")
        return ""
    p = p.split("#", 1)[0]           # drop the fragment
    p = p.split("?", 1)[0]           # drop the query string: its VALUES are not identity (the param NAME is a separate axis)
    while "//" in p:
        p = p.replace("//", "/")
    p = p.rstrip("/") or "/"         # keep the root endpoint as "/" instead of collapsing it to "" (which would void the fingerprint)
    return p


def _entry_param(entry_point: str) -> str:
    """The first query-parameter NAME in entry_point ("/?path=.." -> "path"; "" if none). entry_point is a
    structured field the agent sets, so its query string is a more reliable parameter source than prose - and
    lifting the name into the parameter axis is exactly what lets "/?path=x" and "/?path=y" (same weakness,
    different probe value) fingerprint alike instead of splitting into near-duplicate findings."""
    query = (entry_point or "").split("#", 1)[0].partition("?")[2]
    m = _ENTRY_PARAM_RE.match(query)
    return m.group(1).lower() if m else ""


def _param_hint(title: str, reproduction: str) -> str:
    m = _PARAM_HINT_RE.search(f"{title}\n{reproduction}")
    return m.group(1).lower() if m else ""


def finding_fingerprint(f: ScanFinding) -> str:
    """"" when `cwe` or `entry_point` is empty - the two axes secai can always trust, since they are
    structured fields, not prose to re-parse. A third axis (a parameter name, best-effort from `title`/
    `reproduction` text) narrows the fingerprint further when present, but its absence never blocks one."""
    cwe = (f.cwe or "").strip().upper()
    entry = _normalize_entry_point(f.entry_point or "")
    if not cwe or not entry:
        return ""
    param = _entry_param(f.entry_point or "") or _param_hint(f.title or "", f.reproduction or "")
    key = f"{cwe}\x00{entry}" + (f"\x00param:{param}" if param else "")
    return "fp:" + hashlib.sha256(key.encode()).hexdigest()[:32]


def diff_scan_reports(old: ScanReport, new: ScanReport) -> dict:
    """Compares two `ScanReport`s (e.g. two `secai scan` runs against the same target, taken at different
    times) by fingerprint rather than by id, which is only ever unique within one run. Only `exploited`
    findings are compared - a `hypothesis` was never proven present in either run, so it is neither "new" nor
    "resolved". Returns `{'new': [...], 'still_present': [...], 'resolved': [...], 'not_comparable': [...]}`;
    a finding (from EITHER report) whose fingerprint could not be computed goes to `not_comparable` - it is
    never guessed into "new" or "resolved" either way."""
    def by_fingerprint(report: ScanReport) -> tuple[dict[str, ScanFinding], list[ScanFinding]]:
        mapped: dict[str, ScanFinding] = {}
        uncomparable: list[ScanFinding] = []
        for f in report.findings:
            if f.status != "exploited":
                continue
            fp = finding_fingerprint(f)
            if fp:
                mapped[fp] = f
            else:
                uncomparable.append(f)
        return mapped, uncomparable

    old_map, old_uncomparable = by_fingerprint(old)
    new_map, new_uncomparable = by_fingerprint(new)
    return {
        "new": [f for fp, f in new_map.items() if fp not in old_map],
        "still_present": [f for fp, f in new_map.items() if fp in old_map],
        "resolved": [f for fp, f in old_map.items() if fp not in new_map],
        "not_comparable": old_uncomparable + new_uncomparable,
    }
