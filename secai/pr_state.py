"""Finding state across runs of the PR review: what is new, what is still open, what a later push resolved.

The CI workflow reviews a pull request on every push. Without memory each run posts an unrelated review, the same
finding is re-reported again and again, and a fixed finding just silently disappears. This module keeps a small
state record inside the review comment itself (a hidden HTML comment), so the next run can reconcile against it.

Derived from the design and code of qodo-ai/pr-agent's `pr_agent/algo/review_finding_state.py` and
`inline_comment_dedup.py` (MIT, (c) 2026 The PR Agent - see THIRD_PARTY_NOTICES.md), rewritten for secai's
`PRComment`. What is kept from the original: the 12-hex SHA-256 finding fingerprint, the versioned hidden marker
with `-->` escaped so a quoted diff cannot end the comment early, treating a malformed or duplicated marker as
unsafe (not as "no state"), the ACTIVE / RESOLVED states with a reopen counter, a cap on remembered resolved
findings, and the CONSERVATIVE resolution rule: a finding is only declared resolved by a complete review of a
different head commit. What differs: PR-Agent identifies a finding by its wording, because it asks the model to repeat
earlier findings verbatim; secai identifies it by file + CWE + the quoted line of code, which survives the model
rephrasing the comment or the line moving a few rows.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from .models import PRComment
from .secrets import scan_text

STATE_VERSION = 1
MAX_RESOLVED = 20
_MARKER_NS = "<!-- secai-review-state"
_MARKER_RE = re.compile(r"<!-- secai-review-state:v(?P<version>\d+)\n(?P<payload>.*?)\n-->", re.DOTALL)
_WS = re.compile(r"\s+")
_STATES = {"ACTIVE", "RESOLVED"}


@dataclass(frozen=True)
class ParsedState:
    state: dict | None
    present: bool       # a marker was there at all
    valid: bool         # ... and it was well-formed (False -> do not trust it, do not resolve anything)


@dataclass(frozen=True)
class Reconciliation:
    state: dict
    new_ids: tuple[str, ...]
    still_open_ids: tuple[str, ...]
    resolved_ids: tuple[str, ...]
    reopened_ids: tuple[str, ...]


def finding_id(path: str, cwe: str | None, evidence: str, comment: str) -> str:
    """12-hex id: file + CWE + whitespace-normalised quoted code (the comment text only when no code was quoted)."""
    anchor = _WS.sub(" ", evidence or "").strip() or _WS.sub(" ", comment or "").strip().lower()[:200]
    key = f"{path.strip().lstrip('/')}|{(cwe or '').upper()}|{anchor}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def _stored_evidence(path: str, evidence: str) -> str:
    """The state marker is public and outlives a force-push: evidence that holds a credential is kept as a hash only."""
    quoted = _WS.sub(" ", evidence or "").strip()[:300]
    if quoted and scan_text(path, quoted):
        return "sha256:" + hashlib.sha256(quoted.encode("utf-8")).hexdigest()
    return quoted


def normalize(c: PRComment) -> dict[str, Any]:
    return {"finding_id": finding_id(c.file, c.cwe, c.evidence, c.comment), "state": "ACTIVE", "path": c.file,
            "line": c.line, "severity": c.severity, "cwe": c.cwe or "", "title": _WS.sub(" ", c.comment).strip()[:200],
            "evidence": _stored_evidence(c.file, c.evidence), "reopened_count": 0}


def _valid(state: Any) -> bool:
    if not isinstance(state, dict) or state.get("schema_version") != STATE_VERSION:
        return False
    if not isinstance(state.get("findings"), list) or not isinstance(state.get("last_run"), dict):
        return False
    seen = set()
    for f in state["findings"]:
        if not isinstance(f, dict) or f.get("state") not in _STATES:
            return False
        fid = f.get("finding_id")
        if not isinstance(fid, str) or not fid or fid in seen:
            return False
        seen.add(fid)
        if type(f.get("reopened_count", 0)) is not int or f.get("reopened_count", 0) < 0:
            return False
        if not isinstance(f.get("path"), str) or not f["path"]:
            return False
    return True


def parse_state(comment_body: str) -> ParsedState:
    """Read the hidden marker out of an earlier review comment. Anything odd (two markers, bad JSON, wrong version,
    inconsistent records) is `present and not valid`: the caller then starts fresh and resolves nothing."""
    body = comment_body or ""
    count = body.count(_MARKER_NS)
    if count == 0:
        return ParsedState(None, present=False, valid=True)
    matches = list(_MARKER_RE.finditer(body))
    if count != 1 or len(matches) != 1:
        return ParsedState(None, present=True, valid=False)
    try:
        version = int(matches[0].group("version"))
        state = json.loads(matches[0].group("payload"))
    except (ValueError, json.JSONDecodeError):
        return ParsedState(None, present=True, valid=False)
    if version != STATE_VERSION or not _valid(state):
        return ParsedState(None, present=True, valid=False)
    return ParsedState(state, present=True, valid=True)


def serialize_state(state: dict) -> str:
    if not _valid(state):
        raise ValueError("invalid review state")
    payload = json.dumps(state, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    # An HTML comment ends at the first "-->" (or "--!>"), and a finding may quote whatever the diff contains;
    # escaping the ">" keeps the marker one comment, and json.loads turns the escape back into ">".
    payload = payload.replace("-->", "--\\u003e").replace("--!>", "--!\\u003e")
    payload = payload.replace("<!--", "\\u003c!--")                 # a quoted marker opener must not count as a second marker
    return f"{_MARKER_NS}:v{STATE_VERSION}\n{payload}\n-->"


def reconcile(previous: dict | None, comments: Iterable[PRComment], *, complete: bool, head_sha: str = "",
              timestamp: str | None = None, max_resolved: int = MAX_RESOLVED, files: dict[str, str] | None = None,
              dropped: Iterable[PRComment] = ()) -> Reconciliation:
    """Previous state + this run's comments -> new state.

    `complete` must be True only when this run reviewed every changed file (nothing skipped, no batch failed): a
    finding that is absent from a partial review may simply not have been looked at. Resolution additionally needs
    both head commits known and different - re-running the same commit never "resolves" anything. A finding is also
    not resolved when this run only dropped it (`dropped`: comments the verifier or an exclusion rule removed), or when
    `files` (the new text of the reviewed files) still holds the code it quoted: a reviewer that missed it this time is
    not a fix."""
    now = timestamp or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    current: dict[str, dict] = {}
    for c in comments:
        n = normalize(c)
        current.setdefault(n["finding_id"], n)
    prev_by_id = {f["finding_id"]: f for f in (previous or {}).get("findings", [])}
    prev_head = ((previous or {}).get("last_run") or {}).get("head_sha", "")
    may_resolve = complete and bool(prev_head) and bool(head_sha) and prev_head != head_sha
    dropped_ids = {normalize(c)["finding_id"] for c in dropped}

    def still_there(old: dict) -> bool | None:
        """True: the code is still there (or this run dropped it, which is not a fix either). False: this run
        reviewed the file and the quoted code is confirmed gone. None: `files` was given (a real run, not a
        caller skipping the check entirely) but has no text for this path at all - this run never looked at it
        (e.g. the finding is from an older PR, in a file THIS PR's diff does not touch) - found by review,
        2026-11-17: this case used to be treated the same as "confirmed gone", so an untouched file's old
        findings got silently marked RESOLVED on every later, unrelated PR."""
        if old["finding_id"] in dropped_ids:
            return True
        if files is None:
            return False
        text = files.get(old.get("path", ""))
        if text is None:
            return None
        quoted = _WS.sub(" ", old.get("evidence") or "").strip()
        if quoted.startswith("sha256:"):        # a credential was quoted: it is still there while the file holds a credential
            return bool(scan_text(old.get("path", ""), text))
        return bool(quoted and quoted in _WS.sub(" ", text))

    out: dict[str, dict] = {}
    new, still, reopened, resolved = [], [], [], []
    for fid, cur in current.items():
        old = prev_by_id.get(fid)
        if old is None:
            out[fid] = cur | {"first_seen": now, "last_seen": now}
            new.append(fid)
            continue
        rec = copy.deepcopy(old) | {k: cur[k] for k in ("path", "line", "severity", "cwe", "title")}
        rec["last_seen"] = now
        if old["state"] == "RESOLVED":
            rec["reopened_count"] = int(old.get("reopened_count", 0)) + 1
            rec["reopened_at"] = now
            reopened.append(fid)
        else:
            still.append(fid)
        rec["state"] = "ACTIVE"
        out[fid] = rec
    for fid, old in prev_by_id.items():
        if fid in current:
            continue
        rec = copy.deepcopy(old)
        present = still_there(old)
        if rec["state"] == "ACTIVE" and present is not False:
            still.append(fid)                          # not reported this time, but not fixed either (or unknown)
        elif rec["state"] == "ACTIVE" and may_resolve:
            rec |= {"state": "RESOLVED", "resolved_at": now, "resolved_head_sha": head_sha}
            resolved.append(fid)
        out[fid] = rec

    active = [f for f in out.values() if f["state"] == "ACTIVE"]
    done = sorted((f for f in out.values() if f["state"] == "RESOLVED"),
                  key=lambda f: (str(f.get("resolved_at") or ""), f["finding_id"]), reverse=True)[:max(0, max_resolved)]
    state = {"schema_version": STATE_VERSION,
             "findings": sorted(active + done, key=lambda f: f["finding_id"]),
             "last_run": {"head_sha": head_sha, "complete": bool(complete), "kind": "full" if complete else "partial"}}
    return Reconciliation(state, tuple(sorted(new)), tuple(sorted(still)), tuple(sorted(resolved)),
                          tuple(sorted(reopened)))


def status_markdown(rec: Reconciliation, previous_present: bool) -> str:
    """The human-readable "since the last review" section; empty on a first run with nothing to compare."""
    if not previous_present:
        return ""
    by_id = {f["finding_id"]: f for f in rec.state["findings"]}
    lines = ["## Since the last review", "",
             f"- New: **{len(rec.new_ids)}** · still open: **{len(rec.still_open_ids)}** · "
             f"resolved by this push: **{len(rec.resolved_ids)}**"
             + (f" · reopened: **{len(rec.reopened_ids)}**" if rec.reopened_ids else "")]
    for title, ids in (("Resolved", rec.resolved_ids), ("Reopened", rec.reopened_ids)):
        if ids:
            lines += ["", f"**{title}:**"] + [
                f"- ✅ `{by_id[i]['path']}:{by_id[i].get('line', '?')}` {by_id[i]['severity']} "
                f"{by_id[i].get('cwe') or ''} - {by_id[i]['title'][:120]}" for i in ids]
    return "\n".join(lines) + "\n"


def with_state(markdown: str, rec: Reconciliation, previous_present: bool) -> str:
    """The review markdown, plus the status section and the hidden state marker (replacing any marker already in it)."""
    body = _MARKER_RE.sub("", markdown)
    body = body.replace(_MARKER_NS, "<!-\u200b- secai-review-state").rstrip()     # a quoted, unterminated marker must not become state
    sections = [body, status_markdown(rec, previous_present).rstrip(), serialize_state(rec.state)]
    return "\n\n".join(s for s in sections if s) + "\n"
