"""Coverage ledger for the code review: what was examined, for which entry point and which class of weakness - and,
as important, what was NOT.

A review report that says "no issue found" is only worth something if it also says what was looked at. The ledger
records one unit per (entry point x attack class), seeds them all as `planned` up front without any LLM, and closes a
unit only from evidence: a triage or hunter pass that actually read that file. "Auth was reviewed" in a summary is not
coverage; a `covered` unit with the file it was read from is.

Ported from the design and validation rules of cloudflare/security-audit-skill (`RECONNAISSANCE.md`, "Deterministic
coverage ledger", and `validate-coverage-ledger.cjs`; MIT, (c) 2025-2026 Cloudflare, Inc. - see
THIRD_PARTY_NOTICES.md): non-lossy percent-encoded `coverage_id` joined with `::`, no duplicate ids, the status table
that says which statuses may carry evidence, a path-safety check on every reviewed path, and the carry-over rule for
repeat runs (a unit covered on unchanged source stays covered; anything deferred or changed source is `planned`
again). Scaled down from their multi-agent protocol (waves, agent ids, sandbox artifacts) to one process, and extended
with a content fingerprint so `review --prior-ledger` can skip hunting what is already covered on unchanged files.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from pydantic import BaseModel, Field

from .guides import DEFAULT_HUNT
from .trace_check import is_safe_relative_path

Status = Literal["planned", "covered", "candidate", "not_applicable", "deferred"]
PriorStatus = Literal["none", "new", "prior_covered_same_source", "prior_covered_changed_source", "prior_other"]
CLASSES = ["general", *DEFAULT_HUNT]       # "general": the single per-file triage pass, which looks at everything
_CTRL = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")
MAX_TEXT = 4096
_FILE_WORDS = re.compile(r"file|path|open|upload|download|read|write|archive|zip|tar|fetch|url|stream", re.IGNORECASE)


class Check(BaseModel):
    kind: Literal["triage", "hunt", "carried"]
    file: str
    findings: list[str] = Field(default_factory=list)


class Unit(BaseModel):
    coverage_id: str
    surface: str = Field(description="<file>#<METHODS> <route>")
    file: str
    line: int = 1                         # handler line: bookkeeping, used to attribute a hunter's finding
    attack_class: str
    status: Status = "planned"
    prior_status: PriorStatus = "none"
    source_fingerprint: str = ""
    reviewed_paths: list[str] = Field(default_factory=list)
    checks: list[Check] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    unresolved: str = ""                  # why it was not examined (not_applicable / deferred)


def encode_ref(ref: str) -> str:
    """RFC 3986 percent-encoding that leaves only A-Z a-z 0-9 - . _ ~ (uppercase %HH): two different references can
    never collapse to the same id, which a lossy slug would allow."""
    return quote(ref, safe="-._~")


def coverage_id(surface: str, attack_class: str) -> str:
    return f"{encode_ref(surface)}::{encode_ref(attack_class)}"


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _not_applicable(ep: dict, cls: str) -> str:
    inputs, sinks = ep.get("inputs") or [], ep.get("sinks") or []
    if cls == "injection" and not inputs and not sinks:
        return "no user-controlled inputs or sensitive sinks were recorded for this entry point"
    if cls == "resource-and-file" and not any(_FILE_WORDS.search(x) for x in [*inputs, *sinks]):
        return "no file, path, URL or stream input or sink was recorded for this entry point"
    return ""


def seed(entry_points: list[dict], root: Path, classes: list[str] | None = None,
         prior: list[dict] | None = None) -> list[Unit]:
    """One `planned` unit per entry point x class, sorted by id. Entry points come from the triage pass, so a file
    with no recorded entry point has no units. `prior` (the previous run's units) sets `prior_status`, and carries a
    unit that was covered on byte-identical source forward as `covered`."""
    root, classes = root.resolve(), classes or CLASSES
    prior_by_id = {u["coverage_id"]: u for u in prior or []}
    fp_cache: dict[str, str] = {}
    units: dict[str, Unit] = {}
    for ep in entry_points:
        file = ep.get("file", "")
        if not file:
            continue
        if file not in fp_cache:
            p = root / file
            fp_cache[file] = fingerprint(p.read_text(encoding="utf-8", errors="replace")) if p.is_file() else ""
        surface = f"{file}#{' '.join(ep.get('methods') or [])} {ep.get('route', '')}".strip()
        for cls in classes:
            cid = coverage_id(surface, cls)
            if cid in units:
                continue                       # the same route listed twice in one file: identical unit, keep one
            u = Unit(coverage_id=cid, surface=surface, file=file, line=int(ep.get("line") or 1), attack_class=cls,
                     source_fingerprint=fp_cache[file])
            reason = _not_applicable(ep, cls)
            if reason:
                u.status, u.unresolved = "not_applicable", reason
            old = prior_by_id.get(cid)
            if prior is not None:
                if old is None:
                    u.prior_status = "new"
                elif old.get("status") == "covered" and old.get("source_fingerprint") == u.source_fingerprint \
                        and u.status == "planned":
                    u.prior_status, u.status = "prior_covered_same_source", "covered"
                    u.reviewed_paths = [file]
                    u.checks = [Check(kind="carried", file=file)]
                elif old.get("status") == "covered":
                    u.prior_status = "prior_covered_changed_source"
                else:
                    u.prior_status = "prior_other"     # candidate / deferred / not examined: planned again
            units[cid] = u
    return [units[k] for k in sorted(units)]


def carried_pairs(units: list[Unit]) -> set[tuple[str, str]]:
    """(file, attack_class) pairs already covered on unchanged source: a hunter need not run on them again."""
    by_pair: dict[tuple[str, str], list[Unit]] = {}
    for u in units:
        by_pair.setdefault((u.file, u.attack_class), []).append(u)
    return {pair for pair, us in by_pair.items()
            if all(u.prior_status == "prior_covered_same_source" or u.status == "not_applicable" for u in us)
            and any(u.prior_status == "prior_covered_same_source" for u in us)}


def close(units: list[Unit], file: str, attack_class: str, kind: Literal["triage", "hunt"],
          findings: list[tuple[str, int]] | None = None) -> None:
    """A pass of `kind` read `file` for `attack_class`: close the matching units. `findings` are (id, line) the pass
    reported; each is attributed to the entry point whose handler starts at or before its line (else the first)."""
    mine = sorted((u for u in units if u.file == file and u.attack_class == attack_class), key=lambda u: u.line)
    if not mine:
        return
    hit: dict[str, list[str]] = {u.coverage_id: [] for u in mine}
    for fid, line in findings or []:
        owner = [u for u in mine if u.line <= line]
        hit[(owner[-1] if owner else mine[0]).coverage_id].append(fid)
    for u in mine:
        if u.status == "not_applicable":
            continue
        u.reviewed_paths = [file]
        u.checks.append(Check(kind=kind, file=file, findings=hit[u.coverage_id]))
        u.finding_ids = sorted(set(u.finding_ids) | set(hit[u.coverage_id]))
        u.status = "candidate" if u.finding_ids else "covered"
        u.unresolved = ""


def defer_file(units: list[Unit], file: str, reason: str) -> None:
    """The file could not be reviewed (too large, the model declined): its units are `deferred` with the reason.
    `seed()` only makes units from entry points the triage pass found, so a file deferred before triage ever ran
    on it (too large, refused, truncated) has no units yet to demote - without a fallback it would simply be
    absent from the ledger, the same kind of silent omission enforce_entry_point_coverage exists to catch for the
    dynamic scan's coverage, just here for the static one. Adds one placeholder unit for it in that case."""
    mine = [u for u in units if u.file == file]
    for u in mine:
        if u.status == "planned":
            u.status, u.unresolved = "deferred", reason
    if not mine:
        surface = f"{file}#(not reviewed)"
        units.append(Unit(coverage_id=coverage_id(surface, "general"), surface=surface, file=file,
                          attack_class="general", status="deferred", unresolved=reason))


def validate(units: list[Unit], root: Path) -> list[str]:
    """Problems with a ledger; empty means every claim in it is internally consistent. The status table:
    planned: no evidence, no reason | not_applicable / deferred: no evidence, a reason |
    covered: evidence, no findings, no reason | candidate: evidence and findings."""
    problems, seen, root = [], {}, root.resolve()
    for u in units:
        where = u.coverage_id[:80]
        if u.coverage_id in seen:
            problems.append(f"{where}: duplicate coverage_id")
        seen[u.coverage_id] = u
        if u.coverage_id != coverage_id(u.surface, u.attack_class):
            problems.append(f"{where}: coverage_id does not match its surface and attack class")
        for text in (u.surface, u.unresolved):
            if _CTRL.search(text) or len(text) > MAX_TEXT:
                problems.append(f"{where}: text has control characters or is longer than {MAX_TEXT}")
        evidence = bool(u.reviewed_paths or u.checks)
        if u.status == "planned" and (evidence or u.unresolved or u.finding_ids):
            problems.append(f"{where}: a planned unit must carry no evidence and no reason")
        elif u.status in ("not_applicable", "deferred") and (evidence or u.finding_ids or not u.unresolved):
            problems.append(f"{where}: {u.status} needs a reason and no evidence")
        elif u.status == "covered" and (not u.reviewed_paths or not u.checks or u.finding_ids or u.unresolved):
            problems.append(f"{where}: covered needs reviewed paths and checks, and no findings or open questions")
        elif u.status == "candidate" and (not u.reviewed_paths or not u.checks or not u.finding_ids):
            problems.append(f"{where}: candidate needs reviewed paths, checks and findings")
        if sorted({c.file for c in u.checks}) != sorted(set(u.reviewed_paths)):
            problems.append(f"{where}: reviewed_paths is not exactly the files of its checks")
        for path in u.reviewed_paths:
            if not is_safe_relative_path(path):
                problems.append(f"{where}: {path!r} is not a safe repository-relative path")
            elif not (root / path).is_file():
                problems.append(f"{where}: reviewed path {path} is not a file of this project")
    return problems


def summarize(units: list[Unit]) -> dict[str, int]:
    out = {s: 0 for s in ("planned", "covered", "candidate", "not_applicable", "deferred")}
    for u in units:
        out[u.status] += 1
    out["total"] = len(units)
    out["examined"] = out["covered"] + out["candidate"]
    out["applicable"] = out["total"] - out["not_applicable"]
    return out


def ledger_markdown(units: list[Unit]) -> list[str]:
    """Report section: a summary line, a surface x class matrix, and the explicit list of what was not examined."""
    if not units:
        return []
    s = summarize(units)
    surfaces = sorted({u.surface for u in units})
    classes = [c for c in CLASSES if any(u.attack_class == c for u in units)]
    sym = {"covered": "✔", "candidate": "◐", "planned": "·", "not_applicable": "n/a", "deferred": "⚠"}
    by = {(u.surface, u.attack_class): u for u in units}
    out = ["", "## Coverage ledger - what was examined",
           f"{s['examined']} of {s['applicable']} applicable (entry point x class) units were examined "
           f"({s['covered']} clean, {s['candidate']} with findings); **{s['planned']} were not examined**"
           + (f", {s['deferred']} deferred" if s["deferred"] else "")
           + f", {s['not_applicable']} not applicable. ✔ examined, nothing found · ◐ examined, finding(s) · "
           "· not examined · ⚠ deferred. An empty report is only as strong as this matrix: `general` is the "
           "one-pass triage of the whole file; the other columns need `review --hunt`.", "",
           "| Entry point | " + " | ".join(classes) + " |", "|---|" + "---|" * len(classes)]
    out += ["| `" + sf.replace("|", "/") + "` | " + " | ".join(
        sym[by[(sf, c)].status] if (sf, c) in by else "" for c in classes) + " |" for sf in surfaces]
    notes = [u for u in units if u.status in ("deferred",)]
    if notes:
        out += ["", "**Deferred (not reviewed):**"] + [f"- `{u.surface}` / {u.attack_class}: {u.unresolved}" for u in notes[:20]]
    return out
