"""Findings the people who own the code have decided to accept, recorded with a reason.

The idea is gemini-cli-extensions/security's `vuln_allowlist.txt` (Apache-2.0; see THIRD_PARTY_NOTICES.md): when a reviewer
disagrees with a finding the disagreement becomes a recorded suppression, not a one-off dismissal that comes back on the next
push. secai's own format is YAML, and unlike a free-text note every entry must give a justification (InSpec's waivers and
NIST 800-53's "reason for every tailoring decision" make the same demand). A suppressed comment is not deleted: it goes to the
review's `dropped_comments`, with the justification, so the report still shows what was accepted and why.

    - file: app/admin.py              # path or glob, required
      cwe: CWE-306                    # optional
      evidence_contains: "def purge"  # optional: text the finding's quoted code must hold
      justification: "internal tool behind the VPN; accepted by the security lead 2026-11-03"
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from .models import PRReview


class AllowlistError(ValueError):
    pass


@dataclass(frozen=True)
class Allowed:
    file: str
    justification: str
    cwe: str = ""
    evidence_contains: str = ""

    def matches(self, file: str, cwe: str | None, evidence: str) -> bool:
        return (fnmatchcase(file, self.file) and (not self.cwe or (cwe or "").upper() == self.cwe.upper())
                and (not self.evidence_contains or self.evidence_contains in (evidence or "")))


def load_allowlist(path: Path) -> list[Allowed]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    if not isinstance(data, list):
        raise AllowlistError(f"{path}: the allowlist must be a list of entries")
    entries = []
    for n, item in enumerate(data, 1):
        if not isinstance(item, dict) or not str(item.get("file", "")).strip():
            raise AllowlistError(f"{path}: entry {n} needs a `file`")
        if not str(item.get("justification", "")).strip():
            raise AllowlistError(f"{path}: entry {n} ({item['file']}) needs a `justification`: an accepted finding must say why")
        entries.append(Allowed(str(item["file"]).strip(), str(item["justification"]).strip(), str(item.get("cwe", "")).strip(),
                               str(item.get("evidence_contains", ""))))
    return entries


def apply_allowlist(review: PRReview, entries: list[Allowed]) -> int:
    """Move the comments an entry accepts out of `review.comments`; returns how many. The caller recomputes the verdict."""
    kept, moved = [], 0
    for c in review.comments:
        hit = next((e for e in entries if e.matches(c.file, c.cwe, c.evidence)), None)
        if hit is None:
            kept.append(c)
            continue
        c.verification, c.verification_reason = "rejected", f"allowlisted: {hit.justification}"
        review.dropped_comments.append(c)
        moved += 1
    review.comments = kept
    return moved


def settle_verdict(review: PRReview) -> None:
    """After comments were accepted: a request for changes that no longer rests on a critical or high comment (or on a known
    finding still open) is lowered to what the remaining comments support."""
    serious = any(c.severity in ("critical", "high") and c.source != "sast" for c in review.comments)
    if review.verdict == "request_changes" and not serious and not review.remaining_finding_ids:
        review.verdict = "comment" if review.comments else "approve"
