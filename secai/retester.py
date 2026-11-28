"""Module 5b retester: re-run a confirmed finding against a separately-supplied FIXED/patched build, in its
own fresh sandboxed instance, and record whether it is still reproducible, fixed, or could not be confirmed
either way. Idea: ARTEX's retester role (re-run a finding, record Still reproducible / Fixed / Cannot confirm
- BaaRai/ARTEX, AGPL-3.0, read-only, see THIRD_PARTY_NOTICES.md); not its code or mechanism, which was not
read in enough detail to reproduce - this replays the finding's own cited HTTP request SEQUENCE (secai's own
TargetHTTP / docker_transport / running_target, the same sandbox machinery module 5a's `secai test --fixed`
already uses for a different purpose) against the fixed build, rather than whatever ARTEX's own retester does.

Why a full request sequence, not just the final evidence request: most of secai's findings prove a WRITE took
effect (mass_assignment, cross_identity_write, a stored XSS payload...) - a brand-new target instance never
saw the original run's writes, so replaying only the final read would prove nothing. This replays every
request a finding cites, IN ORDER, with the exact method/body/form-encoding/cookie-override/raw-bytes it was
originally sent with (TargetHTTP.record keeps these on each request's spec precisely so this is possible),
then checks the finding's own evidence_quote in the LAST cited response.

Scope, stated plainly: only findings with a non-empty evidence_quote can be rechecked this way. A finding
confirmed purely by an oracle with no supporting quote (run_oracle's own tool description says one is not
needed) cannot yet be retested - re-invoking the ORIGINAL oracle call exactly would need its full kind-specific
arguments (field, marker, claims, cookie_name...), which are not persisted anywhere today; such a finding is
marked cannot_confirm with that reason, never guessed at either way."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from .agent import TargetHTTP, docker_transport
from .http_target import load_manifest, running_target
from .models import ScanReport

RetestCounts = dict[str, int]


def _resend(http: TargetHTTP, spec: dict) -> dict:
    raw = base64.b64decode(spec["raw"]) if spec.get("raw") else None
    return http._send(spec["identity"], spec["method"], spec["path"], spec.get("headers") or {}, spec.get("query") or {},
                      spec.get("body"), as_form=bool(spec.get("as_form")), raw=raw, content_type=spec.get("content_type"),
                      cookie_override=spec.get("cookie"))


def retest_against_fixed(report: ScanReport, specs: dict[str, dict], fixed_target: Path, work_dir: Path,
                         max_requests: int, run_id: str) -> RetestCounts:
    """Mutates `fixed_status` (and `fixed_note` where it applies) on every `exploited` finding in `report` in
    place. `specs` is the ORIGINAL scan's `TargetHTTP.specs` (request id -> exactly how it was sent) - the only
    record detailed enough to replay a finding's sequence on a target that has never seen any of it before.
    Returns {'still_reproducible', 'fixed', 'cannot_confirm', 'not_retested'} counts (the last: a hypothesis,
    never attempted - only `exploited` findings are retested)."""
    manifest = load_manifest(fixed_target)
    counts: RetestCounts = {"still_reproducible": 0, "fixed": 0, "cannot_confirm": 0, "not_retested": 0}
    work_dir.mkdir(parents=True, exist_ok=True)
    with running_target(fixed_target, manifest, run_id) as (_net, port):
        for f in report.findings:
            if f.status != "exploited":
                counts["not_retested"] += 1
                continue
            quote = f.evidence_quote.strip()
            if not quote:
                f.fixed_status, f.fixed_note = "cannot_confirm", (
                    "no evidence_quote to recheck, and re-running the original oracle call exactly is not yet "
                    "supported - this finding was confirmed by run_oracle alone")
                counts["cannot_confirm"] += 1
                continue
            http = TargetHTTP(docker_transport(f"secai-target-{run_id}", port), manifest.seed, max_requests,
                              work_dir / f"{f.id}.requests.log")
            last, replayable = None, True
            for rid in f.evidence_probe_ids:
                spec = specs.get(rid)
                if spec is None:
                    replayable = False
                    break
                last = _resend(http, spec)
            if not replayable or last is None:
                f.fixed_status, f.fixed_note = "cannot_confirm", "one of this finding's original requests has no recorded spec to replay"
                counts["cannot_confirm"] += 1
                continue
            text = json.dumps(last.get("headers") or {}, ensure_ascii=False) + "\n" + str(last.get("body", ""))
            if quote in text:
                f.fixed_status = "still_reproducible"
                counts["still_reproducible"] += 1
            else:
                f.fixed_status = "fixed"
                counts["fixed"] += 1
    return counts
