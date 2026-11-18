"""Findings for a missing control, made by code alone (no model).

A weakness that is an ABSENT control (no ownership check on `/orders/<id>`, no lockout on a login, nothing that ends a session at logout) has no
line a pattern scanner can flag, so SAST misses it. `sinks.sink_inventory` already lists the SITES where such a control belongs, and
`sinks.control_present` searches the project for the control. This module joins the two without a model: a site with no control found is reported
as a lead, worded as what code did and did not see, so a reader or a model triaging the file can refute it.

It is deliberately narrower than the inventory: only login-like credential endpoints (brute force is about guessing a secret; a register or
checkout route is not), every logout, and every route that names an object or a privileged action. Measured against the labels in eval/ (see the
README): the cost is the false positives on public routes that take an id, which is why the message says "no ownership or role check found in the
handler" and the finding stays a lead (`verdict` empty) for the triage to judge.
"""

from __future__ import annotations

import re
from pathlib import Path

from .models import Finding
from .sinks import CWE_OF, control_present, sink_inventory

_LOGIN_LIKE = re.compile(r"login|signin|sign-in|reset|forgot|otp|2fa|mfa", re.I)
NAME = {"credential-endpoint": "rate limit, lockout or captcha anywhere in the project",
        "logout": "server-side session or token invalidation anywhere in the project",
        "authz-endpoint": "ownership, role or permission check in the handler or a before-request hook"}
LABEL = {"credential-endpoint": "login-like endpoint", "logout": "logout", "authz-endpoint": "route on an object id or a privileged action"}
SEVERITY = {"credential-endpoint": "medium", "logout": "low", "authz-endpoint": "medium"}


def control_leads(root: Path, existing: list[Finding]) -> list[Finding]:
    """One lead per site of a control kind whose control code cannot find; none where a finding already sits within 3 lines."""
    root = root.resolve()
    out: list[Finding] = []
    # control_present() only looks at `site` for "authz-endpoint"/"cookie" (the control sits at the call itself);
    # every other kind (e.g. credential-endpoint/logout) runs the SAME whole-project scan regardless of `site` -
    # found by review, 2026-11-17: calling it once per site re-ran that identical scan once per site of the kind,
    # not once per kind, so a project with many login-like/logout sites re-scanned the whole tree for each one
    whole_project_cache: dict[str, str] = {}
    for x in sink_inventory(root, limit=10**6):
        kind = x["kind"]
        if kind not in NAME:
            continue
        if kind == "credential-endpoint" and not _LOGIN_LIKE.search(x["code"]):
            continue
        if any(f.file == x["file"] and abs(f.line - x["line"]) <= 3 for f in [*existing, *out]):
            continue
        if kind in ("authz-endpoint", "cookie"):
            found = control_present(kind, root, x)
        else:
            if kind not in whole_project_cache:
                whole_project_cache[kind] = control_present(kind, root)
            found = whole_project_cache[kind]
        if found:
            continue
        out.append(Finding(
            id="", source="inventory", rule_id=f"absent-control-lead:{kind}", file=x["file"], line=x["line"], severity=SEVERITY[kind],
            message=f"Lead, not proven: {LABEL[kind]} and code found no {NAME[kind]}.", cwe=CWE_OF[kind], snippet=x["code"]))
    return out
