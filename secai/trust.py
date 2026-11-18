"""A trust level for each entry point, assigned by code from the handler's own text, so the attack surface does not rest on the agent's account alone.

Idea from gadievron/raptor (MIT, `.claude/skills/code-understanding/map.md`: each entry point gets a `trust_level`, and where inputs combine the
most attacker-controlled one wins); written here. Levels, from most to least dangerous:
  attacker_controlled  the handler reads the request itself (query, form, body, headers, cookies, path parameters, uploaded files)
  persistent_store     no request input is read, but it reads stored data (a database, a cache, a file) that an earlier request may have written
  internal_value       neither: it works from its own state or constants
The agent's list of inputs is compared with what code sees: a handler the agent says takes no input but whose text reads `request.args` is
flagged, because a missing input is a missing attack path. The check is a lead, not a verdict (a regex reads text, not data flow).
"""

from __future__ import annotations

import re
from pathlib import Path

from .sinks import handler_text

LEVELS = ("attacker_controlled", "persistent_store", "internal_value")
_REQUEST = re.compile(r"\brequest\.(?:args|form|json|data|files|values|headers|cookies|get_json|get_data|environ)\b|\breq\.(?:query|body|params|headers|cookies|files)\b|"
                      r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)\b|"
                      r"\bgetParameter\(|\br\.(?:FormValue|URL\.Query|Header\.Get)\b|\bctx\.(?:query|params|request\.body)\b|\bQuery\(|\bBody\(|\bForm\(|\bHeader\(", re.I)
_PATH_PARAM = re.compile(r"""['"][^'"]*(?:<[^>]+>|/:\w+|\{\w+\})""")
_STORE = re.compile(r"\.(?:execute|executemany|query|find|find_one|filter|get_or_404|fetchone|fetchall|select|read_text|read)\(|\bopen\(|\bcache\.get\(|"
                    r"\bsession\.get\(|\bredis\.\w+\(|\bSELECT\b", re.I)


def trust_level(text: str) -> tuple[str, list[str]]:
    """(level, what in the text shows it)."""
    seen = sorted({m.group(0).strip() for m in _REQUEST.finditer(text)})
    if _PATH_PARAM.search(text.splitlines()[0] if text else ""):
        seen.append("path parameter")
    if seen:
        return "attacker_controlled", seen[:6]
    stored = sorted({m.group(0).strip() for m in _STORE.finditer(text)})
    if stored:
        return "persistent_store", stored[:4]
    return "internal_value", []


def audit_entry_points(root: Path, entry_points: list[dict]) -> list[dict]:
    """Each entry point (the agent's dict) with `trust_level`, `trust_evidence` and, where the agent listed no input although code reads the request, `note`."""
    root = root.resolve()
    out = []
    for ep in entry_points:
        text = handler_text(root, {"file": ep.get("file", ""), "line": int(ep.get("line", 1) or 1)}) if ep.get("file") else ""
        level, why = trust_level(text) if text else ("unknown", [])
        row = dict(ep) | {"trust_level": level, "trust_evidence": why}
        if level == "attacker_controlled" and not ep.get("inputs"):
            row["note"] = f"the agent listed no input, but the handler reads: {', '.join(why)}"
        out.append(row)
    return out
