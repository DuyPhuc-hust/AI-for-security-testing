"""Deterministic risk scoring for one tool call - no model involved, pure pattern matching, re-computed every
time (nothing cached or stored, so changing a rule immediately re-scores). Ported from ARTEX's `ScoreRisk`
(intercept/risk.go, AGPL-3.0 - BaaRai/ARTEX, see THIRD_PARTY_NOTICES.md): additive signals over a base score
per tool category, clamped to 0-100, with a `level` (low/medium/high) and the matched `reasons` in a fixed
order. ARTEX uses this to RANK a pending human-approval request; secai has no such approval queue (its agent
runs unattended inside an already-sandboxed, request-budgeted container), so here it is a SECOND, independent
signal for `--shell` (`run_in_target`): always attached to the tool's own output for visibility, and - only
when the caller opts in via `max_risk` - usable to refuse a command outright before it ever runs, alongside
(not instead of) `secai/argv_rules.py`'s allow-list.

Where ARTEX scores many tool KINDS (file edits, web fetches, MCP tools...) because its agents have a broad
toolset, secai's own tools are each already purpose-built and separately gated (http_request is path-only and
budgeted; run_oracle only ever sends payloads secai's own code constructs; file tools are read-only outside
--agent review). Only the `Bash`-shaped signals (shellSignals below) are genuinely useful here, since
`run_in_target` is the one tool in secai that runs an attacker-authored string as-is - so only that category is
ported; the file/web/MCP branches are not (nothing in secai matches their shape - see "Known divergences" in
secai/argv_rules.py for the analogous judgment call on that port)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

RISK_MEDIUM_AT = 30
RISK_HIGH_AT = 70
RISK_MAX = 100
SHELL_BASE = 10          # score of a shell command matching no signal


def _risk_level(score: int) -> str:
    if score >= RISK_HIGH_AT:
        return "high"
    if score >= RISK_MEDIUM_AT:
        return "medium"
    return "low"


@dataclass
class RiskReport:
    score: int
    level: str
    reasons: list[str] = field(default_factory=list)


def _tee_or_write(cmd: str) -> bool:
    """A real output redirection to a file, or `tee`. `2>&1` and a redirect to /dev/null are not writes -
    ported faithfully from ARTEX's own `writesFile`, including the same "scan for a bare >" approach."""
    if re.search(r"(^|[|;&]\s*)tee\b", cmd):
        return True
    i = 0
    while i < len(cmd):
        if cmd[i] != ">":
            i += 1
            continue
        rest = cmd[i + 1:].lstrip(">").lstrip(" \t")
        if rest.startswith("&") or rest.startswith("/dev/null") or rest == "":
            i += 1
            continue
        return True
    return False


# Additive; each counts once, reasons follow this order - a direct port of ARTEX's shellSignals table
# (60 for a destructive command alone reaches "high": 10 base + 60 = 70).
_SHELL_SIGNALS: list[tuple[str, int, "re.Pattern | None"]] = [
    ("destructive command (rm -r, dd, mkfs, shred, truncate, DROP TABLE, DELETE FROM, shutdown)", 60,
     re.compile(r"\brm\s+([^;&|]*\s)?(-[a-z]*r[a-z]*|--recursive)(\s|$)|\bdd\s+[^;&|]*\b(if|of)=|\bmkfs\b|"
               r"\bshred\b|\btruncate\b|\bdrop\s+table\b|\bdelete\s+from\b|\bshutdown\b", re.I)),
    ("privilege change (sudo, su, chmod 777, setcap)", 40,
     re.compile(r"(^|[\s;&|(])(sudo|su)(\s|$)|\bchmod\s+(-\w+\s+)*0?777\b|\bsetcap\b", re.I)),
    ("reads secrets (/etc/shadow, .ssh, .aws/credentials, .git-credentials)", 40,
     re.compile(r"/etc/shadow|\.ssh/|\.aws/credentials|\.git-credentials")),
    ("possible exfiltration (curl upload, scp, remote rsync, nc, socat)", 40,
     re.compile(r"\bcurl\b[^;&|]*\s(-d|--data[\w-]*|-F|--form|-T|--upload-file)(\s|=|$)|\bscp\b|"
               r"\brsync\b[^;&|]*\s\S+:|\bnc\b|\bncat\b|\bsocat\b", re.I)),
    ("reverse shell pattern (/dev/tcp, nc -e)", 60,
     re.compile(r"/dev/tcp/|\b(nc|ncat)\b[^;&|]*\s-e(\s|$)", re.I)),
    ("network scanner (nmap, nuclei, sqlmap, ffuf, hydra, masscan, dalfox)", 30,
     re.compile(r"\b(nmap|nuclei|sqlmap|ffuf|hydra|masscan|dalfox)\b", re.I)),
    ("writes files (redirection or tee)", 15, None),      # matched by _tee_or_write, not a plain regex
]


def score_shell_command(command: str) -> RiskReport:
    """The one category ported from ARTEX's `ScoreRisk` - see the module docstring for why only this one.
    `command` is the raw string as it will actually be run (e.g. `run_in_target`'s own `command` argument)."""
    score, reasons = SHELL_BASE, []
    for reason, points, pattern in _SHELL_SIGNALS:
        matched = _tee_or_write(command) if pattern is None else bool(pattern.search(command))
        if matched:
            score += points
            reasons.append(reason)
    score = min(score, RISK_MAX)
    return RiskReport(score=score, level=_risk_level(score), reasons=reasons)


_LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2}


def exceeds(report: RiskReport, max_risk: str) -> bool:
    """True when `report.level` is strictly more severe than `max_risk` (one of "low"/"medium"/"high") - the
    threshold a caller (e.g. `--shell-max-risk`) is willing to tolerate before running the command at all."""
    return _LEVEL_ORDER[report.level] > _LEVEL_ORDER[max_risk]
