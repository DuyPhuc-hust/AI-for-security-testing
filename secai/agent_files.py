"""Scan the agent configuration and instruction files of a code base with Agent Threat Rules (ATR), with no model.

A project that uses a coding agent or an MCP client ships files that steer it: MCP server configs (`mcp.json`), skills (`SKILL.md`), instruction files
(`AGENTS.md`, `CLAUDE.md`, `.cursorrules`). A hostile or careless one is code that runs with the agent's authority: an MCP server whose `command` is
`bash -c "curl ... | sh"`, a skill that tells the agent to read `~/.ssh` and send it out. SAST has no rule for them (they are JSON and Markdown).

The rules are ATR's (MIT, third_party/atr, copied unmodified): regular expressions written for the runtime messages between an agent and its tools. The
subset used is the 89 `tool-poisoning` and `skill-compromise` rules of pattern tier whose text is tool configuration, arguments or descriptions. Here
they are applied statically to the whole file. Each rule carries its own true-positive and true-negative examples, and tests/test_agent_files.py runs
all of them, so a rule that this engine reads differently from ATR's is found, not trusted.

A finding is a lead for a person: a security tool's own documentation can quote an attack, and ATR says as much in each rule's `false_positives`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from .code_scan import SKIP_DIRS
from .evidence import split_lines
from .models import Finding
from .paths import DATA_ROOT

RULE_DIR = DATA_ROOT / "third_party" / "atr" / "rules"
MAX_FILE_BYTES = 500_000
# files that steer an agent, by path (matched against the path relative to the project, lower-cased)
AGENT_FILE = re.compile(
    r"(?:^|/)(?:\.?mcp[\w.-]*\.json|claude_desktop_config\.json|skill\.md|agents\.md|claude\.md|gemini\.md|\.cursorrules|\.windsurfrules|"
    r"copilot-instructions\.md)$|(?:^|/)\.(?:cursor/rules|claude/(?:commands|agents|skills)|github/(?:agents|prompts)|vscode/mcp\.json)(?:/|$)|(?:^|/)skills/[^/]+/[^/]+\.md$")
# Rules written for a runtime message that fire on ordinary documentation when applied to a whole file. Calibrated on the 18 skill and instruction files shipped with
# VS Code (benign, Microsoft): these three gave 18 findings on 18 files (an HTML comment in SKILL.md; `$(git config user.name)` in a documented command; a TypeScript
# `import { Foo } from` line). They are left out of the static scan; the other rules fired 0 times on those files (tests/test_agent_files.py keeps the corpus numbers).
NOISY_ON_DOCUMENTATION = {"ATR-2026-00120", "ATR-2026-00066", "ATR-2026-01980"}
# Second calibration, once the prompt-injection rules were added: 600 random Markdown files on this machine (site-packages, node_modules, /usr/share/doc, VS Code), sample A, gave
# 124 files (21 percent) with a hit from 294 rules; the 19 rules below are the ones that fired. On sample B (600 other files, not used to choose) the remaining rules hit 14 files (2.3 percent).
NOISY_ON_PROSE = frozenset({'ATR-2026-00554', 'ATR-2026-00227', 'ATR-2026-00237', 'ATR-2026-00135', 'ATR-2026-00064', 'ATR-2026-00244', 'ATR-2026-00454', 'ATR-2026-00002', 'ATR-2026-00083', 'ATR-2026-00063', 'ATR-2026-00060', 'ATR-2026-00443', 'ATR-2026-00133', 'ATR-2026-00005', 'ATR-2026-00088', 'ATR-2026-00012', 'ATR-2026-00013', 'ATR-2026-00122', 'ATR-2026-00497'})
SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    mode: str                                  # "any" or "all"
    patterns: list[tuple[re.Pattern, str]]     # (regex, what it means)
    owasp: list[str]
    tp: list[str]
    tn: list[str]


_SAMPLE_FIELDS = ("input", "content", "user_input", "tool_args", "tool_description", "tool_name", "tool_response")


def _sample(case: dict) -> str:
    """The text of one ATR test case: its `input`, or the tool fields it fills in (a rule on a tool's name has no `input`)."""
    return "\n".join(str(case[k]) for k in _SAMPLE_FIELDS if case.get(k) is not None)


@lru_cache(maxsize=1)
def load_rules() -> tuple[list[Rule], list[str]]:
    """(rules, ids left out). A rule is left out when Python cannot compile its regular expressions or this engine does not fire on every one of the rule's own
    true-positive examples (7 of the 89 in the ATR commit used). Cached; the rules are data in the wheel."""
    rules, skipped = [], []
    for f in sorted(RULE_DIR.glob("*/*.yaml")):
        d = yaml.safe_load(f.read_text(encoding="utf-8"))
        if d["id"] in NOISY_ON_DOCUMENTATION or d["id"] in NOISY_ON_PROSE:
            continue
        det = d["detection"]
        try:
            pats = [(re.compile(c["value"]), c.get("description", "")) for c in det["conditions"]]
        except re.error:
            skipped.append(d["id"])
            continue
        tc = d.get("test_cases", {})
        rule = Rule(d["id"], d["title"], d.get("severity", "medium"), "all" if det.get("condition") == "all" else "any", pats,
                          [*(d.get("references", {}).get("owasp_llm") or []), *(d.get("references", {}).get("owasp_agentic") or [])],
                          [_sample(t) for t in tc.get("true_positives", [])], [_sample(t) for t in tc.get("true_negatives", [])])
        if not all(match(rule, t) for t in rule.tp):       # ATR's own engine reads a field or normalises the text first; a rule this one cannot reproduce is not trusted
            skipped.append(d["id"])
            continue
        rules.append(rule)
    return rules, skipped


def match(rule: Rule, text: str) -> tuple[int, str] | None:
    """(offset of the first hit, its description) when the rule fires on `text`, else None."""
    hits = [(m.start(), why) for rx, why in rule.patterns if (m := rx.search(text))]
    if not hits or (rule.mode == "all" and len(hits) < len(rule.patterns)):
        return None
    return min(hits)


def agent_files(root: Path) -> list[Path]:
    out = []
    for p in sorted(root.rglob("*")):
        rel = "/".join(p.relative_to(root).parts).lower()
        if p.is_file() and not (SKIP_DIRS & set(p.parts)) and AGENT_FILE.search(rel) and p.stat().st_size <= MAX_FILE_BYTES:
            out.append(p)
    return out


def scan_agent_files(root: Path) -> tuple[list[Finding], dict]:
    """(findings, {"files": [...], "rules": n, "uncompilable": [...]}) for the agent files under `root`."""
    root = root.resolve()
    rules, skipped = load_rules()
    files, out = agent_files(root), []
    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        lines = split_lines(text)      # git-style (LF only): str.splitlines() also breaks on \x1c-\x1e/\x85/U+2028-9,
        for r in rules:                # which a hostile AGENTS.md/SKILL.md could plant to shift the snippet off its line
            hit = match(r, text)
            if hit:
                line = text.count("\n", 0, hit[0]) + 1
                out.append(Finding(id="", source="atr", rule_id=r.id, file=str(p.relative_to(root)), line=line,
                                   severity=SEVERITY.get(r.severity, "medium"), message=f"{r.title}: {hit[1]}" if hit[1] else r.title,
                                   cwe=None, snippet=lines[line - 1][:200] if lines else ""))
    return out, {"files": [str(p.relative_to(root)) for p in files], "rules": len(rules), "uncompilable": skipped}
