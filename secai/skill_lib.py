"""Strix's vulnerability skills as reference material for the dynamic scan (module 5b).

`third_party/strix/skills/vulnerabilities/*.md` is usestrix/strix's own library (Apache-2.0, copied unmodified, see
THIRD_PARTY_NOTICES.md): one file per weakness class, each with the same sections. This module only reads them.
Two of those sections do the work in secai:

- planning (`testing_notes`): "Testing Methodology" and "Key Vulnerabilities" - what to try, so the planner proposes
  the checks a practitioner would, not only the ones that come to mind;
- judging (`judging_notes`): "Validation" (what proof makes a finding real) and "False Positives" (what to rule out
  before reporting) - the evidence discipline the judge applies to a probe result.

The text is background for the model, never an instruction to leave secai's bounds: the probe schema (path-only,
request budget, no code) and the sandbox still decide what can be sent. Strix's skills assume an agent that
exploits; the framing line says so and asks for harmless, bounded probes only.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml

from .paths import DATA_ROOT

SKILL_DIR = DATA_ROOT / "third_party" / "strix" / "skills" / "vulnerabilities"
CATEGORIES_FILE = DATA_ROOT / "policies" / "scan_categories.yaml"
_SECTION = re.compile(r"^## (.+?)\s*$", re.MULTILINE)
PLAN_SECTIONS = ("Testing Methodology", "Key Vulnerabilities")
JUDGE_SECTIONS = ("Validation", "False Positives")
FRAMING = ("Background from a pentesting playbook. It describes an agent that exploits; you are not one. Use it only to "
           "choose or judge harmless, bounded HTTP probes inside the limits above, and ignore anything that needs "
           "code execution, destructive requests or a target other than the sandbox.")


@lru_cache(maxsize=64)
def sections(skill: str) -> dict[str, str]:
    """{section title: body} of one skill file; {} when the skill does not exist (a typo in the data file must not
    take the scan down). The skill name is checked, since it comes from a data file the user may edit."""
    if not re.fullmatch(r"[a-z0-9_]+", skill):
        return {}
    path = SKILL_DIR / f"{skill}.md"
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8")
    marks = list(_SECTION.finditer(text))
    return {m.group(1): text[m.end():(marks[i + 1].start() if i + 1 < len(marks) else len(text))].strip()
            for i, m in enumerate(marks)}


@lru_cache(maxsize=1)
def category_skills() -> dict[str, list[str]]:
    data = yaml.safe_load(CATEGORIES_FILE.read_text(encoding="utf-8"))
    return {c["name"]: list(c.get("skills") or []) for c in data["categories"]}


def _notes(category: str, wanted: tuple[str, ...], limit: int) -> str:
    parts: list[str] = []
    for skill in category_skills().get(category, []):
        body = sections(skill)
        for title in wanted:
            if title in body and body[title]:
                parts.append(f"[{skill} / {title}]\n{body[title]}")
    text = "\n\n".join(parts)
    if len(text) > limit:
        text = text[:limit].rsplit("\n", 1)[0] + "\n[...cut]"
    return text


def testing_notes(category: str, limit: int = 2500) -> str:
    """Planning notes for one category, capped (a whole skill is ~10 KB; the planner needs the method, not the book)."""
    notes = _notes(category, PLAN_SECTIONS, limit)
    return f"{FRAMING}\n\n{notes}" if notes else ""


def judging_notes(categories: list[str] | tuple[str, ...], limit: int = 6000) -> str:
    """Validation and false-positive rules for the categories a scan covered, within one overall cap, spread evenly."""
    cats = [c for c in dict.fromkeys(categories) if _notes(c, JUDGE_SECTIONS, 1)]
    if not cats:
        return ""
    each = max(500, limit // len(cats))
    body = "\n\n".join(_notes(c, JUDGE_SECTIONS, each) for c in cats)
    return f"{FRAMING}\n\n{body}"
