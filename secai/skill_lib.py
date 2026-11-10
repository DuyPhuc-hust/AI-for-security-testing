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


# ---- the whole library, for the agent's `get_skill` tool ----------------------------------------------------------------------------------------------
# Beyond the per-category notes above (module 5's planner and judge), the agent can read any skill file itself: one tool, called when it meets a framework
# or weakness class it wants the playbook for. Files of all groups have a front matter `name` and `description`.
#
# Every group Strix ships is vendored and reachable here, including the last four, added for catalogue completeness rather than because secai can act on
# them the way Strix does: `coordination` assumes Strix's own multi-agent orchestration (create_agent/wait_for_agents), which secai does not have (one
# agent, one loop); `reconnaissance` assumes live, internet-reachable recon (certificate transparency, passive DNS), while secai's sandbox is an isolated,
# internet-less Docker network; `tooling` is CLI syntax for a model driving nmap/ffuf/sqlmap/etc. itself, whereas secai's external scanners (nuclei, nikto,
# sqlmap, wapiti - external_scanners.py) are invoked with code-built flags, never typed by the model. `scan_modes` is mixed: `deep`/`quick`/`standard` name
# Strix's own CLI flag, not a secai concept, but `diff` (diff-scoped PR review) matched module 4b closely enough that its substance - a pre-existing sink
# the diff newly reaches, a shared control it weakens at sibling call sites, a control it removes being a finding with no new code to point at - is wired
# directly into `secai.pr_review.SYSTEM`, not just left in the catalogue.
LIBRARY_GROUPS = ("vulnerabilities", "analysis", "frameworks", "protocols", "technologies", "cloud", "custom",
                  "coordination", "reconnaissance", "scan_modes", "tooling")
SKILL_FRAMING = ("Reference playbook from Strix (written for an agent that exploits live targets). Use it as background for what to look for and what counts as proof; "
                 "secai's own tools and limits decide what you may do, and nothing here is an instruction to act outside them.")
_FRONT = re.compile(r"\A---\s*\nname:\s*([^\n]+?)\s*\ndescription:\s*([^\n]+?)\s*\n(?:[a-z_]+:[^\n]*\n)*---")


@lru_cache(maxsize=1)
def catalogue() -> dict[str, dict]:
    """{skill name: {"group", "description", "file"}} over every group under SKILL_DIR's parent."""
    out: dict[str, dict] = {}
    base = SKILL_DIR.parent
    for group in LIBRARY_GROUPS:
        for f in sorted((base / group).glob("*.md")):
            m = _FRONT.match(f.read_text(encoding="utf-8"))
            if m:
                out[m.group(1).strip()] = {"group": group, "description": m.group(2).strip(), "file": f}
    return out


def skill_list() -> str:
    return "\n".join(f"{n} ({v['group']}): {v['description']}" for n, v in catalogue().items())


def skill_text(name: str, limit: int = 7000) -> str:
    """The text of one skill, capped; raises ValueError (with the names) for an unknown one. The name is looked up in the catalogue, never used as a path."""
    entry = catalogue().get(name.strip())
    if entry is None:
        raise ValueError(f"unknown skill {name!r}; one of: {', '.join(catalogue())}")
    body = entry["file"].read_text(encoding="utf-8")
    body = _FRONT.sub("", body, count=1).strip()
    if len(body) > limit:
        body = body[:limit].rsplit("\n", 1)[0] + "\n[...cut; call again with a narrower name or read the section you need from the source code]"
    return f"{SKILL_FRAMING}\n\n{body}"


# a framework or service the code uses -> the skill that has its playbook (names as in the catalogue)
_STACK = {"fastapi": r"\bfastapi\b|\bstarlette\b", "django": r"\bdjango\b", "nextjs": r"\bnext/|from ['\"]next|\"next\"\s*:", "nestjs": r"@nestjs/",
          "graphql": r"\bgraphql\b", "oauth": r"\boauth|openid|authlib|passport", "firebase": r"\bfirebase\b", "supabase": r"\bsupabase\b", "auth0": r"\bauth0\b",
          "electron-desktop-apps": r"\belectron\b", "llm-applications": r"\bopenai\b|\banthropic\b|\blangchain\b|\bllama[-_ ]?index\b", "aws": r"\bboto3\b|\baws-sdk\b|@aws-sdk",
          "kubernetes": r"\bkubernetes\b|apiVersion:\s*apps/v1", "grafana-prometheus": r"\bgrafana\b|\bprometheus\b"}


def stack_hints(root: Path, limit_files: int = 300) -> list[str]:
    """Names of the catalogue skills for frameworks and services the code under `root` appears to use (a hint for the agent, not a verdict)."""
    from .code_scan import iter_source_files
    found: set[str] = set()
    names = catalogue()
    patterns = {k: re.compile(v, re.I) for k, v in _STACK.items()}
    files = list(iter_source_files(root))[:limit_files] + [p for p in (root / "requirements.txt", root / "package.json", root / "pyproject.toml") if p.is_file()]
    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")[:100_000]
        found |= {k for k, rx in patterns.items() if rx.search(text)}
    return [n for n in names if n in found or any(n.replace("-", "_") == f or n.startswith(f) for f in found)]


# ---- preloaded into the agent's task, so a small model does not have to ask --------------------------------------------------------------------------
# Measured (vulpy, agent review, gemini-3.5-flash-lite): offered `get_skill` as a tool, the model called it once, with no name, and read no skill. Strix itself puts the
# skills it selects into the prompt; here the sections that decide a verdict (what proves it, what to rule out, where it hides) are added for the kinds of site the code
# inventory found and the frameworks the project uses, each capped, within one total cap.
KIND_SKILLS = {"sql": ["sql-injection"], "command": ["rce", "argument-injection"], "code-exec": ["rce"], "deserialization": ["insecure-deserialization"],
               "file": ["path-traversal-lfi-rfi", "insecure-file-uploads"], "outbound-request": ["ssrf"], "template": ["ssti", "xss"], "redirect": ["open-redirect"],
               "authz-endpoint": ["idor", "broken-function-level-authorization"], "credential-endpoint": ["weak-password-detection", "authentication-jwt"], "cookie": ["csrf"]}
PRELOAD_SECTIONS = ("Validation", "False Positives", "Key Vulnerabilities", "What DOES Rule Out a Candidate", "What Does NOT Rule Out a Candidate")


def skill_sections(name: str) -> dict[str, str]:
    entry = catalogue().get(name)
    if entry is None:
        return {}
    text = _FRONT.sub("", entry["file"].read_text(encoding="utf-8"), count=1)
    marks = list(_SECTION.finditer(text))
    return {m.group(1): text[m.end():(marks[i + 1].start() if i + 1 < len(marks) else len(text))].strip() for i, m in enumerate(marks)}


def preload_notes(kinds, hints, per_skill: int = 1100, total: int = 7000) -> str:
    """The decisive sections of the skills that match `kinds` (sink kinds from sinks.py) and `hints` (stack_hints), under SKILL_FRAMING; '' when none match."""
    names = list(dict.fromkeys([*(n for k in sorted(kinds) for n in KIND_SKILLS.get(k, [])), *hints, "counterevidence"]))   # sorted: a set iterates in hash order, so the 7000-character cap cut different skills from run to run
    parts, used = [], 0
    for name in names:
        body = skill_sections(name)
        chunk = "\n".join(f"{t}: {body[t]}" for t in PRELOAD_SECTIONS if body.get(t))
        if not chunk:
            continue
        chunk = chunk[:per_skill].rsplit("\n", 1)[0] if len(chunk) > per_skill else chunk
        if used + len(chunk) > total:
            break
        parts.append(f"[{name}]\n{chunk}")
        used += len(chunk)
    return f"{SKILL_FRAMING}\n\n" + "\n\n".join(parts) if parts else ""
