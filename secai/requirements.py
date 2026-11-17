"""Module 1 - Security requirements: the organisation's policy that all later modules check against."""

from __future__ import annotations

from pathlib import Path

import json
import re

import yaml

from .llm import UNTRUSTED_NOTE, StructuredLLM, wrap_artifact
from .models import Policy, PolicyDraft, PolicySelection
from .policy import load_policies

DRAFT_SYSTEM = f"""You are an application security governance specialist. Turn the
organisation's security standard (prose) into testable security requirements.

- One requirement per distinct control. requirement must be a verifiable statement
  ("must", "must not") that a reviewer can check against a design or source code.
- id: POL-NN continuing from the given start number. applies_to: code and/or design.
- references: OWASP ASVS 4.0 / standard section ids. cwe: CWE ids whose presence
  indicates a violation. Do not invent requirements the text does not support.

{UNTRUSTED_NOTE}"""


_MODAL = ("must", "should", "shall", "verify that", "required", "forbidden", "never")
_CWE = re.compile(r"^CWE-\d{1,5}$")


def validate(policies: list[Policy]) -> list[str]:
    """Return a list of problems; empty means the requirement set is usable. Catches what quietly degrades a
    review: duplicate ids or titles, an unverifiable sentence, a malformed CWE id (silently never matches a
    finding), an empty applies_to, uppercase or duplicate tags."""
    problems, seen, titles = [], set(), {}
    for p in policies:
        if p.id in seen:
            problems.append(f"duplicate id {p.id}")
        seen.add(p.id)
        key = p.title.strip().lower()
        if key in titles and titles[key] != p.id:
            problems.append(f"{p.id}: same title as {titles[key]}")
        titles.setdefault(key, p.id)
        if not p.applies_to:
            problems.append(f"{p.id}: applies_to is empty")
        if len(p.requirement.split()) < 6:
            problems.append(f"{p.id}: requirement too short to be verifiable")
        elif not any(m in p.requirement.lower() for m in _MODAL):
            problems.append(f"{p.id}: requirement has no 'must' / 'verify that' - a reviewer cannot check it")
        for c in p.cwe:
            if not _CWE.match(c):
                problems.append(f"{p.id}: malformed CWE id {c!r} (expected CWE-<number>)")
        from .applicability import FEATURES, SYSTEM_TYPES
        for f in p.requires_any:
            if f not in FEATURES:
                problems.append(f"{p.id}: requires_any names an unknown feature {f!r} (it never matches, so the policy is always left to the model)")
        for t in p.system_types:
            if t not in SYSTEM_TYPES:
                problems.append(f"{p.id}: unknown system type {t!r} (one of {', '.join(SYSTEM_TYPES)})")
        if len(set(p.tags)) != len(p.tags) or any(t != t.lower() for t in p.tags):
            problems.append(f"{p.id}: tags must be unique and lowercase")
    return problems


_ID_NUMBER = re.compile(r"(\d+)$")


def assign_ids(drafted: list[Policy], existing: list[Policy] = (), start: int = 1) -> list[Policy]:
    """The model's ids are not trusted (it repeats them, or collides with the file's own): number the drafted policies POL-NN
    from the larger of `start` and one past the highest number already used, drop a title that exists or repeats, and make
    `category` a slug (it becomes an OSCAL group id)."""
    taken = {p.title.strip().lower() for p in existing}
    used = [int(m.group(1)) for p in existing if (m := _ID_NUMBER.search(p.id))]
    n = max([start - 1, *used]) + 1
    out = []
    for p in drafted:
        key = p.title.strip().lower()
        if key in taken:
            continue
        taken.add(key)
        category = re.sub(r"[^a-z0-9]+", "-", p.category.lower()).strip("-") or "general"
        out.append(p.model_copy(update={"id": f"POL-{n:02d}", "category": category}))
        n += 1
    return out


def draft_requirements(source: Path, llm: StructuredLLM, start: int = 1, existing: list[Policy] = ()) -> list[Policy]:
    """Policies drafted from a standard, with ids assigned here (see `assign_ids`). A standard that is not valid UTF-8 is read
    with the bad bytes replaced, not refused."""
    text = source.read_bytes().decode("utf-8", errors="replace")
    user = f"Start numbering at POL-{start:02d}.\n\n" + wrap_artifact(source.name, text)
    return assign_ids(llm.structured(DRAFT_SYSTEM, user, PolicyDraft).policies, existing, start)


def save(policies: list[Policy], path: Path) -> None:
    data = {"policies": [p.model_dump(exclude_defaults=False) for p in policies]}
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")


def load(path: Path) -> list[Policy]:
    return load_policies(path)


# --------------------------------------------------------------------------
# Library growth: generate many templates, recommend a selection
# --------------------------------------------------------------------------

GENERATE_SYSTEM = f"""You build a library of testable security policy templates.
From the brief (a topic, technology stack, threat area or excerpt of a standard)
write distinct policies covering DIFFERENT controls - breadth over repetition.

- requirement: one verifiable "must / must not" statement a reviewer can check
  against a design or against source code. No vague advice.
- applies_to: code and/or design. severity: realistic, not everything high.
- category: authentication, session, access-control, input-validation, cryptography,
  secrets, files, api, logging, configuration, data-protection, error-handling,
  architecture, dependencies, business-logic or ai.
- tags: 2-4 short lowercase keywords (technology, weakness, OWASP Top 10 like owasp-a01).
- references: ASVS / standard ids you are confident exist. cwe: CWE ids whose presence
  indicates a violation. id can be any placeholder; it is reassigned.
- Do not duplicate any title in the existing list.

{UNTRUSTED_NOTE}"""

RECOMMEND_SYSTEM = f"""You select which security policies from a library apply to a
specific project, so the team only tests what is relevant.

- Choose a policy only when the project's design or code shows the feature, technology
  or risk it addresses (e.g. pick JWT policies only if tokens are used; file policies
  only if files are uploaded or served). Skip the rest.
- reason must cite what in the project makes it relevant.
- Use only policy ids from the library list. Prefer precision, but never omit a
  policy covering a feature clearly present.

{UNTRUSTED_NOTE}"""


def generate_policies(brief: str, llm: StructuredLLM, existing: list[Policy], count: int = 15) -> list[Policy]:
    """Draft up to `count` new templates; titles already in the library are dropped."""
    titles = sorted({p.title for p in existing})
    user = (f"Write about {count} policies.\n\n# Existing titles (do not duplicate)\n" + "\n".join(f"- {t}" for t in titles)
            + "\n\n" + wrap_artifact("brief", brief))
    seen = {t.lower() for t in titles}
    out = []
    for p in llm.structured(GENERATE_SYSTEM, user, PolicyDraft).policies:
        if p.title.lower() in seen or not p.applies_to:
            continue
        seen.add(p.title.lower())
        out.append(p)
    return out[:count]


def recommend_policies(project_summary: str, library: list[Policy], llm: StructuredLLM | None, profile=None,
                       level: int | None = None) -> list:
    """Which library policies apply. With a `profile` (applicability.detect_profile) the choice is made by code first:
    policies whose required feature was found are selected with the evidence quoted, ones above `level` or for another
    kind of system are dropped, and the LLM sees only the remainder (policies requiring a feature the keyword detector
    did not find); with nothing left to judge, no LLM call is made. Without a profile the LLM chooses from the whole
    library, as before. Ids the model invents are dropped."""
    from .applicability import classify_all
    from .models import SelectedPolicy
    out: list = []
    candidates = library
    if profile is not None:
        groups = classify_all(library, profile, level)
        out = [SelectedPolicy(policy_id=p.id, reason=f"Automatic: {why}") for p, why in groups["applicable"]]
        candidates = [p for p, _ in groups["uncertain"]]
    # without a profile there is nothing automatic to fall back to, so a missing llm here (found by review,
    # 2026-11-17: the check below only ran inside the `profile is not None` branch) must return the empty list
    # rather than crash on llm.structured() a few lines down
    if not candidates or llm is None:
        return out
    catalog = [{"id": p.id, "title": p.title, "category": p.category, "tags": p.tags, "applies_to": p.applies_to,
                **({"requires_any": p.requires_any} if p.requires_any else {})} for p in candidates]
    user = f"# Policy library\n{json.dumps(catalog)}\n\n" + wrap_artifact("project", project_summary)
    valid = {p.id for p in candidates}
    seen = {s.policy_id for s in out}
    for s in llm.structured(RECOMMEND_SYSTEM, user, PolicySelection).selected:
        if s.policy_id in valid and s.policy_id not in seen:
            seen.add(s.policy_id)
            out.append(s)
    return out
