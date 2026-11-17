"""Specialist hunters for module 4: one focused LLM pass per attack class over a file (`review --hunt`).

The single triage call in code_scan reads a file for everything at once. A hunter reads it for ONE class of weakness,
with Cloudflare's guidance for that class (secai/guides.py) and the same "what NOT to report" bar as every other
reviewer. That mirrors how Cloudflare's reviewer and audit skill split the work: narrow reviewers find more, and
duplicates and noise are dealt with after, by exclusions and the verifier. Cost is one call per (file x class).
"""

from __future__ import annotations

from pydantic import BaseModel

from .guides import ATTACK_CLASSES, DEFAULT_HUNT, attack_class_text, core_discipline, detect_domains
from .llm import NOISE_RULES, UNTRUSTED_NOTE, LLMRefusal, StructuredLLM, wrap_artifact
from .models import NewIssue

HUNT_SYSTEM = """You are a specialist security hunter. You read ONE source file (with line numbers) looking for
exactly ONE class of weakness.
This pass is for: {label}.
Ignore every other kind of problem - other hunters cover them.

Guidance for this class:
{guidance}
{domains}
For each real weakness: use the exact line number and copy, verbatim into evidence, the single line of code that
shows it. Trace untrusted input to the dangerous operation within this file; if the path depends on code you cannot
see, do not report it. Return an empty list when the file has nothing in this class - that is the normal answer.

{noise}

{untrusted}"""


class HuntBatch(BaseModel):
    issues: list[NewIssue]


def hunt_system(cls: str, source: str) -> str:
    domains = detect_domains(source)
    extra = "".join(f"\nExtra rules for {d} code:\n{core_discipline(d)}\n" for d in domains if core_discipline(d))
    return HUNT_SYSTEM.format(label=ATTACK_CLASSES[cls], guidance=attack_class_text(cls), domains=extra,
                              noise=NOISE_RULES, untrusted=UNTRUSTED_NOTE)


def parse_classes(spec: str | list[str] | None) -> list[str]:
    """`--hunt` value -> class keys: empty / 'all' -> the default six; otherwise a comma-separated subset."""
    if not spec or spec == "all":
        return list(DEFAULT_HUNT)
    items = [s.strip() for s in spec.split(",")] if isinstance(spec, str) else spec
    unknown = [c for c in items if c not in ATTACK_CLASSES]
    if unknown:
        raise ValueError(f"unknown attack class {unknown}; choose from {', '.join(ATTACK_CLASSES)}")
    return list(dict.fromkeys(items))


def hunt_file(rel: str, source: str, cls: str, llm: StructuredLLM, numbered: str) -> list[NewIssue]:
    user = wrap_artifact(rel, numbered)
    try:
        return llm.structured(hunt_system(cls, source), user, HuntBatch).issues
    except LLMRefusal:
        return []          # a refusal on one (file, class) must not end the review
