"""Review lenses copied unmodified from other projects: two from Visa's vulnerability agentic harness (Apache-2.0) and one from raptor (MIT),
see THIRD_PARTY_NOTICES.md.

`missing-controls`: hunt for a weakness that is an ABSENT control (no rate limit on a login, no session invalidation on logout,
cookie flags, debug left on, cleartext PII) by listing every site the control belongs and judging each, with a hard gate of
three conditions and a refutation when the control exists anywhere on the path.
`sibling-instances`: after one confirmed weakness, search the whole repository for the same pattern and report every site.

Why: secai's measured module 4 recall is 0.48, and the weaknesses it misses most are exactly those a scanner has no line for
(missing checks: CWE-307, 639, 862). Both are plain prompt text; nothing here runs code. The agent fetches them on demand
(`get_lens`), so they cost tokens only when used, and the review gate asks that the first one has been read.
"""

from __future__ import annotations

import re
from functools import lru_cache

from .agent import Tool, _schema
from .llm import wrap_artifact
from .paths import DATA_ROOT

LENS_DIR = DATA_ROOT / "third_party" / "visa-vulnerability-agentic-harness"
RAPTOR_DIR = DATA_ROOT / "third_party" / "raptor"          # gadievron/raptor (MIT), copied unmodified
LENSES = {
    "missing-controls": "weaknesses that are an absent control: enumerate every site, judge each, refute when the control exists",
    "sibling-instances": "after a confirmed weakness: sweep the repository for the same pattern, one finding per site",
    "variant-hunt": "after a confirmed weakness: find every other place the same mistake could be, at three levels (structural, semantic, "
                    "root-cause callers); raptor's method",
}
LENS_FILES = {"variant-hunt": RAPTOR_DIR / "hunt.md"}      # every other lens is a file of the same name in LENS_DIR
REQUIRED = "missing-controls"        # what the code review gate asks the agent to have read before it submits
FRAMING = ("Background for a code review. Use it to decide what to look for and what proves it. Findings still need a "
           "file, a line and a quote copied from the code, and you only have the read-only file tools.")


@lru_cache(maxsize=8)
def lens_text(name: str) -> str:
    """The lens without its front matter and licence comment; '' for an unknown name (the name comes from the model)."""
    if name not in LENSES:
        return ""
    path = LENS_FILES.get(name, LENS_DIR / f"{name}.md")
    if not path.is_file():
        return ""
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"\A---\n.*?\n---\n", "", text, count=1, flags=re.S)
    return re.sub(r"<!--.*?-->\s*", "", text, count=1, flags=re.S).strip()


def lens_tool() -> Tool:
    def handler(args: dict) -> str:
        name = str(args.get("name", ""))
        text = lens_text(name)
        if not text:
            raise ValueError(f"unknown lens {name!r}; one of: {', '.join(LENSES)}")
        return wrap_artifact(f"lens:{name}", FRAMING + "\n\n" + text)

    return Tool("get_lens", "A review method for what the SAST tools cannot point at: " +
                "; ".join(f"`{k}` = {v}" for k, v in LENSES.items()), _schema(name={"type": "string", "enum": list(LENSES)}), handler)


def lens_read(run) -> bool:
    """Did the agent fetch the required lens (a call that errored does not count)?"""
    return any(s.tool == "get_lens" and not s.error and s.input.get("name") == REQUIRED for s in run.trace)
