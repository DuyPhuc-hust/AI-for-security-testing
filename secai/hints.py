"""Per-CWE reviewer guidance (policies/cwe_hints.yaml) for prompts."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

HINTS_FILE = Path(__file__).resolve().parent.parent / "policies" / "cwe_hints.yaml"


@lru_cache(maxsize=1)
def _load() -> dict[str, str]:
    return yaml.safe_load(HINTS_FILE.read_text(encoding="utf-8"))["hints"]


def hints_for(cwes) -> dict[str, str]:
    """Hints for the given CWE ids (unknown ids and None are ignored), in sorted order."""
    table = _load()
    return {c: table[c] for c in sorted({c for c in cwes if c}) if c in table}


def hints_block(cwes) -> str:
    found = hints_for(cwes)
    if not found:
        return ""
    return "# Reviewer guidance for the weaknesses involved\n" + "\n".join(f"- {c}: {t}" for c, t in found.items()) + "\n\n"
