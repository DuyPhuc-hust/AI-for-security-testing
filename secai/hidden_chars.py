"""Characters a reader cannot see but a model or a compiler can act on: bidirectional controls (Trojan Source,
CVE-2021-42574: code that reads one way and runs another), zero-width and joiner characters, soft hyphen, Hangul fillers
and the Unicode tag block (U+E0000-E007F), which spells out invisible text. One definition, used where untrusted text
meets a model: design documents (removed), code and diffs (shown as <U+XXXX> and reported)."""

from __future__ import annotations

import re

INVISIBLE = re.compile("[\u00ad\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\u3164\ufeff\uffa0"
                       "\U000e0000-\U000e007f]")


def show_hidden(text: str) -> str:
    """Each hidden character replaced by its visible code point, `<U+202E>`, so nobody reads text that is not displayed."""
    return INVISIBLE.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)


def find_hidden(text: str) -> list[str]:
    """The distinct code points present, e.g. ['U+202E', 'U+200B']."""
    return sorted({f"U+{ord(ch):04X}" for ch in INVISIBLE.findall(text)})
