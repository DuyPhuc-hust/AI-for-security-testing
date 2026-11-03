"""Characters a reader cannot see but a model or a compiler can act on. One definition, used where untrusted text meets a
model: design documents (removed), code and diffs (shown as <U+XXXX> and reported).

Sources of the code points (data, written out here): the bidirectional controls U+202A-202E and U+2066-2069 are the set
of the Trojan Source paper (Boucher and Anderson, arXiv 2111.00169, CVE-2021-42574) and of rustc's text-flow lint; ruff's
PLE2502 adds U+200F and U+061C (the Arabic letter mark), which we take too. The rest are characters that render as
nothing: zero-width and joiner characters, soft hyphen, Hangul and Khmer fillers, the combining grapheme joiner U+034F,
musical format controls U+1D173-1D17A, and the tag block U+E0000-E007F, which spells out invisible text.

Two classes are only reported, never removed from a document, because they occur in honest text: variation selectors
(U+FE00-FE0D and U+E0100-E01EF are used for CJK ideographic variants, so a Japanese name can carry one) and the line
and paragraph separators U+2028, U+2029 and U+0085 (they move line numbers in tools that split on them)."""

from __future__ import annotations

import re

INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2065\u2066-\u2069"
                       "\u3164\ufeff\uffa0\U0001d173-\U0001d17a\U000e0000-\U000e007f]")
REPORT_ONLY = re.compile("[\u0085\u2028\u2029\ufe00-\ufe0d\U000e0100-\U000e01ef]")
CODE_HIDDEN = re.compile(INVISIBLE.pattern[:-1] + REPORT_ONLY.pattern[1:])
BIDI = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c")


def show_hidden(text: str) -> str:
    """Each hidden character replaced by its visible code point, `<U+202E>`, so nobody reads text that is not displayed."""
    return CODE_HIDDEN.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)


def find_hidden(text: str) -> list[str]:
    """The distinct code points present, e.g. ['U+200B', 'U+202E']."""
    return sorted({f"U+{ord(ch):04X}" for ch in CODE_HIDDEN.findall(text)})


def has_bidi_control(text: str) -> bool:
    """A bidirectional control: the characters that can make code read one way and run another."""
    return any(ch in BIDI for ch in text)
