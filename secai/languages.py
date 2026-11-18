"""Which language a file is written in, and whether it is code that runs, decided from the file, not from a list of suffixes.

A project in Zig, Haskell, Erlang, Julia, R, Solidity, Clojure, OCaml, Nim, Fortran, COBOL or ABAP used to be skipped without a word, because the scanner knew about 40 suffixes. Pygments
ships 600 lexers that recognise a language by its file name and, where a name is ambiguous (`.h`, `.m`, `.pl`, `.cls`), by reading the text; a file without a suffix is recognised by its first
line (`#!/usr/bin/env python3`). This module asks Pygments and nothing else. No language, suffix or folder is named here.

"Is it code?" is also read from the file. Pygments tokenises it; a file is executable code when its tokens include real keywords (`if`, `function`, `SELECT`, `FROM`, `RUN`) and are not mostly
prose. Measured on this repository and a 14,000-file CMS: source in every language has 1% to 22% keyword tokens; JSON, YAML, XML, HTML and SVG have none; Markdown has 3.5% but 84% of its tokens
are plain text. The decision is made once per language from the first three files seen (the cost of tokenising every file would be minutes on a large project).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pygments.lexers import find_lexer_class_for_filename, guess_lexer
from pygments.lexers.special import TextLexer
from pygments.token import Keyword, Text, Token, Whitespace
from pygments.util import ClassNotFound

HEAD_CHARS = 4000                 # what is read to settle an ambiguous suffix, or to find a shebang
SAMPLE_CHARS = 20000              # what is tokenised to decide whether a language is code
MIN_PROSE_TOKENS = 5              # prose is recognised from this many tokens up
MIN_TOKENS = 30                   # a smaller file says nothing about whether its language is code (a three-line Erlang module has no keyword at all)
MIN_KEYWORD_SHARE = 0.004         # real keywords per token: code in the 15 languages measured is at 1.2% or more, data formats at 0
MAX_PROSE_SHARE = 0.5             # plain-text tokens per token: Markdown prose measured at 84%, code at 17% at most
SAMPLES_PER_LANGUAGE = 5          # the largest files of a language decide for the whole language


@dataclass(frozen=True)
class Detected:
    name: str                              # the lexer's own name: "PHP", "Zig", "Bash", "C#"
    aliases: frozenset[str]                # its lower-case aliases: {"bash", "sh", "shell", ...}
    executable: bool                       # code that runs (not data, markup or prose), judged from the language's own files

    def is_in(self, names: set[str] | frozenset[str]) -> bool:
        """True when this language is one of `names`, compared by name or alias without regard to case (a rule says {"Shell"}, Pygments calls the language Bash with the alias shell)."""
        wanted = {n.lower() for n in names}
        return self.name.lower() in wanted or bool(self.aliases & wanted)


def _judge(lexer, text: str) -> str:
    """'prose', 'code', 'data' or 'small' for one file, from its tokens. A file too small to show keywords is 'small': it proves nothing either way."""
    total = keywords = plain = 0
    for kind, value in lexer.get_tokens(text[:SAMPLE_CHARS]):
        if kind in Whitespace or not value.strip():
            continue
        total += 1
        if kind in Keyword and kind not in Keyword.Constant:
            keywords += 1
        if kind in Text or kind in Token.Generic:
            plain += 1
    if total >= MIN_PROSE_TOKENS and plain / total >= MAX_PROSE_SHARE:
        return "prose"
    if total < MIN_TOKENS:
        return "small"
    return "code" if keywords / total >= MIN_KEYWORD_SHARE else "data"


_PROBE = "This is a short sentence of ordinary words, nothing more."
_PROBE_CACHE: dict[type, bool] = {}


def _reads_prose_as_text(cls: type) -> bool:
    """True when the language's lexer takes an ordinary English sentence for plain text (Markdown, reStructuredText, TeX: prose languages); a programming language reads the same words as names and
    keywords. It is only a tie-breaker for files too small to judge: shells and Dockerfiles also read bare words as plain text, which is why it is never used on its own for a language that
    has rules."""
    if cls not in _PROBE_CACHE:
        total = plain = 0
        for kind, value in cls().get_tokens(_PROBE):
            if kind in Whitespace or not value.strip():
                continue
            total += 1
            if kind in Text or kind in Token.Generic:
                plain += 1
        _PROBE_CACHE[cls] = total > 0 and plain / total >= MAX_PROSE_SHARE
    return _PROBE_CACHE[cls]


def _lexer_class(name: str, head: str):
    cls = find_lexer_class_for_filename(name, head)
    if cls is TextLexer:                                 # Pygments' answer for "no language": not a language
        return None
    if cls is None and head.startswith("#!"):
        try:
            cls = type(guess_lexer(head))
        except ClassNotFound:
            cls = None
    return cls


def _language_is_code(cls: type, samples: list[str]) -> bool:
    """A language is code when MOST of its larger files that say anything show keywords. Data formats show none in any file; a prose language (Markdown) is judged prose, or shows keywords only in the
    code blocks it quotes; a constants file of a real language (a settings module, a table of translations) may show none, but the language's other files outvote it. If every file is too small to say,
    the language is code unless it reads an ordinary sentence as plain text."""
    verdicts = [v for v in (_judge(cls(), t) for t in samples) if v != "small"]
    if not verdicts:
        return not _reads_prose_as_text(cls)
    return sum(v == "code" for v in verdicts) * 2 > len(verdicts)


def classify_files(paths) -> dict[Path, Detected]:
    """The language and executable-ness of every file in `paths` (binaries and unrecognised files are left out). The decision for a language is made once, after all its files have been seen, from
    its largest ones, so it does not depend on the order in which the tree was walked."""
    seen: dict[type, list[tuple[Path, str]]] = {}
    for path in paths:
        head = read_head(Path(path), SAMPLE_CHARS)
        if head is None or "\0" in head[:HEAD_CHARS]:
            continue
        cls = _lexer_class(Path(path).name, head[:HEAD_CHARS])
        if cls is not None:
            seen.setdefault(cls, []).append((Path(path), head))
    out: dict[Path, Detected] = {}
    for cls, files in seen.items():
        biggest = [t for _, t in sorted(files, key=lambda x: -len(x[1]))[:SAMPLES_PER_LANGUAGE]]
        det = Detected(cls.name, frozenset(a.lower() for a in cls.aliases), _language_is_code(cls, biggest))
        for path, _ in files:
            out[path] = det
    return out


def detect(path: Path | str, text: str) -> Detected | None:
    """One file on its own (a file of a pull request, read from git): its language, and whether this file looks like code. With a single file there is no language to sample, so a file with
    plenty of tokens and no keyword at all reads as data; callers that have rules for the language should treat it as code anyway (secai.polyglot.is_code)."""
    head = text[:HEAD_CHARS]
    if "\0" in head:
        return None
    cls = _lexer_class(Path(path).name, head)
    if cls is None:
        return None
    verdict = _judge(cls(), text)
    code = verdict == "code" or (verdict == "small" and not _reads_prose_as_text(cls))
    return Detected(cls.name, frozenset(a.lower() for a in cls.aliases), code)


def read_head(path: Path, limit: int = HEAD_CHARS) -> str | None:
    """The first characters of a file, or None when it cannot be read."""
    try:
        with open(path, "rb") as fh:
            return fh.read(limit * 4).decode("utf-8", errors="replace")[:limit]
    except OSError:
        return None


def detect_file(path: Path) -> Detected | None:
    head = read_head(path, SAMPLE_CHARS)
    return None if head is None else detect(path, head)
