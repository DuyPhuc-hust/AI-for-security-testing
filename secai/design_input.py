"""Design documents as input: one file or a folder, text / markdown / diagrams-as-text / Word / PDF.

AWS Security Agent accepts up to 5 files per review, each at most 2 MB (markdown and text at most 0.5 MB), 6 MB in
total (docs.aws.amazon.com/securityagent ... perform-design-review). The same limits apply here, so a design that
fits there fits here. Several files are joined under `=== file: name ===` headers; the quote check of the criteria
judge then runs on the whole text, and a quote can be traced back to its file.

Extraction never guesses: a file that cannot be read as text (a scanned PDF, an unsupported format, a missing PDF
library) raises DesignInputError with the reason, and the caller reports it instead of reviewing a half-read design.
Word files are read with the standard library only (a .docx is a zip of XML). PDF needs the optional `pypdf`.

Hidden content is removed before anything reads the text, and the caller is told what was removed. A human reviewer sees
the rendered design; the model reads raw text, so an HTML comment, hidden Word text, an element styled `display:none` or an
invisible Unicode character could carry an instruction or a claim ("passwords are hashed with bcrypt") that no person
approved - and the quote check would accept it as evidence. Hidden text in a PDF cannot be told apart from visible text here.
"""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree

MAX_FILES = 5
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TEXT_FILE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 6 * 1024 * 1024
TEXT_SUFFIXES = {".md", ".markdown", ".txt", ".mmd", ".mermaid", ".puml", ".plantuml", ".json", ".yaml", ".yml"}
SUPPORTED = TEXT_SUFFIXES | {".docx", ".pdf"}


class DesignInputError(ValueError):
    """The design could not be read; the message says why and what to do."""


_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_HIDDEN_ELEMENT = re.compile(r"<(\w+)\b[^>]*(?:\bhidden\b|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)"
                             r"[^>]*>.*?</\1\s*>", re.S | re.I)


def sanitize(text: str) -> tuple[str, list[str]]:
    """The text without what a reader of the rendered design cannot see, and a note for each kind removed."""
    notes = []
    for rx, what in ((re.compile(r"<!--.*?-->", re.S), "HTML comment(s)"),
                     (_HIDDEN_ELEMENT, "element(s) hidden with HTML/CSS"),
                     (_INVISIBLE, "invisible character(s) (zero-width, bidirectional or tag characters)")):
        text, n = rx.subn("", text)
        if n:
            notes.append(f"{n} {what} removed")
    return text, notes


def _docx_text(path: Path) -> tuple[str, list[str]]:
    try:
        with zipfile.ZipFile(path) as z:
            root = ElementTree.fromstring(z.read("word/document.xml"))
    except (zipfile.BadZipFile, KeyError, ElementTree.ParseError) as e:
        raise DesignInputError(f"{path.name}: not a readable .docx ({e})") from e
    ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    paragraphs, hidden = [], 0
    for p in root.iter(f"{ns}p"):
        parts = []
        for r in p.iter(f"{ns}r"):
            text = "".join(t.text or "" for t in r.iter(f"{ns}t"))
            vanish = r.find(f"{ns}rPr/{ns}vanish")
            if vanish is not None and vanish.get(f"{ns}val", "true").lower() not in ("0", "false", "off"):
                hidden += bool(text.strip())              # Word's "Hidden" font effect: not shown, not printed
                continue
            parts.append(text)
        text = "".join(parts)
        if text.strip():
            paragraphs.append(text)
    if not paragraphs:
        raise DesignInputError(f"{path.name}: the .docx has no text (images only?); export it as text or markdown")
    return "\n".join(paragraphs), ([f"{hidden} hidden Word text run(s) removed"] if hidden else [])


def _pdf_text(path: Path) -> str:
    try:
        from pypdf import PdfReader
    except ImportError as e:
        raise DesignInputError(f"{path.name}: reading PDF needs the optional package `pypdf` (pip install pypdf), "
                               "or export the PDF as text or markdown") from e
    try:
        text = "\n".join(page.extract_text() or "" for page in PdfReader(str(path)).pages)
    except Exception as e:                                   # pypdf raises many types on damaged files
        raise DesignInputError(f"{path.name}: the PDF could not be read ({e})") from e
    if len(text.strip()) < 20:
        raise DesignInputError(f"{path.name}: the PDF has no extractable text (scanned images?); OCR is not done here")
    return text


def read_design_file_checked(path: Path) -> tuple[str, list[str]]:
    """The visible text of one design file and the notes about hidden content that was removed from it."""
    suffix = path.suffix.lower()
    if suffix not in SUPPORTED:
        raise DesignInputError(f"{path.name}: unsupported format {suffix or '(none)'}; use one of {', '.join(sorted(SUPPORTED))}")
    size = path.stat().st_size
    limit = MAX_TEXT_FILE_BYTES if suffix in TEXT_SUFFIXES else MAX_FILE_BYTES
    if size > limit:
        raise DesignInputError(f"{path.name}: {size} bytes is over the {limit}-byte limit for {suffix} files")
    if suffix == ".docx":
        text, notes = _docx_text(path)
    elif suffix == ".pdf":
        text, notes = _pdf_text(path), []
    else:
        text, notes = path.read_text(encoding="utf-8", errors="replace"), []
    text, more = sanitize(text)
    return text, [f"{path.name}: {n}" for n in notes + more]


def read_design_file(path: Path) -> str:
    return read_design_file_checked(path)[0]


def design_files(path: Path) -> list[Path]:
    """The design file itself, or the supported files directly inside a folder (sorted; at most MAX_FILES)."""
    if path.is_file():
        return [path]
    if not path.is_dir():
        raise DesignInputError(f"{path}: not found")
    files = sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() in SUPPORTED and not p.name.startswith("."))
    if not files:
        raise DesignInputError(f"{path}: no design files ({', '.join(sorted(SUPPORTED))})")
    if len(files) > MAX_FILES:
        raise DesignInputError(f"{path}: {len(files)} design files, at most {MAX_FILES} per review (as in AWS Security Agent)")
    return files


def load_design_checked(path: Path) -> tuple[str, list[str]]:
    """(text, notes): the visible text of the design, and what hidden content was removed from it. A single file is
    returned as it is; several are joined with file headers."""
    files = design_files(path)
    total = sum(f.stat().st_size for f in files)
    if total > MAX_TOTAL_BYTES:
        raise DesignInputError(f"{path}: {total} bytes in total is over the {MAX_TOTAL_BYTES}-byte limit")
    read = [read_design_file_checked(f) for f in files]
    notes = [n for _, ns in read for n in ns]
    if len(files) == 1 and path.is_file():
        return read[0][0], notes
    return "\n\n".join(f"=== file: {f.name} ===\n{t}" for f, (t, _) in zip(files, read)), notes


def load_design(path: Path) -> str:
    return load_design_checked(path)[0]


# ---- diagrams written as text -------------------------------------------------------------------------------------

_MERMAID_NODE = re.compile(r"\b([A-Za-z_][\w-]*)\s*(?:\[\(?\"?([^\]\)\"]+)\"?\)?\]|\(\(?\"?([^\)\"]+)\"?\)?\)|\{\"?([^\}\"]+)\"?\})")
_MERMAID_EDGE = re.compile(r"\b([A-Za-z_][\w-]*)(?:\s*[\[\(\{][^\]\)\}]*[\]\)\}])?\s*[-=.]+(?:>|x|o)?\s*(?:\|([^|]*)\|)?\s*"
                           r"([A-Za-z_][\w-]*)")
_PLANT_ELEMENT = re.compile(r"^\s*(?:component|database|actor|node|queue|cloud|rectangle|participant|entity|boundary|control|"
                            r"interface|package|frame)\s+(?:\"([^\"]+)\"|(\w[\w ]*?))(?:\s+as\s+(\w+))?\s*(?:[{#<\[]|$)", re.I | re.M)
_PLANT_EDGE = re.compile(r"^\s*([\w\"\[\]]+)\s*[-.<>=o*]+>?\s*([\w\"\[\]]+)\s*(?::\s*(.+))?$", re.M)


def diagram_elements(text: str) -> dict:
    """Components and flows named in Mermaid or PlantUML source found in `text`, in order of appearance. Purely
    lexical: it lists what the diagram says, it infers nothing. Empty lists when there is no diagram."""
    components: dict[str, str] = {}
    flows: list[dict] = []
    for block in re.findall(r"```(?:mermaid)\n(.*?)```", text, flags=re.S) or ([text] if re.search(r"^\s*(graph|flowchart|sequenceDiagram)\b", text, re.M) else []):
        for m in _MERMAID_NODE.finditer(block):
            components.setdefault(m.group(1), (m.group(2) or m.group(3) or m.group(4) or m.group(1)).strip())
        for m in _MERMAID_EDGE.finditer(block):
            flows.append({"from": m.group(1), "to": m.group(3), "label": (m.group(2) or "").strip()})
            components.setdefault(m.group(1), m.group(1))
            components.setdefault(m.group(3), m.group(3))
    for block in re.findall(r"@startuml(.*?)@enduml", text, flags=re.S | re.I):
        alias: dict[str, str] = {}
        for m in _PLANT_ELEMENT.finditer(block):
            name = (m.group(1) or m.group(2)).strip()
            alias[m.group(3) or name] = name
            components.setdefault(name, name)
        for m in _PLANT_EDGE.finditer(block):
            a, b = m.group(1).strip('"[]'), m.group(2).strip('"[]')
            if a.lower() in {"title", "note", "skinparam"} or not (a in alias or b in alias or ":" in m.group(0)):
                continue
            flows.append({"from": alias.get(a, a), "to": alias.get(b, b), "label": (m.group(3) or "").strip()})
            components.setdefault(alias.get(a, a), alias.get(a, a))
            components.setdefault(alias.get(b, b), alias.get(b, b))
    return {"components": list(components.values()), "flows": flows}
