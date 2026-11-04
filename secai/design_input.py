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

from .hidden_chars import INVISIBLE

MAX_FILES = 5
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TEXT_FILE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 6 * 1024 * 1024
TEXT_SUFFIXES = {".md", ".markdown", ".txt", ".mmd", ".mermaid", ".puml", ".plantuml", ".json", ".yaml", ".yml"}
DRAWIO_SUFFIXES = {".drawio", ".dio"}
SUPPORTED = TEXT_SUFFIXES | DRAWIO_SUFFIXES | {".docx", ".pdf"}


class DesignInputError(ValueError):
    """The design could not be read; the message says why and what to do."""


_INVISIBLE = INVISIBLE
_HIDDEN_OPEN = re.compile(
    r"<(\w+)\b(?=[^>]*(?:\shidden(?:\s*=\s*[^\s>]+)?(?=[\s>/])|aria-hidden\s*=\s*[\"']?true|display\s*:\s*none|"
    r"visibility\s*:\s*hidden|font-size\s*:\s*[01](?:\.\d+)?(?:px|pt)?(?![\d.])|opacity\s*:\s*0(?:\.0*)?(?![.\d])|"
    r"(?:left|top|text-indent)\s*:\s*-\d{3,}|"
    r"height\s*:\s*0(?:px)?\s*[;\"'][^>]*overflow\s*:\s*hidden|overflow\s*:\s*hidden[^>]*height\s*:\s*0(?:px)?\s*[;\"']|"
    r"class\s*=\s*[\"'][^\"']*(?<![\w-])(?:d-none|hidden|invisible)(?![\w-])[^\"']*[\"']))[^>]*>", re.I)
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)                  # an unterminated comment hides the rest of the file
_NEVER_RENDERED = re.compile(r"<(script|style|template|noscript)\b[^>]*>.*?</\1\s*>", re.S | re.I)
_HIDDEN_INPUT = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?hidden\b[^>]*>", re.I)
_DATA_ATTR = re.compile(r"""\s(?:data-[\w-]+|alt|title|aria-label)\s*=\s*(?:"[^"]*"|'[^']*')""", re.I)   # text a reader does not see
_LINK_TITLE = re.compile(r"""^([ \t]*\[[^\]\n]+\]:[ \t]*<?\S+>?)[ \t]+(?:"[^"\n]*"|'[^'\n]*'|\([^)\n]*\))[ \t]*$""", re.M)
_STYLE_TAG = re.compile(r"""<(\w+)\b[^>]*?\sstyle\s*=\s*"([^"]*)"[^>]*>""", re.I)


def _same_colour_hidden(text: str) -> str:
    """Text whose colour equals its background (white on white) cannot be read: mark such an element as display:none so the
    hidden-element pass removes it with what is inside."""
    def norm(c: str) -> str:
        c = c.strip().lower()
        return {"white": "#ffffff", "#fff": "#ffffff", "black": "#000000", "#000": "#000000"}.get(c, c)

    def mark(m: re.Match) -> str:
        css = dict(p.split(":", 1) for p in (x.strip() for x in m.group(2).split(";")) if ":" in p)
        css = {k.strip().lower(): v for k, v in css.items()}
        fg, bg = css.get("color"), css.get("background-color") or css.get("background")
        if fg and bg and norm(fg) == norm(bg):
            return m.group(0).replace(m.group(2), m.group(2) + ";display:none", 1)
        return m.group(0)
    return _STYLE_TAG.sub(mark, text)
_MD_COMMENT = re.compile(r"^[ \t]*\[(?://|comment)\]:\s*(?:#|<>).*$", re.M | re.I)


def _remove_hidden_elements(text: str) -> tuple[str, int]:
    """Remove each element hidden with HTML/CSS together with everything inside it, nested elements of the same tag included."""
    removed = 0
    text = _same_colour_hidden(text)
    while True:
        m = _HIDDEN_OPEN.search(text)
        if not m:
            return text, removed
        tag, depth, pos = m.group(1), 1, m.end()
        tags = re.compile(rf"<(/?){tag}\b[^>]*>", re.I)
        end = len(text)                                             # an element never closed hides the rest
        for t in tags.finditer(text, pos):
            depth += -1 if t.group(1) else (0 if t.group(0).endswith("/>") else 1)
            if depth == 0:
                end = t.end()
                break
        text = text[:m.start()] + text[end:]
        removed += 1


def _in_code(text: str, pos: int) -> bool:
    """Position inside a Markdown code span (odd number of backticks earlier on its line) or a fenced block."""
    if text[:pos].count("```") % 2:
        return True
    line = text[text.rfind("\n", 0, pos) + 1:pos]
    return line.count("`") % 2 == 1


def _subn_outside_code(rx: re.Pattern, text: str) -> tuple[str, int]:
    """Like rx.subn(""), except that matches written inside code (a design that talks ABOUT <script>) stay."""
    count = 0

    def drop(m: re.Match) -> str:
        nonlocal count
        if _in_code(text, m.start()):
            return m.group(0)
        count += 1
        return ""
    return rx.sub(drop, text), count


def sanitize(text: str) -> tuple[str, list[str]]:
    """The text without what a reader of the rendered design cannot see, and a note for each kind removed. Invisible
    characters go first: they can split a comment marker ("<!\u200b--") that re-forms once they are gone."""
    notes = []
    text, n = _INVISIBLE.subn("", text)
    if n:
        notes.append(f"{n} invisible character(s) (zero-width, bidirectional, tag or filler characters) removed")
    for rx, what in ((_COMMENT, "HTML comment(s)"), (_MD_COMMENT, "Markdown comment(s)")):
        text, n = rx.subn("", text)
        if n:
            notes.append(f"{n} {what} removed")
    text, n = _LINK_TITLE.subn(r"\1", text)
    if n:
        notes.append(f"{n} link-definition title(s) removed")
    for rx, what in ((_NEVER_RENDERED, "script/style/template element(s)"), (_HIDDEN_INPUT, "hidden form input(s)"),
                     (_DATA_ATTR, "data-*, alt, title or aria-label attribute(s)")):
        text, n = _subn_outside_code(rx, text)
        if n:
            notes.append(f"{n} {what} removed")
    text, n = _remove_hidden_elements(text)
    if n:
        notes.append(f"{n} element(s) hidden with HTML/CSS removed")
    return text, notes


def _docx_text(path: Path) -> tuple[str, list[str]]:
    try:
        with zipfile.ZipFile(path) as z:
            root = ElementTree.fromstring(z.read("word/document.xml"))
            styles = ElementTree.fromstring(z.read("word/styles.xml")) if "word/styles.xml" in z.namelist() else None
    except (zipfile.BadZipFile, KeyError, ElementTree.ParseError) as e:
        raise DesignInputError(f"{path.name}: not a readable .docx ({e})") from e
    ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    def vanishes(props) -> bool:
        v = props.find(f"{ns}vanish") if props is not None else None
        return v is not None and v.get(f"{ns}val", "true").lower() not in ("0", "false", "off")

    # a style can carry the Hidden effect too: every run or paragraph that uses it is hidden
    hidden_styles = set()
    if styles is not None:
        for st in styles.iter(f"{ns}style"):
            if vanishes(st.find(f"{ns}rPr")):
                hidden_styles.add(st.get(f"{ns}styleId"))
    paragraphs, hidden = [], 0
    for p in root.iter(f"{ns}p"):
        parts = []
        pstyle = p.find(f"{ns}pPr/{ns}pStyle")
        para_hidden = pstyle is not None and pstyle.get(f"{ns}val") in hidden_styles
        for r in p.iter(f"{ns}r"):
            text = "".join(t.text or "" for t in r.iter(f"{ns}t"))
            rstyle = r.find(f"{ns}rPr/{ns}rStyle")
            if para_hidden or vanishes(r.find(f"{ns}rPr")) or (rstyle is not None and rstyle.get(f"{ns}val") in hidden_styles):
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
    elif suffix in DRAWIO_SUFFIXES:
        from .drawio import DrawioError, drawio_text
        try:
            text, notes = drawio_text(path.read_bytes(), path.name)
        except DrawioError as e:
            raise DesignInputError(f"{path.name}: {e}") from e
    else:
        raw = path.read_bytes()
        try:
            text, notes = raw.decode("utf-8"), []
        except UnicodeDecodeError:
            text, notes = raw.decode("utf-8", errors="replace"), ["not valid UTF-8: the bytes that could not be read were replaced"]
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


_PLACEHOLDER = re.compile(r"\[(?:todo|tbd|insert|fill|describe|your)[^\]\n]{0,60}\]|<(?:insert|fill|your|describe)[^>\n]{0,60}>|\{\{[^}\n]{1,60}\}\}|\bTBD\b|\bTODO\b", re.IGNORECASE)


def unfilled_placeholders(text: str) -> int:
    return len(_PLACEHOLDER.findall(text))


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
        text = read[0][0]
    else:
        text = "\n\n".join(f"=== file: {f.name} ===\n{t}" for f, (t, _) in zip(files, read))
    if not re.sub(r"=== file: [^\n]*===", "", text).strip():       # nothing but whitespace, or only what was hidden
        raise DesignInputError(f"{path}: no text is left to review" + (f" ({'; '.join(notes)})" if notes else ""))
    holes = unfilled_placeholders(text)
    body = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if holes >= 5 and holes * 2 >= len(body):
        raise DesignInputError(f"{path}: looks like an unfilled template ({holes} placeholders such as [TBD] or {{{{ name }}}} in "
                               f"{len(body)} lines of text); a review of it would only be a review of the template")
    if holes:
        notes.append(f"{holes} unfilled placeholder(s) (TBD, TODO, [insert ...]) left in the design: they are not evidence")
    return text, notes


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
