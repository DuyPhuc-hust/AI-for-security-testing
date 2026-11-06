"""Which files a code-review agent should read first, decided by code before the agent spends its budget.

After Clearwing's ranker (Lazarus-AI/clearwing, MIT, `sourcehunt/ranker.py`; rewritten here, not copied): a file's priority is
`0.5 * surface + 0.2 * influence + 0.3 * reach`, each 1 to 5.
- surface:   how much attacker-facing or dangerous code the file holds (routes, request input, queries, commands, crypto, auth words);
- influence: how many other files import it ("bugs in boring files that propagate widely");
- reach:     5 for a file that declares an entry point, 3 for one an entry-point file imports, else 1; a file SAST flagged counts as 5.
No model call: the list is a hint of where to look first (the agent still decides), and what the agent has not opened by the time it
submits is listed by the coverage gate in this order, so the floor of files it must read is the highest-priority ones.
"""

from __future__ import annotations

import re
from pathlib import Path

from .code_scan import iter_source_files

_ENTRY = re.compile(r"@\w*\.?(?:route|get|post|put|delete|patch|api_view)\b|\bapp\.(?:get|post|put|delete|patch|use)\(|\brouter\.\w+\(|"
                    r"@(?:Request|Get|Post|Put|Delete)Mapping|\bdef\s+(?:do_GET|do_POST)\b|\bpath\(|\burl\(|"
                    # Go, PHP (Laravel), Ruby (Rails routes), ASP.NET, Rust (actix, axum), Kotlin (ktor)
                    r"\bhttp\.(?:HandleFunc|Handle)\(|\b(?:r|e|g|router|mux|app)\.(?:GET|POST|PUT|DELETE|PATCH|Handle|HandleFunc)\(|\bRoute::(?:get|post|put|delete|patch|any|resource)\(|"
                    r"^\s*(?:get|post|put|patch|delete|resources?|namespace)\s+['\":]|\[(?:Http(?:Get|Post|Put|Delete|Patch)|Route|ApiController)\b|"
                    r"#\[(?:get|post|put|delete|route)\(|\.route\(\s*\"|\bfun\s+\w+\([^)]*ApplicationCall", re.I | re.M)
_SURFACE = {
    "input": re.compile(r"\brequest\.(?:args|form|json|data|files|values|cookies|headers|get_json)|\breq\.(?:body|query|params)|\$_(?:GET|POST|REQUEST|COOKIE|FILES)|"""
                 r"""\br\.(?:URL|FormValue|PostFormValue|Header)\b|\bc\.(?:Query|Param|PostForm|DefaultQuery)\(|\bparams\[|\bRequest\.(?:Query|Form|Params|Headers|Cookies)\b|"""
                 r"""\bgetParameter\(|@(?:RequestParam|PathVariable|RequestBody)\b|\bcall\.receive|\bweb::(?:Query|Path|Json|Form)\b""", re.I),
    "query": re.compile(r"\b(?:execute|executemany|raw|query)\s*\(|\bselect\s.+\sfrom\b|\binsert\s+into\b|\bupdate\s+\w+\s+set\b", re.I),
    "command": re.compile(r"\b(?:os\.system|subprocess|popen|eval|exec|child_process|runtime\.exec)\b", re.I),
    "files": re.compile(r"\b(?:send_file|send_from_directory|open|readfile|file_get_contents|unlink|rmtree)\s*\(", re.I),
    "auth": re.compile(r"\b(?:login|logout|password|passwd|session|jwt|token|permission|role|is_admin|csrf|cookie|authorize|authenticate)\b", re.I),
    "crypto": re.compile(r"\b(?:md5|sha1|hashlib|hmac|encrypt|decrypt|cipher|random|secret_key|bcrypt|pickle|yaml\.load)\b", re.I),
}
_IMPORT = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w., ]+)|(?:const|let|var)\s+.*require\(['\"]\.{0,2}/?([\w./-]+)['\"]\)|"
                     r"import\s+.*from\s+['\"]\.{0,2}/?([\w./-]+)['\"]|"
                     # Java/Kotlin/C# (`using X;`), PHP, Ruby, Go, Rust
                     r"(?:using|import)\s+(?:static\s+)?([\w.]+)\s*;?\s*$|(?:require|include)(?:_once|_relative)?\s*\(?\s*['\"]([\w./-]+?)(?:\.php|\.rb)?['\"]|"
                     r"^\s*(?:import\s+)?(?:\w+\s+)?\"([\w./-]+)\"\s*$|(?:pub\s+)?(?:use|mod)\s+(?:crate::)?(\w+))", re.M)


def _band(n: int, cuts=(1, 3, 6, 12)) -> int:
    """1 to 5 from a count."""
    return 1 + sum(n >= c for c in cuts)


def rank_files(root: Path, flagged: list[str] = ()) -> list[dict]:
    """[{"file", "priority", "surface", "influence", "reach"}] for the project's source files, highest priority first."""
    root = root.resolve()
    files = {str(p.relative_to(root)): p.read_text(encoding="utf-8", errors="replace") for p in iter_source_files(root)} \
        if root.is_dir() else {}
    stem = {Path(f).stem: f for f in files}
    imported_by: dict[str, set[str]] = {f: set() for f in files}
    for f, text in files.items():
        for m in _IMPORT.finditer(text):
            for name in filter(None, m.groups()):
                for part in re.split(r"[,\s]+", name):
                    target = stem.get(part.split(".")[-1].split("/")[-1])
                    if target and target != f:
                        imported_by[target].add(f)
    entry_files = {f for f, text in files.items() if _ENTRY.search(text)}
    rows = []
    for f, text in files.items():
        hits = sum(len(rx.findall(text)) for rx in _SURFACE.values()) + 2 * len(_ENTRY.findall(text))
        reach = 5 if f in entry_files or f in flagged else 3 if imported_by[f] & entry_files else 1
        surface, influence = _band(hits), _band(len(imported_by[f]), (1, 2, 3, 5))
        rows.append({"file": f, "priority": round(0.5 * surface + 0.2 * influence + 0.3 * reach, 2),
                     "surface": surface, "influence": influence, "reach": reach})
    return sorted(rows, key=lambda r: (-r["priority"], r["file"]))
