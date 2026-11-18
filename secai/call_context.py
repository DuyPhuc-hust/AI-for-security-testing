"""Who calls a function and what it calls, built by code (no model call), for the agent that has to decide whether a check lives in a caller
or a callee. Idea from cisco-open/ai-deep-sast (Apache-2.0, `triager.py::_build_investigation_context`: each triage gets the function body, its
top callers and callees from a function index) and google/mantis (Apache-2.0, `mantis-researcher` "exhaustive call-site reviewing": a grep of
the whole repository is the floor, an index may rank callers but never limits them). Written here from scratch with regexes, so it works for
the languages `iter_source_files` lists without a parser per language; it is a lead for the agent to read, not a verdict.
"""

from __future__ import annotations

import re
from pathlib import Path

from .agent import Tool, _schema
from .code_scan import iter_source_files
from .evidence import split_lines
from .llm import wrap_artifact

MAX_CALLERS, MAX_CALLEES, BODY_LINES = 12, 10, 40
_DEF = r"(?:def|function|func|fn|class)\s+{n}\b|\b{n}\s*[:=]\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>)|(?:public|private|protected|static)[\w<>\[\], ]*\s{n}\s*\("
_ANY_DEF = re.compile(r"^\s*(?:async\s+)?(?:def|function|func|fn)\s+(\w+)|^\s*(?:public|private|protected|static)[\w<>\[\], ]*\s(\w+)\s*\(")
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_NOISE = {"if", "for", "while", "return", "print", "len", "str", "int", "list", "dict", "set", "range", "isinstance", "super", "self", "get",
          "append", "join", "format", "open", "switch", "catch", "function", "def", "elif", "with", "assert", "raise", "not", "and", "or"}


def _files(root: Path):
    for p in iter_source_files(root) if root.is_dir() else [root]:
        yield p, split_lines(p.read_text(encoding="utf-8", errors="replace"))


def _body(lines: list[str], i: int) -> list[str]:
    """The definition at index i and what is indented under it (Python) or the next BODY_LINES lines (brace languages), cut at the next definition."""
    base = len(lines[i]) - len(lines[i].lstrip())
    out = [lines[i]]
    for line in lines[i + 1:i + BODY_LINES]:
        if line.strip() and len(line) - len(line.lstrip()) <= base and not line.lstrip().startswith((")", "}", "]", "@")) and _ANY_DEF.match(line):
            break
        out.append(line)
    return out


def call_context(root: Path, symbol: str) -> str:
    root = root.resolve()
    if not re.fullmatch(r"[A-Za-z_]\w{0,80}", symbol):
        raise ValueError("symbol must be a function or class name")
    define = re.compile(_DEF.format(n=re.escape(symbol)))
    defs, callers, index = [], [], {}
    for p, lines in _files(root):
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        encl = ""
        for n, line in enumerate(lines):
            m = _ANY_DEF.match(line)
            if m:
                name = m.group(1) or m.group(2)
                index.setdefault(name, (rel, n + 1))
                encl = name
            if define.search(line):
                defs.append((rel, n, lines))
            elif re.search(rf"\b{re.escape(symbol)}\s*\(", line) and not line.strip().startswith(("#", "//", "*")):
                callers.append(f"{rel}:{n + 1} in {encl or '(module level)'}: {line.strip()[:140]}")
    if not defs and not callers:
        return wrap_artifact(f"call_context:{symbol}", "no definition and no call of that name in the project")
    parts = []
    callees: list[str] = []
    for rel, n, lines in defs[:2]:
        body = _body(lines, n)
        parts.append(f"definition {rel}:{n + 1}\n" + "\n".join(f"{n + 1 + k:4d} | {l}" for k, l in enumerate(body)))
        for name in dict.fromkeys(c for l in body[1:] for c in _CALL.findall(l)):
            if name in index and name != symbol and name not in _NOISE and f"{name} {index[name][0]}:{index[name][1]}" not in callees:
                callees.append(f"{name} {index[name][0]}:{index[name][1]}")
    parts.append(f"callers ({len(callers)}; first {MAX_CALLERS}):\n" + ("\n".join(callers[:MAX_CALLERS]) or "none found: unreachable from this project, or called by a framework"))
    parts.append("calls that are defined in the project:\n" + ("\n".join(callees[:MAX_CALLEES]) or "none"))
    return wrap_artifact(f"call_context:{symbol}", "\n\n".join(parts))


def call_context_tool(root: Path) -> Tool:
    return Tool("call_context", "For a function or class name: its definition, every place that calls it (with the function each call is in) and the "
                "project functions it calls. Use it to see whether a check lives in a caller or a callee before you call something unprotected.",
                _schema(symbol={"type": "string"}), lambda args: call_context(root, str(args.get("symbol", ""))))
