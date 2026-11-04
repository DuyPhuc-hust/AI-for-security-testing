"""A sink inventory taken by code, so a code-review agent has to account for every dangerous call before it submits.

Idea from VulnHunter (capitalone/VulnHunter, Apache-2.0, `phase1_recon.md` step 1a and `phase2b_verify.md`: a candidate manifest whose
verdict rows must equal the candidates, nothing dropped silently) and llm-sast-scanner (SunWeb3Sec, no LICENSE file: idea only, a pass
that must account for 100% of the sinks as tainted, constant or unreached). Written here from scratch.

Why: the agent reads what SAST flagged and what it chooses to open, so a sink in a file it never looked at is simply absent from the
report ("a miss is silent"). Here code lists every call of a dangerous kind, the agent gives each one a disposition and a reason, and the
gate refuses a submission that leaves one out. The list is a net, not a verdict: a call the regex catches that is harmless is answered
`constant` or `safe` in one line.
"""

from __future__ import annotations

import re
from pathlib import Path

from .code_scan import iter_source_files
from .evidence import split_lines
from .file_rank import rank_files

MAX_SINKS = 80
# kind -> pattern. Calls whose argument is a plain string literal are not listed (a constant query is not a lead); a call with a variable,
# an f-string, a concatenation or a format call is.
_ARG = r"\(\s*(?:f['\"]|[^'\"\s)])"
KINDS: dict[str, re.Pattern] = {
    "sql": re.compile(r"\.(?:execute|executemany|executescript|raw|query)" + _ARG, re.I),
    "command": re.compile(r"\b(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call)|child_process\.(?:exec|execSync|spawn)|"
                          r"Runtime\.getRuntime\(\)\.exec)" + _ARG),
    "code-exec": re.compile(r"(?<![\w.])(?:eval|exec)" + _ARG + r"|\bnew Function\("),
    "deserialization": re.compile(r"\b(?:pickle\.loads?|cPickle\.loads?|marshal\.loads?|yaml\.load|jsonpickle\.decode|unserialize|"
                                  r"ObjectInputStream)\b"),
    "file": re.compile(r"\b(?:send_file|send_from_directory)" + _ARG + r"|(?<![\w.])open" + _ARG + r"|\bos\.(?:remove|unlink|rename)" + _ARG
                       + r"|\bshutil\.(?:rmtree|copy|move)" + _ARG),
    "outbound-request": re.compile(r"\b(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|urlopen|httpx\.(?:get|post)|"
                                   r"axios\.(?:get|post)|fetch)" + _ARG),
    "template": re.compile(r"\b(?:render_template_string|Markup|mark_safe)\(|\.innerHTML\s*=|dangerouslySetInnerHTML"),
    "redirect": re.compile(r"\b(?:redirect|sendRedirect|res\.redirect)" + _ARG),
    "weak-crypto": re.compile(r"\bhashlib\.(?:md5|sha1)\(|\bmd5\(|\brandom\.(?:random|randint|choice)\(|\bMath\.random\(", re.I),
    "cookie": re.compile(r"\bset_cookie\(|\bres\.cookie\(", re.I),
}


def sink_inventory(root: Path, limit: int = MAX_SINKS) -> list[dict]:
    """[{"id": "S001", "kind", "file", "line", "code"}] for every call of a dangerous kind outside comments, the files of highest priority
    first (secai.file_rank), at most `limit`. Empty for a single file that cannot be read."""
    root = root.resolve()
    order = {r["file"]: i for i, r in enumerate(rank_files(root))}
    found = []
    for p in iter_source_files(root) if root.is_dir() else []:
        rel = str(p.relative_to(root))
        for n, line in enumerate(split_lines(p.read_text(encoding="utf-8", errors="replace")), 1):
            code = line.strip()
            if not code or code.startswith(("#", "//", "*", "/*")):
                continue
            kinds = [k for k, rx in KINDS.items() if rx.search(line)]
            if kinds:
                found.append((order.get(rel, 10**6), rel, n, kinds[0], code[:160]))
    found.sort()
    return [{"id": f"S{i:03d}", "kind": k, "file": f, "line": n, "code": c} for i, (_, f, n, k, c) in enumerate(found[:limit], 1)]
