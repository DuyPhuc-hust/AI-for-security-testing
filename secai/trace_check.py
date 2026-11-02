"""Deterministic check of a verifier's source-to-sink trace before a finding may be called `confirmed`.

Ported from the semantic checks of cloudflare/security-audit-skill's `validate-findings.cjs` (MIT, (c) 2025-2026
Cloudflare, Inc. - see THIRD_PARTY_NOTICES.md): `isSafeRelativeSourcePath` and the trace-order rule (first step
`entrypoint`, last step `sink`, every step between `propagation`; a one-step trace must be an entrypoint or a sink).
Their validator checks a record's shape; the part added here is to check the trace against the real repository: the
file exists inside the project, the line is inside the file, and the code the verifier quoted for that step is
really on (or within a few lines of) that line. A model that says "confirmed" but cannot produce such a trace has not
confirmed anything, so verify.py downgrades it to `needs_validation`.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, Field

from .evidence import split_lines, verify_evidence

_FORBIDDEN_CHARS = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")
_WIN_RESERVED = re.compile(r"^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[1-9]|lpt[1-9])(?:\.|$)", re.IGNORECASE)
MAX_STEPS = 40


class TraceStep(BaseModel):
    kind: Literal["entrypoint", "propagation", "sink"]
    file: str = Field(description="repository-relative path, forward slashes, no '..'")
    line: int = Field(description="1-based line of this step")
    code: str = Field(description="the exact line of code at that position, copied verbatim")
    description: str = Field(default="", description="what happens to the attacker-controlled value here")


def is_safe_relative_path(value: str) -> bool:
    """A repository-relative source path: no absolute or drive paths, no `..`/`.`/empty segments, no backslashes,
    colons, control or invisible characters, no trailing space or dot, no Windows reserved device names."""
    if not isinstance(value, str) or not value or value != value.strip() or _FORBIDDEN_CHARS.search(value):
        return False
    if "\\" in value or ":" in value or value.startswith(("/", "~")) or PurePosixPath(value).is_absolute():
        return False
    return all(seg not in ("", ".", "..") and not re.search(r"[ .]$", seg) and not _WIN_RESERVED.match(seg)
               for seg in value.split("/"))


SLACK = 3             # a trace step may be this many lines off its stated line (the code itself must be where it says)
ANCHOR_SLACK = 10     # and some step must lie this close to the line the finding was reported at


def check_trace(trace: list[TraceStep], root: Path, anchor: tuple[str, int] | None = None) -> list[str]:
    """Problems that stop `trace` from backing a `confirmed` verdict; an empty list means it holds up. `anchor` is the
    (file, line) the finding was reported at: a trace that never touches it proves something else."""
    if not trace:
        return ["no source-to-sink trace was given"]
    if len(trace) > MAX_STEPS:
        return [f"trace has {len(trace)} steps (more than {MAX_STEPS})"]
    problems, root = [], root.resolve()
    if len(trace) == 1:
        if trace[0].kind not in ("entrypoint", "sink"):
            problems.append('a one-step trace must be an "entrypoint" or a "sink"')
    else:
        if trace[0].kind != "entrypoint":
            problems.append(f'step 1 must be the "entrypoint", got "{trace[0].kind}"')
        if trace[-1].kind != "sink":
            problems.append(f'step {len(trace)} must be the "sink", got "{trace[-1].kind}"')
        problems += [f'step {i} must be "propagation", got "{s.kind}"'
                     for i, s in enumerate(trace[1:-1], 2) if s.kind != "propagation"]
    seen = set()
    for i, s in enumerate(trace, 1):
        if (s.file, s.line) in seen:
            problems.append(f"step {i} repeats {s.file}:{s.line}")
        seen.add((s.file, s.line))
        if s.line < 1:
            problems.append(f"step {i}: line must be positive")
        if not is_safe_relative_path(s.file):
            problems.append(f"step {i}: {s.file!r} is not a safe repository-relative path")
            continue
        path = (root / s.file).resolve()
        if not path.is_file() or not path.is_relative_to(root):
            problems.append(f"step {i}: {s.file} is not a file of this project")
            continue
        lines = split_lines(path.read_text(encoding="utf-8", errors="replace"))
        if not 1 <= s.line <= len(lines):
            problems.append(f"step {i}: {s.file} has {len(lines)} lines, no line {s.line}")
            continue
        found, at = verify_evidence(lines, s.line, s.code)
        if not found or abs(at - s.line) > SLACK:
            problems.append(f"step {i}: the quoted code was not found near {s.file}:{s.line}"
                            + (f" (it is at line {at})" if found else ""))
    if anchor and not any(s.file == anchor[0] and abs(s.line - anchor[1]) <= ANCHOR_SLACK for s in trace):
        problems.append(f"no step of the trace is at the reported finding {anchor[0]}:{anchor[1]}")
    return problems


def format_trace(trace: list[TraceStep]) -> str:
    return " -> ".join(f"{s.file}:{s.line} ({s.kind})" for s in trace)
