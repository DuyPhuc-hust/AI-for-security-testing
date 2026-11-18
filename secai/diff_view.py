"""A diff as the model should read it: the NEW version of each hunk with its absolute line numbers.

A raw unified diff makes the reviewer count lines from `@@ -a,b +c,d @@` headers to say where a problem is, and the
comment lands a few rows off. Showing each hunk's new side with its real line numbers (and the removed lines apart,
unnumbered) removes that arithmetic. Deletions are kept: deleting a check is a vulnerability, so unlike a token-saving
compressor we never drop a deletion-only hunk.

Design derived from qodo-ai/pr-agent's `decouple_and_convert_to_hunks_with_lines_numbers` in
`pr_agent/algo/git_patch_processing.py` (MIT, (c) 2026 The PR Agent - see THIRD_PARTY_NOTICES.md): the hunk is split into
a numbered "new" side (context + added lines) and an "old" side (removed lines), so the numbering is never disturbed by
deletions. This is a separate, much smaller implementation (it does not use their file objects or settings), with its
own markers and with the deletion rule above.
"""

from __future__ import annotations

import re

from .evidence import split_lines

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
_NO_NEWLINE = "\\ No newline at end of file"


def numbered_hunks(file_diff: str, path: str) -> str:
    """`file_diff` (one file's part of a unified diff) -> text with, per hunk, the new side numbered. Empty when the
    diff has no hunks (a mode change, a binary file)."""
    out: list[str] = []
    new_side: list[str] = []
    removed: list[str] = []
    header = ""
    next_new = 0
    in_hunk = False

    def flush() -> None:
        if not header:
            return
        out.append(header)
        out.append("New version of the hunk (the number is the line in the NEW file; + marks a line this change added):")
        out.extend(new_side or ["  (nothing remains in the new file here)"])
        if removed:
            out.append("Removed by this change:")
            out.extend(removed)

    for line in split_lines(file_diff):
        m = _HUNK.match(line)
        if m:
            if in_hunk:
                flush()
            header, new_side, removed = line, [], []
            next_new, in_hunk = int(m.group(3)), True
            continue
        if not in_hunk or line == _NO_NEWLINE:     # file headers only precede the first hunk of a per-file diff
            continue
        if line.startswith("+"):
            new_side.append(f"{next_new:5d} +{line[1:]}")
            next_new += 1
        elif line.startswith("-"):
            removed.append(f"      -{line[1:]}")
        else:
            new_side.append(f"{next_new:5d}  {line[1:] if line.startswith(' ') else line}")
            next_new += 1
    if in_hunk:
        flush()
    return f"## File: {path}\n" + "\n".join(out) if out else ""


def deleted_files(diff_by_file: dict[str, str]) -> list[str]:
    """Files the change deletes outright. They have no new version to show, but removing a file (an auth module, a
    middleware) can itself be the vulnerability, so the reviewer is told."""
    return sorted(p for p, text in diff_by_file.items() if re.search(r"^deleted file mode", text, re.MULTILINE))
