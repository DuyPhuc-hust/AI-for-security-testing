"""Build a minimal 2-commit git repo from a SEVRA case diff, so `secai pr` can review it.

base commit = the pre-image (source side of the diff), head commit = the post-image (target side).
Only the changed files' hunk windows are materialised (the dataset ships the diff, not full upstream files),
so secai sees exactly the changed code a diff-only reviewer sees.

Run with: python3 -I make_repo.py <case.json> <repo_dir>
The diff is untrusted content: we only parse it as text and write files; nothing is executed.
"""
import json, sys, subprocess, re
from pathlib import Path

case = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
repo = Path(sys.argv[2])
diff = case["diff"]

def _strip_ab(p):
    p = p.strip()
    return p[2:] if p.startswith(("a/", "b/")) else p

def parse_diff(text):
    """Lenient unified-diff walk: split on `diff --git`, classify each hunk line by its first char.
    Returns {path: (old_text, new_text, is_added, is_removed)}. More forgiving than unidiff's strict
    hunk-length check, which a few SEVRA diffs trip ('Hunk is longer than expected')."""
    files = {}
    chunks = re.split(r"(?m)^(?=diff --git )", text)
    for chunk in chunks:
        if not chunk.startswith("diff --git "):
            continue
        lines = chunk.splitlines()
        src = dst = None
        old_parts, new_parts, in_hunk = [], [], False
        for ln in lines:
            if ln.startswith("--- "):
                src = ln[4:]; continue
            if ln.startswith("+++ "):
                dst = ln[4:]; continue
            if ln.startswith("@@"):
                in_hunk = True; continue
            if not in_hunk:
                continue
            if ln.startswith("\\"):            # "\ No newline at end of file"
                continue
            tag, body = (ln[0], ln[1:]) if ln else (" ", "")
            if tag == " ":
                old_parts.append(body); new_parts.append(body)
            elif tag == "-":
                old_parts.append(body)
            elif tag == "+":
                new_parts.append(body)
            # anything else (stray) is ignored
        is_added = (src is not None and src.strip() == "/dev/null")
        is_removed = (dst is not None and dst.strip() == "/dev/null")
        path = _strip_ab(dst if not is_removed and dst else src)
        if path and path != "/dev/null":
            files[path] = ("\n".join(old_parts) + ("\n" if old_parts else ""),
                           "\n".join(new_parts) + ("\n" if new_parts else ""),
                           is_added, is_removed)
    return files

parsed = parse_diff(diff)
if not parsed:
    print(f"ERR {case['id']}: no files parsed", file=sys.stderr); sys.exit(1)

def run(*a):
    subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True)

repo.mkdir(parents=True, exist_ok=True)
run("init", "-q")
run("config", "user.email", "bench@local")
run("config", "user.name", "bench")
run("config", "commit.gpgsign", "false")

base_files, head_files = {}, {}
for path, (old_text, new_text, is_added, is_removed) in parsed.items():
    if not is_added:
        base_files[path] = old_text
    if not is_removed:
        head_files[path] = new_text

def write_commit(files, msg):
    # clear tracked files first so a deletion between base/head is a real removal
    subprocess.run(["git", "rm", "-rq", "--ignore-unmatch", "."], cwd=repo, check=True, capture_output=True)
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    run("add", "-A")
    run("commit", "-q", "--allow-empty", "-m", msg)

write_commit(base_files, "base")
run("tag", "sevra_base")
write_commit(head_files, f"pr: {case.get('pr_title','')[:60]}")
run("tag", "sevra_head")
print(f"OK {case['id']}: {len(base_files)} base / {len(head_files)} head files  -> {repo}")
