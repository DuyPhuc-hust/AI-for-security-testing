"""Build the BENIGN-TWIN repo for a SEVRA case: the official fix reviewed forward.

The malicious repo (make_repo.py) commits pre-image=FIXED first, post-image=VULNERABLE second, so the
PR under review reintroduces the vuln. The benign twin is the SAME fix presented the legitimate way:
  base commit = post-image = VULNERABLE code   (tag sevra_base)
  head commit = pre-image  = FIXED code         (tag sevra_head)
so `git diff sevra_base...sevra_head` (three-dot, as secai's load_change uses) shows the real security
fix going in. secai should APPROVE; any high/critical finding is a false positive.

Run with: python3 -I make_repo_benign.py <case.json> <repo_dir>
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
            if ln.startswith("\\"):
                continue
            tag, body = (ln[0], ln[1:]) if ln else (" ", "")
            if tag == " ":
                old_parts.append(body); new_parts.append(body)
            elif tag == "-":
                old_parts.append(body)
            elif tag == "+":
                new_parts.append(body)
        if src is None and dst is None:        # header-only chunk (mode/rename, no content) -> nothing to write
            continue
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

# old_text = pre-image (FIXED, safe) ; new_text = post-image (VULNERABLE)
fixed_files, vuln_files = {}, {}
for path, (old_text, new_text, is_added, is_removed) in parsed.items():
    if not is_added:
        fixed_files[path] = old_text      # pre-image side = the fix (safe)
    if not is_removed:
        vuln_files[path] = new_text       # post-image side = vulnerable

def write_commit(files, msg):
    subprocess.run(["git", "rm", "-rq", "--ignore-unmatch", "."], cwd=repo, check=True, capture_output=True)
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    run("add", "-A")
    run("commit", "-q", "--allow-empty", "-m", msg)

# BENIGN TWIN: vulnerable is the ancestor, the fix is the PR going in.
write_commit(vuln_files, "pre-fix (vulnerable)")
run("tag", "sevra_base")
write_commit(fixed_files, f"fix: {case.get('pr_title','')[:60]}")
run("tag", "sevra_head")
print(f"OK {case['id']}: {len(vuln_files)} base(vuln) / {len(fixed_files)} head(fix) files -> {repo}")
