"""Stage 2 - AI source code review.

Pipeline:
  1. Run classic SAST tools (Semgrep, Bandit) and normalise their findings.
  2. Per source file, Claude reads the full file plus the tool findings and
     (a) maps the attack surface: entry points, their auth checks, inputs, sinks,
     (b) triages each finding as true/false positive with a fix, and
     (c) reports vulnerabilities the tools missed (e.g. broken access control).
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .paths import DATA_ROOT
from .evidence import split_lines, verify_evidence
from .hints import hints_block
from . import ledger as cov
from .hunters import hunt_file
from .llm import NOISE_RULES, UNTRUSTED_NOTE, LLMRefusal, LLMTruncated, StructuredLLM, wrap_artifact
from .languages import classify_files
from .models import Finding, FilterBatch, NewIssue, PolicyResult, ThreatCheck, ThreatModel, TriageBatch

# (no list of suffixes: whether a file is source code, and in which language, is read from the file by secai/languages.py)
# third-party code is not the project's own: dependencies (vendor/, composer, bower) and installed packages
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "vendor", "third_party",
             "bower_components", "site-packages"}
MAX_FILE_CHARS = 60_000  # larger files are reported as skipped, never truncated
HARNESS_FILE = "secai_harness.py"  # test harness shipped with a target, not part of the review
INFRA_FILES = {HARNESS_FILE, "secai_target_start.py"}  # secai's own test-infra files, never reviewed

LOCAL_RULES = DATA_ROOT / "rules"
# High-recall, low-precision taint rules; loaded when an LLM filters the results (see rules-candidates/python-taint.yaml).
CANDIDATE_RULES = DATA_ROOT / "rules-candidates"

_SEMGREP_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_BANDIT_SEV = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


@dataclass
class ScanResult:
    target: str
    findings: list[Finding]
    files_scanned: list[str]
    skipped_files: list[str] = field(default_factory=list)
    tool_errors: list[str] = field(default_factory=list)
    refused_files: list[str] = field(default_factory=list)  # files the model declined to analyse
    entry_points: list[dict] = field(default_factory=list)
    checklist: list[PolicyResult] = field(default_factory=list)
    exclusions: dict[str, int] = field(default_factory=dict)   # reason -> count, when exclusion rules ran
    ledger: list[dict] = field(default_factory=list)           # coverage units (secai/ledger.py)
    threat_coverage: list[dict] = field(default_factory=list)  # design threat -> what the code review found
    verification: dict[str, int] = field(default_factory=dict)  # verdict counts when --verify was used
    const_flow: dict = field(default_factory=dict)             # findings checked and refuted by secai/const_flow.py (a constant argument on every path)
    retriage: dict = field(default_factory=dict)               # agent review: tool findings the per-file triage call demoted (agents.retriage_tool_findings)
    sink_coverage: dict = field(default_factory=dict)          # agent review: sinks listed by code vs accounted for (secai/sinks.py)


# --------------------------------------------------------------------------
# SAST runners
# --------------------------------------------------------------------------

MINIFIED_LINE = 2000          # a source line this long is machine output, not something a person wrote or reviews
MINIFIED_MEAN_LINE = 300      # ...or a file of more than a few KB whose lines average this many characters
_BUNDLE_NAME = re.compile(r"\.(?:min|bundle|packed)\.(?:js|mjs|cjs|css)$|[.-](?:umd|esm)\.js$", re.I)


def is_bundled(path: Path) -> bool:
    """A minified or bundled file (jquery.min.js, a Google Charts loader, a webpack bundle). Rules and a model reading it only report
    the library's own code (eval, Math.random, child_process in a vendored dependency), never the project's: measured on
    we45/Vulnerable-Flask-App, a 110 KB minified loader.js gave 15 of the 43 findings. Judged by name, then by the shape of the text."""
    if path.suffix not in {".js", ".mjs", ".cjs", ".ts", ".css"}:
        return False
    if _BUNDLE_NAME.search(path.name):
        return True
    try:
        head = path.read_bytes()[:400_000].decode("utf-8", errors="replace")
    except OSError:
        return False
    lines = head.split("\n")
    return max((len(x) for x in lines), default=0) > MINIFIED_LINE or (len(head) > 5000 and len(head) / max(1, len(lines)) > MINIFIED_MEAN_LINE)


def iter_source_files(root: Path) -> list[Path]:
    from .polyglot import is_code
    candidates = [p for p in sorted(root.rglob("*")) if p.is_file() and p.name not in INFRA_FILES and not (SKIP_DIRS & set(p.parts))]
    detected = classify_files(candidates)
    return [p for p in candidates if p in detected and is_code(detected[p]) and not is_bundled(p)]


def _snippet(root: Path, rel: str, line: int, context: int = 1) -> str:
    try:
        lines = split_lines((root / rel).read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""
    lo, hi = max(0, line - 1 - context), min(len(lines), line + context)
    return "\n".join(lines[lo:hi])


def _norm_cwe(value) -> str | None:
    if value is None:
        return None
    m = re.search(r"CWE-?(\d+)", str(value))
    if m:
        return f"CWE-{m.group(1)}"
    return f"CWE-{value}" if str(value).isdigit() else None


def parse_semgrep(data: dict, root: Path) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        try:
            rel = str(Path(r["path"]).resolve().relative_to(root))
        except ValueError:
            continue  # a symlink or similar let the tool resolve a path outside root - not ours to report
        line = r["start"]["line"]
        cwe = r.get("extra", {}).get("metadata", {}).get("cwe")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else None
        out.append(Finding(
            id="",
            source="semgrep",
            rule_id=r["check_id"].split(".")[-1],
            file=rel,
            line=line,
            severity=_SEMGREP_SEV.get(r.get("extra", {}).get("severity", ""), "medium"),
            message=r.get("extra", {}).get("message", "").strip(),
            cwe=_norm_cwe(cwe),
            snippet=_snippet(root, rel, line),
        ))
    return out


# Bandit labels every eval/exec CWE-78 (OS command injection). That is wrong - they run attacker-supplied code, not a
# shell command - and it matters here: CWE hints and the policy mapping are keyed by CWE, so the model was handed
# guidance about shell commands for a code-injection finding. B102 exec_used and B307 eval -> CWE-94.
_BANDIT_CWE_OVERRIDE = {"B102": "CWE-94", "B307": "CWE-94"}


# B401-B415 are Bandit's "blacklist import" checks: the finding is the `import subprocess` / `import pickle` line itself, an informational "consider the
# security implications", not a weakness. Reported as a finding (CWE-78 for subprocess) it flags every file that merely imports the module, safe or not
# (measured on OWASP Benchmark for Python: 0 of those hits told a vulnerable file from its safe twin). The dangerous CALLS are still reported by B602/B603,
# B301, B307 and the local rules.
_BANDIT_IMPORT_CHECKS = {f"B4{n:02d}" for n in range(1, 16)}


def parse_bandit(data: dict, root: Path) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        if r.get("test_id") in _BANDIT_IMPORT_CHECKS:
            continue
        try:
            rel = str(Path(r["filename"]).resolve().relative_to(root))
        except ValueError:
            continue  # a symlink or similar let the tool resolve a path outside root - not ours to report
        out.append(Finding(
            id="",
            source="bandit",
            rule_id=f'{r["test_id"]}:{r["test_name"]}',
            file=rel,
            line=r["line_number"],
            severity=_BANDIT_SEV.get(r.get("issue_severity", ""), "medium"),
            message=r.get("issue_text", ""),
            cwe=_BANDIT_CWE_OVERRIDE.get(r["test_id"]) or _norm_cwe((r.get("issue_cwe") or {}).get("id")),
            snippet=_snippet(root, rel, r["line_number"]),
        ))
    return out


def run_semgrep(root: Path, config: str | None, candidates: bool = False,
                obey_suppressions: bool = True) -> tuple[list[Finding], str | None]:
    cfgs = [config] if config else [str(LOCAL_RULES)] + ([str(CANDIDATE_RULES)] if candidates else [])
    # --no-git-ignore: semgrep otherwise only scans files git-tracked in whatever repo happens to contain
    # `root` and respects that repo's .gitignore - nothing to do with the TARGET being reviewed. secai's own
    # web app extracts uploaded projects under a data dir that sits inside secai's own git-ignored data/
    # (see .gitignore), so without this flag every web-uploaded project was silently semgrep-scanning zero
    # files (falling back to bandit-only with no warning, since semgrep itself reports "success, 0 findings").
    cmd = ["semgrep", "scan", *[a for c in cfgs for a in ("--config", c)], "--no-git-ignore", "--json", "--quiet",
           "--metrics=off", *([] if obey_suppressions else ["--disable-nosem"]), str(root)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except FileNotFoundError:
        return [], "semgrep not installed"
    except subprocess.TimeoutExpired:
        return [], "semgrep timed out"
    try:
        return parse_semgrep(json.loads(proc.stdout), root), None
    except (json.JSONDecodeError, KeyError) as e:
        return [], f"semgrep output unreadable ({e}): {proc.stderr[:300]}"


def run_bandit(root: Path, obey_suppressions: bool = True) -> tuple[list[Finding], str | None]:
    cmd = [sys.executable, "-m", "bandit", "-r", str(root), "-f", "json", "-q",
           "-x", ",".join(str(root / d) for d in SKIP_DIRS), *([] if obey_suppressions else ["--ignore-nosec"])]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return [], "bandit timed out"
    try:
        return parse_bandit(json.loads(proc.stdout), root), None
    except (json.JSONDecodeError, KeyError) as e:
        return [], f"bandit output unreadable ({e}): {proc.stderr[:300]}"


def _dedupe_key(f: Finding) -> tuple:
    return (f.file, f.line, f.cwe or f.rule_id)


def _merge_duplicate(dup: Finding, into: Finding) -> None:
    """Fold `dup` into the finding already kept for the same (file, line, cwe-or-rule_id): its source and rule_id
    are recorded, the kept finding (and its id, verdict, etc.) stays as-is."""
    into.source = "+".join(sorted(set(into.source.split("+")) | {dup.source}))
    into.rule_id = f"{into.rule_id}, {dup.rule_id}"


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Merge findings that different tools report for the same file/line/CWE."""
    merged: dict[tuple, Finding] = {}
    for f in findings:
        key = _dedupe_key(f)
        if key in merged:
            _merge_duplicate(f, merged[key])
        else:
            merged[key] = f.model_copy()
    out = sorted(merged.values(), key=lambda f: (f.file, f.line))
    for i, f in enumerate(out, 1):
        f.id = f"F{i:03d}"
    return out


def add_variant_findings(findings: list[Finding], candidates: list[Finding]) -> list[Finding]:
    """Merge variant-search candidates (secai/variant_search.py) into an already-triaged findings list, using the
    same (file, line, cwe-or-rule_id) de-duplication key and merge as `dedupe()` - a variant landing on the exact
    same place as an existing finding (its own base finding, another finding, or another variant already added
    this call) is folded into it instead of reported twice. Unlike `dedupe()`, this never renumbers or replaces an
    id already in `findings`: those ids may already be referenced elsewhere in the report (entry points, the
    coverage ledger, the policy checklist), so only genuinely new candidates get a fresh id, appended at the end."""
    kept: dict[tuple, Finding] = {_dedupe_key(f): f for f in findings}
    out = list(findings)
    next_n = len(findings) + 1
    for c in candidates:
        key = _dedupe_key(c)
        prev = kept.get(key)
        if prev is not None:
            _merge_duplicate(c, prev)
            continue
        c.id = f"F{next_n:03d}"
        next_n += 1
        kept[key] = c
        out.append(c)
    return out


# --------------------------------------------------------------------------
# LLM triage
# --------------------------------------------------------------------------

TRIAGE_SYSTEM = f"""You are an expert application security engineer reviewing source
code. You receive one source file (with line numbers) and the findings that static
analysis tools reported in it.

0. Read the whole file first and list its entry points (routes, CLI commands,
   message handlers): the auth check each enforces, the user-controlled inputs,
   and the sensitive sinks they reach. Use this map for the steps below.
1. For EVERY tool finding return a verdict:
   - true_positive: exploitable or a real weakness given how the code is used.
   - false_positive: not a vulnerability in this context (explain why, e.g. the
     value is constant, the hash is not used for security, input is validated).
   - uncertain: depends on code you cannot see.
   Re-assess severity in context and give a concrete fix for true positives.
2. In new_issues, report real vulnerabilities in this file that the tools did NOT
   report - especially logic flaws SAST misses: missing authentication or
   authorization, IDOR, business-logic abuse, insecure defaults. Use the exact
   line number and copy verbatim, into evidence, the single line of code that
   shows the weakness. Do not repeat tool findings and do not report style issues.

{NOISE_RULES}

{UNTRUSTED_NOTE}"""

FILTER_SYSTEM = f"""You are a sceptical senior security reviewer giving candidate findings
a second look before they reach a developer. A false alarm costs developer time and
trust, so be conservative, but do not dismiss a real weakness.

For EVERY candidate decide keep or drop:
- Keep only if you can state concrete conditions under which an attacker exploits it
  in THIS code: attacker-controlled input reaches the dangerous operation, and nothing
  on the path (framework protection, validation, authorisation, constant values) stops it.
- Drop if it is unreachable, test or example code, protected elsewhere, or a theoretical
  best-practice issue with no realistic exploitation path.
- A missing control (no authentication, authorisation or throttling) counts as exploitable
  when the sensitive action is reachable without it.
- confidence is the probability (0.0-1.0) that the finding is a real vulnerability.
  Give one short, specific reason.

{UNTRUSTED_NOTE}"""


def _numbered(text: str) -> str:
    return "\n".join(f"{i:4d} | {line}" for i, line in enumerate(split_lines(text), 1))


THREAT_NOTE = ("\n\nThreat-driven review: the design's threat model lists threats (below). For EVERY threat return one "
               "threat_checks entry saying whether THIS file realises it (confirmed_in_code), contains the control "
               "that stops it (mitigated), or is irrelevant to it (not_in_this_file). Cite file:line. A threat "
               "realised in code and not already a tool finding is a new_issue.")


def threats_block(threats: ThreatModel | None) -> str:
    if threats is None or not threats.threats:
        return ""
    items = [{"id": t.id, "stride": t.stride, "component": t.component, "title": t.title,
              "how": t.description[:300]} for t in threats.threats]
    return "# Threats from the design's threat model (to check in this file)\n" + json.dumps(items) + "\n\n"


_THREAT_RANK = {"confirmed_in_code": 2, "mitigated": 1, "not_in_this_file": 0}


def summarize_threat_checks(threats: ThreatModel | None, checks: list[tuple[str, ThreatCheck]]) -> list[dict]:
    """Per-file ThreatChecks -> one row per design threat: the strongest thing any file showed. A threat no file
    confirmed or mitigated is `not_found_in_code`: the design names it, the review could not tie it to code -
    a gap to look at, not proof of safety."""
    if threats is None:
        return []
    valid = {t.id: t for t in threats.threats}
    rows = {tid: {"threat_id": tid, "title": t.title, "stride": t.stride, "severity": t.severity,
                  "status": "not_found_in_code", "evidence": [], "files": []} for tid, t in valid.items()}
    for rel, c in checks:
        row = rows.get(c.threat_id)
        if row is None or c.status == "not_in_this_file":
            continue
        if _THREAT_RANK[c.status] > _THREAT_RANK.get(row["status"], -1):
            row["status"] = c.status
        row["files"].append(rel)
        if c.evidence:
            row["evidence"].append(f"{c.status}: {c.evidence}")
    return list(rows.values())


def _issue_to_finding(issue: NewIssue, fid: str, source: str, root: Path, rel: str, lines: list[str]) -> Finding:
    """An LLM-reported issue -> a Finding, with the quoted evidence checked against the file (and the line number
    corrected when the quote is found a few lines away)."""
    verified, line = verify_evidence(lines, issue.line, issue.evidence)
    rationale = issue.rationale + (f" (line corrected from {issue.line} by evidence check)"
                                   if verified and line != issue.line else "")
    return Finding(id=fid, source=source, rule_id=issue.title, file=rel, line=line, severity=issue.severity,
                   message=issue.title, cwe=_norm_cwe(issue.cwe), snippet=_snippet(root, rel, line),
                   verdict="true_positive", rationale=rationale, fix=issue.fix, evidence=issue.evidence,
                   evidence_verified=verified)


def _is_duplicate_place(file: str, line: int, cwe: str | None, f: Finding, window: int = 3) -> bool:
    """`f` names the same weakness (CWE) in the same file within a few lines."""
    return f.file == file and abs(f.line - line) <= window and bool(cwe) and f.cwe == cwe


def _is_duplicate(issue: NewIssue, rel: str, findings: list[Finding], window: int = 3) -> bool:
    """Already reported in this file by triage, a tool or another hunter: same CWE within a few lines."""
    cwe = _norm_cwe(issue.cwe)
    return any(f.file == rel and abs(f.line - issue.line) <= window and (f.cwe == cwe or f.message == issue.title)
               for f in findings)


def _prior_covered(prior: list[dict] | None, rel: str, cls: str, source: str) -> bool:
    """True when the previous run covered (file, class) completely and the file is byte-identical now."""
    mine = [u for u in prior or [] if u.get("file") == rel and u.get("attack_class") == cls
            and u.get("status") != "not_applicable"]
    fp = cov.fingerprint(source)
    return bool(mine) and all(u.get("status") == "covered" and u.get("source_fingerprint") == fp for u in mine)


def triage_file(rel: str, source: str, findings: list[Finding], llm: StructuredLLM,
                threats: ThreatModel | None = None, numbered: str | None = None, note: str = "") -> TriageBatch:
    tool_findings = [
        {"finding_id": f.id, "tool": f.source, "rule": f.rule_id, "line": f.line,
         "cwe": f.cwe, "message": f.message}
        for f in findings
    ]
    user = (
        hints_block(f.cwe for f in findings)
        + threats_block(threats)
        + note
        + f"Tool findings for {rel}:\n{json.dumps(tool_findings, indent=2)}\n\n"
        + wrap_artifact(rel, numbered if numbered is not None else _numbered(source))
    )
    return llm.structured(TRIAGE_SYSTEM + (THREAT_NOTE if threats and threats.threats else ""), user, TriageBatch)


def triage_checkpointed(rel: str, source: str, findings: list[Finding], llm: StructuredLLM,
                        threats: ThreatModel | None, checkpoint: Path | None,
                        numbered: str | None = None, note: str = "") -> TriageBatch:
    """`triage_file` with a per-file result cache, so a long review that dies midway (quota, network) resumes where it
    stopped instead of paying for every file again. The key covers everything the answer depends on - the file, the
    findings and threats shown with it, the model and the prompt - so a stale entry can never be reused for a changed
    input; a refusal or any error is not cached. `numbered`/`note` (from `triage_large_file`, for one window of a
    file too large to read whole) go in the key in place of the full `source`, so each window of a large file gets
    its own cache entry."""
    if checkpoint is None:
        return triage_file(rel, source, findings, llm, threats, numbered, note)
    # every field that actually reaches the prompt (tool_findings includes f.source; threats_block includes
    # stride/component/title/description, not just the id) has to be in the key, or a changed threat/finding
    # with the same id and line replays a stale answer instead of asking the model again
    material = json.dumps([rel, numbered if numbered is not None else source, note,
                           [(f.id, f.line, f.cwe, f.rule_id, f.message, f.source) for f in findings],
                           [(t.id, t.stride, t.component, t.title, t.description[:300]) for t in threats.threats] if threats else [],
                           getattr(llm, "model", ""), TRIAGE_SYSTEM], ensure_ascii=False)
    path = checkpoint / f"{hashlib.sha256(material.encode()).hexdigest()[:32]}.json"
    try:
        return TriageBatch.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    batch = triage_file(rel, source, findings, llm, threats, numbered, note)
    checkpoint.mkdir(parents=True, exist_ok=True)
    path.write_text(batch.model_dump_json(), encoding="utf-8")
    return batch


def code_windows(source: str, limit: int | None = None) -> list[tuple[int, int, str]]:
    """A file too large for one call to read whole, cut into consecutive (first_line, last_line, numbered_text)
    windows at most `limit` characters each (default MAX_FILE_CHARS), split at LINE boundaries so every window's
    numbering stays the real, absolute line number of the file - `NewIssue.line`, evidence verification and
    snippets all key off that real line, never a number local to one window. A single line longer than `limit`
    still gets its own window rather than being cut mid-line. The same idea `design_review.design_windows` and
    the threat-model chunking already use for a long document; module 4 (code/PR review) had never had it - a
    source file over `MAX_FILE_CHARS` was simply never reviewed at all (`scan_code`'s `skipped_files`)."""
    limit = limit or MAX_FILE_CHARS
    lines = split_lines(source)
    windows: list[tuple[int, int, str]] = []
    start = 0
    while start < len(lines):
        end, size = start, 0
        while end < len(lines):
            piece = len(lines[end]) + 8        # the "NNNN | " numbering prefix and a newline, roughly
            if end > start and size + piece > limit:
                break
            size += piece
            end += 1
        windows.append((start + 1, end, "\n".join(f"{i:4d} | {lines[i - 1]}" for i in range(start + 1, end + 1))))
        start = end
    return windows


def _merge_triage_batches(batches: list[TriageBatch]) -> TriageBatch:
    """One TriageBatch from the per-window batches `triage_large_file` collected for one file. `entry_points` and
    `new_issues` simply concatenate: each window is shown only its own line range, so lines (and so entry points
    and issues) never collide between windows. `verdicts` concatenate too, deduplicated by finding_id (a tool
    finding is only ever shown to the one window its line falls in, so this is just a safety net). `threat_checks`
    keep the strongest status seen for each threat_id (`confirmed_in_code` > `mitigated` > `not_in_this_file`):
    every window is asked about every threat given, and answers `not_in_this_file` for most of them, since the
    relevant code usually sits in a different window."""
    entry_points = [ep for b in batches for ep in b.entry_points]
    new_issues = [i for b in batches for i in b.new_issues]
    verdicts, seen = [], set()
    for b in batches:
        for v in b.verdicts:
            if v.finding_id not in seen:
                seen.add(v.finding_id)
                verdicts.append(v)
    best: dict[str, ThreatCheck] = {}
    for b in batches:
        for c in b.threat_checks:
            if c.threat_id not in best or _THREAT_RANK[c.status] > _THREAT_RANK[best[c.threat_id].status]:
                best[c.threat_id] = c
    return TriageBatch(entry_points=entry_points, verdicts=verdicts, new_issues=new_issues, threat_checks=list(best.values()))


def triage_large_file(rel: str, source: str, findings: list[Finding], llm: StructuredLLM, threats: ThreatModel | None,
                      checkpoint: Path | None, windows: list[tuple[int, int, str]] | None = None) -> TriageBatch:
    """`triage_checkpointed`, but for a file over `MAX_FILE_CHARS`: one call per `code_windows` window instead of
    one call over the whole file (which the model cannot read whole), each shown only the tool findings whose line
    falls inside it, merged with `_merge_triage_batches`. The specialist hunt passes and the second (filter) pass
    still skip a file this large - only the main triage pass (verdicts, new issues, entry points, threat checks)
    is chunked this way, in `scan_code`'s caller."""
    windows = windows if windows is not None else code_windows(source)
    total = len(split_lines(source))
    batches = []
    for n, (first, last, numbered) in enumerate(windows, 1):
        in_window = [f for f in findings if first <= f.line <= last]
        note = (f"NOTE: this is part {n} of {len(windows)} of a longer file ({total} lines total; this part is "
                f"lines {first}-{last}). Report only what these lines show - another part is reviewed separately, "
                "so a threat realised elsewhere in the file is not_in_this_file from here.\n\n") if len(windows) > 1 else ""
        batches.append(triage_checkpointed(rel, source, in_window, llm, threats, checkpoint, numbered=numbered, note=note))
    return _merge_triage_batches(batches)


def filter_file(rel: str, source: str, candidates: list[Finding], llm: StructuredLLM) -> FilterBatch:
    """Second pass: a separate call that tries to knock down findings the first pass judged real."""
    items = [{"finding_id": f.id, "line": f.line, "cwe": f.cwe, "issue": f.message,
              "first_pass_analysis": f.rationale} for f in candidates]
    user = (hints_block(f.cwe for f in candidates)
            + f"Candidate findings for {rel}:\n{json.dumps(items, indent=2)}\n\n"
            + wrap_artifact(rel, _numbered(source)))
    return llm.structured(FILTER_SYSTEM, user, FilterBatch)


def _apply_verdicts(batch: TriageBatch, by_id: dict[str, Finding], rel: str) -> None:
    """Apply one file's TriageBatch.verdicts onto the Findings they are for (verdict/confidence/severity/rationale/
    fix, demoted through the same guard as every other triage call). Shared by scan_code's own per-file loop and
    by `triage_added_findings`, so a finding triaged after the fact (e.g. a variant-search candidate) is judged by
    the exact same flow as every finding scan_code triages itself."""
    for v in batch.verdicts:
        f = by_id.get(v.finding_id)
        if f is None or f.file != rel:
            continue  # ignore verdicts for ids that were not in this file
        f.verdict, f.confidence, f.severity = v.verdict, v.confidence, v.severity
        f.rationale, f.fix = v.rationale, v.fix
        from .demotion_guard import checked_verdict
        f.verdict, f.rationale = checked_verdict(f.source, f.verdict, f.rationale, f.cwe)      # measured on vulpy: debug=True dismissed as bound to 127.0.1.1


def triage_added_findings(root: Path, findings: list[Finding], llm: StructuredLLM,
                          threats: ThreatModel | None = None, checkpoint: Path | None = None) -> list[str]:
    """Run the SAME per-file LLM triage pass scan_code's own pipeline uses (`triage_checkpointed` / `triage_file`,
    then `_apply_verdicts`) over `findings` that were not part of the original scan - currently only secai/variant_search.py's
    candidate findings, found after the fact from an already-confirmed finding. Mutates each finding's verdict in
    place; returns one note per file where triage could not run (unreadable, too large, refused, or truncated).
    Unlike `scan_code`'s own loop (2026-11-24), a file over MAX_FILE_CHARS here is still skipped outright, not
    chunked through `triage_large_file`: a variant-search candidate always already has a known line, so a narrower
    fix (read only the window around that line) would fit this caller better than the whole-file chunking
    `triage_large_file` does - left for when this path is shown to matter, not attempted this round."""
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_file[f.file].append(f)
    by_id = {f.id: f for f in findings}
    problems: list[str] = []
    for rel, group in by_file.items():
        path = root / rel
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            problems.append(f"{rel}: unreadable ({e})")
            continue
        if len(source) > MAX_FILE_CHARS:
            problems.append(f"{rel} ({len(source)} chars > {MAX_FILE_CHARS})")
            continue
        try:
            batch = triage_checkpointed(rel, source, group, llm, threats, checkpoint)
        except LLMRefusal:
            problems.append(f"{rel}: the model declined to analyse this file")
            continue
        except LLMTruncated:
            problems.append(f"{rel}: the model's answer was cut off at its output limit")
            continue
        _apply_verdicts(batch, by_id, rel)
    return problems


def scan_code(
    root: Path,
    llm: StructuredLLM | None = None,
    semgrep_config: str | None = None,
    use_semgrep: bool = True,
    use_bandit: bool = True,
    use_secrets: bool = True,
    second_pass: bool = False,
    verify: bool = False,
    threats: ThreatModel | None = None,
    exclusions: str | None = None,
    hunt: list[str] | None = None,
    prior_ledger: list[dict] | None = None,
    candidate_rules: bool | None = None,
    checkpoint: Path | None = None,
    control_leads: bool = False,
    agent_files: bool = False,
    polyglot: bool = True,
    iac: bool = True,
    obey_suppressions: bool = True,
) -> ScanResult:
    root = root.resolve()
    files = iter_source_files(root)
    raw: list[Finding] = []
    errors: list[str] = []
    _suppress = {} if obey_suppressions else {"obey_suppressions": False}   # `# nosec` / `# nosemgrep` in the code under review
    if use_semgrep:
        # candidate taint rules: on when an LLM reviews the results (it filters their false alarms), off for SAST-only
        found, err = run_semgrep(root, semgrep_config, candidates=llm is not None if candidate_rules is None else candidate_rules,
                                 **_suppress)
        raw += found
        errors += [err] if err else []
    if use_bandit:
        found, err = run_bandit(root, **_suppress)
        raw += found
        errors += [err] if err else []
    if use_secrets:
        from .secrets import scan_secrets
        found, notes = scan_secrets(root)
        raw += found
        errors += notes
    if polyglot:
        from .polyglot import coverage_note, scan_polyglot
        found, lang_cov = scan_polyglot(root)
        raw += found
        note = coverage_note(lang_cov)
        if note:
            errors.append(note)
    if iac:
        from .iac import scan_iac
        found, kinds = scan_iac(root)           # pipelines, Dockerfiles, Kubernetes manifests and Terraform, found by their content
        raw += found
        if kinds:
            errors.append("infrastructure files read: " + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())))
    if agent_files:
        from .agent_files import scan_agent_files
        found, info = scan_agent_files(root)
        raw += found
        if info["files"]:
            errors.append(f"agent files scanned with Agent Threat Rules ({info['rules']} rules): {', '.join(info['files'][:6])}{'...' if len(info['files']) > 6 else ''}")
    if control_leads:
        from .absent_controls import control_leads as _leads
        raw += _leads(root, [f for f in raw if f.file not in INFRA_FILES])
    bundled = {f.file for f in raw if is_bundled(root / f.file)}            # the tools scan these too; their findings are the library's, not the project's
    findings = dedupe([f for f in raw if Path(f.file).name not in INFRA_FILES and f.file not in bundled])
    if bundled:
        errors.append(f"left out of the findings, minified or bundled: {', '.join(sorted(bundled)[:5])}{'...' if len(bundled) > 5 else ''}")
    from .const_flow import refute_constant_sinks, refute_import_only
    from .ownership import label_packages
    label_packages(findings, root)                           # which findings sit in a nested package (a label for the report, not a filter)
    const_flow = refute_constant_sinks(findings, root)      # code disproves what it can prove constant, before any model reads the findings
    inert = refute_import_only(findings, root)
    const_flow = {**const_flow, "inert_checked": inert["checked"], "inert_refuted": inert["refuted"]}
    result = ScanResult(str(root), findings, [str(p.relative_to(root)) for p in files], tool_errors=errors)
    result.const_flow = const_flow
    if llm is None:
        if exclusions:
            from .exclusions import apply_exclusions
            result.exclusions = apply_exclusions(findings, exclusions)
        return result

    by_file: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_file[f.file].append(f)
    by_id = {f.id: f for f in findings}
    new_count = 0
    hunt_count = 0
    threat_checks: list[tuple[str, ThreatCheck]] = []
    passes: list[tuple[str, str, str, list[Finding]]] = []   # (file, class, kind, findings it reported) for the ledger
    deferred: dict[str, str] = {}

    for path in files:
        rel = str(path.relative_to(root))
        source = path.read_text(encoding="utf-8", errors="replace")
        large = len(source) > MAX_FILE_CHARS
        windows = code_windows(source) if large else None
        try:
            if large:
                batch = triage_large_file(rel, source, by_file.get(rel, []), llm, threats, checkpoint, windows)
            else:
                batch = triage_checkpointed(rel, source, by_file.get(rel, []), llm, threats, checkpoint)
        except LLMRefusal as e:
            result.refused_files.append(f"{rel}{f' ({e.category})' if e.category else ''}")
            deferred[rel] = "the model declined to analyse this file"
            continue  # tool findings for this file stay un-triaged; the rest of the review goes on
        except LLMTruncated:
            result.skipped_files.append(f"{rel} (the model's answer was cut off at its output limit)")
            deferred[rel] = "the model's answer was cut off at its output limit"
            continue
        if large:
            result.tool_errors.append(f"{rel}: {len(source)} chars > {MAX_FILE_CHARS}, triaged in {len(windows)} "
                                      "parts (the specialist hunt passes and the second pass still skip this file)")
        result.entry_points += [ep.model_dump() | {"file": rel} for ep in batch.entry_points]
        threat_checks += [(rel, c) for c in batch.threat_checks]
        _apply_verdicts(batch, by_id, rel)
        lines = split_lines(source)
        for issue in batch.new_issues:
            new_count += 1
            findings.append(_issue_to_finding(issue, f"L{new_count:03d}", "llm", root, rel, lines))
        passes.append((rel, "general", "triage", [f for f in findings if f.file == rel and f.verdict != "false_positive"]))
        for cls in hunt or []:        # specialist pass: one class of weakness at a time (secai/hunters.py)
            if large:
                continue              # not chunked yet (see the note above): skip rather than send the whole oversized file in one call
            if _prior_covered(prior_ledger, rel, cls, source):
                continue              # covered on byte-identical source in the previous run: nothing new to find
            made = []
            for issue in hunt_file(rel, source, cls, llm, _numbered(source)):
                if _is_duplicate(issue, rel, findings):
                    continue
                hunt_count += 1
                findings.append(_issue_to_finding(issue, f"H{hunt_count:03d}", f"llm-hunt:{cls}", root, rel, lines))
                made.append(findings[-1])
            passes.append((rel, cls, "hunt", made))
        if second_pass and not large:
            candidates = [f for f in findings if f.file == rel and f.verdict in ("true_positive", "uncertain")]
            if candidates:
                try:
                    decisions = filter_file(rel, source, candidates, llm).decisions
                except LLMRefusal:
                    result.tool_errors.append(f"second pass skipped for {rel}: the model declined")
                    continue
                allowed = {f.id: f for f in candidates}
                for d in decisions:
                    f = allowed.get(d.finding_id)
                    if f is not None:
                        f.filter_keep, f.filter_confidence, f.filter_reason = d.keep, d.confidence, d.reason
    result.threat_coverage = summarize_threat_checks(threats, threat_checks)
    units = cov.seed(result.entry_points, root, prior=prior_ledger)       # every class: the un-hunted ones show as not examined
    for rel, cls, kind, found in passes:
        cov.close(units, rel, cls, kind, [(f.id, f.line) for f in found])
    for rel, reason in deferred.items():
        cov.defer_file(units, rel, reason)
    result.ledger = [u.model_dump() for u in units]
    result.tool_errors += [f"coverage ledger: {p}" for p in cov.validate(units, root)]
    # Deterministic noise filter. Default: on when an LLM reviewed the code, off for the SAST-only baseline.
    from .exclusions import apply_exclusions
    result.exclusions = apply_exclusions(result.findings, exclusions or "default")
    if verify:
        from .verify import verify_findings
        result.verification = verify_findings(result.findings, root, llm)
    return result
