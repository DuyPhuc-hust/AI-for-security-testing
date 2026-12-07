"""Module 5b extension: run real external DAST scanners against the sandboxed target automatically.

Every `secai scan` runs the WHOLE registered tool suite (nuclei, nikto, sqlmap, wapiti, graphql-cop) - no
per-run tool choice - against the user's own target, which secai itself builds and runs in a disposable
container on an `--internal` Docker network (no internet, nothing published to the host; see
secai/http_target.py). A
scanner container joins that same network and can reach ONLY that one target, so even aggressive or
destructive tool behaviour (sqlmap dumping, nuclei intrusive templates) stays inside a throw-away box that
is torn down afterwards.

Scope is unchanged from the rest of module 5: the thing scanned is always the target secai runs in its own
sandbox, never an external URL. Each tool's raw output is parsed deterministically into the same
`ScanFinding` schema as the rest of the scan, so the report, SARIF and web UI are unchanged.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .http_target import load_manifest, new_run_id, running_target
from .models import ScanFinding

SCANNER_IMAGE = "secai-scanner"
SCANNER_DOCKERFILE = Path(__file__).resolve().parent.parent / "docker" / "scanner.Dockerfile"
DEFAULT_TOOL_TIMEOUT = 900  # seconds per tool; a slow tool is capped, it does not hang the whole scan


def _norm_sev(raw: str) -> str:
    s = (raw or "").strip().lower()
    aliases = {"informational": "info", "information": "info", "moderate": "medium", "warning": "low"}
    s = aliases.get(s, s)
    return s if s in ("critical", "high", "medium", "low", "info") else "info"


def _cwe(value) -> str:
    if value is None:
        return ""
    m = re.search(r"CWE-?(\d+)", str(value), re.IGNORECASE)
    return f"CWE-{m.group(1)}" if m else ""


# --------------------------------------------------------------------------
# Per-tool output parsers: raw tool output (stdout) -> list of partial finding dicts.
# Each returns dicts with title/severity/cwe/entry_point/reproduction; ids/confidence are filled by the caller.
# --------------------------------------------------------------------------

def parse_nuclei(stdout: str) -> list[dict]:
    """nuclei -jsonl: one JSON object per line."""
    out = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        info = r.get("info", {})
        cwe = ""
        classification = info.get("classification") or {}
        cwes = classification.get("cwe-id") or classification.get("cwe") or []
        if cwes:
            cwe = _cwe(cwes[0] if isinstance(cwes, list) else cwes)
        at = r.get("matched-at") or r.get("host") or ""
        out.append({"title": info.get("name") or r.get("template-id", "nuclei finding"),
                    "severity": _norm_sev(info.get("severity", "")), "cwe": cwe, "entry_point": at,
                    "reproduction": f"nuclei template {r.get('template-id','?')} matched at {at}",
                    "ref": r.get("template-id", "")})
    return out


def parse_nikto(stdout: str) -> list[dict]:
    """nikto -Format json: a JSON document with a 'vulnerabilities' list (tolerate progress lines around it)."""
    doc = _first_json_object(stdout)
    if not doc:
        return []
    out = []
    for v in doc.get("vulnerabilities", []):
        url = v.get("url") or doc.get("host", "")
        out.append({"title": (v.get("msg") or "nikto finding")[:200], "severity": "low", "cwe": "",
                    "entry_point": url, "reproduction": f"{v.get('method','GET')} {url}: {v.get('msg','')}",
                    "ref": str(v.get("id", ""))})
    return out


def parse_wapiti(stdout: str) -> list[dict]:
    """wapiti -f json: {'vulnerabilities': {category: [ {info, http_request, path, ...} ]}}."""
    doc = _first_json_object(stdout)
    if not doc:
        return []
    cat_sev = {"SQL Injection": "high", "Blind SQL Injection": "high", "Cross Site Scripting": "high",
               "Command execution": "critical", "Path Traversal": "high", "Server Side Request Forgery": "high"}
    out = []
    for category, items in (doc.get("vulnerabilities") or {}).items():
        for v in items or []:
            path = v.get("path") or v.get("http_request", "").splitlines()[:1]
            path = path[0] if isinstance(path, list) and path else (path if isinstance(path, str) else "")
            out.append({"title": category, "severity": _norm_sev(v.get("level") and _level_to_sev(v["level"])
                                                                 or cat_sev.get(category, "medium")),
                        "cwe": "", "entry_point": path,
                        "reproduction": (v.get("info") or category)[:400], "ref": category})
    return out


def _level_to_sev(level) -> str:
    try:
        return {4: "critical", 3: "high", 2: "medium", 1: "low"}.get(int(level), "")
    except (TypeError, ValueError):
        return ""


def parse_sqlmap(stdout: str) -> list[dict]:
    """sqlmap has no clean JSON of findings on stdout; detect where it CONFIRMS an injectable parameter: its
    "parameter 'x' is vulnerable" line, or the "Parameter: x (GET)" entries of its final injection-point summary.
    Its heuristic "parameter 'x' appears to be ... injectable" lines are not confirmations - sqlmap tests them
    further and often reports "false positive or unexploitable" afterwards - so they no longer count (found
    2026-12-07)."""
    out = []
    confirmed = [*re.finditer(r"(?im)^.*parameter '([^']+)' is vulnerable.*$", stdout),
                 *re.finditer(r"(?m)^\s*Parameter: (\S+) \(.*$", stdout)]
    for m in confirmed:
        out.append({"title": f"SQL injection in parameter '{m.group(1)}'", "severity": "high",
                    "cwe": "CWE-89", "entry_point": "", "reproduction": m.group(0).strip()[:400],
                    "ref": m.group(1)})
    # de-dupe repeated confirmations of the same parameter
    seen, uniq = set(), []
    for f in out:
        if f["ref"] not in seen:
            seen.add(f["ref"])
            uniq.append(f)
    return uniq


_GRAPHQL_COP_CWE = {"Introspection": "CWE-200", "Field Suggestions": "CWE-200", "Alias Overloading": "CWE-400",
                    "Array-based Query Batching": "CWE-400", "Directive Overloading": "CWE-400",
                    "Circular Introspection Query": "CWE-400", "Field Duplication": "CWE-400",
                    "Mutation is allowed over GET (possible CSRF)": "CWE-352"}


def parse_graphql_cop(stdout: str) -> list[dict]:
    """graphql-cop -o json: prints a line per endpoint it decides is not GraphQL (skipped, no `-f`), then a single
    JSON array on the last non-empty line - always printed, `[]` when nothing was found or no endpoint matched."""
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        return []
    try:
        items = json.loads(lines[-1])
    except ValueError:
        return []
    out = []
    for i in items:
        if not i.get("result"):
            continue
        impact = i.get("impact", "")
        entry = impact.rsplit(" - ", 1)[-1] if " - " in impact else ""
        title = i.get("title", "graphql-cop finding")
        out.append({"title": title, "severity": _norm_sev(i.get("severity", "")), "cwe": _GRAPHQL_COP_CWE.get(title, ""),
                    "entry_point": entry, "reproduction": i.get("curl_verify", "") or impact, "ref": title})
    return out


def _first_json_object(text: str) -> dict | None:
    """Return the first top-level JSON object in `text` (tools often print progress before/after it)."""
    start = text.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(text)):
            c = text[i]
            if in_str:
                esc = (c == "\\" and not esc)
                if c == '"' and not esc:
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start:i + 1])
                    except ValueError:
                        break
        start = text.find("{", start + 1)
    return None


# --------------------------------------------------------------------------
# Tool registry
# --------------------------------------------------------------------------

@dataclass
class Scanner:
    name: str
    argv: Callable[[str], list[str]]      # given the target base URL inside the network, the command to run
    parse: Callable[[str], list[dict]]
    memory: str = "1g"                    # container memory limit


TOOLS: list[Scanner] = [
    Scanner("nuclei",
            lambda base: ["nuclei", "-u", base, "-jsonl", "-disable-update-check", "-silent",
                          "-timeout", "10", "-retries", "1"],
            parse_nuclei,
            # with its full template set (~14k) loaded, nuclei was OOM-killed (exit 137) at 1g (measured 2026-12-07)
            memory="2g"),
    Scanner("nikto",
            lambda base: ["nikto", "-h", base, "-Format", "json", "-o", "/dev/stdout", "-nointeractive",
                          "-maxtime", "600s"],
            parse_nikto),
    Scanner("sqlmap",
            lambda base: ["sqlmap", "-u", base, "--batch", "--crawl=2", "--forms", "--level=2", "--risk=2",
                          "--flush-session", "--disable-coloring"],
            parse_sqlmap),
    Scanner("wapiti",
            lambda base: ["wapiti", "-u", base, "-f", "json", "-o", "/dev/stdout", "--flush-session",
                          "--verify-ssl", "0"],
            parse_wapiti),
    Scanner("graphql-cop",
            lambda base: ["graphql-cop", "-t", base, "-o", "json"],
            parse_graphql_cop),
]


def scanner_tool(net: str, port: int, work_dir: Path, timeout: int = DEFAULT_TOOL_TIMEOUT):
    """An agent tool (`run_scanner`) that fires ONE named external scanner at the already-running sandboxed
    target and returns its parsed findings, so an `--agent` scan can wield nuclei/nikto/sqlmap/wapiti mid-loop
    and reason over the results - still only against the one target on the isolated network. Imported lazily
    to keep agent types out of this module's import-time surface."""
    from .agent import Tool, _schema  # local import: avoids a hard import cycle at module load

    by_name = {s.name: s for s in TOOLS}
    base_url = f"http://target:{port}"
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    def handler(args: dict) -> str:
        name = str(args.get("tool", ""))
        scanner = by_name.get(name)
        if scanner is None:
            raise ValueError(f"tool must be one of {sorted(by_name)}")
        _ensure_scanner_image()  # built lazily, only when the agent actually calls for a scanner
        stdout, err = _run_tool(scanner, net, base_url, timeout)
        (work_dir / f"{name}.out").write_text(stdout or "", encoding="utf-8")
        try:
            parsed = scanner.parse(stdout or "")
        except Exception as e:
            parsed, err = [], f"could not parse {name} output ({type(e).__name__}: {e})"
        summary = [{"title": p["title"], "severity": p.get("severity", "info"), "cwe": p.get("cwe", ""),
                    "at": p.get("entry_point", ""), "evidence_id": f"{name}:{p.get('ref','') or i}"}
                   for i, p in enumerate(parsed[:50])]
        # Same untrusted-content boundary every other tool's output gets (http_request, run_oracle, file
        # reads) - a scanner's "title"/"at" fields can themselves hold target-controlled text (nikto's msg,
        # sqlmap's info), so this was the one tool in the whole codebase returning raw, unwrapped JSON
        # straight into the model's context (ARTEX idea: agent/bbot_ingest.go's discipline around ingesting
        # an external recon tool's output - only typed/validated fields drive anything, and even those get
        # the same untrusted-boundary treatment as any other target-influenced text; see
        # THIRD_PARTY_NOTICES.md).
        from .llm import wrap_artifact
        return wrap_artifact(f"run_scanner: {name}", json.dumps({"tool": name, "error": err, "count": len(parsed), "findings": summary}))

    return Tool("run_scanner",
                f"Run ONE external DAST scanner against the sandboxed target and get its parsed findings. "
                f"tool is one of {sorted(by_name)}. Use it to widen coverage (nuclei: CVE/misconfig templates; "
                "nikto: server/file issues; sqlmap: SQL injection; wapiti: XSS/injection crawl; graphql-cop: "
                "GraphQL introspection/DoS/CSRF checks, if the target exposes a GraphQL endpoint), then confirm "
                "and cite the interesting ones with http_request. Each finding carries an evidence_id you may "
                "cite. The scan is isolated to this one target; it can be slow, so call a tool at most once.",
                _schema(tool={"type": "string", "enum": sorted(by_name)}), handler)


def _ensure_scanner_image() -> None:
    if subprocess.run(["docker", "image", "inspect", SCANNER_IMAGE], capture_output=True).returncode == 0:
        return
    import sys
    print(f"[scan] building scanner image {SCANNER_IMAGE} (first run only; pulls tools + nuclei templates)...",
          file=sys.stderr)
    subprocess.run(["docker", "build", "-q", "-t", SCANNER_IMAGE, "-f", str(SCANNER_DOCKERFILE),
                    str(SCANNER_DOCKERFILE.parent)], check=True)


def _run_tool(scanner: Scanner, net: str, base_url: str, timeout: int) -> tuple[str, str | None]:
    """Run ONE scanner in a container on the target's isolated network; return (stdout, error-or-None)."""
    import uuid
    name = f"secai-scanner-{scanner.name}-{uuid.uuid4().hex[:8]}"
    cmd = ["docker", "run", "--rm", "--name", name, "--network", net, "--cap-drop", "ALL", "--security-opt",
           "no-new-privileges", "--memory", scanner.memory, "--cpus", "2", "--pids-limit", "512",
           SCANNER_IMAGE, *scanner.argv(base_url)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        # Killing the docker CLI does not stop the container: it kept scanning, stayed attached to the target's
        # network, and the network could then not be removed (found 2026-12-07). Remove it by name.
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        return (e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")), f"{scanner.name} timed out after {timeout}s"
    except FileNotFoundError:
        return "", "docker not found"
    # A tool that crashed or is missing from the image (e.g. a binary for the wrong CPU architecture) printed
    # nothing and its non-zero exit was ignored, reading as "0 findings" (found 2026-12-07). Several scanners exit
    # non-zero when they DO find something, so only an exit with no output at all is reported as a failure.
    if proc.returncode != 0 and not proc.stdout.strip():
        return proc.stdout, f"{scanner.name} exited with status {proc.returncode} and no output: {(proc.stderr or '').strip()[-300:]}"
    return proc.stdout, None


def run_external_scanners(target: Path, work_dir: Path, run_id: str | None = None,
                          tools: list[Scanner] | None = None, timeout: int = DEFAULT_TOOL_TIMEOUT,
                          start: int = 1) -> tuple[list[ScanFinding], list[str]]:
    """Build+start the target once, run EVERY registered tool against it inside the isolated network, and
    return (findings, tool_errors). `tools=None` means the whole suite - the default, so a scan uses
    everything available without the user choosing. Findings are numbered D{start}, D{start+1}, ..."""
    run_id = run_id or new_run_id("run")
    tools = tools if tools is not None else TOOLS
    manifest = load_manifest(target)
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    _ensure_scanner_image()

    findings: list[ScanFinding] = []
    errors: list[str] = []
    n = start
    with running_target(target, manifest, run_id) as (net, port):
        base_url = f"http://target:{port}"
        for scanner in tools:
            stdout, err = _run_tool(scanner, net, base_url, timeout)
            (work_dir / f"{scanner.name}.out").write_text(stdout or "", encoding="utf-8")
            if err:
                errors.append(err)
            try:
                parsed = scanner.parse(stdout or "")
            except Exception as e:  # a tool's output format drifting must not crash the scan
                errors.append(f"{scanner.name}: could not parse output ({type(e).__name__}: {e})")
                parsed = []
            for item in parsed:
                findings.append(ScanFinding(
                    id=f"D{n:03d}", title=item["title"], cwe=item.get("cwe", ""),
                    severity=item.get("severity", "info"), entry_point=item.get("entry_point", ""),
                    evidence_probe_ids=[f"{scanner.name}:{item.get('ref','') or n}"], scale="",
                    reproduction=item.get("reproduction", ""),
                    remediation="Review and fix the issue this tool reported; confirm against the source.",
                    confidence=0.6, counterevidence=f"Reported by {scanner.name}; not cross-checked by the "
                    "LLM judge - verify against the code before acting."))
                n += 1
    return findings, errors
