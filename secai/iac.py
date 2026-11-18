"""Infrastructure and pipeline files: GitHub Actions workflows, Dockerfiles, Kubernetes manifests and Terraform, found by what they CONTAIN, not by where they sit.

A workflow is a file with an `on:` and a `jobs:` and steps that `run:` or `use:`; a Dockerfile starts its build with `FROM`; a Kubernetes manifest has an `apiVersion:` and a `kind:`; a Terraform file declares
`resource "type" "name" {`. No folder (`.github/workflows`), no file name (`Dockerfile`), no suffix is named here, so a workflow kept in `ci/`, a `prod.dockerfile` or a manifest in `deploy/k8s` is found the same way.

Each rule is the shape of an unsafe setting, written for secai from the public documentation of the tool it configures (GitHub's security hardening guide, Docker's best practices, the Kubernetes pod security
standards, the cloud providers' guidance on public storage); no rule text was copied from another rule set. They are leads of the kind "this setting is risky unless there is a reason"; every finding says what it saw.
"""

from __future__ import annotations

import re
from pathlib import Path

from .languages import read_head
from .models import Finding

MAX_BYTES = 300_000
_SECRET_NAME = re.compile(r"(?i)pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential")


def _kind(text: str) -> str | None:
    """'workflow', 'dockerfile', 'kubernetes' or 'terraform' from the content, else None."""
    if re.search(r"(?m)^[\"']?on[\"']?\s*:", text) and re.search(r"(?m)^jobs\s*:", text) and re.search(r"(?m)^\s*-?\s*(?:run|uses)\s*:", text):
        return "workflow"
    if re.search(r"(?mi)^\s*FROM\s+\S+", text) and re.search(r"(?mi)^\s*(?:RUN|CMD|COPY|ADD|ENTRYPOINT|WORKDIR|ENV|EXPOSE)\b", text) and not re.search(r"(?m)^\s*(?:def|function|class)\b", text):
        return "dockerfile"
    if re.search(r"(?m)^apiVersion\s*:", text) and re.search(r"(?m)^kind\s*:", text) and re.search(r"(?m)^(?:spec|metadata|data|rules|subjects)\s*:", text):
        return "kubernetes"
    if re.search(r"(?m)^\s*(?:resource|provider|module|data)\s+\"[^\"]*\"(?:\s+\"[^\"]*\")?\s*\{", text):
        return "terraform"
    return None


def _f(rid: str, cwe: str, sev: str, rel: str, line: int, msg: str, snippet: str, fix: str) -> Finding:
    return Finding(id="", source="iac", rule_id=f"iac.{rid}", file=rel, line=line, severity=sev, message=msg, cwe=cwe, snippet=snippet.strip()[:200], fix=fix)


# --------------------------------------------------------------------------------------- GitHub Actions
# Text an outsider controls: titles, bodies, branch names, commit messages and author names of an issue, a pull request, a comment or a review.
_UNTRUSTED = re.compile(r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages|workflow_run)[\w.\[\]*]*\.(?:title|body|name|label|ref|message|email|login|head_branch|branch)"
                        r"|github\.head_ref|github\.event\.pull_request\.head\.(?:ref|label))[^}]*\}\}")
_ECHO_SECRET = re.compile(r"\$\{\{\s*(?:secrets\.\w+|toJSON\(secrets\))\s*\}\}")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _run_blocks(lines: list[str]):
    """(line number, text) for every line that is part of a `run:` or `script:` value: the value on the key's own line, and the more-indented lines under it."""
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)-?\s*(?:run|script)\s*:\s*(.*)$", lines[i])
        if not m:
            i += 1
            continue
        base = len(m.group(1)) + (2 if re.match(r"^\s*-\s", lines[i]) else 0)
        if m.group(2).strip() and not m.group(2).strip().startswith(("|", ">")):
            yield i + 1, m.group(2)
        j = i + 1
        while j < len(lines) and (not lines[j].strip() or _indent(lines[j]) > base):
            if lines[j].strip():
                yield j + 1, lines[j]
            j += 1
        i = max(j, i + 1)


def _workflow(rel: str, text: str, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for no, value in _run_blocks(lines):
        m = _UNTRUSTED.search(value)
        if m:
            out.append(_f("workflow-script-injection", "CWE-78", "high", rel, no, f"`{m.group(0)}` is expanded into a shell script: text an outsider controls (a title, a branch name, a message) becomes part of the command.",
                          value, "Pass the value through an environment variable (`env: TITLE: ${{ ... }}`) and use \"$TITLE\" in the script, so the shell never parses it as code."))
        s = _ECHO_SECRET.search(value)
        if s and re.search(r"\becho\b|\bprintf\b|\bcat\b|>\s*\S", value):
            out.append(_f("workflow-secret-in-script", "CWE-532", "medium", rel, no, f"`{s.group(0)}` is written out by a script: it can end up in logs or in a file that is uploaded.", value,
                          "Hand the secret to the one step that needs it as an environment variable and never print it; mask any derived value."))
    triggers_untrusted = bool(re.search(r"(?m)^\s*-?\s*(?:pull_request_target|workflow_run)\b|^\s*(?:pull_request_target|workflow_run)\s*:", text))
    for no, line in enumerate(lines, 1):
        if triggers_untrusted and re.search(r"\bref\s*:\s*[\"']?\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref|event\.workflow_run\.head_(?:sha|branch))", line):
            out.append(_f("workflow-checkout-untrusted-head", "CWE-829", "high", rel, no, "A workflow triggered by `pull_request_target` or `workflow_run` runs with the repository's secrets and write token, and here it checks out the code of the pull request: an outsider's code runs with those rights.",
                          line, "Check out the base branch, or split the job: build the untrusted code in a `pull_request` workflow without secrets, and let the privileged workflow only read its result."))
        u = re.match(r"^\s*-?\s*uses\s*:\s*([\w.-]+/[\w./-]+)@([\w.-]+)\s*(?:#.*)?$", line)
        if u and not re.fullmatch(r"[0-9a-f]{40}", u.group(2)) and not line.strip().startswith(("uses: ./", "- uses: ./")):
            out.append(_f("workflow-unpinned-action", "CWE-829", "low", rel, no, f"`{u.group(1)}@{u.group(2)}` is a mutable reference: whoever controls that tag or branch can change what this workflow runs.", line,
                          "Pin the action to a full commit SHA (and keep a comment with the version); let a dependency bot update it."))
        if re.match(r"^\s*permissions\s*:\s*write-all\s*$", line):
            out.append(_f("workflow-write-all", "CWE-250", "medium", rel, no, "`permissions: write-all` gives the job token every write permission.", line, "List only the permissions the job needs (`contents: read`, ...)."))
        if re.match(r"^\s*secrets\s*:\s*inherit\s*$", line):
            out.append(_f("workflow-secrets-inherit", "CWE-200", "low", rel, no, "`secrets: inherit` passes every secret of the repository to the called workflow.", line, "Pass only the secrets the called workflow needs, by name."))
    if not re.search(r"(?m)^permissions\s*:", text) and not re.search(r"(?m)^\s{2,}permissions\s*:", text):
        out.append(_f("workflow-no-permissions", "CWE-250", "low", rel, 1, "The workflow sets no `permissions`, so its token gets the repository's default, which may include write access.", lines[0] if lines else "",
                      "Add a top-level `permissions:` with the least needed (often `contents: read`)."))
    return out


# --------------------------------------------------------------------------------------- Dockerfile
def _dockerfile(rel: str, text: str, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    last_user = None
    stages = [i for i, l in enumerate(lines) if re.match(r"(?i)^\s*FROM\s", l)]
    final_from = stages[-1] if stages else 0
    # a multi-stage build's later `FROM <alias>` names an earlier stage of THIS build, not a remote registry image -
    # it has no tag to pin and is not the kind of "may change under you" risk docker-unpinned-base is about
    stage_aliases = {m.group(1).lower() for l in lines
                     if (m := re.match(r"(?i)^\s*FROM\s+(?:--\S+\s+)?\S+\s+AS\s+(\S+)", l))}
    for no, line in enumerate(lines, 1):
        if re.search(r"(?i)\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", line):
            out.append(_f("docker-pipe-to-shell", "CWE-494", "high", rel, no, "A download is piped straight into a shell during the build: whatever the server returns that day is run, unverified.", line,
                          "Download to a file, check its checksum or signature, then run it; or install from a package with a pinned version."))
        if re.match(r"(?i)^\s*ADD\s+https?://", line):
            out.append(_f("docker-add-url", "CWE-494", "medium", rel, no, "`ADD` fetches a remote URL at build time without any integrity check.", line, "Use `curl` with a checksum check, or `COPY` a file you have verified."))
        m = re.match(r"(?i)^\s*FROM\s+(?:--\S+\s+)?(\S+)", line)
        if m and m.group(1).lower() != "scratch" and m.group(1).lower() not in stage_aliases and not m.group(1).startswith("$") \
                and "@sha256:" not in m.group(1) and (":" not in m.group(1).rsplit("/", 1)[-1] or m.group(1).endswith(":latest")):
            out.append(_f("docker-unpinned-base", "CWE-829", "low", rel, no, f"The base image `{m.group(1)}` has no version tag (or uses `latest`): each build may start from a different image.", line, "Pin the base image to a version tag, ideally to its digest (`@sha256:...`)."))
        u = re.match(r"(?i)^\s*USER\s+(\S+)", line)
        if u and no - 1 > final_from:
            last_user = u.group(1)
        e = re.match(r"(?i)^\s*(?:ENV|ARG)\s+([A-Za-z_][\w]*)(?:\s*=\s*|\s+)([\"']?)([^\s\"'$][^\s\"']*)\2\s*$", line)
        if e and _SECRET_NAME.search(e.group(1)) and len(e.group(3)) >= 4:
            out.append(_f("docker-secret-in-env", "CWE-798", "high", rel, no, f"`{e.group(1)}` is given a literal value in the image: it stays in the image layers and in `docker history`.", line.replace(e.group(3), "***"),
                          "Do not bake secrets into an image: pass them at run time (a secret store, an orchestrator secret), or use BuildKit `--mount=type=secret` for build-time needs."))
        if re.search(r"(?i)\bchmod\s+(?:-R\s+)?0?777\b", line):
            out.append(_f("docker-chmod-777", "CWE-732", "medium", rel, no, "`chmod 777` makes a path writable by every user in the container.", line, "Give the owner the rights it needs and nobody else."))
        if re.search(r"(?i)\b(?:curl\b[^|;\n]*\s-k\b|curl\b[^|;\n]*--insecure|wget\b[^|;\n]*--no-check-certificate)", line):
            out.append(_f("docker-tls-off", "CWE-295", "high", rel, no, "A download turns certificate checking off.", line, "Remove the flag and fix the certificate chain instead."))
    if stages and (last_user is None or last_user.lower() in ("root", "0")):
        out.append(_f("docker-runs-as-root", "CWE-250", "medium", rel, stages[-1] + 1, "The final image runs as root (no `USER`, or `USER root`): a flaw in the service gives the attacker root inside the container.", lines[stages[-1]],
                      "Create an unprivileged user and switch to it with `USER` before the final `CMD` or `ENTRYPOINT`."))
    return out


# --------------------------------------------------------------------------------------- Kubernetes
_K8S_RULES = [
    ("k8s-privileged", "CWE-250", "high", r"^\s*privileged\s*:\s*true\b", "The container runs privileged: it has nearly every capability of the host.", "Remove `privileged: true`; grant only the one capability needed."),
    ("k8s-privilege-escalation", "CWE-250", "medium", r"^\s*allowPrivilegeEscalation\s*:\s*true\b", "A process in the container may gain more privileges than its parent.", "Set `allowPrivilegeEscalation: false`."),
    ("k8s-host-namespace", "CWE-668", "high", r"^\s*host(?:Network|PID|IPC)\s*:\s*true\b", "The pod shares a namespace of the host (network, process ids or IPC), so it can see or reach what other pods cannot.", "Remove the host namespace setting unless the workload is a node agent."),
    ("k8s-hostpath", "CWE-668", "high", r"^\s*hostPath\s*:", "A directory of the node is mounted into the pod: a pod can read or change the host's files.", "Use a PersistentVolume or an emptyDir; if hostPath is required, mount read-only and a narrow path."),
    ("k8s-run-as-root", "CWE-250", "medium", r"^\s*runAsUser\s*:\s*0\s*$", "The container runs as UID 0.", "Run as a non-root UID and set `runAsNonRoot: true`."),
    ("k8s-dangerous-capability", "CWE-250", "high", r"(?i)^\s*-?\s*(?:add\s*:\s*\[[^\]]*\b(?:SYS_ADMIN|ALL|NET_ADMIN|SYS_PTRACE)\b|(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE)\s*$)", "A powerful Linux capability is added to the container.", "Drop all capabilities and add back only what the workload needs."),
    ("k8s-docker-socket", "CWE-250", "high", r"/var/run/docker\.sock", "The container runtime socket is mounted: whoever controls this pod controls the node.", "Do not mount the runtime socket; build images with a daemonless builder."),
]


def _kubernetes(rel: str, text: str, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for no, line in enumerate(lines, 1):
        for rid, cwe, sev, rx, msg, fix in _K8S_RULES:
            if re.search(rx, line):
                out.append(_f(rid, cwe, sev, rel, no, msg, line, fix))
        e = re.match(r"^\s*-?\s*name\s*:\s*([\"']?)(\w+)\1\s*$", line)
        if e and _SECRET_NAME.search(e.group(2)) and no < len(lines):
            nxt = lines[no] if no < len(lines) else ""
            v = re.match(r"^\s*value\s*:\s*([\"']?)([^\s\"'$][^\"']{3,})\1\s*$", nxt)
            if v:
                out.append(_f("k8s-secret-literal", "CWE-798", "high", rel, no + 1, f"`{e.group(2)}` is set to a literal value in the manifest: it is stored in source control and readable by anyone who can read the object.", nxt.replace(v.group(2), "***"),
                              "Use a Secret (`valueFrom.secretKeyRef`) from a secret store, not a literal."))
    return out


# --------------------------------------------------------------------------------------- Terraform
_TF_RULES = [
    ("tf-open-cidr", "CWE-284", "high", r"cidr_blocks\s*=\s*\[[^\]]*\"0\.0\.0\.0/0\"|ipv6_cidr_blocks\s*=\s*\[[^\]]*\"::/0\"", "A network rule is open to the whole internet (0.0.0.0/0).", "Restrict the source to the addresses that need it; open ports 80/443 only on a public load balancer."),
    ("tf-public-acl", "CWE-284", "high", r"\bacl\s*=\s*\"(?:public-read|public-read-write|authenticated-read)\"", "A storage bucket is given a public ACL.", "Use a private ACL and expose content through a CDN or signed URLs."),
    ("tf-public-access-block-off", "CWE-284", "high", r"\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b", "A setting that blocks public access to storage is switched off.", "Set all four public-access-block settings to true."),
    ("tf-unencrypted", "CWE-311", "medium", r"\b(?:encrypted|storage_encrypted|kms_encrypted|enable_encryption|encryption_at_rest_enabled)\s*=\s*false\b", "Storage encryption at rest is switched off.", "Enable encryption (with a customer-managed key where the data is sensitive)."),
    ("tf-publicly-accessible", "CWE-284", "high", r"\bpublicly_accessible\s*=\s*true\b", "A database or service is reachable from the public internet.", "Keep it in a private subnet and reach it through a bastion or a private endpoint."),
    ("tf-wildcard-iam", "CWE-732", "high", r"\"Action\"\s*:\s*\"\*\"|\bActions?\s*=\s*\[?\s*\"\*\"|\bactions\s*=\s*\[\s*\"\*\"", "An IAM statement allows every action.", "List the specific actions the principal needs."),
    ("tf-hardcoded-secret", "CWE-798", "high", r"(?i)^\s*(?:password|secret(?:_key)?|access_key|admin_password|master_password|api_key)\s*=\s*\"[^\"$][^\"]{3,}\"", "A secret is written as a literal in the configuration: it is stored in source control and in the state file.", "Read it from a secret store or a sensitive variable that is supplied at apply time."),
]


def _terraform(rel: str, text: str, lines: list[str]) -> list[Finding]:
    out = []
    for no, line in enumerate(lines, 1):
        if line.lstrip().startswith(("#", "//")):
            continue
        for rid, cwe, sev, rx, msg, fix in _TF_RULES:
            if re.search(rx, line):
                out.append(_f(rid, cwe, sev, rel, no, msg, re.sub(r'(=\s*)"[^"]{4,}"', r'\1"***"', line) if rid == "tf-hardcoded-secret" else line, fix))
    return out


_HANDLERS = {"workflow": _workflow, "dockerfile": _dockerfile, "kubernetes": _kubernetes, "terraform": _terraform}


def scan_iac(root: Path, files: list[Path] | None = None) -> tuple[list[Finding], dict[str, int]]:
    """Findings from the infrastructure and pipeline files of a project, and how many files of each kind were read."""
    root = root.resolve()
    findings: list[Finding] = []
    kinds: dict[str, int] = {}
    for p in files if files is not None else sorted(root.rglob("*")):
        try:
            if not p.is_file() or p.stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        rel = p.relative_to(root).as_posix()
        if re.search(r"(?:^|/)(?:node_modules|vendor|\.git|third_party)/", rel):
            continue
        head = read_head(p, MAX_BYTES)
        if head is None or "\0" in head[:2000]:
            continue
        kind = _kind(head)
        if kind is None:
            continue
        kinds[kind] = kinds.get(kind, 0) + 1
        findings += _HANDLERS[kind](rel, head, head.split("\n"))
    return findings, kinds
