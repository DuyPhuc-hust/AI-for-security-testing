"""Reference text copied from other projects, handed to an agent on demand.

`get_guidance` (module 4): Project CodeGuard's per-topic security rules (Cisco, CC BY 4.0, third_party/project-codeguard, copied unmodified):
for the kind of site the agent is judging (authz, injection, file, session...) the rule says what a correct implementation looks like, so the
agent compares the code with a written standard instead of its memory. `get_method` (module 3): Ivan Sincek's STRIDE, DREAD and PASTA skills
(MIT, third_party/threat-modeling-agent-skills, copied unmodified). `deepsec_note`: one-line notes from vercel-labs/deepsec (Apache-2.0).
The text is data for the model to read; findings still need a file, a line and a verbatim quote that code checks.
"""

from __future__ import annotations

import re
from functools import lru_cache

from .agent import Tool, _schema
from .llm import wrap_artifact
from .paths import DATA_ROOT

CODEGUARD_DIR = DATA_ROOT / "third_party" / "project-codeguard"
METHOD_DIR = DATA_ROOT / "third_party" / "threat-modeling-agent-skills"
DEEPSEC = DATA_ROOT / "third_party" / "deepsec" / "slug-notes.ts"

# the topic that bears on each kind of site the inventory lists (secai.sinks.KINDS)
GUIDANCE_FOR_KIND = {
    "authz-endpoint": "authorization-access-control", "credential-endpoint": "authentication-mfa", "logout": "session-management-and-cookies",
    "cookie": "session-management-and-cookies", "sql": "input-validation-injection", "command": "input-validation-injection",
    "code-exec": "input-validation-injection", "template": "input-validation-injection", "file": "file-handling-and-uploads",
    "deserialization": "xml-and-serialization", "weak-crypto": "crypto-algorithms", "outbound-request": "api-web-services",
    "redirect": "client-side-web-security",
}
METHODS = {"stride": "STRIDE: classify threats by Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege",
           "dread": "DREAD: rate each threat (damage, reproducibility, exploitability, affected users, discoverability)",
           "pasta": "PASTA: the seven-stage, risk-centric, attacker-focused process"}


def topics() -> list[str]:
    return sorted({p.stem.split("-", 2)[2] for p in CODEGUARD_DIR.glob("codeguard-*.md")}) if CODEGUARD_DIR.is_dir() else []


@lru_cache(maxsize=32)
def guidance_text(topic: str) -> str:
    """The rule for `topic` without its front matter; '' for a topic that is not one of the copied files (the name comes from the model)."""
    if topic not in topics():
        return ""
    path = next(CODEGUARD_DIR.glob(f"codeguard-*-{topic}.md"), None)
    if path is None:
        return ""
    return re.sub(r"\A---\n.*?\n---\n", "", path.read_text(encoding="utf-8"), count=1, flags=re.S).strip()


@lru_cache(maxsize=4)
def method_text(name: str) -> str:
    if name not in METHODS or not (METHOD_DIR / f"{name}.md").is_file():
        return ""
    return re.sub(r"\A---\n.*?\n---\n", "", (METHOD_DIR / f"{name}.md").read_text(encoding="utf-8"), count=1, flags=re.S).strip()


@lru_cache(maxsize=1)
def _deepsec_notes() -> dict[str, str]:
    if not DEEPSEC.is_file():
        return {}
    return dict(re.findall(r'^\s*"([\w.-]+)":\s*\n?\s*"((?:[^"\\]|\\.)*)"', DEEPSEC.read_text(encoding="utf-8"), re.M))


def deepsec_note(slug: str) -> str:
    return _deepsec_notes().get(slug, "").replace('\\"', '"').replace("\\'", "'")


def guidance_for(kinds) -> dict[str, str]:
    """{topic: the kinds it bears on} for the kinds present, so the task can say which rule to read for which site."""
    out: dict[str, list[str]] = {}
    for k in dict.fromkeys(kinds):
        topic = GUIDANCE_FOR_KIND.get(k)
        if topic and topic in topics():
            out.setdefault(topic, []).append(k)
    return {t: ", ".join(ks) for t, ks in out.items()}


def guidance_tool() -> Tool:
    def handler(args: dict) -> str:
        topic = str(args.get("topic", ""))
        text = guidance_text(topic)
        if not text:
            raise ValueError(f"unknown topic {topic!r}; one of: {', '.join(topics())}")
        return wrap_artifact(f"guidance:{topic}", "Source: Project CodeGuard (Cisco Systems, Inc., CC BY 4.0). A written standard to compare the "
                             "code with; a finding still needs a file, a line and a quote copied from the code.\n\n" + text)
    return Tool("get_guidance", "A written security rule (Project CodeGuard) for one topic: what a correct implementation does. Topics: "
                + ", ".join(topics()), _schema(topic={"type": "string", "enum": topics()}), handler)


def method_tool() -> Tool:
    def handler(args: dict) -> str:
        name = str(args.get("name", ""))
        text = method_text(name)
        if not text:
            raise ValueError(f"unknown method {name!r}; one of: {', '.join(METHODS)}")
        return wrap_artifact(f"method:{name}", "Source: Ivan Sincek, threat-modeling-agent-skills (MIT). A method to follow; threats still "
                             "need a design sentence copied from the document.\n\n" + text)
    return Tool("get_method", "A threat modeling method to follow: " + "; ".join(f"`{k}` = {v}" for k, v in METHODS.items()),
                _schema(name={"type": "string", "enum": list(METHODS)}), handler)
