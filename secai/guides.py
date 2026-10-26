"""Hunting guidance by attack class, from Cloudflare's security-audit-skill (third_party/security-audit-skill/,
MIT, (c) 2025-2026 Cloudflare, Inc. - see THIRD_PARTY_NOTICES.md).

The Markdown files are Cloudflare's, unmodified. This module only reads them:

* `attack_class_text`: the paragraph(s) Cloudflare wrote for one generic attack class (injection, access control,
  resource and file handling, cryptography and secrets, business logic, feature abuse, chained vulnerabilities).
* `core_discipline`: the block each domain guide (web protocol and auth, client side, AI/LLM, data isolation, cloud)
  marks "include in every agent prompt for this domain" - short rules about what counts as a finding there.
* `detect_domains`: cheap keyword detection of which domains a piece of code or design text touches.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

GUIDE_DIR = Path(__file__).resolve().parent.parent / "third_party" / "security-audit-skill"

# key -> heading used in ATTACK-CLASSES.md
ATTACK_CLASSES = {
    "injection": "Injection",
    "access-control": "Access control",
    "resource-and-file": "Resource and file handling",
    "crypto-and-secrets": "Cryptography and secrets",
    "business-logic": "Business logic",
    "feature-abuse": "Feature abuse and data leakage",
    "chained": "Chained vulnerabilities and trust boundaries",
}
DEFAULT_HUNT = [k for k in ATTACK_CLASSES if k != "chained"]     # `chained` needs cross-file context; opt in

# domain -> (guide file, regex that suggests the domain is in play)
DOMAINS = {
    "web-auth": ("WEB-PROTOCOL-AND-AUTH.md", r"\b(jwt|oauth|oidc|saml|session|cookie|csrf|login|password|mfa|passkey|"
                                              r"api[ _-]?key|authenticat|bearer|reverse proxy|x-forwarded)\b"),
    "client-side": ("CLIENT-SIDE.md", r"\b(react|angular|vue|dom|innerhtml|postmessage|cors|websocket|service worker|"
                                      r"localstorage|browser extension|webview|spa)\b"),
    "ai-llm": ("AI-AND-LLM.md", r"\b(llm|prompt|rag|embedding|openai|anthropic|langchain|mcp|tool[ _-]?call|agent|"
                                r"chatbot|completion)\b"),
    "data-isolation": ("DATA-ISOLATION-AND-LIFECYCLE.md", r"\b(tenant|multi-?tenant|export|backup|restore|retention|"
                                                           r"soft[ _-]?delete|cache|search index|org_id|tenant_id)\b"),
    "cloud": ("CLOUD-AND-DEPLOYMENT.md", r"\b(terraform|kubernetes|k8s|helm|iam|s3|lambda|serverless|dockerfile|"
                                         r"cloudformation|ingress|service mesh)\b"),
}


def _read(name: str) -> str:
    return (GUIDE_DIR / name).read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def _attack_class_sections() -> dict[str, str]:
    text = _read("ATTACK-CLASSES.md")
    # a section starts at a line like:  **Injection** (subagent_type: `general`)
    heads = list(re.finditer(r"^\*\*([^*\n]+)\*\*(?: \(subagent_type[^)]*\))?[ \t]*$", text, re.MULTILINE))
    return {m.group(1).strip(): text[m.end():heads[i + 1].start() if i + 1 < len(heads) else len(text)].strip()
            for i, m in enumerate(heads)}


def attack_class_text(key: str) -> str:
    return _attack_class_sections()[ATTACK_CLASSES[key]]


@lru_cache(maxsize=None)
def core_discipline(domain: str) -> str:
    """The "core discipline" block of a domain guide: rules for what counts as a finding in that domain."""
    m = re.search(r"## Core discipline[^\n]*\n+```[a-z]*\n(.*?)```", _read(DOMAINS[domain][0]), re.DOTALL)
    return m.group(1).strip() if m else ""


def detect_domains(text: str) -> list[str]:
    return [d for d, (_f, rx) in DOMAINS.items() if re.search(rx, text, re.IGNORECASE)]
