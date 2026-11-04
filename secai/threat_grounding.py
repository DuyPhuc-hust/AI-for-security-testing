"""Offline grounding checks on the threats a model wrote, with no model call: what a threat names must be something the
design (or the catalogue the model was given) actually holds. Idea from SecOpsTM (Apache-2.0, ellipse2v/SecOpsTM,
`ai_threat_grounding.score_grounding`): a CVE id the prompt never supplied, and a technology that appears nowhere in the
input, are signs of an invented threat. The check is a flag, not proof either way: a design may imply a technology it does
not name, so the result is used to send a threat back for another look (`threat_gate`), never to delete it."""

from __future__ import annotations

import re

from .models import ThreatModel

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# technology -> the words that show it in a design. A threat that leans on one of these while the design shows none of its words
# is about a system the document does not describe.
TECHNOLOGIES: dict[str, tuple[str, ...]] = {
    "kubernetes": ("kubernetes", "k8s", "kubectl", "helm"),
    "aws": ("aws", "amazon web services", "s3", "ec2", "lambda", "iam", "cloudfront", "dynamodb", "rds"),
    "azure": ("azure", "entra", "cosmos db"),
    "gcp": ("gcp", "google cloud", "gke", "bigquery"),
    "active directory": ("active directory", "ldap", "kerberos", "domain controller"),
    "mongodb": ("mongodb", "mongo"),
    "redis": ("redis",),
    "kafka": ("kafka",),
    "jwt": ("jwt", "json web token"),
    "docker": ("docker", "container"),
    "graphql": ("graphql",),
    "oauth": ("oauth", "openid", "oidc"),
}


def _words(text: str) -> str:
    return text.lower()


def _mentions(text: str, words: tuple[str, ...]) -> bool:
    return any(re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", text) for w in words)


def ground_threats(tm: ThreatModel, design_text: str, supplied: str = "") -> dict[str, list[str]]:
    """{threat id: reasons it is not grounded}. `supplied` is any further text the model was given (a catalogue block), whose
    CVE ids and technologies count as known."""
    known = _words(design_text + "\n" + supplied)
    known_cves = {c.upper() for c in _CVE.findall(design_text + "\n" + supplied)}
    out: dict[str, list[str]] = {}
    for t in tm.threats:
        own = " ".join([t.title, t.description, t.mitigation, t.component, *t.references])
        reasons = []
        invented = sorted({c.upper() for c in _CVE.findall(own)} - known_cves)
        if invented:
            reasons.append("names " + ", ".join(invented) + " which neither the design nor the catalogue supplied")
        # what the threat says is wrong, not what it recommends: a mitigation may propose a technology the design lacks
        # ("use Redis-backed revocation"), which is advice and not a claim about the system
        low = _words(" ".join([t.title, t.description, t.component, t.design_evidence]))
        for tech, words in TECHNOLOGIES.items():
            if _mentions(low, words) and not _mentions(known, words):
                reasons.append(f"relies on {tech}, which the design never mentions")
        if reasons:
            out[t.id] = reasons
    return out
