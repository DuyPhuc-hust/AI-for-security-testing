"""Threat-actor profiling for `secai threats --actors` (off by default; its effect is measured, see eval/results/2026-11-24-actors_*.json).

Idea adopted from RedHatProductSecurity/agentic-threat-modeling (Apache-2.0): a threat model should say WHO attacks, so the model first
profiles the likely attackers from what the system stores, exposes and trusts, then looks for threats from each attacker's position instead
of walking the components only. The eight actor kinds below are that project's list (a taxonomy, a fact of the field); the wording here is
written for secai and no text is copied. This is the "adopted AI review" label of THIRD_PARTY_NOTICES.md: an idea taken from an AI-assisted
tool, not code, not data; the author of this thesis has not independently validated the list.

The block is background for the model. A threat still needs a sentence copied verbatim from the design (checked by code), so naming an
actor can never add a threat the design does not support; `actor` itself is a label the model writes, checked only against ACTORS.
"""

from __future__ import annotations

ACTORS: dict[str, str] = {
    "apt": "nation-state or other well-resourced, patient attacker aiming at high-value data or long-term access",
    "crime": "organised criminals after money: card data, credentials to resell, ransom, fraud",
    "insider": "malicious employee or contractor who already has legitimate access and abuses it",
    "negligent": "well-meaning insider whose mistake (misconfiguration, leaked secret, wrong recipient) causes the harm",
    "hacktivist": "attacker motivated by a cause: defacement, data leaks, disruption of a visible service",
    "opportunistic": "unskilled attacker running scanners and public exploits against anything reachable from the internet",
    "competitor": "rival after trade secrets, pricing, customer lists or the availability of the service",
    "supply-chain": "attacker who reaches the system through a dependency, build step, vendor, plug-in or third-party integration",
}


def actor_block() -> str:
    lines = "\n".join(f"- {k}: {v}" for k, v in ACTORS.items())
    return ("# Threat actors (profile first)\n"
            "Before listing threats, decide from the design which of these attackers are plausible for THIS system (what it stores, what is exposed "
            "to whom, what it trusts, what it depends on) and skip the ones that are not. Then look for threats from each plausible attacker's "
            "position, not only per component: what can this attacker reach first, and what does the design give them? Put the actor's key in "
            "each threat's `actor` field. Do not invent a threat just to cover an actor: a threat still needs a sentence copied from the design.\n"
            f"{lines}\n\n")
