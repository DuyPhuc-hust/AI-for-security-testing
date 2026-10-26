"""Module 2 (design review) and module 3 (STRIDE threat model) of the pipeline."""

from __future__ import annotations

import json
from pathlib import Path

from .llm import NOISE_RULES, UNTRUSTED_NOTE, StructuredLLM, wrap_artifact
from .models import SEVERITY_ORDER, DesignReview, Policy, PolicyResult, ThreatModel

DESIGN_SYSTEM = f"""You are a senior application security architect reviewing a
design document BEFORE any code is written. Find design-level security flaws:
missing or weak controls, insecure data flows, trust-boundary mistakes.

- Measure the design against the organisation's security requirements supplied by
  the user. Give one checklist entry per requirement id: fail (cite the design
  text), pass (cite it), needs_review (the design does not say enough - name what is
  missing) or not_applicable.
- Report each distinct flaw once in flaws, citing the design text, with the
  requirement ids it violates and a concrete recommendation. Number D01, D02, ...
  in descending severity. Calibrate severity; do not mark everything high.

{NOISE_RULES} For a design this also means: do not flag generic best practice the design's stated scope does not need.

{UNTRUSTED_NOTE}"""

THREAT_SYSTEM = f"""You are a senior application security architect. Build a threat
model of the system described in the design document using STRIDE, applied per
component and per data flow that crosses a trust boundary.

- First list the data flows between components (same component names), whether each
  crosses a trust boundary, and whether it is encrypted (unknown if the design is silent),
  and name the trust boundaries.
- Only report threats that follow from what the design says or clearly omits;
  cite the design text in design_evidence. Put guesses in assumptions instead.
- Write each description as: "<who or what> with <prerequisites> can <action>, leading
  to <impact> on <asset>", and make `component` ONE component or flow, not a list.
- Severity follows likelihood x impact. Mitigations must be concrete for this design.
- Cover each component against all six STRIDE categories before finishing; where a
  category truly does not apply, say so in assumptions rather than inventing a threat.
- references: CWE ids and OWASP ASVS 4.0 requirement ids where they fit.
- Number threats T01, T02, ... in descending severity.

{UNTRUSTED_NOTE}"""


def domain_rules_block(text: str) -> str:
    """Cloudflare's per-domain 'what counts as a finding' rules for the domains this design touches (web/auth,
    client side, AI/LLM, data isolation, cloud); empty when none apply."""
    from .guides import core_discipline, detect_domains
    domains = detect_domains(text)
    if not domains:
        return ""
    return ("# Domain rules for what counts as a flaw (from Cloudflare's security-audit-skill)\n"
            + "\n\n".join(f"## {d}\n{core_discipline(d)}" for d in domains) + "\n\n")


def review_design(design_path: Path, llm: StructuredLLM, requirements: list[Policy],
                  guides: bool = False) -> DesignReview:
    policies = [p for p in requirements if "design" in p.applies_to]
    policy_json = json.dumps([{"id": p.id, "title": p.title, "requirement": p.requirement} for p in policies], indent=2)
    text = design_path.read_text(encoding="utf-8")
    user = (
        (domain_rules_block(text) if guides else "")
        + f"# Security requirements\n{policy_json if policies else 'none - return an empty checklist'}\n\n"
        + wrap_artifact(design_path.name, text)
    )
    review = llm.structured(DESIGN_SYSTEM, user, DesignReview)
    review.flaws.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    got = {r.policy_id: r for r in review.checklist}
    review.checklist = [got.get(p.id) or PolicyResult(
        policy_id=p.id, status="needs_review", evidence=[], remediation="",
        rationale="The model returned no result for this requirement.") for p in policies]
    return review


def threat_model(design_path: Path, llm: StructuredLLM, catalog: bool = False) -> ThreatModel:
    from .threatlib import catalog_block
    user = (catalog_block() if catalog else "") + "Build a STRIDE threat model of this design document.\n\n" + wrap_artifact(
        design_path.name, design_path.read_text(encoding="utf-8"))
    model = llm.structured(THREAT_SYSTEM, user, ThreatModel)
    model.threats.sort(key=lambda t: SEVERITY_ORDER[t.severity])
    return model
