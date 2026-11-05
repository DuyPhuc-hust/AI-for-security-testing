"""Reference controls for the design-review flaw pass, from the Microsoft cloud security benchmark v1 (CC BY 4.0, third_party/mcsb/, policies/mcsb_v1.yaml).

The flaw pass finds what a design says wrongly; it is weakest at what a design leaves out. Measured on one design: the two flaws it missed were an admin panel that is not
separated from the public network and data that is not encrypted at rest, both controls the benchmark names (NS-1 network segmentation, PA-1 separate and limit
administrative users, DP-4 encrypt data at rest by default). The block below lists the benchmark's controls of the domains a DESIGN can show (network, identity, privileged
access, data protection, logging) so the model checks each against what the document describes. It stays a prompt: a flaw still needs a sentence copied verbatim from the
design (checked by code), so a control the model lists cannot become a flaw about a component the design does not describe.
`knowledge=True` on `review_design` (CLI `--knowledge`) turns it on. It is OFF by default because its effect is not measured yet (a one-run A/B stopped at the model's daily quota).
"""

from __future__ import annotations

from .library import load_mcsb

DOMAINS = ("ns", "im", "pa", "dp", "lt")
MAX_CHARS = 240


def controls_block() -> str:
    """One line per control: its id, the recommendation and the start of the security principle ('' when the policy file is missing)."""
    try:
        pols = [p for p in load_mcsb() if p.tags[1:2] and p.tags[1].removeprefix("mcsb-") in DOMAINS]
    except OSError:
        return ""
    lines = []
    for p in pols:
        principle = p.requirement if len(p.requirement) <= MAX_CHARS else p.requirement[:MAX_CHARS].rsplit(" ", 1)[0] + " ..."
        lines.append(f"- {p.id.removeprefix('MCSB-')} {p.title}: {principle}")
    return ("# Reference controls (Microsoft cloud security benchmark v1, CC BY 4.0). For each control, check whether the design shows it for the components it DESCRIBES "
            "(an admin interface, a database that holds sensitive data, a service reachable from the internet). A control the design is silent about is a flaw ONLY when a "
            "sentence of the design shows the component that needs it: copy that sentence as design_evidence. Do not report a control for a component the design does not "
            "describe, and do not pad.\n" + "\n".join(lines) + "\n\n") if lines else ""
