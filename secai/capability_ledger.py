"""Exploitation capability ledger - adapted from ARTEX's agent/capability.go (its `record_capability` tool,
ARTEX issue #613): a capability is a power the operator has obtained over the TARGET (e.g. "can impersonate
user_42"), not a permission granted to the agent - scope and the intercept gate (secai/argv_rules.py,
secai/risk_score.py) remain the separate permission model for that. The ledger exists so a planner round can
reason about what it already has and what it still needs, instead of re-discovering the same access path
with a fresh intent every round, and so an intent chasing a direction already proven dead doesn't get
dispatched again.

ARTEX trusts its agent to call record_capability directly, self-attesting a "held" status with mandatory
evidence/confidence text - the agent is the sole source of truth for its own ledger. secai does not let the
model self-attest ground truth anywhere else in this codebase (see scan_gate, keep_cited, oracles.py's whole
run_oracle design), so this ledger does not either: a capability only ever becomes `held, verified=True` here
when the ORCHESTRATOR (agent_scan_planned, not the model) sees a worker's intent produced a finding the oracle
layer itself marked "exploited" - the same `http.oracle_results` confirmation agent_scan_planned already uses
to set ScanFinding.status. `Intent.gains` (secai/agents.py) is the planner's plan-level annotation of which
capability a successful outcome should register; it is never taken on faith by itself.

Closing a capability (status=closed, proven unreachable) IS left as a planner judgment call, via
`PlannerOutput.closed_capabilities` with a mandatory reason - that one stays a judgment call because it is
just bookkeeping over coverage/findings the planner already saw this round (the same thing a human reading
the todolist would conclude), not a new factual claim about the target.

Known divergences from ARTEX:
- No "required" status. ARTEX's agent can explicitly persist "I need X for an open goal" as its own ledger
  row, useful across a long multi-task, multi-operator engagement. secai's planner already expresses that
  every round via `Intent.consumes` (which capability ids an intent counts on) without a separate persisted
  row - there is no long-running engagement here for a stale "required" row to go stale in.
- No tool call / strict-blocks-the-call semantics. ARTEX's `capabilityStrictEnabled()` env var gates whether
  a single `record_capability` tool invocation is rejected outright. secai's planner has no tools at all (see
  secai/agents.py's PLANNER_SYSTEM docstring) - the equivalent decision point is whether agent_scan_planned
  dispatches an intent whose `consumes`/`gains` failed `check_intent()` at all, or dispatches it anyway with
  a warning recorded on its todolist entry. See agent_scan_planned's use of `capability_strict_enabled()`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Literal

CapabilityStatus = Literal["held", "closed"]


def capability_strict_enabled() -> bool:
    """Shadow (default, False): a bad `consumes`/`gains` declaration is recorded as a warning but the intent
    still runs. Strict (SECAI_CAPABILITY_STRICT=1, or --capability-strict on `secai scan --agent --planner`):
    the intent is skipped instead. Shadow is the default because this ledger is new and unmeasured (unlike
    ARTEX's, which has run against real engagements) - see docs/related_work.md."""
    return os.environ.get("SECAI_CAPABILITY_STRICT") == "1"


@dataclass
class Capability:
    id: str
    status: CapabilityStatus
    verb: str
    object: str
    evidence: str
    verified: bool = False
    close_reason: str = ""
    proving_finding_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d: dict = {"id": self.id, "status": self.status, "verb": self.verb, "object": self.object,
                   "evidence": self.evidence, "verified": self.verified}
        if self.close_reason:
            d["close_reason"] = self.close_reason
        if self.proving_finding_ids:
            d["proving_finding_ids"] = list(self.proving_finding_ids)
        return d


class CapabilityLedger:
    """In-memory for one scan run, maintained entirely by code - see module docstring for why the model never
    writes to it directly."""

    def __init__(self) -> None:
        self._by_id: dict[str, Capability] = {}
        self._next = 1

    def register_held(self, verb: str, obj: str, proving_finding_ids: list[str]) -> Capability:
        """Called by agent_scan_planned only after the oracle layer confirmed the finding(s) in
        proving_finding_ids - never from the planner's or worker's own account."""
        cap = Capability(id=f"cap{self._next}", status="held", verb=verb, object=obj,
                         evidence=f"established by finding(s) {', '.join(proving_finding_ids)}" if proving_finding_ids
                                   else "established by a worker with no oracle-confirmed finding (unverified)",
                         verified=bool(proving_finding_ids), proving_finding_ids=list(proving_finding_ids))
        self._next += 1
        self._by_id[cap.id] = cap
        return cap

    def close(self, cap_id: str, reason: str) -> bool:
        """Planner-driven: PlannerOutput.closed_capabilities. Returns False (no-op) on an unknown id or a
        missing reason, rather than raising - a planner hallucinating a stale id must not crash the scan."""
        cap = self._by_id.get(cap_id)
        if cap is None or not reason.strip():
            return False
        cap.status = "closed"
        cap.close_reason = reason.strip()
        return True

    def check_intent(self, consumes: list[str], gains: list[str]) -> list[str]:
        """Returns human-readable warnings; never raises - agent_scan_planned decides what shadow vs strict
        mode does with them (see capability_strict_enabled)."""
        warnings: list[str] = []
        for cid in consumes:
            cap = self._by_id.get(cid)
            if cap is None:
                warnings.append(f"intent consumes unknown capability {cid} (never registered)")
            elif cap.status == "closed":
                warnings.append(f"intent consumes closed capability {cid} ({cap.verb} {cap.object}: {cap.close_reason})")
            elif not cap.verified:
                warnings.append(f"intent consumes unverified capability {cid} ({cap.verb} {cap.object})")
        if not gains:
            warnings.append("intent declares no capability gain")
        return warnings

    def blocking(self, consumes: list[str]) -> list[str]:
        """The warnings `--capability-strict` skips an intent for: it consumes a capability that is unknown,
        closed, or not oracle-verified. "Declares no capability gain" is advisory only - Intent.gains is meant to
        be left empty when nothing applies (route discovery, a first probe), and strict mode used to skip every
        such intent, ending a strict scan before it had tested anything (found 2026-12-07)."""
        return self.check_intent(consumes, ["(gain not considered)"])

    def rename_findings(self, renamed: dict[str, str]) -> None:
        """A finding folded into another (agent_scan_planned's dedup): its capabilities now cite the kept copy."""
        for cap in self._by_id.values():
            cap.proving_finding_ids = list(dict.fromkeys(renamed.get(i, i) for i in cap.proving_finding_ids))
            if cap.evidence.startswith("established by finding(s) ") and cap.proving_finding_ids:
                cap.evidence = f"established by finding(s) {', '.join(cap.proving_finding_ids)}"

    def overview(self) -> dict[str, list[dict]]:
        """Shown to the planner each round so it can reference existing ids in `consumes`/`closed_capabilities`."""
        held = [c.to_dict() for c in self._by_id.values() if c.status == "held"]
        closed = [c.to_dict() for c in self._by_id.values() if c.status == "closed"]
        return {"held": held, "closed": closed}

    def to_list(self) -> list[dict]:
        return [c.to_dict() for c in self._by_id.values()]
