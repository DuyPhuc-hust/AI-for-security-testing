"""Pydantic data models shared by every module.

The *LLM-facing* models (ThreatModel, TriageBatch, PolicyBatch, ...) double as
JSON schemas for Claude structured outputs, so keep them flat and simple.
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# --------------------------------------------------------------------------
# Module 1 - Design review (STRIDE threat modeling)
# --------------------------------------------------------------------------

class Component(BaseModel):
    name: str
    kind: str = Field(description="e.g. web app, API, database, queue, external service, user")
    trust_zone: str = Field(description="e.g. internet, DMZ, internal, third-party")
    element_type: Literal["process", "datastore", "external", "unknown"] = Field(
        default="unknown", description="the kind of element in the threat-modelling sense: process (code that runs: a "
        "service, API, page, job), datastore (it keeps data: a database, cache, queue, bucket, log), external (an actor or "
        "a system outside our control: a user, a partner, a third-party service). Say unknown only if the design does not "
        "tell; threat modelling tools (Threat Dragon, pytm, Threagile) all make the modeller state this")
    is_log: bool = Field(default=False, description="true for a datastore that is a log or audit trail "
                                                    "(Microsoft's table adds Repudiation for those)")


STRIDE_CATEGORIES = ("Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service",
                     "Elevation of Privilege")


class Threat(BaseModel):
    id: str = Field(description="Short id such as T01")
    title: str
    stride: Literal[
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    ]
    component: str = Field(description="Affected component or data flow")
    description: str = Field(description="How the threat arises from the design")
    design_evidence: str = Field(description="One sentence copied verbatim from the design that causes it (it is checked "
                                             "against the document; if no sentence shows it, put the guess in assumptions)")
    evidence_verified: Optional[bool] = Field(default=None, description="Set by the tool, leave null")
    likelihood: Literal["high", "medium", "low"]
    impact: Literal["high", "medium", "low"]
    severity: Severity
    mitigation: str
    references: list[str] = Field(description="CWE / OWASP ASVS / CAPEC ids, e.g. CWE-319")
    actor: str = Field(default="", description="only when the prompt asked for actor profiling: the key of the attacker this threat is seen from (apt, crime, "
                       "insider, negligent, hacktivist, opportunistic, competitor, supply-chain); empty otherwise")
    owasp_llm: str = Field(default="", description="only for a threat on a component that calls a language model: the OWASP Top 10 "
                           "for LLM Applications 2025 item, LLM01 to LLM10 (LLM01 prompt injection, LLM02 sensitive information "
                           "disclosure, LLM03 supply chain, LLM04 data and model poisoning, LLM05 improper output handling, LLM06 "
                           "excessive agency, LLM07 system prompt leakage, LLM08 vector and embedding weaknesses, LLM09 "
                           "misinformation, LLM10 unbounded consumption). Kept apart from `stride`: the two taxonomies are "
                           "orthogonal. Empty for any other threat")
    owasp_asi: str = Field(default="", description="only for a threat on an AI agent, its tools, memory or orchestration: the OWASP Top 10 "
                           "for Agentic Applications item, ASI01 to ASI10 (ASI01 agent goal hijack, ASI02 tool misuse, ASI03 identity and "
                           "privilege abuse, ASI04 agentic supply chain, ASI05 unexpected code execution, ASI06 memory and context "
                           "poisoning, ASI07 insecure inter-agent communication, ASI08 cascading failures, ASI09 human-agent trust "
                           "exploitation, ASI10 rogue agents). Separate from `stride` and from `owasp_llm`. Empty for any other threat")


class DataFlow(BaseModel):
    source: str = Field(description="Name of a component (use the same names as in components)")
    destination: str
    data: str = Field(description="What is transferred, e.g. credentials, card number, order")
    protocol: str = Field(description="e.g. HTTPS, HTTP, SQL, queue")
    crosses_trust_boundary: bool
    encrypted: Literal["yes", "no", "unknown"]


class ThreatModel(BaseModel):
    system_summary: str
    components: list[Component]
    data_flows: list[DataFlow] = Field(default_factory=list)
    trust_boundaries: list[str] = Field(default_factory=list, description="e.g. internet | DMZ, DMZ | internal")
    assumptions: list[str] = Field(description="Things the design does not state that the analysis assumed")
    threats: list[Threat]
    checks: dict = Field(default_factory=dict, description="deterministic completeness and validity checks "
                                                           "(secai.threat_checks), filled by secai, not by the model")
    input_notes: list[str] = Field(default_factory=list, description="what secai removed from the design before the "
                                                                     "model read it (filled by secai, not by the model)")
    unaddressed: list[str] = Field(
        default_factory=list, description="components / flows still without a threat or a stated reason after the "
        "completeness pass (filled by secai, not by the model)")
    ruled_out: list[str] = Field(
        default_factory=list, description="'element|category' keys (normalised; category empty for a whole element) for "
        "cells the completeness pass explained away; only code writes this, so a model cannot clear its own gaps")


class NotApplicable(BaseModel):
    element: str = Field(description="exactly one of the listed elements")
    reason: str = Field(description="why no STRIDE threat applies to it in THIS design")
    category: str = Field(default="", description="when the list gives STRIDE categories per element: the one category "
                                                  "that does not apply; empty when the whole element is meant")
    evidence: str = Field(default="", description="ONE sentence copied verbatim from the design that shows why no threat "
                                                  "applies (a control the design states, or that the element does not exist). "
                                                  "Without a sentence of the design the reason is not accepted")


class ThreatCompletion(BaseModel):
    threats: list[Threat] = Field(description="threats for the listed elements only")
    not_applicable: list[NotApplicable] = Field(default_factory=list)


# --------------------------------------------------------------------------
# Module 3 - Source code security testing (SAST + LLM triage)
# --------------------------------------------------------------------------

class Finding(BaseModel):
    """A normalised finding, whatever produced it."""

    id: str
    source: str = Field(description="semgrep | bandit | llm")
    rule_id: str
    file: str
    line: int
    severity: Severity
    message: str
    cwe: Optional[str] = None
    snippet: str = ""
    # Filled in by LLM triage
    verdict: Optional[Literal["true_positive", "false_positive", "uncertain"]] = None
    confidence: Optional[float] = None
    rationale: Optional[str] = None
    fix: Optional[str] = None
    # Evidence check (deterministic): did the quoted code really appear where the model said?
    evidence: str = ""
    evidence_verified: Optional[bool] = None
    # Optional second, sceptical pass over findings judged real by the first pass
    filter_keep: Optional[bool] = None
    filter_confidence: Optional[float] = None
    filter_reason: Optional[str] = None
    # Optional adversarial verification (secai/verify.py): a fresh verifier tried to disprove the finding.
    # needs_validation = not proven, not disproven; it stays reported but is labelled as such.
    verification: Optional[Literal["confirmed", "needs_validation", "rejected"]] = None
    verification_reason: str = ""
    exploit_path: str = ""
    missing_fact: str = ""
    # Set by secai/exclusions.py: the deterministic rule that dropped this finding as a known noise class.
    excluded_by: str = ""
    # Set by secai/ownership.py: the nearest enclosing directory that declares itself a package (its own manifest), '' for the project's own files. A label, never a filter.
    package: str = ""
    # What is specific to THIS place (for a line-pattern finding: the call that matched, and why it was ranked as it was); `message` stays the description of the kind of issue, the same for every
    # place of that kind, so the report can describe a kind once and list its places.
    detail: str = ""

    @property
    def reported(self) -> bool:
        """True if the finding survives triage, the second pass, the verifier and the exclusion rules."""
        return (self.verdict != "false_positive" and self.filter_keep is not False
                and self.verification != "rejected" and not self.excluded_by)


class TriageVerdict(BaseModel):
    finding_id: str
    verdict: Literal["true_positive", "false_positive", "uncertain"]
    confidence: float = Field(description="0.0 - 1.0")
    severity: Severity = Field(description="Severity re-assessed in context")
    rationale: str
    fix: str = Field(description="Concrete code-level fix, empty if false positive")


class NewIssue(BaseModel):
    """A vulnerability the LLM found that no SAST tool reported."""

    title: str
    file: str
    line: int
    cwe: str
    severity: Severity
    rationale: str
    fix: str
    evidence: str = Field(description="The exact line of code, copied verbatim from the file, that shows the weakness")


class FilterDecision(BaseModel):
    finding_id: str
    keep: bool = Field(description="True only if you can state concrete conditions under which it is exploitable here")
    confidence: float = Field(description="Probability 0.0-1.0 that this is a real vulnerability")
    reason: str


class FilterBatch(BaseModel):
    decisions: list[FilterDecision]


class EntryPoint(BaseModel):
    """One externally reachable entry point (attack surface) found while reading the code."""

    route: str = Field(description="URL path, CLI command, message topic, ...")
    methods: list[str]
    handler: str
    line: int
    auth: Literal["none", "login", "role", "unknown"] = Field(
        description="Strongest check the handler enforces before acting")
    inputs: list[str] = Field(description="User-controlled inputs, e.g. query:host, form:username, body")
    sinks: list[str] = Field(description="Sensitive operations reached, e.g. SQL, shell, file read, deserialise")


class ThreatCheck(BaseModel):
    """What this file shows about one threat from the design's threat model (module 3)."""

    threat_id: str = Field(description="id of a threat given in the task, e.g. T03")
    status: Literal["confirmed_in_code", "mitigated", "not_in_this_file"] = Field(
        description="confirmed_in_code: the threat is realised by code in this file; mitigated: this file contains "
        "the control that stops it; not_in_this_file: nothing here is relevant to it")
    evidence: str = Field(default="", description="file:line and what it shows - required unless not_in_this_file")


class TriageBatch(BaseModel):
    entry_points: list[EntryPoint]
    verdicts: list[TriageVerdict]
    new_issues: list[NewIssue]
    threat_checks: list[ThreatCheck] = Field(
        default_factory=list, description="one entry per threat given in the task; empty when none were given")


# --------------------------------------------------------------------------
# Module 3 - Security testing (generated, executed tests)
# --------------------------------------------------------------------------

class SecurityTest(BaseModel):
    name: str = Field(description="pytest function name, test_<target id lowercased>_<slug>")
    targets: list[str] = Field(description="Finding ids (F001, L001) and/or threat ids (T03) it verifies")
    cwe: str
    title: str
    secure_behaviour: str = Field(description="What a secure implementation does; the test asserts this")
    code: str = Field(description="Complete pytest function source, imports inside the function body")


class NotTestable(BaseModel):
    target: str
    reason: str


class GeneratedSuite(BaseModel):
    tests: list[SecurityTest]
    not_testable: list[NotTestable]


class SecurityTestResult(BaseModel):
    name: str
    targets: list[str]
    cwe: str
    title: str
    status: Literal["vulnerable", "secure", "error", "rejected"]
    detail: str = ""
    # Same test run against a fixed build (optional): a valid test is
    # "vulnerable" on the original and "secure" on the fixed build.
    fixed_status: Optional[Literal["vulnerable", "secure", "error", "rejected"]] = None

    @property
    def valid(self) -> Optional[bool]:
        if self.fixed_status is None:
            return None
        return self.status == "vulnerable" and self.fixed_status == "secure"


# --------------------------------------------------------------------------
# Module 5b - dynamic security scan: data-only probes, executed deterministically
# (never AI-authored code), then an LLM judges the real responses into a report.
# --------------------------------------------------------------------------

class Probe(BaseModel):
    id: str = Field(description="P01, P02, ...")
    entry_point: str = Field(description="route this probe targets, matching an attack-surface entry point")
    rationale: str = Field(description="what weakness this checks for and why, e.g. IDOR via id substitution")
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(description="path only, e.g. /orders/2 - no scheme or host")
    identity: str = Field(default="none", description="seed identity to authenticate as first, or 'none'")
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body: dict | None = None
    expected_if_secure: str = Field(description="what a SECURE app should do, e.g. 'status 403 or 404'")


class ProbePlan(BaseModel):
    probes: list[Probe]


class ProbeRun(BaseModel):
    probe: Probe
    status: int | None
    headers: dict[str, str] = Field(default_factory=dict)
    body_snippet: str = ""
    error: str | None = None


class ScanFinding(BaseModel):
    id: str = Field(description="D01, D02, ...")
    title: str
    cwe: str
    severity: Severity
    entry_point: str
    evidence_probe_ids: list[str] = Field(description="ids of the ProbeRuns that demonstrate this")
    scale: str = Field(default="", description="quantified impact when more than one id/identity was probed, "
                       "e.g. '3 of 3 other customers' orders were readable' - empty if only one was tested")
    chained_from: list[str] = Field(default_factory=list, description="request ids of an EARLIER, different oracle call whose confirmed "
                                    "artifact (a forged token, a cracked key) this finding reused at a different entry point to show real, "
                                    "connected impact, e.g. a jwt_weak_key_forgery confirmed at /profile and its forged token then accepted "
                                    "at /admin/users - leave empty when this finding stands on its own, which is most of them")
    reproduction: str = Field(description="exact steps to reproduce from the evidence, for a developer")
    remediation: str
    confidence: float = Field(description="0.0-1.0")
    evidence_quote: str = Field(default="", description="a short passage copied EXACTLY from the response body or headers of a cited "
                                "probe/step that shows the problem (checked against what the target really returned; a paraphrase "
                                "fails the check)")
    quote_verified: Optional[bool] = Field(default=None, description="Set by the tool, leave null")
    status: Literal["exploited", "hypothesis"] = Field(default="hypothesis", description="Set by the tool, leave as is: `exploited` only when "
                                                       "a quote the finding gives is found in what the target really returned for a "
                                                       "cited request; otherwise `hypothesis`")
    oracle: str = Field(default="", description="Set by the tool, leave empty: the kind of deterministic check (secai.oracles) that confirmed "
                        "this finding from requests code sent itself, e.g. unescaped_reflection, boolean_differential, cross_identity_read")
    reproduced: Optional[bool] = Field(default=None, description="Set by the tool, leave null: the tool re-sent the safe (GET/HEAD) requests the "
                                       "finding cites and looked for the quote again. true = it came back every time, false = it did not (the "
                                       "finding is then `hypothesis`), null = nothing could be re-sent (a request that writes is never re-sent)")
    quote_specific: Optional[bool] = Field(default=None, description="Set by the tool, leave null: false = the quoted passage also appears in "
                                           "the responses to requests this finding does NOT cite (a boilerplate string like '<!DOCTYPE html>' "
                                           "proves nothing), so the finding is `hypothesis`; true = it does not; null = not checked")
    counterevidence: str = Field(default="", description="the strongest case AGAINST this being a real/severe "
                                 "finding that was actually checked (a specific control, precondition, or "
                                 "narrowed scope) and why it did not clear the finding - empty only if nothing "
                                 "limiting it was found despite looking")
    poe_level: int = Field(default=0, description="Proof-of-exploitation level, 0-4 (ARTEX idea, adapted - its "
                           "poe_level/finding_workflow.go; ARTEX AGPL-3.0, see THIRD_PARTY_NOTICES.md): how far "
                           "exploitation actually reached, independent of confidence (confidence is how SURE you "
                           "are; this is how FAR you got). 0 = not assessed; 1 = an error, timing or response "
                           "variation only; 2 = structural manipulation shown (a boolean/UNION/parser difference, "
                           "a role or ownership check bypassed with no sensitive data read back yet); 3 = actual "
                           "sensitive data extracted; 4 = critical impact (admin credentials, code execution, "
                           "full account takeover). Do not raise this to make a finding look verified - the tool "
                           "caps it at 2 regardless of what is declared here unless `status` is independently "
                           "`exploited` (see `poe_note`); a level above 2 proves nothing by itself.")
    poe_rationale: str = Field(default="", description="why this poe_level, in one or two sentences - what was "
                               "actually observed at that level, not a restatement of the number")
    poe_note: str = Field(default="", description="Set by the tool, leave empty: present only when `poe_level` "
                          "was capped down from what was declared, explaining why (e.g. 'capped from 4: status "
                          "is hypothesis, not independently confirmed exploited')")
    fixed_status: Optional[Literal["still_reproducible", "fixed", "cannot_confirm"]] = Field(
        default=None, description="Set by the tool (secai/retester.py, `secai scan --agent --fixed FIXED_DIR`), never by the model: "
        "whether this finding still reproduces against a separately-supplied fixed/patched build, by replaying its own cited requests "
        "against a fresh instance of it. null when no --fixed build was given")
    fixed_note: str = Field(default="", description="Set by the tool: why fixed_status is cannot_confirm (a request could not be "
                            "replayed, or there was no evidence_quote to recheck), empty otherwise")


CoverageOutcome = Literal["no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"]


class DiscoveryWordlistRun(BaseModel):
    """(a) of `DiscoveryArtifact`: at least one real wordlist run, not a handful of guessed paths."""
    wordlist: str = ""
    entries_tested: int = 0
    discovered: list[str] = Field(default_factory=list)


class DiscoveryArtifact(BaseModel):
    """The 5 checks a claim that a route/endpoint space is fully EXPLORED (not one route's own vulnerability
    risk - the space itself, "there is nothing more to find here") needs before `record_coverage`'s
    `no_issue_found`/`ruled_out` may rest on it: (a) a real wordlist run, (b) nested paths tried under routes
    already found, (c) parameters tested, (d) every HTTP method tried, (e) static docs/JS reviewed for
    undocumented routes. A shallow "404 on a few guessed root paths" is never exhaustive. Idea: ARTEX's
    `DiscoveryArtifact` (agent/discovery_gate.go, AGPL-3.0 - BaaRai/ARTEX; its multi-host claim-text matching
    is NOT ported, since one secai scan only ever has one target - see secai/dynamic_scan.py's
    `keep_discovery_coverage_honest`, THIRD_PARTY_NOTICES.md)."""
    wordlist_run: DiscoveryWordlistRun = Field(default_factory=DiscoveryWordlistRun)
    nested_paths: list[str] = Field(default_factory=list)
    parameters_tested: list[str] = Field(default_factory=list)
    method_matrix: list[str] = Field(default_factory=list)
    static_docs_js_reviewed: list[str] = Field(default_factory=list)

    def missing_checks(self, min_wordlist_entries: int = 50) -> list[str]:
        missing = []
        if not self.wordlist_run.wordlist.strip() or self.wordlist_run.entries_tested < min_wordlist_entries:
            missing.append(f"(a) wordlist_run with a non-empty wordlist and entries_tested >= {min_wordlist_entries}")
        if not any(p.strip() for p in self.nested_paths):
            missing.append("(b) nested_paths under discovered routes")
        if not any(p.strip() for p in self.parameters_tested):
            missing.append("(c) parameters_tested (parameter discovery)")
        if not any(p.strip() for p in self.method_matrix):
            missing.append("(d) method_matrix (HTTP method matrix)")
        if not any(p.strip() for p in self.static_docs_js_reviewed):
            missing.append("(e) static_docs_js_reviewed (static docs/JS review)")
        return missing

    def compact_summary(self) -> str:
        return (f"wordlist={self.wordlist_run.wordlist}({self.wordlist_run.entries_tested}) "
               f"nested={len([p for p in self.nested_paths if p.strip()])} "
               f"params={len([p for p in self.parameters_tested if p.strip()])} "
               f"methods={','.join(p for p in self.method_matrix if p.strip())} "
               f"docs_js={len([p for p in self.static_docs_js_reviewed if p.strip()])}")


class CoverageEntry(BaseModel):
    """One risk actually checked at one entry point, and how it closed - the negative space a report needs
    to be trustworthy (inspired by the idea of a coverage ledger, own schema/wording, not copied text):
    findings say what was found, this says what was looked at and why it did or didn't become a finding."""
    entry_point: str
    risk_area: str = Field(description="what was tested for, e.g. 'IDOR via order id', 'SQL injection in category'")
    outcome: CoverageOutcome
    evidence: str = Field(default="", description="required in practice for ruled_out/not_applicable/"
                          "needs_follow_up - the control observed, the reason it doesn't apply, or what's missing")
    evidence_probe_ids: list[str] = Field(default_factory=list, description="required in practice for "
                                          "no_issue_found/ruled_out: ids of the real probes/requests whose "
                                          "response is the evidence - the same kind of id ScanFinding cites. "
                                          "Reading the source and reasoning that a risk shouldn't apply is not "
                                          "a substitute and leaves this empty; a real request was sent for "
                                          "this entry if and only if an id is here.")
    discovery_artifact: Optional[DiscoveryArtifact] = Field(default=None, description="required when outcome is "
                        "no_issue_found/ruled_out AND risk_area is about discovering the route/endpoint space "
                        "ITSELF (e.g. 'route_discovery', 'surface_discovery' - not a known route's own "
                        "vulnerability risk): real evidence that the whole space was explored, not a handful of "
                        "guessed paths that all 404'd. See DiscoveryArtifact's own docstring for the 5 checks.")


class ScanReport(BaseModel):
    findings: list[ScanFinding]
    static_findings: list[dict] = Field(default_factory=list, description="Set by the tool, never by the model: the static "
                                        "config/crypto/auth-policy layer (secai/static_smells.py) run over the target's own source, which "
                                        "ships beside its HTTP manifest. These are facts of the source or deployment config that no HTTP "
                                        "oracle can confirm from a response - a hard-coded framework secret (CWE-798), a password hashed "
                                        "with a broken algorithm (CWE-327), debug mode left on (CWE-489), a login route with no brute-force "
                                        "throttle (CWE-307) - so they are kept separate from the dynamically exploited `findings` above, each "
                                        "{id, kind, cwe, file, line, title, detail}. Empty when no source was supplied or the layer was off")
    secure_entry_points: list[str] = Field(description="entry points probed with no finding")
    not_probed: list[str] = Field(default_factory=list, description="entry points the plan skipped and why (as 'route: reason')")
    coverage: list[CoverageEntry] = Field(default_factory=list, description="per (entry_point, risk_area) "
                                          "record of what was actually checked and how it closed, beyond "
                                          "the pass/fail summary in secure_entry_points")
    replay: dict[str, int] = Field(default_factory=dict, description="Set by the tool: how many exploited findings were re-sent and came back "
                                   "(reproduced), did not (not_reproduced) or could not be re-sent (not_replayable)")
    specificity: dict[str, int] = Field(default_factory=dict, description="Set by the tool: exploited findings whose quote does not appear in "
                                        "uncited responses (specific), does (non_discriminating, moved to hypothesis) or could not be compared (not_checked)")
    graph: dict = Field(default_factory=dict, description="Set by the tool (agent mode only), never by the model: the dual asset/exploration "
                        "graph (secai/exploration_graph.py) built AFTER the scan from already-verified records - empty in non-agent mode")
    retest: dict = Field(default_factory=dict, description="Set by the tool when --fixed was given: counts of findings that are "
                         "still_reproducible / fixed / cannot_confirm / not_retested (a hypothesis, never attempted) against the fixed "
                         "build (secai/retester.py) - empty when no --fixed build was supplied")
    todolist: list[dict] = Field(default_factory=list, description="Set by the tool, planner mode only (`secai scan --agent --planner`): "
                                 "every intent ever dispatched, in order, each {id, entry_point, risk_area, hypothesis, status} - the "
                                 "durable plan across planner rounds. Empty in the single-loop --agent mode and the non-agent baseline")
    planner_pushbacks: list[dict] = Field(default_factory=list, description="Set by the tool, planner mode only: each time the planner "
                                          "declared done while budget and open leads remained and was asked again, {round, leads}")
    capabilities: list[dict] = Field(default_factory=list, description="Set by the tool, planner mode only: the exploitation capability "
                                     "ledger (secai/capability_ledger.py, ARTEX idea - its agent/capability.go) at the end of the scan - "
                                     "each {id, status (held/closed), verb, object, evidence, verified, close_reason?, proving_finding_ids?}. "
                                     "`held, verified=True` entries are registered only after the oracle layer confirmed the finding that "
                                     "earned them, never on the planner's or worker's say-so alone. Empty outside planner mode")


# --------------------------------------------------------------------------
# Multi-step scenarios: a bounded, data-only DSL for probes that need more than one
# request - extracting a value from one response to use in a later one, or asserting
# a relationship between two responses. Still no AI-authored code: `op` picks one of
# four fixed, engine-implemented operations; a fixed interpreter (secai/dynamic_scan.py)
# walks the steps and decides what to do, exactly as it already does for single-step Probe.
# --------------------------------------------------------------------------

ExtractType = Literal["status", "header", "json_path", "regex", "text_contains"]
AssertOp = Literal["status_in", "status_not_in", "contains", "not_contains", "equals_value",
                   "not_equals_value", "matches_regex", "equals_step", "differs_from_step",
                   "greater_than", "less_than"]


class Extract(BaseModel):
    as_: str = Field(alias="as", description="variable name, reusable later as {name}")
    from_step: str = Field(description="id of an earlier send step")
    type: ExtractType
    arg: str = Field(default="", description="header name / json dot-path / regex (first group) / substring")

    model_config = {"populate_by_name": True}


class Assert(BaseModel):
    op: AssertOp
    target: str = Field(description="a variable name from extract, or '<step_id>.status'/'<step_id>.body'")
    value: str = Field(default="", description="comparison value; for status_in/status_not_in a comma-separated list")
    from_step: str = Field(default="", description="required for equals_step/differs_from_step: the other step id")


class Step(BaseModel):
    id: str
    op: Literal["send", "extract", "assert", "repeat"]
    # op == "send"
    method: Optional[Literal["GET", "POST", "PUT", "PATCH", "DELETE"]] = None
    path: str = Field(default="", description="may reference {var} from an earlier extract")
    identity: str = "none"
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body: dict | None = None
    # op == "extract"
    extract: Optional[Extract] = None
    # op == "assert"
    assert_: Optional[Assert] = Field(default=None, alias="assert")
    # op == "repeat"
    repeat_steps: list[str] = Field(default_factory=list, description="ids of steps to repeat, declared earlier")
    repeat_count: int = Field(default=1, description="<= the engine's MAX_REPEAT")
    repeat_var: str = Field(default="", description="counter name, usable as {var} in the repeated steps' path/body")

    model_config = {"populate_by_name": True}


class Scenario(BaseModel):
    id: str = Field(description="SC01, SC02, ...")
    entry_point: str
    rationale: str
    steps: list[Step] = Field(description="<= the engine's MAX_STEPS; each step may reference only EARLIER step ids")
    expected_if_secure: str


class ScenarioPlan(BaseModel):
    scenarios: list[Scenario]


class ScenarioStepResult(BaseModel):
    step_id: str
    op: str
    method: str = ""
    path: str = ""  # the real, substituted path a "send" step hit - for tracing a chain across routes
    status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body_snippet: str = ""
    extracted: str | None = None
    assert_passed: bool | None = None
    error: str | None = None


class ScenarioRun(BaseModel):
    scenario: Scenario
    steps: list[ScenarioStepResult]
    aborted_reason: str = ""


# --------------------------------------------------------------------------
# Module 5c - exploit development: the AI writes REAL exploit code (not just probe data), executed
# against the user's own app in the same isolated, internet-less sandbox, through the same budgeted,
# logged HTTP client. The exploit code itself declares its outcome via finish(ok, evidence), which the
# runner records - this is real exploitation, not a simulation, but confirmation-grounded and bounded.
# --------------------------------------------------------------------------

class ExploitTask(BaseModel):
    id: str = Field(description="X01, X02, ...")
    targets: list[str] = Field(description="finding/threat/probe ids this exploit is for")
    title: str
    cwe: str
    objective: str = Field(description="the concrete, observable impact this code must demonstrate")
    code: str = Field(description="python source defining exactly one function: def run(client, env, finish):")


class ExploitBatch(BaseModel):
    exploits: list[ExploitTask]
    not_exploitable: list[NotTestable] = Field(default_factory=list)


class ExploitOutcome(BaseModel):
    id: str
    title: str
    cwe: str
    targets: list[str]
    status: Literal["exploited", "not_exploited", "error", "rejected"]
    evidence: str = ""
    requests_sent: int = 0


# --------------------------------------------------------------------------
# Security checklist (policies applied inside design and code review)
# --------------------------------------------------------------------------

class Policy(BaseModel):
    id: str
    title: str
    requirement: str
    applies_to: list[Literal["code", "design"]]
    severity: Severity = "medium"
    references: list[str] = []
    cwe: list[str] = Field(default_factory=list, description="CWE ids that indicate a violation")
    category: str = Field(default="general", description="authentication, session, access-control, input-validation, "
                          "cryptography, secrets, files, api, logging, configuration, data-protection, "
                          "error-handling, architecture, dependencies, business-logic, ai")
    tags: list[str] = Field(default_factory=list, description="short lowercase keywords, e.g. jwt, owasp-a01")
    level: Optional[int] = Field(default=None, ge=1, le=3, description="ASVS-style level (1 = every application, 3 = "
                                 "high assurance; cumulative). Unset: derived from severity (see applicability.effective_level)")
    requires_any: list[str] = Field(default_factory=list, description="project features (secai/applicability.py) any "
                                    "one of which makes this policy apply; empty = applies to every project")
    system_types: list[str] = Field(default_factory=list, description="web, api, mobile, cli: empty = every kind of system")
    not_applicable_when: str = Field(default="", description="conditions the DOCUMENT must show for the policy not to apply; "
                                     "silence about them is never 'not applicable'")
    compliance_criteria: str = Field(default="", description="'Compliant if the design demonstrates... / Non-compliant if "
                                     "... / Insufficient evidence if ...': what the judge checks (AWS Security Agent schema)")
    criteria_source: list[str] = Field(default_factory=list, description="ids of the standard's items the criteria were "
                                       "written from (every number / algorithm in them must appear in those or in the requirement)")
    criteria_reviewed: bool = Field(default=False, description="a reviewer has read and approved the criteria; who is in criteria_reviewer")
    criteria_reviewer: str = Field(default="", description="who approved the criteria, e.g. a person's name or 'AI (model), date'; "
                                   "empty when nobody has")


class Evidence(BaseModel):
    location: str = Field(description="file:line for code, section name for design")
    detail: str


class PolicyResult(BaseModel):
    policy_id: str
    status: Literal["pass", "fail", "not_applicable", "needs_review"]
    rationale: str
    evidence: list[Evidence]
    remediation: str


class PolicyBatch(BaseModel):
    results: list[PolicyResult]


# --------------------------------------------------------------------------
# Module 1 - Security requirements (drafting policies from prose)
# --------------------------------------------------------------------------

class PolicyDraft(BaseModel):
    policies: list[Policy]


# --------------------------------------------------------------------------
# Module 2 - Design review (flaws measured against the requirements)
# --------------------------------------------------------------------------

class DesignFlaw(BaseModel):
    id: str = Field(description="D01, D02, ...")
    title: str
    severity: Severity
    description: str
    design_evidence: str = Field(description="One sentence copied VERBATIM from the design that shows the flaw")
    recommendation: str
    policy_ids: list[str] = Field(description="Requirement ids this flaw violates, may be empty")
    evidence_verified: Optional[bool] = Field(default=None, description="Set by the tool, leave null")


class DesignReview(BaseModel):
    summary: str
    flaws: list[DesignFlaw]
    checklist: list[PolicyResult] = Field(description="One result per requirement supplied")
    completeness: list[dict] = Field(default_factory=list, description="Set by the tool, leave empty: which basics the document shows (actors and actions, "
                                     "external interfaces, network zones, a security assessment), each with the first sentence that answers it (secai.design_completeness)")


# --------------------------------------------------------------------------
# Module 4 - Code review of a pull request / diff
# --------------------------------------------------------------------------

class PRComment(BaseModel):
    file: str
    line: int = Field(description="Line number in the NEW version of the file, on a changed line")
    severity: Severity
    cwe: Optional[str] = None
    policy_ids: list[str] = Field(description="Requirement ids violated, may be empty")
    comment: str = Field(description="What is wrong and why it matters")
    suggestion: str = Field(description="Concrete replacement code or change")
    evidence: str = Field(description="The exact changed line of code, copied verbatim, that this comment is about")
    evidence_verified: Optional[bool] = Field(default=None, description="Set by the tool, leave null")
    verification: Optional[Literal["confirmed", "needs_validation", "rejected"]] = Field(
        default=None, description="Set by the tool, leave null")
    verification_reason: str = Field(default="", description="Set by the tool, leave empty")
    counterfactual: Optional[Literal["attributed", "not_attributed", "unstable", "unchecked"]] = Field(
        default=None, description="Set by the tool, leave null: result of the optional counterfactual check (secai.pr_counterfactual)")
    source: Literal["llm", "sast", "llm+sast"] = Field(default="llm", description="Set by the tool, leave as llm")
    rule: str = Field(default="", description="Set by the tool, leave empty")


class PRReview(BaseModel):
    summary: str
    verdict: Literal["approve", "comment", "request_changes"]
    comments: list[PRComment]
    fixed_finding_ids: list[str] = Field(description="Known findings (by id) this change fixes")
    remaining_finding_ids: list[str] = Field(description="Known findings in touched files still unfixed")
    dropped_comments: list[PRComment] = Field(default_factory=list, description="Set by the tool, leave empty")
    refinement: dict[str, int] = Field(default_factory=dict, description="Set by the tool, leave empty")


class SelectedPolicy(BaseModel):
    policy_id: str
    reason: str = Field(description="Why this policy matters for the project, citing the design/code")


class PolicySelection(BaseModel):
    selected: list[SelectedPolicy]
