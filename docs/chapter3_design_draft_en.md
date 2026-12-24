# Chapter 3 — System Analysis and Design (English draft)

> Draft for the design chapter. Figures 3.1 (architecture) and 3.2 (pipeline) are in
> `docs/figures/architecture.md`. Module workflows below name the real modules/functions in
> `secai/` so the text and the code stay in step. To avoid the word "policy" colliding with the
> pentest sense, the shared requirement set is called the **security-requirements catalog**.

## 3.1 Overview and requirements

secai is a single analysis engine of **five modules** that follow a software system from its
requirements to a running deployment: (M1) select the security requirements that apply, (M2)
review the design against them, (M3) build a STRIDE threat model, (M4) review the code and pull
requests, and (M5) test the running system. Each module runs stand-alone; some also accept another
module's output (Figure 3.2).

**Functional requirements.** The system must (i) recommend applicable security requirements for
a project, (ii) find design and threat-model gaps, (iii) find code weaknesses and review pull
requests, and (iv) confirm exploitable vulnerabilities on a running target — each with a report a
human can act on.

**Non-functional requirements**, which shaped the design more than the functional ones:

- **Trustworthiness.** A finding must be *backed* — by a cited response, a deterministic oracle,
  or a static rule — not by model confidence alone. The system reports what it could *not* back
  separately (as leads) and reports its false-positive rate explicitly.
- **Sandboxing.** By default, dynamic testing runs inside an isolated, internet-less Docker network,
  as an unprivileged user with all capabilities dropped. Agent mode refuses to run without it. The
  generated-test mode can run on the host only if the user passes two explicit flags.
- **Reproducibility.** Runs are checkpointed and persisted; a run that dies on an unstable gateway
  resumes where it stopped; results carry their sample size and data pointer.
- **Provider neutrality.** The engine targets an LLM *protocol*, not a vendor, so Claude,
  DeepSeek, Gemini or a local model can drive it (Section 3.2).

## 3.2 Architecture

**Figure 3.1** shows the architecture. One engine is driven from two front-ends — a command-line
interface (`secai <module>`) and a FastAPI single-page web application (`secai serve`, SQLite-backed).
The five modules call three shared layers:

- **The provider-agnostic LLM layer** (`secai/llm.py`, `settings.py`, `providers.py`). A module asks
  for *structured* output against a schema; the layer routes the call to an Anthropic-protocol or an
  OpenAI-compatible back-end chosen by settings. Because the provider is an API *dialect* and not a
  vendor, the same code runs on Gemini and on DeepSeek without change.
- **The deterministic layer** (no LLM): SAST tools (`code_scan.py` → semgrep, bandit, secrets,
  polyglot, IaC), HTTP **oracles** (`oracles.py`), static-smell checks (`static_smells.py`) and an
  external DAST suite (`external_scanners.py` → nuclei, nikto, sqlmap, wapiti). This layer is what
  makes a finding checkable without trusting the model.
- **Persistence and reporting** (`store.py`, `report.py`): every run is stored and rendered to
  Markdown, SARIF [15] (for code tools) and Threat Dragon [26] (for threat models).

The modules are connected by **artifacts**, not by a strict chain (Figure 3.2). M1 supplies the
security requirements that M2 and M4 check. M2 and M3 both read the design document; M3 does not
read M2's flaws. M4 reads the source and can optionally take M3's threats as things to look for. M4
emits code findings **and the attack-surface entry points** (`code_review.json`), which the M5
pipeline uses to plan its probes; in agent mode M5 can discover the surface itself. Each connection
is a file, so any stage can be run, inspected and re-run in isolation. The **Docker sandbox** holds the live target for M5.

### 3.2.1 Core data model

Every artifact passed between modules is a typed, schema-validated object (Pydantic models in
`secai/models.py` and `policy.py`). The LLM does not return free text; it returns an instance of
one of these schemas, which is validated on receipt. Validation rejects a malformed answer; it cannot
tell whether a well-formed one is true, which is the job of the evidence checks below. The schemas are therefore both the contract between modules and the
first line of the trustworthiness design. The core types follow.

**`Policy` — one security requirement (the unit of the catalog, M1).**

| Field | Type | Meaning |
|---|---|---|
| `id`, `title`, `requirement` | str | identifier and the requirement text |
| `applies_to` | list["code" \| "design"] | which module(s) check it |
| `severity` | Severity | low / medium / high / critical |
| `cwe`, `references` | list[str] | CWE ids that indicate a violation; ASVS/NIST sources |
| `category`, `tags` | str / list[str] | grouping (authentication, session, crypto, …) |
| `level` | int 1–3 | ASVS-style assurance level (cumulative) |
| `requires_any`, `system_types` | list[str] | project features / system kinds that make it apply (applicability) |
| `not_applicable_when` | str | conditions the document must *show* for it not to apply (silence ≠ N/A) |
| `compliance_criteria` | str | "Compliant if … / Non-compliant if … / Insufficient evidence if …" — what the M2 judge checks |
| `criteria_source`, `criteria_reviewed`, `criteria_reviewer` | list[str] / bool / str | provenance and human sign-off of the criteria |

The judging verdict is a `PolicyResult{policy_id, status ∈ {pass, fail, not_applicable,
needs_review}, rationale, evidence:[Evidence{location, detail}], remediation}`.

**`ThreatModel` — the M3 artifact.** Composed of `Component{name, kind, trust_zone, element_type ∈
{process, datastore, external, unknown}, is_log}`, `DataFlow{source, destination, data, protocol,
crosses_trust_boundary, encrypted ∈ {yes,no,unknown}}`, and a list of `Threat`:

| `Threat` field | Type | Meaning |
|---|---|---|
| `id`, `title` | str | e.g. T01 |
| `stride` | Literal | the STRIDE category |
| `component` | str | affected component or data flow |
| `design_evidence` | str | one sentence copied verbatim from the design that causes it (checked against the document) |
| `evidence_verified` | bool? | set by the tool, not the model |
| `likelihood`, `impact`, `severity` | Literal / Severity | risk rating |
| `mitigation`, `references` | str / list[str] | fix and CWE/ASVS/CAPEC ids |

The model also carries `assumptions`, `trust_boundaries`, deterministic `checks`, and `unaddressed`
/ `ruled_out` lists — so the report can state what was assumed and what was deliberately excluded.

**`Finding` — the M4 code-review unit.** The richest schema, because it records both the detection
*and* the chain of judgements applied to it:

| Field | Type | Meaning |
|---|---|---|
| `id`, `source`, `rule_id` | str | source ∈ {semgrep, bandit, llm} |
| `file`, `line`, `snippet` | str/int | location and code |
| `severity`, `cwe`, `message` | — | the weakness |
| `verdict` | {true_positive, false_positive, uncertain}? | the LLM triage verdict on a tool finding |
| `confidence`, `rationale`, `fix` | float/str | triage output |
| `evidence`, `evidence_verified` | str/bool? | the cited line and whether the tool verified it |
| `verification` | {confirmed, needs_validation, rejected}? | the `--verify` pass result |
| `exploit_path`, `missing_fact` | str | why it is (or is not) exploitable here |
| `excluded_by`, `package`, `filter_*` | str/… | exclusion/ownership/triage bookkeeping |

The LLM triage step returns a `TriageBatch{entry_points:[EntryPoint], verdicts:[TriageVerdict],
new_issues:[NewIssue], threat_checks:[ThreatCheck]}`. `EntryPoint{route, methods, handler, line,
auth ∈ {none,login,role,unknown}, inputs, sinks}` is the attack-surface record handed to M5.

**`ScanReport` — the M5 artifact.** Separates what was *dynamically proven* from what was
statically observed and from what was merely checked:

| Field | Type | Meaning |
|---|---|---|
| `findings` | list[ScanFinding] | dynamically confirmed vulnerabilities |
| `static_findings` | list[dict] | the static layer (CWE-798/327/489/307), set by the tool, kept separate |
| `secure_entry_points` | list[str] | probed with no finding |
| `not_probed` | list[str] | "route: reason" for skipped entry points |
| `coverage` | list[CoverageEntry] | per (entry_point, risk_area): what was checked and how it closed |
| `replay`, `specificity` | dict[str,int] | tool-set honesty checks (reproduced? quote specific?) |
| `graph`, `retest`, `todolist` | dict/list | agent-mode exploration graph; `--fixed` retest counts; planner to-dos |

A `ScanFinding{id (D01…), title, cwe, severity, entry_point, evidence_probe_ids, scale,
chained_from, reproduction, remediation, confidence}` must cite the `ProbeRun` ids that demonstrate
it. A `Probe{id, entry_point, rationale, method, path, identity, headers, query, body,
expected_if_secure}` is the exact request; its `ProbeRun{probe, status, headers, body_snippet,
error}` is the real response it produced — so every finding is traceable to a request and the
response that proved it. Multi-step attacks use `Scenario`/`ScenarioRun`, and
`CoverageEntry{entry_point, risk_area, outcome, evidence_probe_ids}` is the ledger row behind
principle (3) in Section 3.8.

## 3.3 Module 1 — Security-requirements selection

Given a short project description, `recommend_policies()` (`requirements.py`) classifies the
project and selects the applicable requirements from the catalog (`policies/catalog.yaml`, mapped to
ASVS/NIST/CWE), drafting new ones with `draft_requirements()` when the catalog has a gap and
stabilising their identifiers with `assign_ids()`. `validate()` rejects malformed requirements
before they are used downstream. Auxiliary analyses — a coverage report, an overlap/cluster report,
an OSCAL export and a traceability audit against a named standard — reuse the same catalog. The
module needs no sandbox and no strong model.

## 3.4 Module 2 — Design review

`review_design()` (`design_review.py`) splits a long design document into overlapping windows
(`design_windows()`), reviews each window against the requirements (`_flaw_pass()`, optionally
loading domain guidance), merges and de-duplicates the flaws (`_merge_windows()` with a similarity
threshold), then **verifies** each flaw can be anchored back to the document (`verify_flaws()`) and
refuses to mark a requirement "pass" when it could not actually be checked
(`distrust_unchecked()`). The output is a list of design flaws plus a pass/fail checklist of the
requirements. The conservative "silence is not a pass" rule keeps the module's false-pass rate low, at the
price of sending most requirements to a human (Chapter 4).

## 3.5 Module 3 — STRIDE threat modelling

`threat_model()` (`design_review.py`) builds a component-and-data-flow model and enumerates STRIDE
threats per element (`_threat_model_once()`), optionally mapping them to a catalog and attaching
threat actors. A **completeness pass** (`complete_threat_model()`) finds elements and STRIDE
categories left uncovered (`uncovered_elements()`, `stride_gaps()`) and asks for the missing threats. Multiple runs are merged and de-duplicated (`merge_runs()`), threats
that cannot be anchored are dropped (`verify_threats()`), and the model is exported to **Threat
Dragon** (`to_threat_dragon()`) so it opens in a standard tool.

## 3.6 Module 4 — Code and pull-request review

`scan_code()` (`code_scan.py`) runs in three layers. **(1)** The deterministic tools run first and
their findings are de-duplicated; code then *disproves what it can* before any model reads them —
`refute_constant_sinks()` and `refute_import_only()` remove sinks proven constant or import-only.
**(2)** An LLM triages each file (`triage_checkpointed()`, or `code_windows()`/`triage_large_file()`
for oversized files): it labels each tool finding true/false-positive (`_apply_verdicts()`), adds
issues no tool caught, and emits the attack-surface entry points for M5. **(3)** Optional specialist
hunts, a **verify** pass, and a **variant search** (`variant_search.find_variants()` → re-triage →
merge) that looks for each confirmed bug elsewhere in the code. A policy checklist
(`check_policies()`) closes the module. The pull-request variant (`pr_review.py`) reviews a diff
with tiering, adds the static rules' findings on the added lines (`pr_sast.py`; labelled, and never
blocking a merge on their own), optional ensemble voting and refutation, a counterfactual check and an allowlist, and
reconciles review state (`pr_state.reconcile()`) so a partial review never declares a finding
resolved. Output: Markdown + SARIF + entry points.

## 3.7 Module 5 — Dynamic security testing

`dynamic_scan()` (`dynamic_scan.py`) plans probes from the M4 entry points
(`plan_probes_multi()`), sends them as real HTTP requests inside the sandbox (`run_probes()`), runs
multi-step scenarios (`run_scenarios()`) and follow-up rounds (`plan_followup()`). In **agent mode**
(`agents.agent_scan`, which *requires* the Docker sandbox) the model discovers the surface itself,
optionally with a planner/worker split and bounded concurrency. Findings are then subjected to the
**oracles** (`oracles.py`) and a battery of honesty keepers — `keep_cited`, `keep_traceable`,
`enforce_entry_point_coverage`, `specificity_check`, `replay_check` — that drop any finding not
backed by cited, reproducible evidence; no exploited finding on the three applications of Chapter 4
was judged fabricated. Two extra layers run unconditionally: the **external DAST suite**
(`run_external_scanners()`, because a model cannot be relied on to call the tools itself) and a
**static layer** (`append_static_layer()`) for the four weakness classes no HTTP oracle can confirm
(CWE-798/327/489/307). The `security_test` sibling reproduces M4 findings as concrete tests.

**The target manifest and sandbox lifecycle.** The one artifact every grey-box target must supply is a
`secai_target.yaml` manifest naming the start command, the port and a health path; nothing
target-specific is compiled into the engine, which is what lets a target the system has never seen run
from a manifest alone (Chapter 4). secai builds the target's image, starts it on the isolated network and
waits on the health path before probing — the readiness probe is made over the network from a short-lived
helper container, so an interpreter-less image (a distroless Node or Go build with no shell) is reachable
just the same. If the target's own container exits mid-scan because a payload crashed the process, the
planner fails fast within one probe and checkpoints the findings gathered so far rather than discarding
the run.

An oracle is reached two ways, and the distinction matters for how its reliability is read (§4.7.1). The
*function* (`oracles.sql_boolean`, `cross_identity_read`, …) takes a `send(value)` callable and decides
from the responses; this is what the in-sample evaluation calls directly, and it is exact by construction.
The *tool* `run_oracle` (`oracle_tool`) is what the agent actually calls: it turns the model's hypothesis
(a kind, a route, a parameter) into those `send` callables over the sandboxed `TargetHTTP`. The gap between
the two is the agent's own under-specification — a model often names only the injectable parameter — so the
tool layer, not the function, carries the robustness: the oracle reads the whole response body while the
model is shown only its first 1000 characters (`ORACLE_BODY_CHARS`), and a payload-in-parameter send
inherits the sibling fields and encoding of the scan's own earlier successful request to the same route
(`payload_context`), so a form-only or multi-field endpoint is tested as the real request it needs to be.

**Who writes the payloads.** A deliberate boundary runs through this module. The *attack payloads* — the SQL
string, the SSRF URL, the traversal sequence — are generated by the agent, which chooses what to send and
where; they are never a fixed list the system fires. The *confirmation* is the opposite: the oracle's own
payloads (`oracles._traversal_payloads`, the weak-JWT key list) are fixed, deterministic probes used only to
decide a verdict, so a finding never rests on the model's word. To strengthen the agent side without eroding
that autonomy, secai ships its own **payload-arsenal skills** (`policies/secai_skills/vulnerabilities/
*_payloads.md`): concrete, class-specific payloads, encodings and WAF bypasses the agent can draw on through
`get_skill`, each annotated with the oracle that would confirm it and the false positives to avoid. These are
*reference arsenals*, generic per weakness class and never per target, that enrich what the model generates;
they are not a canned firing sequence and carry no target-specific knowledge. The third-party DAST scanners
(nuclei, nikto, sqlmap, wapiti) do bring their own payload databases, but their output is kept as unconfirmed
leads unless an oracle or a cited response independently confirms it.

**Grey-box and black-box targets.** The transport beneath the oracles is pluggable, so the same module tests a
target it builds *and* one it is only given a URL for. In the default **grey-box** mode secai builds the target
from its source in the sandboxed container and reaches it over `docker_transport`, and the attack surface comes
from M4's entry points (or, in agent mode, is discovered). In **black-box** mode (`secai scan --agent --url
scheme://host[:port]`) there is no source and no container: the agent talks to a live target through
`url_transport`, which returns the same response shape, so the login flow, the oracles and the whole
`ScanReport` discipline run unchanged — a black-box finding is held to exactly the same evidence bar, and the
zero-fabrication property is a property of that confirmation layer, not of how the target was reached. A
`--seed` file (a login specification and a set of users) and a one-line description stand in for the manifest,
and route discovery is by crawling and probing alone, so recall is typically lower than the source-assisted
path; the point is **applicability** — white-box access is no longer required to run the module. Figure 3.3
shows the two modes in the web form. Measuring the black-box-versus-grey-box recall gap on a labelled target is
left to future work (Section 5); it is a missing *number*, not a missing capability.

**Testing a live target safely.** Pointing an autonomous agent at a real host makes the safety design
load-bearing, and three properties are enforced *fail-closed*. (i) **Authorisation** — `--url` refuses to run
without `--authorize`, an explicit statement that the operator is permitted to security-test that host. (ii)
**Host-pinning by construction** — `TargetHTTP._send` accepts only a target-relative path (one leading `/`, no
scheme, no host), so every request lands on the supplied base URL and nowhere else; the model cannot steer the
scan to a third party through a crafted path. (iii) **No redirects** — a 3xx response is never followed, so a
redirect pointing off-host cannot pull the scan off-target either. Because there is no container and no
internet-less `--internal` network to contain callbacks, the capabilities that depend on that isolation — the
in-container shell, the external DAST scanners, and the out-of-band (blind-callback / SSRF-collaborator)
oracles — are deliberately removed from the black-box tool set, which reduces to `http_request` and
`run_oracle`. Black-box mode therefore trades coverage for the ability to test a system one cannot rebuild,
under safety invariants that an independent review and a real-server test confirmed close fail-closed.

## 3.8 Cross-cutting design principles

Four principles recur across the modules and are the chapter's main design argument:

1. **Deterministic before LLM.** Whatever code can prove or disprove is settled before a model is
   asked (M4 `refute_*`, M5 oracles) — this shrinks both the input noise and the trust the system
   must place in the model.
2. **Honest by construction.** A finding survives only while it stays *cited* to evidence
   (`verify_flaws`, `verify_threats`, `keep_cited`); unanchored claims are dropped or demoted to
   leads. This is the mechanism behind the low false-pass and zero-fabrication results.
3. **A coverage ledger, not just a findings list.** Each report records what was checked and did
   *not* yield a finding, so a short findings list cannot be mistaken for a shallow scan.
4. **Never depend on the model choosing a tool.** Coverage that matters (the external DAST suite,
   the static layer) runs unconditionally, because measurement showed a model will not reliably call
   a tool even when it is offered and the budget allows.

## 3.9 Summary

The design turns one LLM engine into a trustworthy pipeline by surrounding it with deterministic
checks, anchoring every finding to evidence, keeping a coverage ledger, and sandboxing all live
testing. The artifacts connect the modules and let each be measured on its own — the
property Chapter 4 relies on.
