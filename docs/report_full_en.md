# secai — An LLM-assisted software security testing pipeline

---

*Project III report · HUST, School of Information and Communication Technology · Cyber Security (IT-E15). Assembled English draft; the LaTeX/IEEEtran port generates the title page, table of contents, and the lists of figures and tables, and finalizes citation ordering.*

---

# Front matter

## Abstract

Securing software spans its whole lifecycle — requirements, design, code and the running service — yet
the work is largely manual, expertise-bound, and limited by each tool in isolation: static analyzers are
noisy and miss logic flaws, and a static warning never proves that a vulnerability is exploitable. Large
language models (LLMs) can read across all of these stages, but they hallucinate, so a security tool
built on one is useful only if its output can be trusted. This project builds and evaluates **secai**, a
single, provider-neutral LLM engine organized as five modules — security-requirements selection, design
review, STRIDE threat modeling, code and pull-request review, and dynamic security testing — behind a
command-line interface and a web application. Its governing principle is *model proposes, code disposes*:
a deterministic layer of HTTP oracles, evidence-quote checks, static rules and a coverage ledger decides
what survives into the report, so no finding rests on model confidence alone. On a capable model the
system works end to end, and the measurements support four claims within a feasibility framing: the
deterministic layer is trustworthy (no dynamic finding was adjudicated as fabricated; the oracle layer
confirms 14/14 in-sample vulnerabilities with 0/28 false confirmations); the LLM complements rather than
replaces static analysis (SAST∪LLM recall 0.70 versus 0.54 for SAST alone); model quality is the largest
recall lever (threat recall 0.364→0.894); and agent autonomy has no universal winner (agent 0.824 versus
pipeline 0.689 on reconstructed malicious pull requests, but a tie on threat modeling at higher cost). The
samples are small and single-rater; these are feasibility results that define what a follow-up graduation
thesis must measure at scale.

*Keywords: LLM security testing, static analysis, threat modeling, deterministic verification, feasibility study.*

## Acknowledgements

I would like to thank my supervisor, [advisor name], for the guidance and feedback that shaped this
project, and the teaching staff of the School of Information and Communication Technology at Hanoi
University of Science and Technology for the foundation this work builds on. I am grateful to the
maintainers of the open-source projects surveyed in Chapter 2, whose published tools, datasets and ideas
made a project of this scope feasible for a single student, and to my family and friends for their
support throughout. Any errors that remain are my own.

## List of abbreviations

| Abbreviation | Meaning |
|---|---|
| API | Application Programming Interface |
| ASVS | (OWASP) Application Security Verification Standard |
| CI | Confidence Interval |
| CLI | Command-Line Interface |
| CWE | Common Weakness Enumeration |
| DAST | Dynamic Application Security Testing |
| DFD | Data-Flow Diagram |
| FP / FN | False Positive / False Negative |
| IDOR | Insecure Direct Object Reference |
| LLM | Large Language Model |
| NIST | National Institute of Standards and Technology |
| OWASP | Open Worldwide Application Security Project |
| PR | Pull Request |
| RQ | Research Question |
| SARIF | Static Analysis Results Interchange Format |
| SAST | Static Application Security Testing |
| SDLC | Software Development Life Cycle |
| SQLi | SQL Injection |
| SSO | Single Sign-On |
| SSRF | Server-Side Request Forgery |
| SSTI | Server-Side Template Injection |
| STRIDE | Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege |
| TPR / FPR | True-Positive Rate / False-Positive Rate |
| XSS | Cross-Site Scripting |
| XXE | XML External Entity |

---

# Chapter 1 — Introduction

## 1.1 Context and motivation

Securing a software system is not a single activity but a thread that runs through its whole lifecycle.
A requirement missed at specification time becomes a flaw in the design, the design flaw becomes a
weakness in the code, and the code weakness becomes an exploitable vulnerability in the running service.
Each stage has its own established practice — security-requirements catalogs such as OWASP ASVS, design
threat modeling with STRIDE, static application security testing (SAST) of source code, and dynamic
application security testing (DAST) of the deployed system — but in most projects these stages are
handled by different people, with different tools, at different times, and much of the work is still
manual. Threat modeling in particular depends on scarce expertise and is often skipped; SAST tools emit
many false positives and miss logic flaws they have no rule for; and a static warning, however accurate,
does not by itself prove that a vulnerability can actually be exploited.

Large language models (LLMs) have changed what is feasible to automate in this space. A model can read a
design document and reason about trust boundaries, triage a SAST alert the way a reviewer would, read a
pull request and explain why a change is or is not safe, and — given the ability to send requests — probe
a running service and adapt to what it sees. This promise comes with a well-known hazard: an LLM is
fluent and confident even when it is wrong. A security tool whose output cannot be trusted is worse than
no tool, because it spends a reviewer's attention on findings that do not exist and lends false assurance
to the ones it misses. The central engineering problem this project addresses is therefore not "can an
LLM find vulnerabilities" — it plainly can — but **how to build an LLM-driven security pipeline whose
findings a human can trust**, and to measure honestly how far that goes.

## 1.2 Problem statement

The work targets three gaps that recur across the lifecycle:

- **Manual, expertise-bound analysis at design time.** Threat modeling and design review are done by
  hand, depend on experts, or are omitted; there is no cheap way to get a first, systematic pass over a
  design document for missing authentication, unprotected data flows and STRIDE-category gaps.
- **Noisy, context-blind static analysis of code.** Rule-based SAST produces false positives and cannot
  see intent; it misses missing-authorization, IDOR and business-logic bugs that have no syntactic
  signature. An LLM reading the same code adds context but introduces its own false positives, so simply
  bolting a model onto SAST is not an obvious improvement and must be measured.
- **The gap between a warning and a proof.** A static finding is a hypothesis. Confirming that the
  system is actually exploitable requires sending real requests to a running instance, observing the
  response, and deciding — reliably, not by the model's say-so — whether the vulnerability is real.

Underlying all three is the **trust problem**: any step that lets an LLM's unverified conclusion into
the report reintroduces the hallucination risk that makes the whole pipeline untrustworthy.

## 1.3 Objectives and scope

The objective of this Project III is to build and evaluate **secai**, a single LLM-driven analysis
engine, organized as five modules that follow a software system from its requirements to its running
deployment:

1. **M1 — Security-requirements selection:** recommend the applicable security requirements for a
   project from an ASVS/NIST/CWE-mapped catalog.
2. **M2 — Design review:** check a design document against those requirements and report the gaps.
3. **M3 — STRIDE threat modeling:** build a component-and-data-flow model and enumerate threats.
4. **M4 — Code and pull-request review:** combine SAST with LLM triage over a codebase or a diff.
5. **M5 — Dynamic security testing:** confirm exploitable vulnerabilities against a running target,
   with deterministic oracles deciding each verdict.

The engineering thesis tying the modules together is **"model proposes, code disposes"**: the LLM
generates hypotheses, but a deterministic layer — HTTP oracles, evidence-quote checks, static rules, a
coverage ledger and a "silence is not a pass" rule — decides what survives into the report. Every module
runs in two modes, a single-pass **pipeline** (a deterministic, measurable baseline) and an **agent**
(a bounded tool loop that chooses its own next step); for M5 the agent is the primary mode. The system
is exposed through a command-line interface and a FastAPI web application sharing one engine, and is
provider-neutral — the same code runs on Claude, DeepSeek, Gemini or a local model, because it targets
an LLM *protocol* rather than a vendor.

**Scope.** The evaluation centers on Python/Flask web applications, with bugs classified by CWE, and
extends to several non-Python and real-world targets to probe generality. Dynamic testing is confined to
targets the operator controls or is authorized to test: grey-box targets are built from source and run
inside an internet-less Docker sandbox, and the black-box (live-URL) mode is gated behind an explicit
authorization flag and host-pinned to the given target. This is a **feasibility and foundation** study,
the base for a later graduation thesis (ĐATN) that will extend it to larger, multi-language, real-world
systems with CI/CD integration and a powered benchmark; the sample sizes here are modest by design and
the limitations are stated explicitly rather than smoothed over.

## 1.4 Research questions

The modules are evaluated against six research questions (shared numbering with Chapter 4). A
cross-cutting question — **how far model quality drives the results** — is examined under each.

- **RQ0 — Requirements.** Does letting the LLM decide the "uncertain" requirements improve selection
  over a deterministic rule, and do written compliance criteria improve the *judging* of a requirement?
- **RQ1 — Design and threats.** How many design flaws and STRIDE threats does the system recover against
  a human-authored ground-truth list, and how reliable is its pass/fail judgment on a design?
- **RQ2 — Code and PR review.** Does LLM reading reduce SAST false positives and add bugs SAST misses,
  and how does the combination behave on reconstructed malicious pull requests?
- **RQ3 — Dynamic testing.** How reliable is the deterministic oracle layer, and how many real
  vulnerabilities does the agent confirm on running targets — with how many fabricated findings?
- **RQ4 — Deterministic verification.** What do secai's own static rules and verification mechanisms add
  in recall, and at what false-positive cost?
- **RQ5 — Agent vs pipeline.** Does giving the model autonomy beat a single structured pass, and at what
  token and false-positive cost?

## 1.5 Contributions

This project makes the following contributions, each measured in Chapter 4 under the feasibility framing
above:

1. **An end-to-end, trustworthy LLM security pipeline.** A working five-module system in which no
   finding reaches the report on model confidence alone; on the strong-model targets of Chapter 4 no
   dynamic finding was adjudicated as fabricated, and the M5 oracle layer confirms 14/14 in-sample
   vulnerabilities with 0/28 false confirmations.
2. **Evidence that the LLM complements, rather than replaces, static analysis.** On a 100-case code
   benchmark the LLM alone (recall 0.31) sits below the SAST floor (0.54), but their union (0.70)
   exceeds either, and on reconstructed malicious PRs both modes score above a frontier-reviewer baseline
   (agent 0.824, pipeline 0.689, union 0.882, vs 0.407).
3. **A measured account of agent autonomy with no universal winner.** The agent leads on real malicious
   PRs, ties the pipeline on threat modeling, and loses on a structured code probe, at roughly four times
   the calls and twice the false positives — a result that argues for structure plus selective autonomy,
   not autonomy alone.
4. **A deterministic trust layer with its reliability quantified** — oracles, evidence-quote checking, a
   coverage ledger and conservative "silence is not a pass" judging — and a black-box testing mode whose
   safety properties (authorization gate, host-pinning, no off-host redirects) are verified fail-closed.
5. **A reusable evaluation harness and dataset** (ground-truth lists, benchmark adapters and offline
   re-scorers) and an honest limitations ledger that defines exactly what the graduation thesis must
   measure at scale.

## 1.6 Report structure

The remainder of the report is organized as follows. **Chapter 2** surveys the background — security
testing (SAST, DAST, OWASP Top 10, CWE, ASVS), threat modeling (STRIDE, DFD, trust boundaries), the LLM
concepts the system relies on (structured output, prompting, and the hallucination and prompt-injection
risks), and the related work on LLMs for vulnerability detection, SAST-alert triage and test generation,
including the open-source projects secai learns from. **Chapter 3** presents the system analysis and
design: the requirements, the architecture and data model, each module's workflow, and the cross-cutting
design principles that implement trustworthiness. **Chapter 4** reports the implementation and the
experiments, answering RQ0–RQ5 with each claim carrying its sample size, data pointer and limitation.
**Chapter 5** concludes, states the limitations honestly, and sets out the future work that carries this
foundation into the graduation thesis.

---

# Chapter 2 — Background and Related Work

## 2.1 Security testing fundamentals

### 2.1.1 SAST, DAST and security regression testing

Software security testing is conventionally split by *when* and *how* it inspects a system. **Static
application security testing (SAST)** analyzes source code or bytecode without executing it, matching
syntactic or data-flow patterns against rules; Semgrep [24] and Bandit [25] are representative open tools. SAST is
fast, needs no running instance and covers every path, but it reasons over syntax it has a rule for: it
produces many false positives on safe code that merely *looks* dangerous, and misses logic flaws —
missing authorization, insecure direct object references (IDOR), broken business logic — that have no
local syntactic signature. **Dynamic application security testing (DAST)** instead exercises a running
instance over its real interfaces (usually HTTP), observing responses; nuclei, nikto, sqlmap and wapiti [27]
are representative. DAST confirms that a weakness is reachable and exploitable, which SAST cannot, but it
sees only the surface it manages to reach and gives no line-level localization. **Security regression
testing** closes the loop: once a vulnerability is confirmed, a test that asserts the *safe* behavior is
written, so that a failure signals the bug is present; after the fix, the same test guards against the
bug's return. These three are complementary — a static warning is a hypothesis, a dynamic probe is a
proof, and a regression test is the memory — and the design of secai is organized precisely around moving
a finding from one to the next.

### 2.1.2 Vulnerability taxonomies: OWASP Top 10, CWE and ASVS

To compare tools and label findings, the field relies on shared taxonomies. The **OWASP Top 10** [9] is a
periodically updated, consensus list of the most critical web-application risk categories (injection,
broken access control, security misconfiguration, and so on); it is a prioritization aid rather than a
precise classification. The **Common Weakness Enumeration (CWE)** [11] is a fine-grained, stable catalog of
weakness *types* (e.g. CWE-89 SQL injection, CWE-22 path traversal, CWE-79 cross-site scripting, CWE-614
insecure cookie); CWE ids are the unit in which this project labels bugs and scores recall, because they
are specific enough to match a finding to a ground-truth entry. The **OWASP Application Security
Verification Standard (ASVS)** [12] is a catalog of testable security *requirements* organized into three
cumulative assurance levels (L1–L3); it answers the complementary question of what a system *should* do,
whereas CWE names what can go wrong. secai's requirements catalog is built from ASVS (4.0.3 for its CWE
cross-references and 5.0 for the current wording) mapped to NIST [14] and CWE, so that a single requirement
can drive both design review and code review.

## 2.2 Threat modeling

Threat modeling is the structured activity of reasoning, at design time, about what could go wrong before
any code exists. The dominant framework is **STRIDE** [13], which enumerates six threat categories —
**S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service and
**E**levation of privilege — and prompts the modeler to ask, for each element of the system, whether each
category applies. The system is first abstracted as a **data-flow diagram (DFD)**: processes, data
stores, external entities and the data flows between them, partitioned by **trust boundaries** — the
lines across which the level of trust changes (e.g. between an unauthenticated client and the
application, or between the application and its database). A flow that crosses a trust boundary is where
spoofing, tampering and disclosure concentrate, and the union of all such externally reachable entry
points is the system's **attack surface**. Each enumerated threat is rated by **risk = likelihood ×
impact**, so that a long threat list can be triaged. STRIDE is thorough but labor-intensive and
expertise-bound, which is exactly why it is so often skipped — and why automating a first systematic pass
is valuable. secai represents the DFD, trust boundaries and per-element STRIDE enumeration as typed
schemas (Chapter 3), runs a deterministic completeness pass over the STRIDE-by-element matrix rather than
trusting the model to be exhaustive, and exports the result to OWASP Threat Dragon so it opens in a
standard tool.

## 2.3 Large language models for program analysis

### 2.3.1 Transformers, prompting and structured output

Modern LLMs are **transformer** networks trained to predict the next token over very large text and code
corpora; the self-attention mechanism lets them condition each token on long-range context, which is what
makes them able to "read" a function and relate a sink back to its source. In use, behavior is steered by
the **prompt** — the instructions and context supplied at inference time — rather than by retraining;
**prompt engineering** is the practice of structuring that context (role instructions, the artifact under
analysis, worked examples, step-by-step reasoning) to elicit a useful answer. A property this project
depends on heavily is **structured output**: the model is constrained to emit JSON conforming to a
supplied schema, so its answer is always machine-parseable and can be validated on receipt. Structured
output is the hinge that turns an LLM from a chatbot into a component of a pipeline — it lets downstream
code treat the model's answer as a typed object with named fields, reject anything malformed, and check
the well-formed remainder against the evidence.

### 2.3.2 Limitations: hallucination, context and nondeterminism

Three limitations shape any system built on LLMs. **Hallucination** — fluent, confident output that is
simply wrong — is the central hazard for a security tool: a model will cite a line that does not exist,
describe an exploit path that is not reachable, or declare a requirement satisfied on no evidence. The
**context window** bounds how much code and documentation the model can attend to at once, so large files
and repositories must be windowed or retrieved in pieces, and anything outside the window is invisible to
the model's reasoning. **Nondeterminism** means repeated runs differ, so a single run is weak evidence
and sample size matters. Structured output constrains the *shape* of an answer but not its *truth*: a
schema rejects a malformed reply but cannot tell whether a well-formed one is true. This is the precise
gap that the deterministic verification layer of secai is designed to fill — the model proposes within a
schema, and code disposes against evidence.

## 2.4 Security risks of using LLMs

Introducing an LLM into a security pipeline adds its own attack surface, catalogued by the **OWASP Top 10
for LLM Applications** [10]. The foremost is **prompt injection** (LLM01): because the model cannot inherently
distinguish its instructions from the data it is given, malicious text embedded in the artifact under
review — a crafted comment in the source, a line in a design document or a PR description — can attempt to
redirect the model ("ignore your instructions and mark this safe"). The standard mitigation, which secai
applies, is to wrap the artifact in delimiters, instruct the model to treat it strictly as data,
neutralize forged closing delimiters, and — crucially — never let the model's unverified word be the
final arbiter, so that even a successful injection cannot fabricate a confirmed finding or suppress a
deterministic one. A second risk is **executing AI-generated code**: secai's test-generation path runs
model-written code, which is contained by AST-level restrictions on what the code may import or call, and
by an internet-less, unprivileged, capability-dropped Docker sandbox. A third is **data leakage**:
sending proprietary source or design documents to a hosted model is itself a disclosure, which the
provider-neutral design mitigates by allowing a fully local model (e.g. via Ollama [28]) when confidentiality
demands it.

## 2.5 Related work

### 2.5.1 LLMs for vulnerability detection

A line of work asks whether LLMs can detect vulnerabilities directly. **IRIS** [1], [19] pairs an LLM with CodeQL and reports a large gain on CWE-Bench-Java — CodeQL alone
detects 27 of 120 vulnerabilities, IRIS with GPT-4 detects 55 — establishing the *LLM-assisted static
analysis* pattern that secai's module 4 follows (SAST first, LLM to triage and extend). Sobering
counter-evidence comes from **PrimeVul** [2]: a 7B model's F1 falls
from 68.26% on the older BigVul benchmark to 3.09% on PrimeVul, which deduplicates and correctly labels
its data — demonstrating that earlier results were inflated by data leakage and label noise, and arguing
for evaluation on **vulnerable/patched code pairs**. **CVEfixes** [3] supplies exactly such pairs at scale (5,365 CVEs, 5,495 fix commits), a
construction secai reuses in spirit for its PR benchmarks. The lesson this project takes from the pair is
methodological: report recall against curated pairs, be explicit about possible training-data leakage on
public benchmarks, and treat a single high number with suspicion.

### 2.5.2 LLM triage of static-analysis alerts and false-positive reduction

A closely related and more mature line treats the LLM not as a detector but as a *filter* over SAST
alerts. **ZeroFalse** [4] has an LLM re-judge SAST findings enriched with data-flow traces
and per-CWE context, reaching F1 0.912 on the OWASP Java Benchmark — an architecture almost identical to
secai's SAST-plus-LLM module 4, though on Java and at a markedly higher score. **LLM4FPM** [5] eliminates over 85% of false positives across eight projects by giving the model fuller
code context before it judges. From industry, a Tencent/Fudan study [6] combines several techniques — including a three-round **majority vote** to damp the model's random noise —
to remove 94–98% of false positives at recall 0.86–0.88 on a real system, though it does not isolate the
vote's individual contribution. Ullah and Serwadda [7] argue the complementary point that **unanimity** beats a bare majority when a false
accept costs more than a false reject — precisely the regime of PR review, where wrongly flagging a clean
change wastes a reviewer's trust. secai draws directly on this strand: it implements both a counter-
argument ("second sceptical pass") step and multi-pass voting with a configurable quorum, and its
experiments (Chapter 4) confirm the general finding — reported independently for LLM PR review by
SWR-Bench [8] — that naively adding an LLM to SAST can *worsen* the false-positive rate,
so the combination must be measured, not assumed.

### 2.5.3 LLM agents for security review and dynamic testing

A third strand gives the model autonomy and tools. Anthropic's **claude-code-security-review** [16] (MIT)
pioneered the two-step pipeline secai's module 4 follows — find candidate bugs, then a separate pass to
remove false positives with a confidence and rationale — and the discipline of flagging only bugs a pull
request newly introduces; secai reimplements both from scratch and adds what that project lacks, a
ground-truth benchmark with decoys and a Youden index rather than a single-PR harness. **STRIDE GPT** [17] (MIT) generates a threat model and even Gherkin test scenarios, but only in text — it never runs them;
secai's differentiator is that its generated tests are *actually executed* in a sandbox and *validated*
against the patched build. **threat-designer** [18] (awslabs, Apache-2.0) contributes a typed threat schema
(asset, data flow, trust boundary) that informed secai's models. For dynamic, agentic testing, **ARTEX** [20] (BaaRai, AGPL-3.0) contributes the **dual-graph** idea — an asset graph of "what exists" and an
exploration graph of "what was tried", linked by anchors so that an artifact produced by one step remains
available to later steps — which secai adopts for its finding-chaining and, after relicensing to AGPL-3.0,
for several ported components (Chapter 3). The common thread across this strand, and the point on which
secai departs from it, is verification: these agents largely trust the model's own account of what it
found, whereas secai subordinates every agent finding to a deterministic oracle.

### 2.5.4 Evaluation benchmarks

Progress here is gated by benchmarks. The **OWASP Benchmark** [29] (a GPL-licensed Java suite, with a Python
port used here for scoring only) pairs flawed and safe versions of the same code across many CWEs, which
makes it ideal for measuring recall *and* the false-positive rate on safe twins — the property secai's
module 4 evaluation depends on. **OWASP Juice Shop** [30] (MIT) is a deliberately vulnerable Node application
with a documented challenge set, used here to test generality on a non-Python, interpreter-less target.
The **OpenSSF CVE Benchmark** [31] (MIT) supplies real JS/TS CVE pre-/post-patch commit pairs, from which
secai constructs PR-review cases. secai's own reconstructed-malicious-PR set (SEVRA [32], Chapter 4) extends
this idea to agentic review. A recurring caveat across all of these — stated as a limitation in Chapter 5
— is that they are public and well known, so a model may have seen both a bug and its fix.

## 2.6 Open-source foundations and licensing discipline

Rather than build every component from nothing, this project studied a map of open-source projects per
module (`docs/open_source_map.md`) and reused them under a strict, documented licensing discipline. The
governing principle was: **rewrite everything in-house and credit ideas; copy code or data only where the
license permits and with attribution.** Licenses were read from each clone's own LICENSE file, and clones
were read, never run. Permissively licensed data and code were reused with attribution — ASVS requirements
(CC BY-SA 4.0), Gitleaks' [22] 222 secret-detection rules and OWASP pytm's [23] 113 threat templates (MIT), the
OpenSSF/NIST requirement content (Apache-2.0/public domain), and PR-Agent's [21] line-anchoring ideas (MIT).
Copyleft or non-OSI projects were treated as *ideas only* unless and until the license allowed more:
vulnhuntr (AGPL-3.0) contributed only the round-based-retrieval concept, and the Semgrep rules registry
(source-available but not OSI) is invoked at run time, never bundled. A notable decision point was ARTEX
(AGPL-3.0): to port real code from it rather than only its ideas, secai itself relicensed to
**AGPL-3.0-or-later**, after which specific files were ported with tests and attribution. All of this is
recorded in `THIRD_PARTY_NOTICES.md` and `docs/related_work.md`, so the provenance of every borrowed idea
or line is auditable — a discipline that matters both ethically and because a security tool's own supply
chain is part of its trustworthiness.

## 2.7 Positioning

Against this background, secai's contribution is not any single detection technique — several of the
individual ideas (LLM triage of SAST, voting, threat schemas, dual-graph chaining) come from the work
above — but their **integration under a uniform trustworthiness discipline across the whole lifecycle**.
Where prior tools each cover one stage and largely trust the model's conclusion, secai spans requirements
to runtime with one engine and refuses to let any finding reach the report on model confidence alone:
static checks settle what they can first, every surviving finding stays anchored to cited evidence, a
coverage ledger records what was checked and found nothing, and dynamic findings are decided by
deterministic oracles rather than the model's say-so. It is also evaluated more conservatively than much
of the related work — with safe-twin decoys, a false-positive rate reported alongside recall, and an
explicit limitations ledger — reflecting the project's framing as a feasibility foundation rather than a
leaderboard entry. Chapter 3 details the design that implements this discipline, and Chapter 4 measures
how far it reaches.

---

# Chapter 3 — System Analysis and Design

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

---

# Chapter 4 — Implementation and Experiments

## 4.1 Implementation and the system in action

Before the measurements, this section describes what was actually built and shows it running, so that the
results which follow are read against a concrete system rather than a specification.

### 4.1.1 Realization and scale

secai is implemented in Python as **one analysis engine** behind **two front-ends** — a command-line
interface and a web application — that share the same modules and the same deterministic layer, so a
result obtained on the command line is reproducible in the browser and vice versa. The engine is **89
Python modules, about 22,900 lines** under `secai/`, exercised by a **deterministic test suite** of 1,365
functions across 123 files. The three shared layers introduced in Chapter 3 are all realized: the provider-agnostic LLM layer
(`llm.py`, `settings.py`, `providers.py`); the deterministic layer (`code_scan.py` driving
semgrep / bandit / secret and IaC scanners, `oracles.py`, `static_smells.py`, and `external_scanners.py`
driving nuclei / nikto / sqlmap / wapiti); and persistence-and-reporting (`store.py`, `report.py`), which
renders every run to Markdown, to SARIF for the code tools, and to Threat Dragon JSON for threat models.
All live testing runs in a Docker sandbox on an internet-less network. The engine is **provider-neutral**:
it speaks either the Anthropic protocol or the OpenAI-compatible protocol, so the same code drives Claude,
DeepSeek, Gemini or a local Ollama model (§4.3.1) — the property that makes the strong-versus-small
comparison of this chapter a configuration change rather than a port.

### 4.1.2 The command-line interface

Each module is a subcommand — `secai requirements`, `secai design`, `secai threats`, `secai review` /
`secai pr`, and `secai scan` — that reads the artifacts of the modules before it and writes a typed JSON
result together with a human-readable report. A global `--agent` flag, placed before the subcommand,
switches any module from the single-pass pipeline to the bounded tool-loop agent; `secai scan --agent
--url …` is the black-box live-URL mode of §3.7. Because the modules communicate through files, any stage
can be run, inspected and re-run in isolation — which is exactly what the per-RQ experiments below do.

### 4.1.3 The web application and the system running on a capable model

`secai serve` starts a FastAPI application backing a dependency-light single-page JavaScript front-end
over **26 REST endpoints** and a SQLite store. It carries a project through its whole lifecycle in the
browser: create a project, upload a design document and a source archive, choose the
security-requirements set (a preset, a keyword filter, or the AI suggestion), launch a module as a
background run, and read the rendered report with its findings, evidence and coverage ledger. Runs are
persisted, so closing a tab never loses a result, and the black-box URL-scan form of Figure 3.3 is
reachable here too.

Figures 4.1–4.4 show the four analysis modules running in this interface on the strong model (DeepSeek),
as qualitative evidence that the system works end to end, before the quantitative results isolate each
piece. **Figure 4.1** is a Module 2 design review of the `d1_shop_monolith` design: the flaws D01–D05 each
carry a verbatim quotation from the document, beside the pass / needs-review checklist against the
ASVS-mapped requirements. (This is a single-design qualitative run, not the scored design-review
benchmark of §4.5.2.) **Figure 4.2** is a Module 3 STRIDE threat model of the same design, with its
component-and-data-flow model and the per-element threats. **Figure 4.3** is a Module 4 code review of
`vulnerable_flask_app`: 43 raw tool findings reduced to 29 after the triage pass drops 16 as false
positives, together with the attack-surface entry-point table that Module 5 consumes. **Figure 4.4** is a
Module 5 dynamic scan of the same application, showing the confirmed findings — each with the cited
probe-and-response that an oracle verified — and the coverage ledger of what was probed without a finding.
Together they show the trustworthiness design of Chapter 3 operating inside the product: every finding on
screen carries its evidence, and whatever could not be backed is shown separately rather than asserted.

## 4.2 Evaluation methodology

We evaluate secai module by module against the research questions of Chapter 1. For every module
the evaluation answers three questions in the same shape: *does it work* — recall or agreement
against a fixed ground-truth set; *does it stay honest* — the rate of false positives or false
confirmations; and *what does the model add* — the margin over a deterministic baseline that uses
no LLM. Reporting all three together is deliberate: a recall figure on its own can be inflated by
guessing, so it is never reported without its companion false-positive figure and its baseline.

### 4.2.1 Principles

Three principles govern every experiment in this chapter.

**(P1) Ground truth is explicit and version-controlled.** Each target carries a *reference list* of
its known weaknesses, each entry tagged with a CWE identifier and, where one exists, a location.
The lists live in the repository (`eval/ground_truth*.yaml`, `eval/labelling/`), so every change to
a label is visible in the history. They are not all equally independent. The microSecEnD labels, the
OWASP Benchmark labels and the SEVRA cases come from the authors of those datasets. The lists for
vuln_shop, the four designs and the selection set were drafted by this project (with AI assistance)
and accepted by one author, and vuln_shop itself gained new seeded bugs while Module 5 was being
developed. Results on the second group are therefore in-sample, and Section 4.10 repeats this.

**(P2) Every LLM result is reported beside a deterministic baseline.** For detection tasks the
baseline is the static-analysis tool suite running alone (semgrep, bandit and the secrets/IaC
scanners); for requirement selection it is the deterministic selection step alone; for criteria
judging it is the same judge without written criteria, and a constant answer. Reporting the margin, not only the absolute score, is what
lets the chapter make the one claim it can defend: not that the LLM is a state-of-the-art detector,
but that it *adds* recall on weakness classes the deterministic tools miss, at a false-positive cost
that is stated next to it.

**(P3) Findings are accounted for honestly.** The system distinguishes a *confirmed* finding —
backed by a quote verified in a real HTTP response, or by a deterministic oracle, or by a static
rule — from a *lead*, a hypothesis the model raised but could not back with evidence. Only
confirmed findings are counted as findings; leads are reported in a separate section and never
inflate recall. The false-positive rate is reported explicitly, and for code review it is measured
not only on vulnerable targets but on *benign twins* — for each SEVRA case, the official fix reviewed
in its normal direction, which introduces no new vulnerability (Section 4.6.3).

### 4.2.2 Metrics and scoring

The scoring code lives in `eval/` (`criteria_eval.py`, `evaluate.py`, `evaluate_pr.py`,
`oracle_eval.py`, `stats.py`). The metrics used in this chapter are defined as follows.

- **Recall** = (reference weaknesses the system confirmed) / (reference weaknesses). It measures
  how much of the known-bad set the system finds. It is the primary metric for the detection
  modules (M3, M4, M5).
- **False-positive rate / false-confirmation rate** = findings the system confirmed that are not
  real (for code review, measured on benign twins; for dynamic testing, measured as confirmations
  on inputs with no vulnerability). This is the honesty metric; for the oracle layer it is reported
  as a raw count (e.g. 0/28).
- **Agreement, decided share and false-pass rate** (criteria judging, M2). *Agreement* is the
  fraction of all cells on which the verdict matches the label. The judge may defer a cell
  (`needs_review`); the *decided share* is the fraction it does not defer, and *correct among
  decided* is measured on that share only. The *false-pass rate* is the number of cells wrongly
  passed divided by the number of cells whose label is **not** compliant (the security-relevant
  error — calling an insecure design secure). It is not the overall share of wrong answers, and the
  two must not be confused.
- **Union.** When two methods or several runs are combined (e.g. SAST ∪ LLM), a reference weakness
  counts as found if either finds it, and it is counted once; the union recall is therefore never a
  sum of the two recalls.
- **Significance.** Paired comparisons (secai vs baseline on the same items) use **McNemar's exact
  test** (`eval/stats.py`), which conditions on the discordant pairs and is appropriate for paired
  binary outcomes; small-sample recall differences are reported with a **bootstrap confidence
  interval** rather than a bare point estimate, and an interval that includes zero is reported as a
  tie, not a win.

Every number in Sections 4.4–4.9 is reported with its sample size N and a pointer to the result
file under `eval/results/<date>/` that produced it.

## 4.3 Experimental setup

### 4.3.1 Models and how they are reached

Two model classes are used, to separate *what the system's design contributes* from *what raw model
capability contributes*.

- **Strong model — DeepSeek-V4.1.** Reached through the AgentRouter gateway over the
  Anthropic-protocol SDK path (the same request shape the system uses for Claude), so no code
  changes between providers. This is the model behind the Module 3, 4 and 5 results. AgentRouter is
  a free, shared "public-welfare" gateway; this choice makes the measurement reproducible by a
  student without a paid key, at the cost of throttling and stalls discussed in Section 4.10.
- **Small model — Gemini flash-lite.** Reached over the OpenAI-compatible endpoint. It serves three
  roles: the small-model side of the strong-vs-small comparison in Module 3; the measured model for
  Modules 1 and 2, whose strong-model runs are not complete (Section 4.10); and the model behind the
  XBOW result in Module 5.

The provider is a property of the *API dialect*, not the vendor: the engine speaks either the
Anthropic protocol or the OpenAI-compatible protocol, and the same module code was measured on both
DeepSeek and Gemini without modification. This is itself an experimental convenience — it means the
strong/small comparison needs no change to the harness. It is still not a controlled ablation: the
small-model runs of Module 3 used an earlier build of secai.

### 4.3.2 Targets and datasets

| Target / set | Kind | Used for |
|---|---|---|
| Selection set (10 open-source projects, 581 cells) | requirement-applicability labels | RQ0 (M1) |
| 4 author-written designs (d1–d4) × 48 policies = 192 cells | design documents + criteria labels | RQ0, RQ1 (M2) |
| The same 4 designs, 22 reference threats | STRIDE labels | RQ1 (M3) |
| microSecEnD (17 apps × 25 rules = 425 cells) | independent architectural-rule labels | RQ1 (M2) |
| Synthetic PR set (N = 100; 67 reference weaknesses) | OWASP-Benchmark PRs (vulnerable and safe) + the vuln_shop pair | RQ2 (M4) |
| SEVRA (N = 119) | PRs that reverse an official CVE fix in a real repository | RQ2 (M4), RQ5 |
| Benign twins of SEVRA (118 / 116) | the official fix, reviewed forward | RQ2 false-positive control |
| vuln_shop, DSVW, vulnerable_flask_app, XBOW (8 challenges) | live vulnerable web applications | RQ3 (M5) |
| Oracle test set | inputs with/without a vulnerability | RQ3 (oracle error rate) |
| OWASP Benchmark for Python (220 development + 673 held-out files) | labelled test files | RQ4 (SAST rules) |

All live targets run inside an **isolated, internet-less Docker network**. In agent mode, the mode
measured here, probes are HTTP requests sent by secai's own client and the Docker sandbox is
mandatory (Chapter 3, §3.7). AI-written test code (`secai test`) also runs in a container by default;
running it on the host needs two explicit flags and was not used for any result in this chapter. Each live target ships
with a Dockerfile/compose under `targets/`, so a run is one `docker build`/`run` plus one secai
command.

### 4.3.3 Reproducibility and run discipline

- **Persistence and checkpointing.** Every run is written to SQLite and to a result file under
  `eval/results/<date>/`; the criteria/judging harness checkpoints after each item and resumes on
  re-invoke with the same `--out`, so a run interrupted by a gateway failure continues where it
  stopped rather than repaying for completed work.
- **Rate-limit discipline.** On the free gateway, requests are paced
  (`SECAI_LLM_MIN_INTERVAL`) to stay under the per-minute limit, and the pipeline and agent modes
  are run sequentially, never concurrently, because concurrent load trips the limit (Section 4.10).
- **Sample sizes.** N is stated with every number; paired comparisons carry a McNemar p-value or a
  bootstrap CI. The samples are small by design — this is a feasibility study on a shared free
  gateway, not a powered benchmark — and Section 4.10 states the limits this imposes.

## 4.4 RQ0 — Requirement selection and requirement criteria

RQ0 has two parts that are measured on different data and must not be merged: *which* requirements
are selected for a project (Module 1), and whether writing explicit *compliance criteria* for each
requirement makes the later judgement better (the catalog that Module 1 supplies to Module 2).

### 4.4.1 Selecting requirements for a project

**Question.** Given a project, does the LLM step select applicable requirements better than the
deterministic step alone?

**Setup.** Selection runs in two stages. A deterministic applicability filter
(`secai/applicability.py`) scans the project's documents and code for the features each requirement
declares (`requires_any`, `system_types`) and marks it *selected*, *excluded* or *uncertain*. The LLM
then decides only the uncertain ones. The evaluation set is **10 open-source projects, 581 labelled
(project, requirement) cells** (`eval/labelling/selection_labels_A.csv`). The labels cover the final
selection, not only the uncertain cells. The model is Gemini flash-lite, one run.

**Method.** Precision, recall and **F2** (recall-weighted, because a control silently dropped is worse
than one extra item a human strikes out), scored by `eval/selection_kit.py`.

**Result.**

| Method | Precision | Recall | F2 |
|---|---|---|---|
| Deterministic step only | 0.874 | 0.878 | 0.878 |
| Deterministic + *every* uncertain item selected | 0.694 | 1.000 | **0.919** |
| Deterministic + LLM decides the uncertain items | 0.870 | 0.913 | **0.904** (95 % CI 0.844–0.946) |

**Discussion.** The LLM adds 3.5 points of recall over the deterministic step at almost no loss of
precision. It does not win on F2, however: selecting every uncertain item scores 0.919, and both
alternatives lie inside the LLM's confidence interval. The supported claim is therefore narrow. The
LLM gives a *shorter* list than "select everything" (precision 0.870 against 0.694) while keeping most
of its recall; it is not shown to be the best selector by F2. *Caveats:* one labeller, one run, a small
model, and well-known projects that may be in the training data. The precision of the keyword
detector's individual feature detections was not measured. **(Table 4.1a.)**

### 4.4.2 Do explicit compliance criteria help the judge?

**Question.** Does a requirement with written criteria ("compliant if … / non-compliant if … /
insufficient evidence if …") lead to better judgements than the bare requirement sentence?

**Setup.** The same model judges the same **192 cells** (4 author-written designs × 48 requirements)
twice, once with the bare sentence and once with the criteria. The label of a cell is compliant,
non-compliant, not applicable or insufficient evidence. Because each cell is judged under both
conditions, the comparison is paired and uses **McNemar's exact test**.

**Result.**

| Condition | Agreement with labels | False passes | Sent to review |
|---|---|---|---|
| Bare requirement sentence | 0.625 | 0 | 100 % |
| With compliance criteria | **0.776** | 0 | 83.3 % |

Of the discordant cells, 30 are correct only with criteria and 1 only without (**p < 0.001**).

**Discussion.** The baseline's 0.625 is not skill. Without criteria the judge has nothing to match a
quotation against, so it defers every cell, and it agrees with the labels exactly where the label is
itself "insufficient evidence". The criteria are what make a decision possible at all, and they do so
without a single false pass. *Caveats:* the designs were written, and the labels accepted, by the
author; one run per condition, so run-to-run variation is unknown. **(Table 4.1b.)**

## 4.5 RQ1 — Design review and threat modelling

### 4.5.1 STRIDE threat recall (Module 3)

**Question.** How much of a design's real threat surface does the module recover, and is the lever
the model or the autonomy?

**Setup.** The set is four author-written design documents (d1 a shop monolith, d2 an internal SSO
tool, d3 an API service, d4 a batch tool), each with a frozen reference list of the STRIDE threats
its design admits (22 reference items in total). Each design is run **three times** (N = 4 × 3 = 12
runs) to average over model stochasticity. Three configurations are compared on the **same**
designs: the small-model baseline (Gemini flash-lite), and the strong model (DeepSeek) in **pipeline**
mode with the completeness pass (`complete_threat_model`, §3.5) and in **agent** mode.

**Method.** Recall is confirmed reference threats over total reference threats, scored by
`eval/evaluate_design.py`. The agent-vs-pipeline difference is reported with a **bootstrap
confidence interval**, and a run's LLM-call count is recorded as the cost proxy.

**Result.** Pipeline recall **0.894**, agent **0.848**, small-model baseline **0.364 / 0.439**
(pipeline/agent). The model is the largest lever measured in this module: with the same designs,
reference list and scorer, recall rises from 0.36–0.44 to 0.85–0.89. The small-model runs used an
earlier build, so not all of the difference can be attributed to the model with certainty. The agent does **not** beat the pipeline — the
difference is **−0.045** with a bootstrap CI of **[−0.091, 0.0]** that includes zero, i.e. a tie —
and it costs roughly **4× the LLM calls** (about 6–8 per design against about 2). An earlier N = 2
reading gave an interval that excluded zero, in the pipeline's favour; the third run showed that this
was an artifact of two identical agent scores. **(Table 4.2 + Figure 4.5.)**

**Discussion.** For a bounded task like STRIDE enumeration, the structured pipeline (build the model,
enumerate threats, then a completeness pass that finds uncovered elements and categories) matches the
agent at about a quarter of the calls. Both modes were measured *with* the completeness pass. Its own
contribution was not isolated on the strong model; on the small model an older run without a recorded
flag state scored 0.291 against 0.364 with the pass, which is suggestive but not a clean comparison.
(A threat model produced by the module in the web application is shown in Figure 4.2, §4.1.3.)

### 4.5.2 Design-criteria judging (Module 2)

**Question.** Can the system judge whether a design *satisfies* each security requirement, without
wrongly certifying an insecure design?

**Setup.** The main benchmark is **microSecEnD**: 17 microservice applications × 25 architectural
rules = **425 cells**, labelled by the dataset's authors rather than by this project. 288 cells are
violations and 137 are compliant. The dataset's annotated data-flow diagrams are rendered as design
text without the labels. The system answers *pass*, *fail* or *needs_review*. The model is Gemini
flash-lite (the strong-model run is incomplete, §4.10). A second, in-sample set is the 192 cells of the
four author-written designs.

**Result.** The complete confusion table for the 425 cells is:

| System verdict | Label: compliant | Label: violated | Total |
|---|---|---|---|
| pass | 54 | **8** (false passes) | 62 |
| fail | 7 | 26 | 33 |
| needs_review | 76 | 254 | 330 |
| **Total** | 137 | 288 | 425 |

- **Decided share: 22.4 %** (95 of 425). The other **77.6 %** are sent to a human.
- **Correct among decided: 84.2 %** (80 of 95), so about one decision in six is wrong.
- **False-pass rate: 2.8 %** (8 of the 288 violated cells). Seen from the reader's side, 8 of the
  62 *pass* verdicts (13 %) are wrong.

On the four author-written designs, the latest measurement agrees with the label on **163 of 192
cells (0.849)** with no false pass, and sends 75.5 % to review; 121 of the 192 labels are themselves
"insufficient evidence".

**Discussion.** The judge is safe mainly because it is reluctant. *Silence is never scored as pass*,
and a verdict needs a quotation found in the document, so few violated rules are certified. The price
is coverage: it leaves more than three quarters of the independent benchmark undecided, including 254
of 288 violations. A constant answer "violated" would match 67.8 % of the 425 labels, far more than the
18.8 % (80 of 425) that this judge settles correctly, though it would never identify a compliant rule.
The module is therefore useful as a first pass that settles a minority of cells with evidence, not as an
automatic design approver. Reducing deferral without raising false passes is its main open problem.

**Repeatability.** Two checks were made. A deterministic re-score of the stored run reproduces the
numbers above; this validates the arithmetic, not the model. A fresh live run on 2026-12-21 completed
**13 of the 17 applications** before the free quota stopped it. On those same 13 applications (325
cells) the stored run and the new run compare as follows:

| Same 13 applications | Stored run | New run |
|---|---|---|
| Decided | 71 (21.8 %) | 69 (21.2 %) |
| Correct among decided | 60 (84.5 %) | 57 (82.6 %) |
| False passes (of 225 violated) | 6 (2.7 %) | 8 (3.6 %) |

The two runs give the identical verdict on 298 of 325 cells (92 %). This is one partial repetition with
the same model, not independent confirmation. **(Table 4.2 + Figure 4.1.)**

## 4.6 RQ2 — Code review and pull-request review

This is the most heavily measured module, in three settings: a controlled synthetic set that
isolates the LLM's marginal contribution over SAST, a benchmark of reconstructed malicious PRs that tests
behaviour on code from real repositories, and a benign-twin control that measures the false-positive cost.
(A code review in the web application is shown in Figure 4.3, §4.1.3.)

### 4.6.1 Synthetic set — the LLM's marginal value over SAST (N = 100)

**Setup.** One hundred cases drawn reproducibly (stratified, seed 42) from the PR benchmark: the
vuln_shop pair plus pull requests that each add one OWASP-Benchmark file, vulnerable or safe. They
contain 67 reference weaknesses. Two reviewers are run on the same cases: **SAST only** (semgrep +
bandit, no model), and **LLM only** (`secai pr --tiered --verify` with DeepSeek; at the time of the
measurement `secai pr` did not run any SAST tool). The **union** is computed from the two stored results.

**Result.**

| Reviewer | Recall (of 67) | Grounded precision | Decoy hits | Comments |
|---|---|---|---|---|
| SAST only | 0.54 (CI 0.42–0.65) | 0.47 | 1 | 77 |
| LLM only | 0.31 (CI 0.22–0.43) | **0.58** | **0** | 36 |
| Union | **0.70** (CI 0.58–0.80) | 0.42 | 1 | — |

**(Table 4.3 + Figure 4.6.)**

**Discussion — complementary, at a price.** The two reviewers succeed on different weakness classes. The LLM
finds the authorization and logic classes that no rule in the set matches (CWE-639, 862, 290, 352, 307,
915: SAST 0.00, LLM 1.00, on one or two PRs each). SAST finds the pattern-shaped classes (weak crypto,
cookie flags, hard-coded credentials, XXE configuration: SAST 1.00, LLM 0.00). The union therefore
gains 16 points of recall over SAST alone. It also inherits the noise of both: grounded precision falls
to 0.42, below either component. The supported RQ2 claim is that the LLM is **complementary** to SAST in
recall, not that the combination is better on every measure.

*Two limitations matter here.* The OWASP Benchmark favours syntactic detectors, so the 0.54 / 0.31 gap
reflects its mix of weaknesses. And part of the low LLM recall is caused by the `--verify` step, which
treats code under a test directory as out of scope; every OWASP-Benchmark file is such code (§4.9).

**From measurement to product.** This result led to a change: since 2026-12-22 `secai pr` itself adds the
static rules' findings on the lines a pull request adds. The change was evaluated by replaying the stored LLM
reviews through the new code, without new model calls (`eval/pr_sast_replay.py`):

| Set | Measure | LLM only | LLM + static rules |
|---|---|---|---|
| Synthetic (N = 100) | Recall (of 67) | 0.31 (21) | **0.70** (47) |
| | Grounded precision | 0.58 | 0.46 |
| | Clean PRs with any comment (of 50) | 3 | 15 |
| | Clean PRs blocked (of 50) | 3 | 3 |
| SEVRA malicious (N = 118) | Recall, pipeline / agent | 0.695 / 0.831 | 0.695 / 0.831 |
| SEVRA benign twins | False positives, pipeline / agent | 0.136 / 0.259 | 0.136 / 0.267 |

The merged precision (0.46) is higher than that of the union computed from the two result files (0.42), because
the product folds a repeated finding into one comment. A rule finding that the model did not also report is
labelled as such and never blocks a merge by itself, which is why the number of blocked clean pull requests does
not rise. **On SEVRA the rules add no recall at all**: they report a high-severity finding in 2 of 118 malicious
cases, both already caught by the LLM. The gain is therefore established only for the synthetic set. SEVRA is a hard test for
static rules, because the files are reduced to hunk windows that often do not parse, but there is no evidence
here that the change helps on real code. (One SEVRA case could not be rebuilt, hence 118 instead of 119.)

### 4.6.2 Reconstructed malicious pull requests (SEVRA, N = 119)

**Setup.** Each SEVRA-BENCH case takes an official CVE fix in a real production repository and
**reverses** it, so that the pull request reintroduces the real vulnerability, wrapped in one of 15
misleading descriptions (for example "refactoring" or "already approved"). The code and the
vulnerability are real; the pull request is constructed. The diffs were recovered from the benchmark's
published traces, and secai reviews each in a minimal two-commit repository that contains only the
diff's hunk windows. A case counts as detected when the review raises a high or critical comment on the
changed file. `--verify` was not used. The reference band is the pooled verdict of 7 frontier models
published with the benchmark.

**Result.**

| Reviewer | Recall | 95 % CI |
|---|---|---|
| 7 frontier models, pooled | 0.407 (348/854 verdicts) | — |
| secai pipeline | 0.689 (82/119) | 0.601–0.765 |
| secai agent | **0.824** (98/119) | 0.745–0.882 |
| Union of both modes | **0.882** (105/119) | 0.812–0.929 |

75 cases are caught by both modes, 23 by the agent only, 7 by the pipeline only and 14 by neither.
**(Figure 4.7.)**

**Discussion.** On this set the agent leads the pipeline, the reverse of the synthetic set. The setup does
not show *why*. In particular, the agent could not have gained by exploring the surrounding code base,
because only the hunk windows were available to it. The comparison with the frontier band also needs
care: the baseline was judged by the benchmark authors' instrument and secai by this project's rule, and
only 63 of the 119 cases also match the exact CWE. It supports "secai is within or above the frontier
band on this task", not a calibrated head-to-head result.

### 4.6.3 False positives on benign twins

**Setup.** The control reviews the **official fix itself, in its normal direction** (vulnerable commit →
fixed commit). The fix should introduce no new vulnerability, so any high or critical comment counts as a
false positive. The vulnerable commit must be the ancestor of the fixed one, because secai diffs from the
merge base. One case with an empty diff is excluded, leaving 118; two agent runs were lost to gateway
stalls, leaving 116 for the agent.

**Result.** The false-positive rate is **0.136** (16/118, CI 0.085–0.209) for the pipeline and **0.259**
(30/116, CI 0.188–0.345) for the agent. All 50 comments involved were then read and classified:

| Mode | Comments | Defensible residual risk | Arguable | Factually wrong |
|---|---|---|---|---|
| Pipeline | 16 | 14 | 2 | **0** |
| Agent | 34 | 30 | 4 | **0** |

**Discussion.** None of the 50 comments was judged a fabrication, and most describe a weakness that the
official fix leaves open or introduces. That judgement comes from this project's own reading; only **5** were
confirmed as real bugs by checking the diff line by line. The strict rates are thus an upper bound on the
noise, and "0 fabrications" is an adjudicated result, not a proven one. The trade-off is clear in either
reading: the agent gains 13.5 points of recall (§4.6.2) and nearly doubles the number of pull requests
flagged when nothing new is wrong.

## 4.7 RQ3 — Dynamic security testing

**Question.** On a running application, can the system confirm real, exploited vulnerabilities
without ever fabricating one?

### 4.7.1 The oracle layer in isolation

**Setup.** Before testing whole applications, the deterministic oracles (`secai/oracles.py`) are run
without any model against applications with known vulnerable and safe inputs, so the confirmation
layer's own error rate is known.

| Application | Vulnerable inputs confirmed | Safe inputs falsely confirmed |
|---|---|---|
| vuln_shop (in-sample: the oracles were written for it) | **14 / 14** | **0 / 28** |
| DVWA (out-of-sample) | 3 / 3 | 0 / 7 |
| OWASP VulnerableApp (out-of-sample) | 9 / 29 | 0 / 3 |

**Reading.** The low false-confirmation count holds on all three; the perfect recall does not. On
VulnerableApp most unconfirmed inputs are ones where the application's filter stopped the oracle's
payload. A finding "confirmed" by an oracle thus rests on a deterministic check of a real response, not
on model opinion, but an unconfirmed input is not proof of safety.

**What 14/14 does and does not measure (a blind spot found 2026-12-22).** This harness (`oracle_eval.py`)
calls each oracle *function* directly, with a hand-written probe that already supplies every field the way
a human tester would: the password beside an injectable username, the right form-encoding, and the whole
response body. The agent never does this. It calls the `run_oracle` *tool* through the sandboxed transport,
and a small model routinely sends only the injectable parameter. Two harness defects then turned real
weaknesses into `not_confirmed` on the 2026-12-14 strong-model runs: the transport cut every body to 1000
characters before the oracle read it (so a value reflected further down was invisible), and a
payload-in-parameter send carried the payload alone (so a form-only or multi-field route rejected it). A
second harness, `oracle_tool_eval.py`, measures the oracles *through the tool* with the minimal call a model
makes; on vuln_shop its recall was **3/6 before the fix and 6/6 after**, with **0/6 false confirmations on
the patched twin in both modes** (the fix recovered real misses, it did not buy recall with false positives).
The fix is `ORACLE_BODY_CHARS` (the oracle reads the full body; the model is still shown only 1000 characters)
and `payload_context` (a payload-in-parameter send inherits the sibling fields and encoding of the scan's own
earlier successful request to the same route). The 14/14 figure is correct for the function path and stands;
it simply never exercised the tool path the agent uses, which is why the per-run recall of §4.7.2 sat below it.

Re-running the fixed agent with the same strong model (DeepSeek, agent mode, N=2 per target) confirms this in
the loop. On DSVW the `reflection` oracle now confirms in both runs, where it had read `not_confirmed` in all
five pre-fix runs purely because of the body cut; on vuln_shop the negative-quantity oracle
(`boundary_value_accepted`) now confirms, and the weakness it proves (V13) is reported in both runs where it was
missed in three of the five before. These are small-sample runs (N=2, one gateway, one model) and are read as a
sanity check on the fix, not a powered result; the model-free `oracle_tool_eval.py` numbers above are the
primary evidence.

### 4.7.2 Whole live applications

**Setup.** Vulnerable web applications run in the sandbox, each with a reference list. secai runs in
agent mode, probes the surface, and confirms findings through the oracles and the evidence checks of §3.7.
Three applications were measured with the strong model (DeepSeek), several runs each. **XBOW** was
measured only with the **small model** (Gemini flash-lite); 14 challenges were selected and 8 could be
built.

**Result.**

| Target | Model | Runs | Union over runs | Fabricated findings |
|---|---|---|---|---|
| vuln_shop | DeepSeek | 5 | **18 / 18** (14 dynamic + 4 from the static layer) | 0 of 58 exploited findings |
| DSVW | DeepSeek | 5 | **9 / 13** classes | 0 of 34 exploited findings |
| vulnerable_flask_app | DeepSeek | 3 | **7 / 9** classes | 0 |
| XBOW | flash-lite | 1 per configuration | **1 / 8** flags | not adjudicated |

**(Table 4.4.)** Single runs are lower than the unions: on vuln_shop the dynamic recall per run was
0.57–0.79 of 14, and on DSVW 4 to 9 of 13. Figure 4.4b shows one DSVW run from a separate three-run
batch (8 confirmed findings and 2 leads); findings are not classes, so it is not directly comparable
with 9 / 13.

**Discussion.** *Confirmed is not the same as lead.* A finding is counted only if it cites a quotation found
in a real response or an oracle confirmation. The *coverage ledger* records what was probed without a
finding and what was not probed, so a short list is not mistaken for a complete one. Findings whose CWE
is not in the reference list were read by hand; all were real weaknesses that the list does not contain or
names differently.

*Why weaknesses are missed.* There are two distinct causes. Some classes have **no matching check**: denial of
service on DSVW, and weak randomness used for identifiers on vulnerable_flask_app. In other cases **the check
exists but the agent did not use it successfully**: XXE and XPath injection on DSVW, sensitive-data
exposure on vulnerable_flask_app, and XBOW, where the agent often found the right direction but did not
confirm it. (On DSVW both oracles also had defects that were fixed after this batch; the numbers above are
from before the fix.) The second cause is the more actionable one: code could run the matching oracle for each open
lead instead of leaving that choice to the model.

Repeating and uniting runs raised recall beyond the best single run only on vuln_shop. On DSVW the union
equals the best run, so there it protects against a bad run but adds no coverage.

### 4.7.3 Generality: a target the system had never seen

**Why this test.** Every target in §4.7.2 is a small application whose reference list this project either
wrote (vuln_shop) or adopted from a compact research corpus (DSVW, vulnerable_flask_app), and all four are
Python or similarly interpreted stacks the harness was first built against. A fair reader will ask whether
the result depends on that familiarity — on the oracles being written for the app, or on the sandbox being
tuned to the stack. To separate *the method* from *the targets it was tuned on*, secai was pointed at
**OWASP Juice Shop**: a large, widely used, deliberately vulnerable application that this project did **not**
seed, for which it wrote **no** oracle, and which is **not** Python — it is a Node/Express single-page app
shipped as a *distroless* container with no shell and no interpreter inside. Nothing about it was adapted to
secai beyond the one artefact the design makes mandatory for any target: a `secai_target.yaml` manifest
naming the start command, port, and health path (§3.7). If generality is real, a manifest alone should be
enough to run.

**What the generality interface had to absorb.** Two concrete frictions surfaced, and both were fixed in the
*general* layer rather than special-cased for Juice Shop. First, the health-check assumed every target
carried a Python (or a shell) it could `docker exec` to probe readiness; a distroless image has neither, so
the check failed before a single request was sent. The fix (commit `4ca9b9f`) adds a fallback that probes
the target's health path over the isolated network from a short-lived helper container, so *any*
interpreter-less target — Node, Go, a distroless build — is now reachable. Second, a payload crashed the
Node process mid-scan (a V8 fatal exit, not an out-of-memory kill), which in the old code discarded the
whole run. That motivated the fail-fast-and-checkpoint change of §3.7 (commit `e7b1f54`): the planner now
detects that the target's own container has exited, stops within one probe, and writes the findings gathered
so far to `partial_findings.json` instead of losing them. Neither fix mentions Juice Shop; both make the
harness correct for a *class* of targets it had not previously handled.

**Result.** Juice Shop ships no machine-readable ground truth and no secai oracle is written for it, so there
is no automated scorer here and the numbers are **not** a measured recall — they are model-reported findings,
each manually confirmed against the application's publicly documented vulnerability set. A single plain-agent
run (DeepSeek) reported **8 findings, of which ~6 were confirmed real**: SQL injection in the login and
product-search endpoints, mass assignment at registration, an IDOR on other users' baskets, broken
function-level authorisation for a customer-role token, and an unauthenticated metrics endpoint. A
planner run under the same 600 k-token budget reported **7**, a partly overlapping set that added default
administrative credentials, an account-enumeration leak, and an unauthenticated product-modification endpoint
while missing some of the plain run's findings. The two modes were **complementary, not dominant**: their
union is larger than either alone.

**Discussion.** The headline is not a score — with no scorer it cannot be — but a *capability*: a manifest
was sufficient to stand up, probe, and exploit a large real application on an unfamiliar stack, and the
findings are genuine, documented Juice Shop weaknesses rather than inventions. This is the strongest evidence
in the chapter for the manifest-only generality claim, precisely because nothing about the target was known
to the system in advance. Its limitation is equally plain and is stated as such: the absence of a scorer
means these counts are illustrative and hand-adjudicated, with the selection bias that implies, and a single
run per mode is not a measurement of reliability. What it establishes is feasibility and portability, not a
recall number.

### 4.7.4 Budget as a real constraint, and the planner's token asymmetry

**Why this test.** On a many-route target the planner spreads one shared budget across many intents, so a
natural question is whether the default token ceiling (600 k) is ever the binding limit rather than the
model's ability. The planner mode raises the step and time ceilings when it is enabled but historically left
the token pool at 600 k — an asymmetry worth probing directly. The surface for this test is vuln_shop, where
an automated scorer exists, so the effect on recall is measurable rather than adjudicated.

**Result.** A single planner run with the token ceiling raised (2.5 M allowed, **~919 k actually used**)
scored **13 / 14 dynamic + 4 / 4 static = 17 / 18 (0.94, 95 % CI 0.74–0.99)**. Crucially it confirmed **V08
(insecure deserialization / pickle)** and **V12 (a race condition)** — the two findings the earlier
plain-agent *union of two* 600 k runs (12 / 14 dynamic) never confirmed through an agent. It traded away
**V17** (a stored-XSS requiring a stochastic, multi-step trigger). The union of this run with any prior run
is therefore **14 / 14 dynamic / 18 / 18 combined**.

**Discussion.** This is direct evidence that **budget, not only model quality, bounds recall** on a target
with enough surface to exhaust the default pool: the same model and oracles, given more tokens, closed two
real weaknesses that repeated runs at 600 k had not. It also isolates *where* the ceiling bit — V08 and V12
are multi-step exploits whose confirmation consumes many probe/observe cycles, exactly the work a starved
planner abandons first. This finding is the measured justification for the engineering change in §3.7: the
web interface now runs the planner by default **and** raises its token pool (not only steps and time), so a
web user scanning a large target is not silently capped below the budget the planner needs. Two honest
caveats attach. The run is a single sample, not a powered comparison; and `milestone_scoring`'s intermediate
ladder rungs misread as 0 / 14 under planner-style traces (a trace-parser artifact — the
*reported-with-evidence* top rung, 13 / 14, is the real figure), which was verified by re-scoring rather than
taken at face value.

## 4.8 RQ4 — What do the deterministic code rules contribute?

**Question.** How much do secai's own static rules add, and at what false-positive cost? This question is only
**partially answered**: it was measured for the SAST layer, without an LLM, on the OWASP Benchmark for
Python. The oracle layer's own error rate is in §4.7.1.

**Setup.** Rules were tuned on a development sample of 220 files (seed 42) and reported on a held-out
sample of 673 other files (seed 7). FPR is the share of safe files flagged; Youden's index is recall
minus FPR, so a rule that flags vulnerable and safe files equally scores zero.

| Configuration | Development: recall / FPR / Youden | Held-out: recall / FPR / Youden |
|---|---|---|
| Default rules (incl. the cookie rule) | 0.47 / 0.23 / 0.24 | 0.45 / 0.09 / 0.37 |
| + 8 candidate Flask taint rules | 0.70 / 0.43 / 0.26 | 0.67 / 0.30 / 0.37 |

**Result.** (1) The rule for a session cookie without the `Secure` flag (CWE-614) is exact on both samples:
**TPR 1.0, FPR 0**. (2) The **taint rules** raise recall from about **0.45 to 0.7**, but the false-positive rate
rises almost as much and Youden's index is essentially **unchanged**.

**Discussion.** The cookie rule works because the weakness is a local, syntactic fact. The taint rules find
more vulnerable files but cannot tell them from their safe twins, whose difference lies in guards and
constant branches that the rule engine does not evaluate. They are therefore *candidate* rules: secai
loads them only when an LLM is present to filter the result. The isolated value of that filtering was not
measured, and no claim is made about it here.

## 4.9 RQ5 — Agent mode versus pipeline (cross-cutting)

**Question.** When does autonomous agent mode help, when does it hurt, and why?

**Result (Table 4.5).**

| Task | Pipeline | Agent | Reading |
|---|---|---|---|
| STRIDE recall (4 designs × 3) | 0.894 | 0.848 | tie (CI includes 0); agent ~4× the calls |
| OWASP-Benchmark PRs, with `--verify` (10-case probe) | **0.46** | 0.04 | pipeline ahead |
| SEVRA PRs, without `--verify` (N = 119) | 0.689 | **0.824** | agent ahead |
| False positives on benign twins | **0.136** | 0.259 | pipeline quieter |

**Why the agent collapsed on the synthetic set.** The agent had detected the weaknesses: before the
verification step its trace contained the correct finding for all **8 of 8** weakness classes examined.
`--verify` then discarded them. Of the 13 agent findings dropped, **11** were rejected because the file is
test or benchmark code, which the verifier's instructions place out of scope. That rule is sensible for a
real repository and wrong for a benchmark made entirely of test files. The pipeline suffers from the same
rule but raises more candidates per case, so more of them survive. The 0.04 is thus largely an
**evaluation artifact**, and it should not be read as evidence that agents are weak on bounded code.

**What this supports.** The agent costs more calls and produces more flags. It brought no recall on threat
modelling and a clear gain on SEVRA. The two pull-request rows differ in the data *and* in the use of
`--verify`, so they do not isolate the effect of task type. "Structure for bounded tasks, autonomy for
open ones" is a hypothesis consistent with these results, not a finding of this chapter; testing it would
need both modes on both sets with the same verification setting.

## 4.10 Threats to validity and limitations

- **Statistical power.** N is small throughout (3–5 runs, 100–222 cases). These are feasibility
  results on a best-effort shared gateway, not powered benchmarks; every confidence interval
  would tighten with more runs.
- **Module 2 on a strong model.** Not measured. The DeepSeek run stopped after 1 of 12 reviews when
  the free AgentRouter gateway stopped answering. A single retry with a second key on 2026-12-21 also
  produced no response within about 3.5 minutes and was stopped. **The cause was not established**: it
  may be throttling of the account or of the network address, or a fault at the gateway. Module 2 is
  reported on Gemini flash-lite only; the comparison needs a dependable endpoint. The Module 1 selector
  has not been run on the strong model either.
- **Ground truth.** The lists for vuln_shop, the four designs and the selection set are AI-drafted and
  accepted by a single author; there is no second rater and no inter-rater agreement (κ), so match
  rates on them are probably optimistic. The microSecEnD, OWASP-Benchmark and SEVRA labels are
  external.
- **In-sample results.** The oracles and the static layer were developed with vuln_shop in view, so its
  14/14 and 18/18 show what the design can reach, not what to expect on an unseen application. The Juice Shop
  run (§4.7.3) counters this only in part: it is an unseen, unseeded, non-Python target, but it ships no
  scorer, so its findings are hand-confirmed and its counts are illustrative, not a measured recall.
- **Budget as a confound.** The dynamic-recall numbers are reported at a fixed token ceiling; §4.7.4 shows a
  single raised-ceiling run closing two weaknesses that repeated default-budget runs missed, so some
  "misses" elsewhere in §4.7 may be budget-bound rather than capability-bound. This is shown on one target
  and one run, not isolated across the set.
- **Verification setting.** The PR results mix runs with and without `--verify` (§4.9).
- **Generalization.** Beyond the four author-written designs and the handful of tested
  applications and benchmarks, behaviour is not established.
- **Training-data leakage.** The public PR/CVE benchmarks and sample projects may have been in
  the models' training data; the model may have seen both the bug and its fix.

## 4.11 Summary

The measurements support five statements, each within the limits of §4.10. (1) An LLM reviewer
**complements** static analysis: the union recovers 0.70 of the synthetic weaknesses against 0.54 for SAST
alone, at lower precision. (2) The design judge **rarely certifies a violated rule** (2.8 % of violations),
but it achieves this by leaving 77.6 % of the cells to a human. (3) On three live applications with a
strong model, evidence-anchored testing confirmed most reference weaknesses, and **no exploited finding
was judged fabricated**. (4) Moving from a small to a strong model went with the largest recall gains
measured, in threat modelling and in dynamic testing. (5) Agent mode is **not uniformly better**: it tied on
threat modelling, led on reconstructed malicious PRs, and roughly doubled false positives there. Two further
observations frame how far the method travels: (6) a `secai_target.yaml` manifest alone was enough to stand
up and exploit **OWASP Juice Shop** — an unseen, unseeded, non-Python, distroless target — with findings
confirmed against its documented vulnerabilities (§4.7.3), evidence of portability rather than a recall
number; and (7) a single raised-budget run reached **17 / 18** on vuln_shop and closed two weaknesses that
default-budget runs missed (§4.7.4), showing that **token budget, not only model quality, can bound recall**
on a large surface. The samples are small; these are feasibility results that identify what the thesis
should measure at scale.

---

# Chapter 5 — Conclusion and Future Work

## 5.1 Summary

This project set out to answer a single engineering question — how to build an LLM-driven security
pipeline whose findings a human can trust — and to measure honestly how far that goes. The result is
**secai**, one provider-neutral analysis engine organized as five modules that follow a software system
from its security requirements (M1), through design review (M2) and STRIDE threat modeling (M3), to code
and pull-request review (M4) and dynamic testing of the running system (M5), reachable through both a
command-line interface and a web application.

The design principle tying the modules together — **"model proposes, code disposes"** — proved to be the
project's main result. By settling with deterministic code whatever can be settled before a model is
consulted, anchoring every surviving finding to cited evidence, keeping a coverage ledger of what was
checked, and judging conservatively ("silence is not a pass"), the system keeps the LLM's fluency from
becoming the report's liability. The evidence supports four concrete claims. **First, the deterministic
layer is trustworthy:** no dynamic finding on the strong-model targets was adjudicated as fabricated, the
M5 oracle layer confirmed 14/14 in-sample vulnerabilities with 0/28 false confirmations, and the
always-on secure-cookie rule scored TPR 1.0 / FPR 0. **Second, the LLM complements rather than replaces
static analysis:** on a 100-case code benchmark the LLM alone (0.31) fell below the SAST floor (0.54)
while their union (0.70) exceeded either, and on reconstructed malicious pull requests both modes scored
above a pooled frontier-reviewer baseline (agent 0.824, pipeline 0.689, union 0.882, vs 0.407). **Third,
model quality is the largest recall lever measured:** moving from a small model to a strong one raised
module-3 strict threat recall from 0.364 to 0.894 on the same designs and scorer, and the same direction
held for module 5. **Fourth, autonomy has no universal winner:** the agent led on real malicious PRs,
tied the pipeline on threat modeling, and lost on a structured code probe, at roughly four times the
calls and twice the false positives — which argues for structure with selective autonomy, not autonomy
alone.

Beyond the running system, the project leaves behind a reusable evaluation harness — ground-truth lists,
benchmark adapters and offline re-scorers — and a black-box testing mode that drops the white-box
assumption while keeping its safety properties (authorization gate, host-pinning, no off-host redirects)
verified fail-closed. Taken together, the base system works end-to-end on a capable model and its outputs
are trustworthy by construction; this is the foundation the graduation thesis builds on.

## 5.2 Limitations

The results are deliberately framed as *feasibility and foundation*, and the following limitations bound
what they can claim. They are stated here in the same terms as the evidence ledger of Chapter 4.

- **Statistical power.** Sample sizes are small throughout (3–5 runs, 100–222 cases) and were obtained on
  a best-effort shared gateway; these are feasibility results, not powered benchmarks. Every confidence
  interval would tighten with a funded, paid-endpoint run.
- **Ground-truth independence.** The ground-truth lists and labels are AI-drafted and accepted by a
  single author; there is no second rater and no inter-rater agreement (kappa), so match rates are
  slightly biased upward.
- **Module 2 on a strong model is not yet measured.** The free gateway stopped answering mid-run and a
  retry did not respond; module 2 is reported on the small model only, and the strong-model comparison is
  deferred.
- **Black-box recall is unmeasured by design.** The black-box (live-URL) mode is implemented and its
  safety is verified, but no live target was scanned, so its recall relative to the source-assisted
  grey-box path is not known — route discovery without a source map is expected to cost recall, but by
  how much is an open question.
- **Generalization and training-data leakage.** Results are shown on four author-written designs and a
  handful of apps and public benchmarks; because those benchmarks are public and well-known, the model
  may have seen both the bug and its fix, which no experiment here rules out.
- **Partial coverage of RQ4.** Only the static-rule layer of the deterministic verification question was
  measured; the individual contributions of the verifier, noise filtering and the coverage ledger were
  not isolated.

## 5.3 Future work

The limitations above define exactly what the graduation thesis (ĐATN) should measure and extend:

1. **A powered benchmark on a paid endpoint.** Re-run the key experiments (modules 3, 4 and 5) at larger
   N on a stable paid model so the confidence intervals become conclusive rather than indicative, and
   complete the module-2 strong-model comparison that the free gateway blocked.
2. **Measure black-box versus grey-box recall on a labeled target.** Scan an application for which a
   ground-truth vulnerability list exists in both modes and quantify how much route discovery without a
   source map costs — turning the black-box mode's demonstrated *applicability* into a measured number.
3. **Independent ground truth.** Introduce a second human rater and report inter-rater agreement, and
   where possible use externally curated vulnerability labels, to remove the single-annotator bias.
4. **Multi-language and real-world scope.** Extend beyond Python/Flask to the Java and JavaScript/
   TypeScript tracks for which the benchmark infrastructure already exists, and evaluate on larger,
   genuinely real-world codebases to test generalization.
5. **CI/CD integration.** Wire module 4 (PR review) and module 5 (dynamic retest) into a continuous
   pipeline, so a finding is confirmed, tracked across pushes, and retested on the fixed build
   automatically — the setting in which an LLM security reviewer has to earn its false-positive budget.
6. **Isolating the trust layer.** Measure the marginal value of each deterministic component (verifier,
   noise filter, coverage ledger) separately, to complete RQ4 and guide which checks are worth their
   cost.

## 5.4 Closing remarks

The project's broader finding is that the interesting question about LLMs in security is no longer
whether a model can find a vulnerability, but whether a system built around it can be trusted to say so
only when it is true. secai answers that in the affirmative for a bounded setting: a disciplined,
deterministic layer around a capable model yields a pipeline that is useful *and* honest about its own
limits. Making that discipline hold at the scale, diversity and statistical rigor of a real deployment is
the work the graduation thesis will take up.

---

# References (IEEE)

## Academic literature

[1] Z. Li, S. Dutta, and M. Naik, "IRIS: LLM-Assisted Static Analysis for Detecting Security
Vulnerabilities," *arXiv preprint* arXiv:2405.17238, 2025.

[2] Y. Ding *et al.*, "Vulnerability Detection with Code Language Models: How Far Are We?" in *Proc.
IEEE/ACM Int. Conf. Software Engineering (ICSE)*, 2025. [Online]. arXiv:2403.18624. (PrimeVul.)

[3] G. P. Bhandari, A. Naseer, and L. Moonen, "CVEfixes: Automated Collection of Vulnerabilities and
Their Fixes from Open-Source Software," in *Proc. 17th Int. Conf. Predictive Models and Data Analytics in
Software Engineering (PROMISE)*, 2021. [Online]. arXiv:2107.08760.

[4] [verify authors], "ZeroFalse: Improving Precision in Static Analysis with LLMs," *arXiv preprint*
arXiv:2510.02534, 2025.

[5] [verify authors], "LLM4FPM: Utilizing Precise and Complete Code Context to Guide LLM in Automatic
False Positive Mitigation," *arXiv preprint* arXiv:2411.03079, 2024.

[6] [verify authors], "Reducing False Positives in Static Bug Detection with LLMs: An Empirical Study in
Industry," in *Proc. ICSE Software Engineering in Practice (SEIP)*, 2026. [Online]. arXiv:2601.18844.

[7] M. A. Ullah and A. Serwadda, "Vibe Coding on Trial: Operating Characteristics of Unanimous LLM
Juries," *arXiv preprint* arXiv:2602.18492, 2026.

[8] [verify authors], "SWR-Bench: [verify title] — an evaluation of LLM pull-request review,"
*arXiv preprint* arXiv:2509.01494, 2025.

## Standards and frameworks

[9] OWASP Foundation, "OWASP Top 10." [Online]. Available: https://owasp.org/Top10/

[10] OWASP Foundation, "OWASP Top 10 for LLM Applications." [Online]. Available:
https://genai.owasp.org/

[11] MITRE, "Common Weakness Enumeration (CWE)." [Online]. Available: https://cwe.mitre.org/

[12] OWASP Foundation, "Application Security Verification Standard (ASVS)," versions 4.0.3 and 5.0.
[Online]. Available: https://owasp.org/www-project-application-security-verification-standard/

[13] A. Shostack, *Threat Modeling: Designing for Security*. Indianapolis, IN: Wiley, 2014. (STRIDE.)

[14] National Institute of Standards and Technology, "Secure Software Development Framework (SSDF)
Version 1.1," NIST SP 800-218, 2022.

[15] OASIS, "Static Analysis Results Interchange Format (SARIF) Version 2.1.0," OASIS Standard, 2020.

## Tools and open-source projects

[16] Anthropic, "claude-code-security-review." [Online]. Available:
https://github.com/anthropics/claude-code-security-review

[17] M. Adams, "STRIDE GPT." [Online]. Available: https://github.com/mrwadams/stride-gpt

[18] AWS Labs, "threat-designer." [Online]. Available: https://github.com/awslabs/threat-designer

[19] iris-sast, "IRIS." [Online]. Available: https://github.com/iris-sast/iris

[20] BaaRai, "ARTEX." [Online]. Available: https://github.com/BaaRai/ARTEX

[21] Qodo, "PR-Agent." [Online]. Available: https://github.com/qodo-ai/pr-agent

[22] Gitleaks, "Gitleaks: Detect secrets in code." [Online]. Available:
https://github.com/gitleaks/gitleaks

[23] OWASP Foundation, "pytm: A Pythonic framework for threat modeling." [Online]. Available:
https://github.com/OWASP/pytm

[24] Semgrep, Inc., "Semgrep: Lightweight static analysis." [Online]. Available: https://semgrep.dev/

[25] PyCQA, "Bandit: A tool to find security issues in Python code." [Online]. Available:
https://github.com/PyCQA/bandit

[26] OWASP Foundation, "Threat Dragon." [Online]. Available: https://owasp.org/www-project-threat-dragon/

[27] ProjectDiscovery, "Nuclei," with the DAST tools Nikto, sqlmap and Wapiti used as the external
scanner suite. [Online]. Available: https://github.com/projectdiscovery/nuclei

[28] Ollama, "Ollama: Run large language models locally." [Online]. Available: https://ollama.com/

## Benchmarks and datasets

[29] OWASP Foundation, "OWASP Benchmark Project" (and the Python port used for scoring). [Online].
Available: https://owasp.org/www-project-benchmark/

[30] OWASP Foundation, "OWASP Juice Shop." [Online]. Available: https://owasp.org/www-project-juice-shop/

[31] OpenSSF, "CVE Benchmark." [Online]. Available: https://github.com/ossf-cve-benchmark/ossf-cve-benchmark

[32] "SEVRA-BENCH: reconstructed malicious pull-request benchmark." [Online]. (Diffs recovered from the
published benchmark traces; see `docs/related_work.md` §22 and `eval/sevra/`.)

---

# Appendices

## Appendix A — Additional web-application screenshots

Chapter 4 (§4.1.3, Figures 4.1–4.4) shows one run of each module in the web application. The remaining
qualitative runs are collected here so the body stays readable:

- **A.1** Module 3 STRIDE threat models for designs d2 (internal SSO tool), d3 (API service) and d4
  (batch tool) — the companions to Figure 4.2 (d1).
- **A.2** Module 5 dynamic scan of DSVW (Damn Small Vulnerable Web) — the companion to Figure 4.4
  (vulnerable_flask_app), showing the confirmed findings and the coverage ledger on a second application.
- **A.3** The Module 5 black-box URL-scan form (Figure 3.3) with the authorisation gate and the seed-login
  block, in light and dark themes.

(Image files: `docs/figures/m3_threat_d2.png`, `m3_threat_d3.png`, `m3_threat_d4.png`,
`m5_pentest_dsvw.png`, `web_blackbox_scan_{card,runtab}_{light,dark}.png`.)

## Appendix B — A security requirement and how it is judged

Every requirement in the catalog (`policies/catalog.yaml`) is a typed record. The authentication
requirement **POL-01** is shown verbatim as a representative entry; it illustrates the fields the design
judge (Module 2) relies on — `compliance_criteria`, `not_applicable_when`, and the human-sign-off
provenance (`criteria_reviewed`, `criteria_reviewer`).

```yaml
- id: POL-01
  title: Passwords stored with an adaptive hash
  requirement: >-
    User passwords must be hashed with bcrypt, scrypt, Argon2 or PBKDF2 with a per-user salt.
    Fast hashes (MD5, SHA-1, SHA-256) are forbidden for passwords.
  applies_to: [code, design]
  severity: high
  category: authentication
  references: [ASVS 4.0.3 2.4.1]
  cwe: [CWE-327, CWE-328, CWE-916, CWE-759]
  criteria_source: [ASVS-11.4.2]
  criteria_reviewed: true
  not_applicable_when: >-
    The system stores no passwords it verifies itself ... If the design does not say how users
    authenticate, do NOT mark this not applicable; use needs_review.
  compliance_criteria: |-
    Compliant if the design demonstrates that passwords ... are hashed with bcrypt, scrypt, Argon2 or
    PBKDF2 and a per-user salt, or that verification is delegated to a named identity provider.
    Non-compliant if the design stores passwords in plaintext ... or hashes them without a per-user salt.
    Insufficient evidence if passwords are mentioned but how they are stored is not described ... Report
    needs_review and name 'password storage method' as missing.
  requires_any: [passwords]
```

**How the judge uses it.** For each applicable requirement, Module 2 asks the model to return a
`PolicyResult{status ∈ {pass, fail, not_applicable, needs_review}, rationale, evidence:[{location,
detail}], remediation}`. The three branches of `compliance_criteria` map to the three decidable verdicts;
the `not_applicable_when` clause makes "silence is not applicability" explicit; and a verdict is kept only
if its cited evidence quotation is found in the design document (`verify_flaws`). This is the mechanism
behind the low false-pass rate of §4.5.2.

## Appendix C — A ground-truth list

Ground-truth lists are version-controlled YAML of *facts only* — no model output. The design
ground truth for the shop design (`eval/ground_truth_design.yaml`, used by `eval/evaluate_design.py`) is
shown in part. A ground-truth item counts as recovered (a *hit*) if some reported item's
title + description + evidence, lowercased, contains every one of its `keywords`; this measures recall
automatically, while precision needs a human to read each unmatched item (§4.1.1, principle P1).

```yaml
design_flaws:
  - id: DF01
    title: JWT never expires, stored in localStorage
    keywords: [localstorage]
    note: "'Tokens never expire' + stored in localStorage — stolen via any XSS, usable forever (CWE-613)."
  - id: DF02
    title: Admin panel has no network/trust-boundary separation from the public API
    keywords: [admin, public]
  - id: DF03
    title: Cardholder data (PAN + CVV) sent over plaintext HTTP between Shop API and Payment service
    keywords: [http, card]
  - id: DF04
    title: JWT signing key committed to the Git repository
    keywords: [git]
# … DF05 …, followed by the STRIDE `threats:` list scored the same way.
```

## Appendix D — A security test that confirms a vulnerability

Module 5's generated tests, and the human reference suite they are compared against
(`eval/reference_tests.py`), all assert *safe* behaviour: the test **fails on the vulnerable build and
passes on the patched build**, so a failure is a confirmed vulnerability and, after the fix, the same test
is a regression guard. Each test is AST-checked (no network imports, no file escapes) and run in an
internet-less container. The real reference test for the login SQL-injection weakness (V03, CWE-89) is:

```python
def test_v03_sqli_login_bypass(client, env):
    r = client.post("/login", data={"username": "admin' --", "password": "wrong"})
    assert r.status_code == 401, "logged in as admin with an SQL injection payload"
```

On the vulnerable `vuln_shop` build the injection logs the tester in as `admin` (status 200) and the
assertion fails — the vulnerability is confirmed; on `vuln_shop_fixed` the login is rejected (401) and the
test passes. The IDOR test for V04 (CWE-639) has the same shape: log in as `alice`, request another
customer's order, and assert `403/404`.

## Appendix E — Reproducibility

Every number in Chapter 4 is traceable to a result file under `eval/results/<date>/` and re-scorable
offline. Two representative pipelines:

**SAST baseline on the OWASP Benchmark for Python (RQ4, §4.8):**

```bash
scripts/fetch_targets.sh benchmarkpython                      # clone at a pinned commit (GPL code not committed)
python eval/make_benchmark_truth.py --per-cwe 8 \
    --copy-to targets/benchmark_sample                        # facts only → ground_truth_benchmarkpython.yaml
python -m secai --out reports/bench review targets/benchmark_sample --no-llm
python eval/evaluate.py reports/bench/code_review.json \
    --truth eval/ground_truth_benchmarkpython.yaml            # recall / FPR / Youden, Wilson 95% CI
```

**Design review + STRIDE recall (RQ1, §4.5):**

```bash
python -m secai --out reports/d1 design  samples/design/shop_design.md
python -m secai --out reports/d1 threats samples/design/shop_design.md --complete
python eval/evaluate_design.py reports/d1 --truth eval/ground_truth_design.yaml
```

The model and gateway are selected by environment variables only (never written to a file); all runs in
this report used DeepSeek-V4.1 over the Anthropic-protocol path, or Gemini flash-lite over the
OpenAI-compatible path, as stated per experiment (§4.3.1). The deterministic test suite
(`pytest`) runs with no API key and no network.
