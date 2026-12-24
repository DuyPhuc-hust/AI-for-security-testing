# Chapter 2 — Background and Related Work (English draft)

> Draft for the background chapter (target 8–12 pp). Part A (§2.1–2.4) gives the concepts the system
> relies on; Part B (§2.5–2.7) surveys the related work and the open-source projects secai learns from,
> and positions the project against them. Citations are given inline by author and arXiv/venue identifier
> (as in `docs/related_work.md` and `docs/open_source_map.md`); in the final report these become IEEE
> numbered references `[n]`. Facts about each project — license, what was taken — trace to
> `THIRD_PARTY_NOTICES.md` and `docs/open_source_map.md`.

## 2.1 Security testing fundamentals

### 2.1.1 SAST, DAST and security regression testing

Software security testing is conventionally split by *when* and *how* it inspects a system. **Static
application security testing (SAST)** analyzes source code or bytecode without executing it, matching
syntactic or data-flow patterns against rules; Semgrep and Bandit are representative open tools. SAST is
fast, needs no running instance and covers every path, but it reasons over syntax it has a rule for: it
produces many false positives on safe code that merely *looks* dangerous, and misses logic flaws —
missing authorization, insecure direct object references (IDOR), broken business logic — that have no
local syntactic signature. **Dynamic application security testing (DAST)** instead exercises a running
instance over its real interfaces (usually HTTP), observing responses; nuclei, nikto, sqlmap and wapiti
are representative. DAST confirms that a weakness is reachable and exploitable, which SAST cannot, but it
sees only the surface it manages to reach and gives no line-level localization. **Security regression
testing** closes the loop: once a vulnerability is confirmed, a test that asserts the *safe* behavior is
written, so that a failure signals the bug is present; after the fix, the same test guards against the
bug's return. These three are complementary — a static warning is a hypothesis, a dynamic probe is a
proof, and a regression test is the memory — and the design of secai is organized precisely around moving
a finding from one to the next.

### 2.1.2 Vulnerability taxonomies: OWASP Top 10, CWE and ASVS

To compare tools and label findings, the field relies on shared taxonomies. The **OWASP Top 10** is a
periodically updated, consensus list of the most critical web-application risk categories (injection,
broken access control, security misconfiguration, and so on); it is a prioritization aid rather than a
precise classification. The **Common Weakness Enumeration (CWE)** is a fine-grained, stable catalog of
weakness *types* (e.g. CWE-89 SQL injection, CWE-22 path traversal, CWE-79 cross-site scripting, CWE-614
insecure cookie); CWE ids are the unit in which this project labels bugs and scores recall, because they
are specific enough to match a finding to a ground-truth entry. The **OWASP Application Security
Verification Standard (ASVS)** is a catalog of testable security *requirements* organized into three
cumulative assurance levels (L1–L3); it answers the complementary question of what a system *should* do,
whereas CWE names what can go wrong. secai's requirements catalog is built from ASVS (4.0.3 for its CWE
cross-references and 5.0 for the current wording) mapped to NIST and CWE, so that a single requirement
can drive both design review and code review.

## 2.2 Threat modeling

Threat modeling is the structured activity of reasoning, at design time, about what could go wrong before
any code exists. The dominant framework is **STRIDE**, which enumerates six threat categories —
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
for LLM Applications**. The foremost is **prompt injection** (LLM01): because the model cannot inherently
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
provider-neutral design mitigates by allowing a fully local model (e.g. via Ollama) when confidentiality
demands it.

## 2.5 Related work

### 2.5.1 LLMs for vulnerability detection

A line of work asks whether LLMs can detect vulnerabilities directly. **IRIS** (Li, Dutta and Naik,
arXiv:2405.17238) pairs an LLM with CodeQL and reports a large gain on CWE-Bench-Java — CodeQL alone
detects 27 of 120 vulnerabilities, IRIS with GPT-4 detects 55 — establishing the *LLM-assisted static
analysis* pattern that secai's module 4 follows (SAST first, LLM to triage and extend). Sobering
counter-evidence comes from **PrimeVul** (Ding et al., ICSE 2025, arXiv:2403.18624): a 7B model's F1 falls
from 68.26% on the older BigVul benchmark to 3.09% on PrimeVul, which deduplicates and correctly labels
its data — demonstrating that earlier results were inflated by data leakage and label noise, and arguing
for evaluation on **vulnerable/patched code pairs**. **CVEfixes** (Bhandari, Naseer and Moonen, PROMISE
2021, arXiv:2107.08760) supplies exactly such pairs at scale (5,365 CVEs, 5,495 fix commits), a
construction secai reuses in spirit for its PR benchmarks. The lesson this project takes from the pair is
methodological: report recall against curated pairs, be explicit about possible training-data leakage on
public benchmarks, and treat a single high number with suspicion.

### 2.5.2 LLM triage of static-analysis alerts and false-positive reduction

A closely related and more mature line treats the LLM not as a detector but as a *filter* over SAST
alerts. **ZeroFalse** (arXiv:2510.02534) has an LLM re-judge SAST findings enriched with data-flow traces
and per-CWE context, reaching F1 0.912 on the OWASP Java Benchmark — an architecture almost identical to
secai's SAST-plus-LLM module 4, though on Java and at a markedly higher score. **LLM4FPM**
(arXiv:2411.03079) eliminates over 85% of false positives across eight projects by giving the model fuller
code context before it judges. From industry, a Tencent/Fudan study (ICSE 2026 SEIP, arXiv:2601.18844)
combines several techniques — including a three-round **majority vote** to damp the model's random noise —
to remove 94–98% of false positives at recall 0.86–0.88 on a real system, though it does not isolate the
vote's individual contribution. Ullah and Serwadda (*Operating Characteristics of Unanimous LLM Juries*,
arXiv:2602.18492) argue the complementary point that **unanimity** beats a bare majority when a false
accept costs more than a false reject — precisely the regime of PR review, where wrongly flagging a clean
change wastes a reviewer's trust. secai draws directly on this strand: it implements both a counter-
argument ("second sceptical pass") step and multi-pass voting with a configurable quorum, and its
experiments (Chapter 4) confirm the general finding — reported independently for LLM PR review by
SWR-Bench (arXiv:2509.01494) — that naively adding an LLM to SAST can *worsen* the false-positive rate,
so the combination must be measured, not assumed.

### 2.5.3 LLM agents for security review and dynamic testing

A third strand gives the model autonomy and tools. Anthropic's **claude-code-security-review** (MIT)
pioneered the two-step pipeline secai's module 4 follows — find candidate bugs, then a separate pass to
remove false positives with a confidence and rationale — and the discipline of flagging only bugs a pull
request newly introduces; secai reimplements both from scratch and adds what that project lacks, a
ground-truth benchmark with decoys and a Youden index rather than a single-PR harness. **STRIDE GPT**
(MIT) generates a threat model and even Gherkin test scenarios, but only in text — it never runs them;
secai's differentiator is that its generated tests are *actually executed* in a sandbox and *validated*
against the patched build. **threat-designer** (awslabs, Apache-2.0) contributes a typed threat schema
(asset, data flow, trust boundary) that informed secai's models. For dynamic, agentic testing, **ARTEX**
(BaaRai, AGPL-3.0) contributes the **dual-graph** idea — an asset graph of "what exists" and an
exploration graph of "what was tried", linked by anchors so that an artifact produced by one step remains
available to later steps — which secai adopts for its finding-chaining and, after relicensing to AGPL-3.0,
for several ported components (Chapter 3). The common thread across this strand, and the point on which
secai departs from it, is verification: these agents largely trust the model's own account of what it
found, whereas secai subordinates every agent finding to a deterministic oracle.

### 2.5.4 Evaluation benchmarks

Progress here is gated by benchmarks. The **OWASP Benchmark** (a GPL-licensed Java suite, with a Python
port used here for scoring only) pairs flawed and safe versions of the same code across many CWEs, which
makes it ideal for measuring recall *and* the false-positive rate on safe twins — the property secai's
module 4 evaluation depends on. **OWASP Juice Shop** (MIT) is a deliberately vulnerable Node application
with a documented challenge set, used here to test generality on a non-Python, interpreter-less target.
The **OpenSSF CVE Benchmark** (MIT) supplies real JS/TS CVE pre-/post-patch commit pairs, from which
secai constructs PR-review cases. secai's own reconstructed-malicious-PR set (SEVRA, Chapter 4) extends
this idea to agentic review. A recurring caveat across all of these — stated as a limitation in Chapter 5
— is that they are public and well known, so a model may have seen both a bug and its fix.

## 2.6 Open-source foundations and licensing discipline

Rather than build every component from nothing, this project studied a map of open-source projects per
module (`docs/open_source_map.md`) and reused them under a strict, documented licensing discipline. The
governing principle was: **rewrite everything in-house and credit ideas; copy code or data only where the
license permits and with attribution.** Licenses were read from each clone's own LICENSE file, and clones
were read, never run. Permissively licensed data and code were reused with attribution — ASVS requirements
(CC BY-SA 4.0), Gitleaks' 222 secret-detection rules and OWASP pytm's 113 threat templates (MIT), the
OpenSSF/NIST requirement content (Apache-2.0/public domain), and PR-Agent's line-anchoring ideas (MIT).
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
