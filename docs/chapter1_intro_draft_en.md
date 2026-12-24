# Chapter 1 — Introduction (English draft)

> Draft for the introduction chapter (target 4–6 pp). Sets up the problem, the objectives and scope,
> the research questions, the contributions and the report structure. Headline numbers are kept to a
> minimum here and are stated in full, with sample size and limitation, in Chapter 4. Research-question
> numbering (RQ0–RQ5) is shared with Chapter 4 and the evidence map (`docs/report_evidence_map.md`).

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
