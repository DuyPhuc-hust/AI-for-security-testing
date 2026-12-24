# Chapter 5 — Conclusion and Future Work (English draft)

> Draft for the concluding chapter (target 3–5 pp). Summarizes what was built and demonstrated, states
> the limitations honestly (mirroring `docs/report_evidence_map.md` P3), and sets out the future work
> that carries this foundation into the graduation thesis. Numbers are stated in full in Chapter 4; this
> chapter recalls only the headline figures.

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
