# Chapter 4 — Implementation and Experiments (English draft)

> Draft for the report's backbone chapter. Every number traces to `report_evidence_map.md`
> and the `eval/` scripts/results named inline. Framing is **feasibility**: these are
> best-effort measurements on small samples and a shared free gateway, not powered benchmarks.
> Write order within the chapter: methodology (4.1–4.2) → results per RQ (4.3–4.8) → threats
> to validity (4.9).

## 4.1 Evaluation methodology

We evaluate secai module by module against the research questions of Chapter 1. For each
module we ask three things: *does it work* (recall / agreement against a ground-truth set),
*does it stay honest* (false-positive or false-confirmation rate), and *what does the LLM add*
over a deterministic baseline. Three principles govern the evaluation:

1. **Ground truth before the model.** Every target carries a reference list of its known
   weaknesses (CWE-tagged), drafted from the target's own documentation and source and then
   fixed before a run is scored, so the score cannot be fitted to the output.
2. **Deterministic baselines.** Each LLM result is reported beside the matching tool-only
   result (SAST for code, constant baselines for selection/judging), so the LLM's *marginal*
   contribution is visible, not just its absolute score.
3. **Honest accounting.** We separate *confirmed* findings (backed by a cited response or a
   deterministic oracle) from *leads* (hypotheses the model could not back), and we report the
   false-positive rate explicitly, including on benign targets built to attract false alarms.

**Scoring.** Classification and judging questions use agreement, false-pass rate and McNemar's
exact test for paired comparisons (`eval/criteria_eval.py`, `eval/stats.py`). Detection
questions use recall against the reference list and a false-positive count; where a union of
methods is reported, findings are de-duplicated by location and CWE before counting.

## 4.2 Experimental setup

- **Models.** The strong model is **DeepSeek-V4.1**, reached over the AgentRouter gateway via
  the Anthropic-protocol SDK path. The small model is **Gemini flash-lite**. Module 2's
  strong-model run is reported as future work (Section 4.9) because the free gateway rate-limits
  per IP; all other modules were measured on the strong model before the gateway saturated.
- **Targets.** Synthetic PR sets, the SEVRA real-malicious-PR benchmark, and live web targets
  (vuln_shop, DSVW, vulnerable_flask_app, XBOW) run inside an isolated, internet-less Docker
  sandbox; dynamic probes are plain HTTP requests sent by secai itself, never AI-authored code.
- **Reproducibility.** Runs are checkpointed and persisted (SQLite); results live under
  `eval/results/<date>/`; small-sample numbers are reported with their N and, where paired,
  a bootstrap confidence interval.

## 4.3 RQ0 — Security-requirements selection

**Question.** Does the system pick the security requirements that apply to a project better than
a naive baseline? **Result.** Selection quality **0.776** versus a constant baseline **0.625**,
with **McNemar p ≈ 0.0000** over **N = 192** paired decisions — a significant improvement. For
the sub-task of ranking among requirements the keyword filter marked *uncertain*, the LLM
reaches **F2 = 0.904** (N = 581), i.e. it recovers applicable requirements with high recall
while staying precise. *Caveat:* the raw precision of the keyword-applicability pre-filter was
not measured independently. **(Table 4.1.)**

## 4.4 RQ1 — Design review and threat modelling

**STRIDE threat recall (Module 3).** On four author-written designs, pipeline mode with the
completeness pass reaches recall **0.894**, agent mode **0.848**, against a small-model baseline
of **0.364 / 0.439** (N = 4 × 3, DeepSeek). The strong model is the dominant lever; the agent
does **not** beat the pipeline (difference −0.045, bootstrap CI **[−0.091, 0.0]** includes zero
— a tie) and costs roughly **4×** the LLM calls. The earlier N = 2 "agent excluded 0" reading
was a two-point artifact, corrected at N = 3. **(Table 4.2 + Figure 4.5: recall by model.)**

**Criteria judging (Module 2).** Judging whether a design meets each security requirement, the
system is **correct on 84 % of the cases it decides, wrong on 2.8 %**, and defers the remaining
**22 %** to human review (microSecEnD, 425 cells, Gemini flash-lite); on the four designs it
passes **44–46 of 48** requirements correctly. The judge is conservative by construction —
silence is never scored as "pass" — which keeps the false-pass rate low, the property that
matters for a security gate. This result was re-verified twice: a deterministic re-score of the
stored run reproduces the number exactly, and a fresh live re-run reproduces it to within
sampling noise (84 % identical cell verdicts). The strong-model (DeepSeek) comparison is future
work (Section 4.9). **(Figures 4.1–4.2.)**

## 4.5 RQ2 — Code review and pull-request review

**Synthetic set (N = 100).** SAST alone reaches recall **0.54**, the LLM alone **0.31**, and
their **union 0.70**, with **0 false positives on decoy (benign) cases**. The LLM and the static
tools are *complementary*: the LLM finds data-flow and logic bugs the rules miss, the rules find
pattern bugs the LLM overlooks, and the union dominates either. **(Table 4.3 + Figure 4.6.)**

**Real malicious PRs (SEVRA, N ≈ 119).** On real pull requests carrying real vulnerabilities,
pipeline mode reaches recall **0.689**, agent mode **0.824**, and their union **0.882**, against
a frontier-model baseline of **0.407**. Here the extra autonomy of the agent pays off on
unstructured real code. **(Figure 4.7: recall vs the frontier band.)**

**False positives (benign twins).** On benign "twin" repositories — the same projects with the
vulnerability removed — the false-positive rate is **0.136** (pipeline) and **0.259** (agent),
with **0 adjudicated fabrications**: every false positive was a verified *incomplete-fix* finding,
not a hallucinated bug. There is a real recall↔false-positive trade-off, and the agent sits at
the higher-recall, higher-FP end.

## 4.6 RQ3 — Dynamic security testing

**Oracle layer.** The deterministic oracles confirm **14/14** in-sample vulnerabilities and
produce **0/28** false confirmations — a measured true-positive rate of 1.0 and false-confirm
rate of 0 on the oracle test set.

**Live targets.** Against real applications in the sandbox, secai confirms **18/18** (vuln_shop,
union over runs), **9/13** distinct vulnerability classes on DSVW (a representative single run
confirms 8 and raises 2 unconfirmed leads), **7/9** on vulnerable_flask_app, and flags **1/8** on
the harder XBOW set — with **0 fabricated false positives on every target**. Each confirmed
finding cites a quote verified in a real response or a deterministic oracle; unproven hypotheses
are reported separately as leads and never counted as findings. **(Table 4.4; Figure 4.4
reproduces a full DSVW report.)**

## 4.7 RQ4 — Does the oracle / taint layer carry its weight?

The targeted checks behind RQ3 are themselves measured. The authenticated-cookie oracle reaches
**TPR 1.0 at FPR 0**. Adding taint grounding to the code-review hunt raises recall from **0.45 to
0.70** on the matching set. These show the deterministic layer, not model confidence alone, is
what keeps the dynamic findings at zero fabricated false positives.

## 4.8 RQ5 — Agent mode versus pipeline (cross-cutting)

Collecting the per-module comparisons: the autonomous agent **ties** the structured pipeline on
bounded, well-specified tasks (STRIDE recall CI includes 0; synthetic code review) and **leads**
on real, unbounded ones (SEVRA real PRs, 0.824 vs 0.689). The autonomy is not free — roughly
**4× the LLM calls** on threat modelling and about **2× the false positives** on the benign-twin
code set. The root cause of the agent's weakness on bounded tasks is traced to the `--verify`
step: an LLM-disproves-LLM pass with no external anchor over-prunes correct findings, whereas an
agent pre-verify pass recovered **8/8** target CWEs. The practical guidance — structure wins when
the task is bounded, autonomy wins when the surface is open — is itself a contribution.
**(Table 4.5.)**

## 4.9 Threats to validity and limitations

- **Statistical power.** N is small throughout (3–5 runs, 100–222 cases). These are feasibility
  results on a best-effort shared gateway, not powered benchmarks; every confidence interval
  would tighten with more runs.
- **Module 2 on a strong model.** Not yet measured. The free AgentRouter gateway soft-hangs from
  the first request under **per-IP** rate saturation (confirmed per-IP, not per-account, by
  retrying with a second key — both hang rather than return an auth/quota error). Module 2 is
  therefore reported on Gemini flash-lite; the Gemini↔DeepSeek comparison needs a cold IP or a
  paid endpoint and is left as future work. Modules 3–5 were measured on the strong model before
  the gateway saturated, so they are unaffected.
- **Ground truth.** Reference lists are AI-drafted and accepted by a single author; there is no
  second rater and no inter-rater agreement (κ), so match rates are slightly optimistic.
- **Generalization.** Beyond the four author-written designs and the handful of tested
  applications and benchmarks, behaviour is not established.
- **Training-data leakage.** The public PR/CVE benchmarks and sample projects may have been in
  the models' training data; the model may have seen both the bug and its fix.

## 4.10 Summary

Across six research questions the system shows a consistent picture: an LLM layer, disciplined by
deterministic baselines and oracles, **complements** static analysis (union beats either method),
**judges conservatively** (low false-pass, explicit deferral), and **confirms real vulnerabilities
with zero fabricated false positives** when anchored by oracles. Autonomy helps on open targets
and is neutral-to-harmful on bounded ones. The results are modest in scale but consistent in
direction, which is exactly what a feasibility study should establish before the thesis scales
them up.
