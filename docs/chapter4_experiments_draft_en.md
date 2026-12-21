# Chapter 4 — Implementation and Experiments (English draft)

> Draft for the report's backbone chapter. Every number traces to `report_evidence_map.md`
> and the `eval/` scripts/results named inline. Framing is **feasibility**: these are
> best-effort measurements on small samples and a shared free gateway, not powered benchmarks.
> Write order within the chapter: methodology (4.1–4.2) → results per RQ (4.3–4.8) → threats
> to validity (4.9).

## 4.1 Evaluation methodology

We evaluate secai module by module against the research questions of Chapter 1. For every module
the evaluation answers three questions in the same shape: *does it work* — recall or agreement
against a fixed ground-truth set; *does it stay honest* — the rate of false positives or false
confirmations; and *what does the model add* — the margin over a deterministic baseline that uses
no LLM. Reporting all three together is deliberate: a recall figure on its own can be inflated by
guessing, so it is never reported without its companion false-positive figure and its baseline.

### 4.1.1 Principles

Three principles govern every experiment in this chapter.

**(P1) Ground truth is fixed before the model runs.** Each target carries a *reference list* of
its known weaknesses, each entry tagged with a CWE identifier and a location. The list is built
from the target's own documentation, its issue tracker or CVE record where one exists, and a
manual read of its source; it is then frozen and version-controlled *before* any secai run is
scored against it. Because the reference list cannot be edited after seeing the output, a run
cannot be fitted to the score. Where a target is a deliberately vulnerable teaching application
(DSVW, vulnerable_flask_app) the reference list is the application's own documented vulnerability
set; where it is a real pull request (SEVRA) the reference is the vulnerability the PR is recorded
as introducing.

**(P2) Every LLM result is reported beside a deterministic baseline.** For detection tasks the
baseline is the static-analysis tool suite running alone (semgrep, bandit and the secrets/IaC
scanners); for selection and judging tasks it is a constant classifier — the choice that is right
most often if the model is removed. Reporting the margin, not only the absolute score, is what
lets the chapter make the one claim it can defend: not that the LLM is a state-of-the-art detector,
but that it *adds* recall a deterministic tool cannot reach, and does so without a prohibitive
false-positive cost.

**(P3) Findings are accounted for honestly.** The system distinguishes a *confirmed* finding —
backed by a quote verified in a real HTTP response, or by a deterministic oracle, or by a static
rule — from a *lead*, a hypothesis the model raised but could not back with evidence. Only
confirmed findings are counted as findings; leads are reported in a separate section and never
inflate recall. The false-positive rate is reported explicitly, and for code review it is measured
not only on vulnerable targets but on *benign twins* — the same projects with the vulnerability
removed — which are built specifically to attract false alarms (Section 4.5).

### 4.1.2 Metrics and scoring

The scoring code lives in `eval/` (`criteria_eval.py`, `evaluate.py`, `evaluate_pr.py`,
`oracle_eval.py`, `stats.py`). The metrics used in this chapter are defined as follows.

- **Recall** = (reference weaknesses the system confirmed) / (reference weaknesses). It measures
  how much of the known-bad set the system finds. It is the primary metric for the detection
  modules (M3, M4, M5).
- **False-positive rate / false-confirmation rate** = findings the system confirmed that are not
  real (for code review, measured on benign twins; for dynamic testing, measured as confirmations
  on inputs with no vulnerability). This is the honesty metric; for the oracle layer it is reported
  as a raw count (e.g. 0/28).
- **Agreement and false-pass rate** (judging tasks, M1/M2). Agreement is the fraction of cells on
  which the system's verdict matches the ground-truth verdict; *false-pass rate* is the fraction on
  which the system wrongly says "pass" (the security-relevant error — calling an insecure design
  secure). A deliberately conservative judge may defer a cell to human review rather than decide;
  deferral is reported separately and is never scored as a pass, so a judge cannot raise agreement
  by guessing.
- **Union with de-duplication.** When two methods are combined (e.g. SAST ∪ LLM), their findings
  are merged and de-duplicated by `(location, CWE)` before counting, so a weakness both methods
  find is counted once; the union recall is therefore never a naive sum.
- **Significance.** Paired comparisons (secai vs baseline on the same items) use **McNemar's exact
  test** (`eval/stats.py`), which conditions on the discordant pairs and is appropriate for paired
  binary outcomes; small-sample recall differences are reported with a **bootstrap confidence
  interval** rather than a bare point estimate, and an interval that includes zero is reported as a
  tie, not a win.

Every number in Sections 4.3–4.8 is reported with its sample size N and a pointer to the result
file under `eval/results/<date>/` that produced it.

## 4.2 Experimental setup

### 4.2.1 Models and how they are reached

Two model classes are used, to separate *what the system's design contributes* from *what raw model
capability contributes*.

- **Strong model — DeepSeek-V4.1.** Reached through the AgentRouter gateway over the
  Anthropic-protocol SDK path (the same request shape the system uses for Claude), so no code
  changes between providers. This is the model behind the Module 3, 4 and 5 results. AgentRouter is
  a free, shared "public-welfare" gateway; this choice makes the measurement reproducible by a
  student without a paid key, at the cost of a per-IP rate limit discussed in Section 4.9.
- **Small model — Gemini flash-lite.** Reached over the OpenAI-compatible endpoint. It serves two
  roles: as the deterministic-ish *baseline* model for the strong-vs-small comparison in Module 3,
  and as the measured model for Module 2, whose strong-model run is deferred to future work because
  the free gateway saturated during the measurement window (Section 4.9).

The provider is a property of the *API dialect*, not the vendor: the engine speaks either the
Anthropic protocol or the OpenAI-compatible protocol, and the same module code was measured on both
DeepSeek and Gemini without modification. This is itself an experimental convenience — it means the
strong/small comparison changes only the model, never the harness.

### 4.2.2 Targets and datasets

| Target / set | Kind | Used for |
|---|---|---|
| Selection set (192 paired decisions, 581 ranked) | requirement-applicability labels | RQ0 (M1) |
| 4 author-written designs (d1–d4) | design documents + requirement labels | RQ1 (M2, M3) |
| microSecEnD (17 apps, 425 cells) | design-criteria judging benchmark | RQ1 (M2) |
| Synthetic PR set (N = 100) | injected code weaknesses + benign decoys | RQ2 (M4) |
| SEVRA (N ≈ 119) | real malicious pull requests | RQ2 (M4), RQ5 |
| Benign twins of SEVRA | the same PRs with the bug removed | RQ2 false-positive control |
| vuln_shop, DSVW, vulnerable_flask_app, XBOW | live vulnerable web applications | RQ3 (M5) |
| Oracle test set | inputs with/without a vulnerability | RQ3/RQ4 (oracle TPR/FPR) |

All live targets run inside an **isolated, internet-less Docker network**. Dynamic probes are plain
HTTP requests composed and sent by secai itself; the system never executes AI-authored code on the
host, and in agent mode the Docker sandbox is mandatory (Chapter 3, §3.7). Each live target ships
with a Dockerfile/compose under `targets/`, so a run is one `docker build`/`run` plus one secai
command.

### 4.2.3 Reproducibility and run discipline

- **Persistence and checkpointing.** Every run is written to SQLite and to a result file under
  `eval/results/<date>/`; the criteria/judging harness checkpoints after each item and resumes on
  re-invoke with the same `--out`, so a run interrupted by a gateway failure continues where it
  stopped rather than repaying for completed work.
- **Rate-limit discipline.** On the free gateway, requests are paced
  (`SECAI_LLM_MIN_INTERVAL`) to stay under the per-minute limit, and the pipeline and agent modes
  are run sequentially, never concurrently, because concurrent load trips the limit (Section 4.9).
- **Sample sizes.** N is stated with every number; paired comparisons carry a McNemar p-value or a
  bootstrap CI. The samples are small by design — this is a feasibility study on a shared free
  gateway, not a powered benchmark — and Section 4.9 states the limits this imposes.

## 4.3 RQ0 — Security-requirements selection

**Question.** Given a short description of a project, does the system select the security
requirements that actually apply to it better than a naive baseline would?

**Setup.** The security-requirements catalog contains requirements tagged with the project
features each one needs to apply (`requires_any`, `system_types`, `not_applicable_when` in the
`Policy` schema, §3.2.1). Selection runs in two stages: a deterministic keyword/applicability
pre-filter (`secai/applicability.py`) marks each requirement *applies*, *does-not-apply*, or
*uncertain*; the LLM then decides only the *uncertain* ones. The evaluation uses a labelled set of
project→requirement decisions: **192** of them form paired decisions (the same item decided by
secai and by the baseline, enabling a paired test), and **581** are the ranking sub-task among the
requirements the filter left uncertain. The **baseline** is the constant classifier — the fixed
applies/does-not decision that is correct most often without a model — which is the honest floor a
selector must beat to justify the LLM call.

**Method.** Selection quality is the agreement of the chosen set with the labelled applicable set;
the paired secai-vs-baseline comparison uses **McNemar's exact test** on the 192 discordant-capable
pairs. For the uncertain-ranking sub-task we report **F2** (recall-weighted F-measure), because in
requirement selection a missed applicable requirement — a control silently dropped — is worse than
an extra one a human can strike out.

**Result.** secai reaches selection quality **0.776** against the baseline's **0.625**, with
**McNemar p ≈ 0.0000** (N = 192) — the improvement is statistically significant, not sampling
noise. On the uncertain-ranking sub-task the LLM reaches **F2 = 0.904** (N = 581): it recovers the
great majority of applicable requirements the keyword filter could not decide, while keeping
precision high enough that F2 stays above 0.9.

**Discussion.** The two-stage design matters: the deterministic filter settles the easy, keyword-clear
cases for free and spends the LLM only on the genuinely ambiguous ones, which is both cheaper and
auditable. *Caveat:* the raw precision of the keyword-applicability pre-filter was not measured
independently, so the 0.776 reflects the combined pipeline, not the filter alone. **(Table 4.1.)**

## 4.4 RQ1 — Design review and threat modelling

### 4.4.1 STRIDE threat recall (Module 3)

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
(pipeline/agent shells). The jump from 0.36–0.44 to 0.85–0.89 is driven almost entirely by the
model: **the strong model is the dominant lever**. The agent does **not** beat the pipeline — the
difference is **−0.045** with a bootstrap CI of **[−0.091, 0.0]** that includes zero, i.e. a tie —
and it costs roughly **4× the LLM calls**. An earlier N = 2 reading that appeared to favour the
agent was a two-point artifact and reversed at N = 3; this is itself a lesson about reporting
small-sample results without an interval. **(Table 4.2 + Figure 4.5.)**

**Discussion.** For a bounded, well-specified task like STRIDE enumeration, the structured pipeline
— ask once per element, then run a deterministic completeness pass that finds the uncovered
elements and categories — matches the free-roaming agent at a quarter of the cost. The completeness
pass is what closes the gap: without it, both modes miss threats on elements the first pass skipped.

### 4.4.2 Design-criteria judging (Module 2)

**Question.** Can the system judge whether a design *satisfies* each security requirement, without
wrongly certifying an insecure design?

**Setup.** The benchmark is **microSecEnD** (17 microservice applications) expanded to **425 cells**
— one (application, requirement) judgement each — with a labelled verdict per cell. The model is
Gemini flash-lite (the strong-model run is deferred, §4.9). The system answers each cell *pass*,
*fail*, or *needs_review*, and is scored on the cells it decides and on how often it wrongly says
*pass*.

**Result.** The judge is **correct on 84 % of the cases it decides**, **wrong on 2.8 %**, and defers
the remaining **22 %** to human review; on the four author designs it passes **44–46 of 48**
requirements correctly. Crucially it is **conservative by construction** — *silence is never scored
as pass* — so it cannot inflate agreement by guessing, and the security-relevant error (certifying
an insecure design) stays at 2.8 %.

**Reliability.** Because this number carries Module 2 in the report, it was verified three
independent ways: (i) a **deterministic re-score** of the stored run reproduces it exactly; (ii) a
**fresh 2-app live re-run** reproduces it with 84 % identical cell verdicts; (iii) a **fresh
13-app / 325-cell live re-run** reproduces 82.6 % correct-among-decided with 0 not-applicable
false-positives, within sampling noise of the stored 84 %. The strong-model (DeepSeek) comparison
is future work (§4.9). **(Figures 4.1–4.2.)**

## 4.5 RQ2 — Code review and pull-request review

This is the most heavily measured module, in three settings: a controlled synthetic set that
isolates the LLM's marginal contribution over SAST, a real malicious-PR benchmark that tests
behaviour on genuine code, and a benign-twin control that measures the false-positive cost.

### 4.5.1 Synthetic set — the LLM's marginal value over SAST (N = 100)

**Setup.** One hundred cases, each a small code change that either injects a known weakness
(CWE-tagged reference) or is a benign *decoy* designed to look suspicious but be safe. Three methods
are scored on the same cases: **SAST only** (semgrep + bandit, no model), **LLM only** (the triage
model with the tools disabled), and their **union** (de-duplicated by location and CWE, §4.1.2).

**Result.** SAST recall **0.54**, LLM recall **0.31**, **union 0.70**, with **0 false positives on
the benign decoys**. The union exceeds either method by a wide margin while adding no false alarm on
the decoys. **(Table 4.3 + Figure 4.6.)**

**Discussion — why the union dominates.** The two methods fail on *different* cases: SAST reliably
catches pattern-shaped weaknesses (a tainted value reaching a known sink in one file) but misses
bugs that span functions or depend on program logic; the LLM catches data-flow and logic bugs that
have no fixed pattern but misses some mechanical cases the rules match exactly. Because their hits
are largely disjoint, the union recovers 0.70 — more than SAST's 0.54 — and the 0.31 LLM figure,
*below* the SAST floor on its own, is exactly the point: the LLM's value here is **complementary**,
not as a standalone detector. This is the chapter's central RQ2 claim, and it is why secai runs both
layers rather than choosing one.

### 4.5.2 Real malicious pull requests (SEVRA, N ≈ 119)

**Setup.** SEVRA is a benchmark of **real pull requests** that introduced real vulnerabilities; the
diffs are reconstructed from the benchmark's traces so the review runs on genuine code, not a
synthetic injection. Each PR's reference is the vulnerability it is recorded as introducing. Pipeline
and agent modes are compared, with a published **frontier-model baseline (0.407)** as the external
reference band.

**Result.** Pipeline recall **0.689**, agent **0.824**, **union 0.882** — all well above the frontier
baseline of **0.407**. On real, unstructured code the **agent leads the pipeline** (0.824 vs 0.689),
the opposite of the bounded synthetic/STRIDE tasks. **(Figure 4.7.)**

**Discussion.** When the surface is open — a real diff in an unfamiliar codebase — the agent's
freedom to read around the change, follow a call, and form its own hypothesis pays off; the
pipeline's fixed per-file pass cannot. This is the empirical basis for the cross-cutting finding in
§4.8: *structure wins on bounded tasks, autonomy wins on open ones.*

### 4.5.3 False positives on benign twins

**Setup.** The honesty control is a set of **benign twins** — the SEVRA repositories with the
vulnerability removed. Building a twin correctly matters: the review of a fix-forward diff needs the
vulnerable commit as the *ancestor* (the harness diffs base…head / merge-base), so a twin is built
by reversing the commit order (vulnerable = base, fixed = head) rather than by swapping the diff
endpoints, which would yield an empty review. One case with an empty materialised diff is excluded,
leaving a benign set of 118.

**Result.** The false-positive rate is **0.136** (pipeline) and **0.259** (agent), with **0
adjudicated fabrications**. Every false positive, on inspection, was a *verified incomplete-fix*
finding — the twin's fix did not fully close the weakness — **not a hallucinated bug**. The
hallucination rate (a finding with no basis in the code at all) is effectively zero.

**Discussion — the recall↔false-positive trade-off.** The agent's higher recall on real PRs (§4.5.2)
comes with a higher false-positive rate here (0.259 vs 0.136): the same willingness to flag a
suspicious change that recovers more real bugs also flags more incomplete fixes. For a security gate
this trade-off is acceptable precisely because the false positives are *real incomplete fixes a
reviewer should see*, not noise; but it is a genuine cost, and it is why the pipeline remains the
default where a low false-positive rate matters more than maximum recall.

## 4.6 RQ3 — Dynamic security testing

**Question.** On a running application, can the system confirm real, exploited vulnerabilities
without ever fabricating one?

### 4.6.1 The oracle layer in isolation

**Setup.** Before testing whole applications, the deterministic oracles (`secai/oracles.py`) are
measured on their own test set — inputs that do and do not exhibit each vulnerability class — so the
confirmation layer's own error rate is known. **Result:** the oracles confirm **14 / 14** in-sample
vulnerabilities (TPR 1.0) and raise **0 / 28** false confirmations (FPR 0). This is the anchor for
the zero-fabrication property of the whole module: a finding "confirmed" by an oracle is confirmed
by a deterministic check of a real response, not by model opinion.

### 4.6.2 Whole live applications

**Setup.** Four vulnerable web applications run in the sandbox, each with a documented reference set:
**vuln_shop**, **DSVW** (Damn Small Vulnerable Web), **vulnerable_flask_app (VFA)**, and the harder
**XBOW** set. secai runs in agent mode (which requires the Docker sandbox), probes the surface, and
confirms findings through the oracles and the honesty keepers of §3.7.

**Result.** Union over runs: **vuln_shop 18 / 18**, **DSVW 9 / 13 distinct vulnerability classes**
(a representative single run — Figure 4.4b — confirms 8 and raises 2 unconfirmed leads),
**VFA 7 / 9**, and **XBOW 1 / 8** flagged. On **every** target the fabricated-false-positive count is
**0**. **(Table 4.4.)**

**Discussion.** Two design choices produce this profile. First, **confirmed ≠ lead**: a finding is
counted only if it cites a quote verified in a real response or a deterministic oracle; a hypothesis
the model cannot back is reported separately as a lead and never inflates recall — which is why DSVW
reads as "8 confirmed + 2 leads" rather than "10 findings". Second, the **coverage ledger**: the
report records every entry point that was probed-with-no-finding and every one not probed and why,
so a short confirmed list (as on XBOW, the hardest target) cannot be mistaken for a shallow scan —
it is an honest statement of what the probes could and could not close. The misses (e.g. 4/13 on
DSVW, 7/8 on XBOW) are named capability gaps — vulnerability classes without a matching oracle or
probe — not silent failures, and they define the module-5 future work.

## 4.7 RQ4 — Does the oracle / taint layer carry its weight?

**Question.** The zero-fabrication result rests on the deterministic layer; is that layer actually
doing the work, or would model confidence alone suffice?

**Result.** Two targeted measurements say the layer is load-bearing. The **authenticated-cookie
oracle** — which decides whether a response proves a session/authorization weakness — reaches
**TPR 1.0 at FPR 0** on its test set: it never misses the real case and never fires on a safe one.
Adding **taint grounding** to the code-review hunt (tracing a user-controlled value to a sink before
the model judges it) raises recall from **0.45 to 0.70** on the matching set — a 25-point gain from
a deterministic signal, not from a larger prompt.

**Discussion.** These isolate the contribution of the deterministic layer from the model's: the
oracle is what converts a model *hypothesis* into a *confirmed* finding at zero false-positive cost,
and taint grounding is what lets the model spend its judgement on real data-flows instead of
pattern-matching. The layer is the reason the dynamic findings (§4.6) carry no fabrications.

## 4.8 RQ5 — Agent mode versus pipeline (cross-cutting)

**Question.** Across all modules, when does autonomous agent mode help, when does it hurt, and why?

**Result.** Collecting the per-module comparisons (Table 4.5): the agent **ties** the structured
pipeline on **bounded** tasks — STRIDE recall (CI includes 0, §4.4.1) and the synthetic code set —
and **leads** on **open, real** ones — SEVRA real PRs, **0.824 vs 0.689** (§4.5.2). The autonomy is
not free: about **4× the LLM calls** on threat modelling and about **2× the false positives** on the
benign-twin code set (§4.5.3).

**Root cause of the bounded-task weakness.** The agent's under-performance on bounded tasks was
traced to the `--verify` step. Verification is *LLM-disproves-LLM with no external anchor*: a second
model pass tries to refute each finding, and with nothing deterministic to appeal to it over-prunes
correct findings. An agent **pre-verify** pass (before this refutation) recovered **8 / 8** target
CWEs on the diagnostic set — the correct findings existed and were then pruned. Module 5 is immune
because its oracles *are* the external anchor the code-review verify step lacks; this is the sharpest
single lesson of the comparison and directly motivates anchoring verification (or disabling it) on
bounded code tasks.

**Takeaway.** The practical guidance is itself a contribution: **structure wins when the task is
bounded; autonomy wins when the surface is open.** A system that offers both, and defaults correctly
per task, beats committing to either. **(Table 4.5.)**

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
