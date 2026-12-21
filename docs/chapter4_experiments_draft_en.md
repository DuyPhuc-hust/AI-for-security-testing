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
