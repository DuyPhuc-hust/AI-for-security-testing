# Chapter 4 — Implementation and Experiments (English draft)

> Draft for the report's backbone chapter. Every number traces to `report_evidence_map.md`
> and the `eval/` scripts/results named inline. Framing is **feasibility**: these are
> best-effort measurements on small samples and a shared free gateway, not powered benchmarks.
> Write order within the chapter: implementation (4.1) → methodology and setup (4.2–4.3) → results
> per RQ (4.4–4.9) → threats to validity (4.10).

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
