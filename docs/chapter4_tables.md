# Chapter 4 — Tables 4.1–4.5

Ready-to-typeset tables for the experiments chapter. Numbers trace to
`report_evidence_map.md`. Each is referenced from `chapter4_experiments_draft_en.md`.

---

### Table 4.1 — RQ0: security-requirements selection vs a baseline

| Metric | secai | Baseline | N | Test |
|---|---|---|---|---|
| Selection quality (applicable requirements chosen) | **0.776** | 0.625 (constant) | 192 paired | McNemar exact, p ≈ 0.0000 |
| LLM ranking among keyword-*uncertain* requirements (F2) | **0.904** | — | 581 | — |

*Caveat: raw precision of the keyword applicability pre-filter not measured independently.*

---

### Table 4.2 — RQ1: STRIDE threat recall and design-criteria judging

| Task | Metric | Pipeline | Agent | Baseline (small model) | N | Model |
|---|---|---|---|---|---|---|
| STRIDE threat modelling (M3) | recall | **0.894** | 0.848 | 0.364 / 0.439 | 4 designs × 3 | DeepSeek |
| — agent vs pipeline | Δ recall | — | −0.045, bootstrap CI **[−0.091, 0.0]** (tie); ~4× cost | — | — | — |
| Design-criteria judging (M2) | correct among decided | **84 %** (2.8 % wrong; 22 % deferred to review) | — | — | 425 cells | Gemini flash-lite |

*M2 strong-model (DeepSeek) comparison: future work (gateway-throttled). The Gemini figure is triple-verified: deterministic re-score + two fresh live runs (2-app and 13-app).*

---

### Table 4.3 — RQ2: code and pull-request review

| Setting | Metric | Values | N |
|---|---|---|---|
| Synthetic set | recall: SAST / LLM / **union** | 0.54 / 0.31 / **0.70** (0 FP on decoys) | 100 |
| SEVRA real malicious PRs | recall: pipeline / agent / **union** / frontier baseline | 0.689 / 0.824 / **0.882** / 0.407 | ≈119 |
| Benign twins (false positives) | FP rate: pipeline / agent | 0.136 / 0.259 (**0 adjudicated fabrications**) | — |

*Model: DeepSeek. Every benign-twin false positive was a verified incomplete-fix finding, not a hallucination.*

---

### Table 4.4 — RQ3: dynamic security testing (per target)

| Target | Confirmed / reference | Fabricated FP | Note |
|---|---|---|---|
| Oracle test set | 14 / 14 | 0 / 28 false confirmations | TPR 1.0, false-confirm 0 |
| vuln_shop | 18 / 18 (union over runs) | 0 | — |
| DSVW | 9 / 13 classes (union); a single run: 8 confirmed + 2 leads | 0 | Figure 4.4b |
| vulnerable_flask_app | 7 / 9 | 0 | — |
| XBOW | 1 / 8 flagged | 0 | harder benchmark |

*Model: DeepSeek. Each confirmed finding cites a verified response quote or a deterministic oracle; unproven hypotheses are reported separately as leads.*

---

### Table 4.5 — RQ5: agent mode vs pipeline (cross-cutting)

| Task type | Pipeline | Agent | Outcome | Extra cost of the agent |
|---|---|---|---|---|
| STRIDE threat modelling (bounded) | 0.894 | 0.848 | **tie** (CI includes 0) | ~4× LLM calls |
| Synthetic code review (bounded) | union 0.70 | — | tie | — |
| SEVRA real PRs (unbounded) | 0.689 | **0.824** | **agent wins** | — |
| Benign-twin false positives | **0.136** | 0.259 | **pipeline safer** | ~2× false positives |

*Root cause of the agent's weakness on bounded tasks: the `--verify` step (LLM-disproves-LLM, no external anchor) over-prunes correct findings; an agent pre-verify pass recovered 8/8 target CWEs.*
