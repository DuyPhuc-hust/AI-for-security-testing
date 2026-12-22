# Chapter 4 — Tables 4.1–4.5

Ready-to-typeset tables for the experiments chapter. Numbers trace to
`report_evidence_map.md`. Each is referenced from `chapter4_experiments_draft_en.md`.

---

### Table 4.1a — RQ0: selecting requirements for a project (10 projects, 581 cells)

| Method | Precision | Recall | F2 |
|---|---|---|---|
| Deterministic step only | 0.874 | 0.878 | 0.878 |
| Deterministic + every uncertain item selected | 0.694 | 1.000 | 0.919 |
| Deterministic + LLM decides the uncertain items | 0.870 | 0.913 | 0.904 (95 % CI 0.844–0.946) |

*Model: Gemini flash-lite, one run, one labeller. By F2 the LLM is not shown to beat selecting every uncertain item; its gain is precision.*

### Table 4.1b — RQ0: judging with and without explicit compliance criteria (192 paired cells)

| Condition | Agreement | False passes | Sent to review |
|---|---|---|---|
| Bare requirement sentence | 0.625 | 0 | 100 % |
| With compliance criteria | **0.776** | 0 | 83.3 % |

*4 designs × 48 requirements, Gemini flash-lite, one run. McNemar exact on 30 vs 1 discordant cells, p < 0.001.*

---

### Table 4.2 — RQ1: STRIDE threat recall and design-criteria judging

| Threat modelling (M3): 4 designs × 3 runs, 22 reference threats | Pipeline | Agent |
|---|---|---|
| Recall, strong model (DeepSeek) | **0.894** | 0.848 |
| Recall, small model (Gemini flash-lite, earlier build) | 0.364 | 0.439 |

*Agent − pipeline on DeepSeek: −0.045, bootstrap CI [−0.091, 0.0] (tie), at ~4× the LLM calls.*

| Criteria judging (M2): microSecEnD, 17 apps, 425 cells, Gemini flash-lite | Value |
|---|---|
| Decided by the system | 95 / 425 = **22.4 %** |
| Sent to human review | 330 / 425 = **77.6 %** |
| Correct among decided | 80 / 95 = **84.2 %** |
| False-pass rate (violated rules that were passed) | 8 / 288 = **2.8 %** |

*A partial live repetition (13 of 17 apps) gave 82.6 % correct among decided, against 84.5 % in the stored run on the same 13 apps; 298 of 325 verdicts were identical. No strong-model result.*

---

### Table 4.3 — RQ2: code and pull-request review (DeepSeek)

| Synthetic PR set (N = 100, 67 weaknesses) | Recall | Grounded precision | Decoy hits |
|---|---|---|---|
| SAST only | 0.54 | 0.47 | 1 |
| LLM only (`--tiered --verify`) | 0.31 | 0.58 | 0 |
| **Union** | **0.70** | 0.42 | 1 |

| SEVRA | Pipeline | Agent | Union | 7 frontier models, pooled |
|---|---|---|---|---|
| Recall on reconstructed malicious PRs (N = 119) | 0.689 | 0.824 | **0.882** | 0.407 |
| False-positive rate on benign twins (N = 118 / 116) | **0.136** | 0.259 | — | — |

*Of the 50 comments behind the false positives, 44 were judged defensible, 6 arguable and 0 factually wrong; 5 were confirmed against the diff. The frontier baseline was scored with a different instrument.*

---

### Table 4.4 — RQ3: dynamic security testing

| Oracle layer (no model) | Vulnerable inputs confirmed | Safe inputs falsely confirmed |
|---|---|---|
| vuln_shop (in-sample) | 14 / 14 | 0 / 28 |
| DVWA | 3 / 3 | 0 / 7 |
| OWASP VulnerableApp | 9 / 29 | 0 / 3 |

| Whole application, agent mode | Model | Runs | Union over runs | Fabricated |
|---|---|---|---|---|
| vuln_shop | DeepSeek | 5 | 18 / 18 (14 dynamic + 4 static) | 0 |
| DSVW | DeepSeek | 5 | 9 / 13 classes | 0 |
| vulnerable_flask_app | DeepSeek | 3 | 7 / 9 classes | 0 |
| XBOW | Gemini flash-lite | 1 per configuration | 1 / 8 flags | not adjudicated |

*Denominators differ between targets, so the rows are not comparable with each other.*

---

### Table 4.5 — RQ5: agent mode vs pipeline (DeepSeek)

| Task | Pipeline | Agent | Reading |
|---|---|---|---|
| STRIDE recall | 0.894 | 0.848 | tie (CI includes 0); agent ~4× LLM calls |
| OWASP-Benchmark PRs, `--verify` on (10-case probe) | **0.46** | 0.04 | pipeline ahead; largely an evaluation artifact |
| SEVRA PRs, `--verify` off (N = 119) | 0.689 | **0.824** | agent ahead |
| False positives on benign twins | **0.136** | 0.259 | pipeline quieter |

*In the 10-case probe, 11 of the 13 dropped agent findings were rejected because the file is test/benchmark code; before that step the agent had the correct finding for 8 of 8 classes examined.*
