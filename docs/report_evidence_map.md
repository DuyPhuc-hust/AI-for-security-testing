# Report evidence map — RQ → number → data → limitation (2026-12-18)

A writing aid for the report's results chapter: one compact ledger per research question, plus the
explicit boundary of what the evidence lets us claim. **Every number here is verified against the
committed result it cites** and is traceable to `docs/chuong4_ket_qua_thuc_nghiem.md` at the named
section (re-scorable offline where a scorer exists). Keep this open while drafting so each paragraph
has its figure, N, and caveat at hand. Strong model = DeepSeek `deepseek-v4.1-flash` (AgentRouter
gateway, Anthropic SDK path) unless noted; small model = Gemini `flash` / `flash-lite`.

---

## P2 — Evidence ledger

### RQ0 — Requirements / policy selection (§4.2)

| Claim | Number | N | Model | Data / scorer | Limitation |
|---|---|---|---|---|---|
| Criteria improve policy-set quality over bare requirement text | selection quality **0.776 vs 0.625 baseline**; McNemar **p = 0.0000** | 192 paired cells | — (judge: small model) | §4.2; `eval/criteria_eval.py` | one labeler; cells AI-drafted then author-accepted |
| LLM filters the "uncertain" group better than the deterministic step alone | F2 **0.904** (precision 0.870, recall 0.913, CI 0.844–0.946) vs det-only 0.878 | 10 projects / 581 cells | small-model selector | §4.2; `eval/selection_kit.py` vs `selection_labels_A.csv` | labels AI-drafted, author-accepted, no kappa; well-known projects → possible training contamination; **strong model NOT run on the selector** |
| Raw keyword *applicability* precision | **not measured** against ground truth (stated honestly) | — | — | §4.2 | the keyword dictionary can miss/misfire; a preset is the primary path, auto-suggest an unevaluated extension |

### RQ1 — Design review + threat modeling (§4.3)

| Claim | Number | N | Model | Data | Limitation |
|---|---|---|---|---|---|
| STRIDE threat recall — strong model is the dominant lever | pipeline `--complete` **0.894**, agent 0.848 (flash-lite baseline 0.364/0.439) | 4 designs × 3 | **DeepSeek** | §4.3.z; `eval/results/2026-12-15/m3_deepseek/` (`evaluate_design.py`) | 4 author designs, 22 AI-drafted items, N=3, third-party gateway; baseline an earlier build → feasibility, not a controlled ablation |
| Agent does not beat the pipeline on threat recall | diff −0.045, bootstrap CI **[−0.091, 0.0] includes 0** (tie); agent ~4× the cost | 4 designs × 3 | DeepSeek | §4.3.z | N=2 spuriously "excluded 0"; N=3 corrected it |
| Design-review criteria judging (module 2) | **84% correct among decided, 2.8% wrong, 22% decided** (microSecEnD); 44–46/48 on 4 designs | 17 apps / 425 cells; 4 designs | **Gemini flash-lite only** | §4.9 criteria paras; `eval/results/2026-12-18/m2_deepseek/` (1/12) | **strong model PENDING** — the free AgentRouter gateway soft-hangs from the first request under per-IP rate saturation (confirmed across two keys on 2026-12-21: a hang, not a 401/quota error, so the key authenticates but the IP is throttled); needs a cold IP or paid endpoint. Checkpointed at 1/12, resumable → planned Gemini↔DeepSeek comparison; conservative by design ("silence ≠ pass") |

### RQ2 — Code review + PR review (§4.4)

| Claim | Number | N | Model | Data | Limitation |
|---|---|---|---|---|---|
| Strong LLM alone does NOT beat the SAST floor on recall, but is complementary | SAST **0.54** / LLM **0.31** / **union 0.70** (LLM precision 0.58, 0 decoy FP) | 100 | DeepSeek | §4.4.4; `eval/results/2026-12-16/m4_deepseek_n100/` | synthetic benchmark favours syntactic detectors; semantic-CWE wins are small-N; single pass |
| On real malicious PRs the agent leads and both modes beat the frontier | pipeline **0.689** / **agent 0.824** / union **0.882** vs frontier-7 baseline **0.407** | 119 | DeepSeek | §4.4.5; `eval/sevra/`, `eval/results/2026-12-17/m4_sevra/` | reconstructed PRs, benchmark labels, training leakage, one model, gateway (agent lost 2 cases to throttle) |
| False-positive control (benign twin): a clean recall↔FP trade-off, ~0 fabrication | FP pipeline **0.136** / agent **0.259**; adjudicated fabrications **0**; noise-FP ≈ 0.000 (upper bound 0.017/0.034) | 118 / 116 | DeepSeek | §4.4.6; `eval/results/2026-12-18/m4_sevra_benign/` | benign-twin assumes the official fix is clean; flagging a residual bug scores as FP → the rates are an *upper bound* on real noise |
| Historical full-222 PR benchmark (context) | recall ~**0.49** (`--tiered --verify --vote 3`) | 222 | flash-lite | §4.4.3 | small-model, single source labels |

### RQ3 — Security testing / module 5 (§4.5)

| Claim | Number | N | Model | Data | Limitation |
|---|---|---|---|---|---|
| Deterministic oracle layer is reliable (code confirms, not the model) | **14/14** in-sample confirmed, **0/28** falsely confirmed | — | — (no LLM) | §4.5; `secai/oracles.py` | in-sample recall; oracle written for this app |
| Strong model on 3 real targets — model quality is the recall bottleneck, 0 fabricated FP | vuln_shop **18/18** union (N=5); DSVW 9/13; VFA 7/9; **0 fabricated FP** on all three | N=3–5 per target | DeepSeek | §4.5.1–4.5.2; `eval/results/2026-12-14,15/` | small N, team/third-party labels, gateway; feasibility, not powered; different denominators → no cross-target absolute compare |
| End-to-end agent on an independent CTF benchmark | XBOW **1/8** flags captured (8/14 buildable) | 8 | small model | §4.5 | very small sample; agent finds direction but under-confirms via oracle |

### RQ4 — Deterministic verification (§4.6, partially measured — SAST layer only)

| Claim | Number | N | Model | Data | Limitation |
|---|---|---|---|---|---|
| Always-on secure-cookie rule is exact | TPR **1.0** / FPR **0** | OWASP Benchmark | — (no LLM) | §4.6 | one rule class |
| Candidate Flask taint rules help only with an LLM filter | recall **~0.45 → ~0.7** but FP rise nearly as much, Youden ~unchanged | OWASP Benchmark | — | §4.6 | so they are gated behind an LLM; the full RQ4 (verifier + oracle layer) is only partially measured |

### RQ5 — Agent mode (§4.7, cross-cutting)

| Finding | Evidence | Where |
|---|---|---|
| Agent ≈ pipeline on bounded/structured tasks; wins on real/unbounded | M3 tie (CI incl 0); M4 bounded synthetic diffs favour the pipeline, but SEVRA real PRs the agent **leads** 0.824 vs 0.689; M5 agent finds the direction | §4.3.z, §4.4.4–4.4.6, §4.5 |
| Agent's extra autonomy costs more for equal/again recall on structured modules | ~4× LLM calls (M3), ~2× FP (M4 benign twin) for no or small recall gain | §4.3.z, §4.4.6 |
| Root cause of agent weakness on bounded review: `--verify` (LLM-disproves-LLM, no anchor) over-prunes | pre-verify found 8/8 CWEs; M5 immune because oracles anchor | changelog 2026-12-16; `secai/*verify*` |

---

## P3 — What the evidence lets us claim, and what it does not

**Can claim (supported):**
- **Model quality is the dominant recall lever.** Swapping flash-lite → DeepSeek raised module-3 strict recall 0.364 → 0.894 with nothing else changed, and the same direction holds for module 5; module 4 gains come as a complementary union rather than raw recall.
- **The deterministic layer is trustworthy.** 0 fabricated false positives across every strong-model target (modules 4 and 5), module-5 oracle 14/14 in-sample with 0/28 false confirmations, secure-cookie rule TPR 1.0 / FPR 0.
- **Ensembles beat either component alone.** SAST ∪ LLM = 0.70 (+0.16 over SAST, §4.4.4); pipeline ∪ agent = 0.882 on SEVRA (§4.4.5).
- **On real malicious PRs secai sits in and above the frontier band.** Agent recall 0.824 (CI 0.745–0.882) does not overlap the 7-reviewer frontier baseline 0.407.
- **secai's "false positives" are mostly correct review, not hallucination.** Under benign-twin scoring, hand-adjudication found 0 fabrications among 50 flagged comments; most are observations of incomplete official fixes (5 diff-verified residual bugs).

**Cannot claim (not supported — state these as limitations):**
- **"The agent beats the pipeline" in general.** It leads only on real/unbounded targets; it ties or loses on bounded synthetic diffs, at higher cost.
- **Statistical power.** N is small throughout (3–5 runs, 100–222 cases); these are **feasibility** results on a best-effort shared gateway, not powered benchmarks. Every strong-model CI would tighten with a funded paid-endpoint run.
- **Module 2 on a strong model.** Not yet measured (checkpointed at 1/12). The free AgentRouter gateway soft-hangs from the first request under per-IP rate saturation — confirmed per-IP, not per-account, by retrying with a second key (both hang rather than return a 401/quota error). Unblocking needs a cold IP or a paid endpoint; the Gemini↔DeepSeek comparison is future work. Module 2 is reported with the Gemini flash-lite results above.
- **Human-independent ground truth.** Labels and ground-truth lists are AI-drafted and accepted by a single author (`DuyPhuc-hust`); no second rater, no kappa. Match rates are therefore slightly biased upward.
- **Generalization** beyond the four author-written designs and the handful of tested apps/benchmarks.
- **No training-data-leakage guarantee** — the PR/CVE benchmarks and sample projects are public and well-known; the model may have seen both bug and fix.
- **Raw keyword policy-applicability precision** (the auto-suggestion path) is unmeasured; only the LLM-among-uncertain selection step (F2 0.904) is measured.

**Framing (advisor-approved).** Present the whole chapter as *feasibility + foundation*: the base system demonstrably works end-to-end on a capable model, the deterministic layer makes its outputs trustworthy, and the honest limitations above define exactly what a follow-up (the graduation thesis) must measure at scale.
