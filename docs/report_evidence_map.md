# Report evidence map — RQ → number → data → limitation (2026-12-23)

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
| Written compliance criteria improve *judging* over the bare requirement text (this is not requirement selection) | agreement **0.776 vs 0.625**; 30 vs 1 discordant cells, McNemar **p < 0.001**; the baseline sends 100% to review, criteria 83.3% | 192 paired cells (4 designs × 48 policies) | flash-lite, 1 run | §4.2; `eval/criteria_eval.py` | one labeler; cells AI-drafted then author-accepted |
| Letting the LLM decide the "uncertain" group keeps precision while adding recall | whole selection: F2 **0.904** (precision 0.870, recall 0.913, CI 0.844–0.946) vs det-only 0.878; **selecting every uncertain item scores higher, F2 0.919** (precision 0.694), so no F2 win is claimed | 10 projects / 581 cells | small-model selector | §4.2; `eval/selection_kit.py` vs `selection_labels_A.csv` | labels AI-drafted, author-accepted, no kappa; well-known projects → possible training contamination; **strong model NOT run on the selector** |
| Raw keyword *applicability* precision | **not measured** against ground truth (stated honestly) | — | — | §4.2 | the keyword dictionary can miss/misfire; a preset is the primary path, auto-suggest an unevaluated extension |

### RQ1 — Design review + threat modeling (§4.3)

| Claim | Number | N | Model | Data | Limitation |
|---|---|---|---|---|---|
| STRIDE threat recall — strong model is the dominant lever | pipeline `--complete` **0.894**, agent 0.848 (flash-lite baseline 0.364/0.439) | 4 designs × 3 | **DeepSeek** | §4.3.z; `eval/results/2026-12-15/m3_deepseek/` (`evaluate_design.py`) | 4 author designs, 22 AI-drafted items, N=3, third-party gateway; baseline an earlier build → feasibility, not a controlled ablation |
| Agent does not beat the pipeline on threat recall | diff −0.045, bootstrap CI **[−0.091, 0.0] includes 0** (tie); agent ~4× the cost | 4 designs × 3 | DeepSeek | §4.3.z | N=2 spuriously "excluded 0"; N=3 corrected it |
| Design-review criteria judging (module 2) | microSecEnD: **decides 22.4% (95/425), defers 77.6%**; **84.2% correct among decided** (80/95); **false-pass rate 2.8% of violated cells** (8/288), i.e. not "2.8% wrong". 4 designs: 163/192 = 0.849 agreement, 0 false pass, 75.5% deferred | 17 apps / 425 cells; 4 designs | **Gemini flash-lite only** | §4.9 criteria paras; `eval/results/2026-12-18/m2_deepseek/` (1/12) | **strong model PENDING** — the AgentRouter gateway stopped answering; one retry with a second key on 2026-12-21 gave no response in ~3.5 min and was stopped. Cause not established. Checkpointed at 1/12, resumable; conservative by design ("silence ≠ pass"). Live repetition: `eval/results/2026-12-21/m2_microsecend_gemini/`, 13/17 apps, 82.6% vs 84.5% correct among decided on the same 13 apps, 298/325 identical verdicts |

### RQ2 — Code review + PR review (§4.4)

| Claim | Number | N | Model | Data | Limitation |
|---|---|---|---|---|---|
| Strong LLM alone does NOT beat the SAST floor on recall, but is complementary | SAST **0.54** / LLM **0.31** / **union 0.70**; grounded precision 0.47 / 0.58 / **0.42**; decoy hits 1 / 0 / 1 | 100 | DeepSeek | §4.4.4; `eval/results/2026-12-16/m4_deepseek_n100/` | synthetic benchmark favours syntactic detectors; semantic-CWE wins are small-N; single pass |
| `secai pr` now adds the static rules itself (replay of the stored LLM reviews, no new model calls) | synthetic: recall 0.31 → **0.70**, precision 0.58 → 0.46, clean PRs with a comment 3 → 15 of 50, blocked 3 → 3. **SEVRA: no recall gain** (0.695 / 0.831 unchanged), benign FP 0.136 / 0.259 → 0.136 / 0.267 | 100; 118; 118/116 | DeepSeek (stored) + rules | `eval/pr_sast_replay.py`; `eval/results/2026-12-22/pr_sast/` | benefit shown on the synthetic set only; SEVRA files are hunk fragments; SEVRA merge is an upper bound from per-case outcomes |
| On reconstructed malicious PRs (real CVE fixes reversed) the agent leads and both modes score above the frontier band | pipeline **0.689** / **agent 0.824** / union **0.882** vs frontier-7 baseline **0.407** | 119 | DeepSeek | §4.4.5; `eval/sevra/`, `eval/results/2026-12-17/m4_sevra/` | reconstructed PRs, benchmark labels, training leakage, one model, gateway (agent lost 2 cases to throttle) |
| False-positive control (benign twin): a clean recall↔FP trade-off, ~0 fabrication | FP pipeline **0.136** / agent **0.259**; adjudicated fabrications **0**; noise-FP ≈ 0.000 (upper bound 0.017/0.034) | 118 / 116 | DeepSeek | §4.4.6; `eval/results/2026-12-18/m4_sevra_benign/` | benign-twin assumes the official fix is clean; flagging a residual bug scores as FP → the rates are an *upper bound* on real noise |
| Historical full-222 PR benchmark (context) | recall ~**0.49** (`--tiered --verify --vote 3`) | 222 | flash-lite | §4.4.3 | small-model, single source labels |

### RQ3 — Security testing / module 5 (§4.5)

| Claim | Number | N | Model | Data | Limitation |
|---|---|---|---|---|---|
| Deterministic oracle layer is reliable (code confirms, not the model) | **14/14** in-sample confirmed, **0/28** falsely confirmed | — | — (no LLM) | §4.5; `secai/oracles.py`, `eval/oracle_eval.py` | in-sample recall; oracle written for this app; FUNCTION path only — see next row |
| Same oracles THROUGH the `run_oracle` tool, called the minimal way a model does | **3/6 → 6/6** recall after the 2026-12-22 input fix; **0/6** false confirmations on the patched twin both ways | — | — (no LLM) | §4.5; `eval/oracle_tool_eval.py`, `eval/results/2026-12-22/oracle_tool_path/` | the 14/14 above never exercised the tool path; fix = `ORACLE_BODY_CHARS` + `payload_context` |
| Strong model on 3 real targets — model quality is the recall bottleneck, 0 fabricated FP | vuln_shop **18/18** union (N=5); DSVW 9/13; VFA 7/9; **0 fabricated FP** on all three | N=3–5 per target | DeepSeek | §4.5.1–4.5.2; `eval/results/2026-12-14,15/` | small N, team/third-party labels, gateway; feasibility, not powered; different denominators → no cross-target absolute compare |
| End-to-end agent on an independent CTF benchmark | XBOW **1/8** flags captured (8/14 buildable) | 8 | **flash-lite, not DeepSeek** | §4.5 | very small sample; agent finds direction but under-confirms via oracle |
| Manifest-only generality on a non-Python, non-seeded real app (OWASP Juice Shop, distroless Node) | plain agent reported **8 findings, ~6 manually confirmed** against the app's documented vuln set (SQLi login/search, mass-assignment, IDOR, broken function-level authz, metrics exposure); planner at 600k reported **7**, a different/overlapping set | 1–2 runs/mode | DeepSeek | §4.6.3; `eval/results/2026-12-22/juice_shop/{run1,full_power}/` | **no automated scorer** — Juice Shop ships no ground-truth file and no secai oracle is written for it, so findings are model-reported and manually confirmed; counts are illustrative, not a measured recall; health-check fixed for interpreter-less targets (commit 4ca9b9f) |
| Budget is a real constraint on a many-route target, and the planner's token asymmetry matters | one high-ceiling planner run (2.5M box, ~919k used) scored **13/14 dynamic + 4/4 static = 17/18 (0.94, CI 0.74–0.99)**, closing V08 pickle + V12 race that the prior plain-agent 600k 2-run union (12/14) never confirmed; it traded away V17 (stored XSS, stochastic) | 1 run | DeepSeek | §4.6.4; `eval/results/2026-12-22/vuln_shop_highceiling/` (`eval/milestone_scoring.py`) | single run, not powered; union with any prior run = 14/14 dynamic / 18/18; milestone_scoring's middle ladder rungs misread as 0/14 under planner traces (parser artifact) — the reported_with_evidence top rung 13/14 is the real number; motivates web raising the planner token pool (commit f6d62d6) |
| Payload-arsenal skills (concrete per-class payloads for the agent) — **no measurable effect** | with-arsenal **9.33/14** (runs 10, 10, 8) vs without-arsenal **10.33/14** (runs 9, 12, 10); delta **−1.0/14** (same target/mode/model) | **3 per arm** | DeepSeek | §3.7 (design); `eval/results/2026-12-23/vuln_shop_ab_n3/` (`eval/milestone_scoring.py`) | **Powered N=3, negative/neutral**: the two arms span the *same* 8–12/14 band and overlap completely, so the point-estimate −1.0 is run-to-run noise, not a regression — the arsenal does **not** change measured recall. (The earlier N=1 reading, with 10 vs without 9, is the textbook case for why N=1 is unreliable: the larger N erased the +1.) The arsenal stays as a design improvement (commit 6895902) — generic per-class reference payloads the agent draws from, oracles confirm, never per-target — but no recall claim is attached to it. Earlier N=1 run kept at `eval/results/2026-12-23/vuln_shop_ab/` |
| Black-box URL mode: scan a live target with **no source** (grey-box still builds from source in a sandbox) — an **engineering/feasibility** extension, no recall claim | **no recall measured by design.** What *is* evidenced: host-pinning + the authorisation gate are **fail-closed** (independent full-diff review + real-server integration test — a 302 off-host is never followed, every request/oracle/login funnels through the path-validating `_send`); seed login → cookie → authenticated request works end-to-end; 3 safety gates (authorise, host-pin, agent-only) | — | — (no scan run; no key spent) | §3.x (design) / §4.6 note; `secai/agent.py` `url_transport` + `TargetHTTP`, `tests/test_blackbox_scan.py` (8), commits `cecd2fc`…`c102a9b`, `b52dc38` | **recall vs grey-box not measured → future work.** Route discovery is crawl/probe-only (no source map), so expected *lower* than the source-assisted path; the oracle layer confirms identically; out-of-band oracles (SSRF collaborator) N/A with no isolated network. The claim here is *applicability* (drops the white-box assumption), not a recall number |

### RQ4 — Deterministic verification (§4.6, partially measured — SAST layer only)

| Claim | Number | N | Model | Data | Limitation |
|---|---|---|---|---|---|
| Always-on secure-cookie rule is exact | TPR **1.0** / FPR **0** | OWASP Benchmark | — (no LLM) | §4.6 | one rule class |
| Candidate Flask taint rules help only with an LLM filter | recall **~0.45 → ~0.7** but FP rise nearly as much, Youden ~unchanged | OWASP Benchmark | — | §4.6 | so they are gated behind an LLM; the full RQ4 (verifier + oracle layer) is only partially measured |

### RQ5 — Agent mode (§4.7, cross-cutting)

| Finding | Evidence | Where |
|---|---|---|
| Agent vs pipeline depends on the setting; no general winner | M3 tie (CI incl 0); OWASP-Benchmark PRs **with** `--verify` favour the pipeline (0.46 vs 0.04, 10 cases); SEVRA **without** `--verify` favours the agent (0.824 vs 0.689). The two PR rows differ in data and in `--verify`, so task type is not isolated | §4.3.z, §4.4.4–4.4.6, §4.5 |
| Agent's extra autonomy costs more for equal/again recall on structured modules | ~4× LLM calls (M3), ~2× FP (M4 benign twin) for no or small recall gain | §4.3.z, §4.4.6 |
| Cause of the agent's 0.04 on the OWASP probe: `--verify` rejects test code as out of scope | 11 of 13 dropped agent findings cite test/benchmark code; before that step the agent had 8/8 classes right → largely an evaluation artifact | changelog 2026-12-16; `secai/*verify*` |

---

## P3 — What the evidence lets us claim, and what it does not

**Can claim (supported):**
- **Model quality is the largest recall lever measured.** Going from flash-lite to DeepSeek went with module-3 strict recall 0.364 → 0.894 (same designs, labels and scorer; the small-model run used an earlier build), and the same direction holds for module 5; module 4 gains come as a complementary union rather than raw recall.
- **The deterministic layer is trustworthy.** No finding adjudicated as fabricated on the strong-model targets (modules 4 and 5), module-5 oracle 14/14 in-sample with 0/28 false confirmations, secure-cookie rule TPR 1.0 / FPR 0.
- **Ensembles beat either component alone on recall.** SAST ∪ LLM = 0.70 (+0.16 over SAST, §4.4.4), at lower precision (0.42); pipeline ∪ agent = 0.882 on SEVRA (§4.4.5).
- **On reconstructed malicious PRs secai sits in and above the frontier band.** Agent recall 0.824 (CI 0.745–0.882) against the pooled 7-reviewer baseline 0.407, scored with a different instrument.
- **secai's "false positives" are mostly correct review, not hallucination.** Under benign-twin scoring, hand-adjudication found 0 fabrications among 50 flagged comments; most are observations of incomplete official fixes (5 diff-verified residual bugs).

**Cannot claim (not supported — state these as limitations):**
- **"The agent beats the pipeline" in general.** It led on SEVRA, tied on threat modelling and lost on the OWASP probe, at higher cost.
- **Statistical power.** N is small throughout (3–5 runs, 100–222 cases); these are **feasibility** results on a best-effort shared gateway, not powered benchmarks. Every strong-model CI would tighten with a funded paid-endpoint run.
- **Module 2 on a strong model.** Not yet measured (checkpointed at 1/12). The free AgentRouter gateway stopped answering, and a single retry with a second key did not respond in ~3.5 minutes. Whether the account, the network address or the gateway was the cause is not established. The Gemini↔DeepSeek comparison is future work. Module 2 is reported with the Gemini flash-lite results above.
- **Human-independent ground truth.** Labels and ground-truth lists are AI-drafted and accepted by a single author (`DuyPhuc-hust`); no second rater, no kappa. Match rates are therefore slightly biased upward.
- **Generalization** beyond the four author-written designs and the handful of tested apps/benchmarks.
- **Black-box (URL-only) recall.** The black-box mode is implemented and its safety properties are verified, but its recall is **not measured** — no live target was scanned. Whether it reaches the grey-box (source-assisted) recall, and by how much route-discovery-without-source costs, is future work. The report claims *applicability* (white-box is no longer required), not a black-box recall figure.
- **No training-data-leakage guarantee** — the PR/CVE benchmarks and sample projects are public and well-known; the model may have seen both bug and fix.
- **Raw keyword policy-applicability precision** (the auto-suggestion path) is unmeasured; only the LLM-among-uncertain selection step (F2 0.904) is measured.

**Framing (advisor-approved).** Present the whole chapter as *feasibility + foundation*: the base system demonstrably works end-to-end on a capable model, the deterministic layer makes its outputs trustworthy, and the honest limitations above define exactly what a follow-up (the graduation thesis) must measure at scale.
