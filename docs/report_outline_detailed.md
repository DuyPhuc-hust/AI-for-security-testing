# Detailed writing plan — secai Project III report (HUST SoICT, IT-E15 Cyber Security)

Companion to `report_format_and_plan.md` (format + high-level plan). This file is the **section-by-section
outline**: for each chapter, what to write, which secai material and which verified number goes where,
which figure/table, a page target, and the write order. Keep `report_evidence_map.md` open beside it —
every result cell here points back to that ledger and to `chuong4_ket_qua_thuc_nghiem.md`.

## 0. Program / form facts (confirmed 2026-12-20)
- **Program: IT-E15 Cyber Security (An toàn không gian số), SoICT HUST — 100% taught in English** (`soict.hust.edu.vn/en/it-e15.html`). → the report is written in **English**.
- **No separate Project III template exists at SoICT.** The official artifact is the general **"Thesis/Dissertation Template"** on the Forms-and-regulations page, i.e. the SoICT ĐATN Overleaf set at `soict.hust.edu.vn/template_datn`. Use the **Application-English** template (`overleaf.com/read/hdnvvbzqhtwy`), **lighter** than a full ĐATN, and follow the Project III instructor brief for length and emphasis.
- House style (from `report_format_and_plan.md`): A4, Times New Roman 13pt, line spacing 1.2, margins L3.5/R2.5/T2/B2 cm, **IEEE numbered citations**, figure caption below / table caption above, every figure and table referenced in the text. Abstract ≤ 300 words. Target length ~**40–55 pp** excluding appendices (Project III is lighter than the 50–150 pp ĐATN; confirm with the instructor).
- Orientation: **application (ứng dụng) with a substantial experiments chapter**. Framing: **feasibility + foundation**, honest about limits (advisor-approved).

---

## 1. Front matter (write LAST, except the abstract draft)
In template order: Cover (Bìa) → Thesis task sheet → Evaluation forms (advisor + reviewer) → Acknowledgements + **Abstract (≤300 words)** → Signed pledge (Lời cam đoan) → Table of contents → List of abbreviations → List of figures → List of tables.
- **Cover fields:** HUST · SoICT · "Cyber Security (IT-E15)" · report title · student name + ID (`DuyPhuc-hust`) · advisor · Hà Nội, year. (Do **not** put the author's personal email in the report.)
- **Abstract checklist:** one sentence problem → one system (secai, 5 modules) → method (research-adopt-measure, "AI proposes, code verifies") → the 3–4 headline results (model-quality lever; 0 fabricated FP; SEVRA agent 0.824 > frontier 0.407; oracle 14/14) → one limitation sentence (feasibility, small N) → feasibility verdict.
- **List of abbreviations:** LLM, SAST, STRIDE, CWE, ASVS, SARIF, PR, FP/FN, TPR/FPR, CI, RQ, SSTI, SQLi, XXE, SSO.

---

## 2. Chapter 1 — Introduction (~4–6 pp, write 4th)
Open with a 5–10 line chapter overview; close with a one-paragraph summary + outline.

- **1.1 Context & motivation.** Security review (requirements, design, threat model, code, pentest) is manual, slow, expertise-bound. LLMs look promising but **hallucinate** → unusable if unverified. Source: `de_cuong.md §1`, `related_work.md`.
- **1.2 Problem statement.** Can an LLM-driven pipeline perform the five activities *reliably enough to be useful*, and how do we make its output *trustworthy* rather than plausible-looking?
- **1.3 Objectives & scope.** Build **secai** (5 modules) end-to-end; add a **deterministic verification layer** so claims are code-checked; **measure feasibility** on a capable model. Scope: feasibility + foundation for the later graduation thesis, **not** a production or powered-benchmark claim.
- **1.4 Research questions (RQ0–RQ5).** Lift verbatim from `report_evidence_map.md`: RQ0 policy selection, RQ1 design review + threat model, RQ2 code/PR review, RQ3 security testing, RQ4 deterministic verification, RQ5 agent mode.
- **1.5 Methodology (one paragraph).** Research open-source first → adopt the good ideas as reviewed code → measure. Core principle: **"the model proposes, deterministic code disposes."**
- **1.6 Contributions.** (a) a working 5-module system with a web UI; (b) a deterministic oracle/verify/SARIF layer that yields **0 fabricated false positives**; (c) measured feasibility evidence + an explicit limitations map that scopes the follow-up thesis.
- **1.7 Report outline.** One line per chapter.

---

## 3. Chapter 2 — Background & related work (~8–12 pp, write 3rd)
- **2.1 Security activities across the SDLC.** Requirements/policy, design review, **STRIDE** threat modeling, code review + **SAST**, penetration testing. Define each briefly; these map 1:1 to the five modules.
- **2.2 LLMs for security: promise and failure modes.** Strengths (semantic understanding, breadth); failures (hallucination, fabricated findings, prompt sensitivity). Motivates the deterministic layer.
- **2.3 Deterministic analysis.** SAST (Semgrep, Bandit), taint analysis, oracles, SARIF. Why a deterministic check can *confirm* what an LLM only *proposes*.
- **2.4 Related work / surveyed open source.** From `related_work.md`, `open_source_map.md`: the projects surveyed and adopted, plus the external benchmarks used later (OWASP Benchmark, **SEVRA** malicious-PR set, **XBOW** CTF, ARTEX ideas). Cite with IEEE refs.
- **2.5 Positioning — "AI proposes, code verifies."** The principle that separates secai from a bare LLM wrapper; forward-reference to Ch. 3's deterministic layer and Ch. 4's 0-fabrication result.

---

## 4. Chapter 3 — System analysis & design (~12–18 pp, write 2nd)
Source: `chuong3_thiet_ke_he_thong.md` (English draft exists — expand, don't restart).
- **3.1 Overview & requirements.** The five-module pipeline; functional + non-functional requirements (trustworthiness, sandboxing, reproducibility). **Figure 3.1: architecture / 5-module pipeline diagram** (draw it — boxes M1→M5, shared policy catalog, deterministic layer).
- **3.2 Architecture.** Pipeline flow, the shared **security-requirements catalog** (`policies/catalog.yaml`, ASVS/NIST/CWE — call it "security requirements catalog", not "policy", to avoid the pentest confusion), the **web application** (`secai serve`), the **Docker sandbox** for live testing. **Figure 3.2: data flow / deterministic-verification diagram** ("model proposes → code disposes").
- **3.3 The deterministic layer (the core contribution).** Oracles (`secai/oracles.py`), the verify step, SARIF output, "silence ≠ pass", graduated proof-of-exploit. This section earns the 0-fabrication result.
- **3.4 Per-module design.** One subsection each:
  - **3.4.1 M1 Requirements / policy selection** — catalog, presets, applicability, LLM-among-uncertain selector.
  - **3.4.2 M2 Design review** — one `judge_policy` call per applicable requirement, criteria split into atomic conditions, verbatim-quote evidence (`criteria_judge.py`, `design_review.py`).
  - **3.4.3 M3 Threat model** — STRIDE, completeness pass, union of runs, library gap check.
  - **3.4.4 M4 Code / PR review** — SAST (Semgrep/Bandit) → LLM triage → verify; PR/diff mode; the code-applicable requirement checklist.
  - **3.4.5 M5 Security testing / pentest** — oracles, dynamic scan inside the sandbox, confirmed-vs-lead separation.
- **3.5 Safety and scope.** Isolated/internet-less sandbox, no detection-evasion, inline-env secrets, reproducibility.

---

## 5. Chapter 4 — Implementation & experiments (~18–28 pp, **WRITE FIRST** — the backbone)
Sources: `chuong4_ket_qua_thuc_nghiem.md` + `report_evidence_map.md` + the 8 web screenshots (`scratchpad/report_shots/`, re-capture durably before submission). **Every number must match the evidence map; never round away a caveat.**

- **4.1 Implementation & the system in action.** Tech stack (Python, FastAPI web UI, Docker), module inventory, the web application. **Place the web screenshots here as qualitative "it works on a capable model" evidence**, all runs on DeepSeek `deepseek-v4.1-flash`:
  - **Fig 4.1** M2 design review on `d1_shop_monolith` (flaws D01–D05, ASVS checklist). (Note: this is a **single-design qualitative** web run, not the scored N=3 benchmark — say so; the scored M2 strong-model number is still pending, §4.10.)
  - **Fig 4.2** M3 STRIDE threat model on `d1_shop_monolith`.
  - **Fig 4.3** M4 code review on `vulnerable_flask_app` (43 raw → 29 triaged, 16 FP filtered, attack-surface table).
  - **Fig 4.4** M5 dynamic pentest on `vulnerable_flask_app` (confirmed findings + evidence + coverage).
  - Extra screenshots (M3 d2/d3/d4, M5 DSVW) → **Appendix**.
- **4.2 Evaluation methodology + 4.3 Experimental setup.** (The EN draft splits these: **4.2** = principles + metrics/scoring; **4.3** = models, targets/datasets, reproducibility.) Datasets & targets (4 author designs; vuln_shop, DSVW, VFA; OWASP Benchmark N=100; SEVRA N≈119; XBOW). Ground truth (AI-drafted, author-accepted — **state the single-rater caveat up front**). Scorers (`eval/*`). Models: small = Gemini flash/flash-lite, **strong = DeepSeek via AgentRouter** (Anthropic SDK path). Metrics (recall, precision, F2, FP rate, TPR/FPR, bootstrap CI, McNemar). The **gateway** as an infrastructure constraint.
- **4.4 RQ0 — Policy selection.** two separate measurements. Selection: F2 **0.904** with the LLM vs 0.878 deterministic, but 0.919 for selecting every uncertain item (581 cells). Criteria: judging agreement **0.776 vs 0.625** with/without written criteria (McNemar p<0.001, 192 cells). Caveat: raw keyword applicability precision **not measured**. **Tables 4.1a, 4.1b.**
- **4.5 RQ1 — Design review + threat model.** STRIDE recall pipeline **0.894** / agent 0.848 (flash-lite baseline 0.364/0.439), N=4×3, DeepSeek; agent≈pipeline (CI [−0.091, 0] includes 0) at ~4× cost. Module-2 criteria: **decides 22.4%, defers 77.6%; 84% correct among decided; false-pass 2.8% of violated cells** (Gemini flash-lite; strong model pending). **Table 4.2 + chart: recall by model.**
- **4.6 RQ2 — Code / PR review.** N=100 synthetic: SAST **0.54** / LLM **0.31** / **union 0.70** (precision 0.42, 1 decoy hit). SEVRA reconstructed PRs: pipeline **0.689** / **agent 0.824** / union **0.882** vs frontier **0.407** (N≈119). Benign-twin FP: pipeline **0.136** / agent **0.259**, **0 adjudicated fabrications** (noise-FP ≈ 0). **Table 4.3 + two charts** (SAST/LLM/union bar; SEVRA recall vs frontier band).
- **4.7 RQ3 — Security testing.** Oracle layer **14/14** in-sample, **0/28** false confirmations. Three real targets: vuln_shop **18/18** union, DSVW **9/13**, VFA **7/9**, **0 fabricated FP** on all (DeepSeek). XBOW **1/8** flags (flash-lite). **Table 4.4.** Cross-reference Fig 4.4 (the real pentest report).
- **4.8 RQ4 — Deterministic verification.** Secure-cookie rule TPR **1.0** / FPR **0**; candidate taint rules **0.45→0.7** recall only behind an LLM filter (Youden ~unchanged) → gated. State this is **partially measured** (SAST layer only).
- **4.9 RQ5 — Agent mode (cross-cutting).** No general winner: tie on M3, agent **leads on SEVRA** without `--verify` (0.824 vs 0.689), pipeline ahead on the OWASP probe with it (0.46 vs 0.04); extra autonomy costs ~4× calls (M3) / ~2× FP (M4 benign twin); the OWASP collapse is largely an artifact: `--verify` ruled test code out of scope (11 of 13 drops). **Table 4.5.**
- **4.10 Validity & limitations.** Threats to validity + the **"cannot claim" list verbatim** from `report_evidence_map.md` P3: no general "agent beats pipeline"; small N / feasibility not power; **M2 strong-model pending** (gateway); single-rater labels, no kappa; limited generalization; possible training leakage; keyword precision unmeasured. The gateway's two throttle modes as a measurement constraint (no evasion).

---

## 6. Chapter 5 — Conclusion & future work (~3–5 pp, write 5th/last)
- **5.1 Summary.** Feasibility achieved: the base system runs all five activities end-to-end on a capable model; the deterministic layer makes outputs trustworthy (0 fabricated FP).
- **5.2 Limitations recap** (one paragraph, pointer to §4.10).
- **5.3 Future work → graduation thesis.** Measure at scale on a funded paid endpoint; finish the **M2 strong-model** + Gemini↔DeepSeek comparison; second rater + kappa; leakage-controlled targets; broaden generalization; harden the agent's verify anchor.

---

## 7. References & appendices
- **References:** IEEE numbered. Seed from `related_work.md` + the benchmarks (OWASP Benchmark, SEVRA, XBOW, ASVS 5.0, NIST, STRIDE, Semgrep/Bandit, ARTEX).
- **Appendices:** A — the remaining web screenshots (M3 d2/d3/d4, M5 DSVW). B — a sample security-requirement (POL-01) + a `judge_policy` prompt. C — a ground-truth list sample. D — a generated security test. E — **reproducibility**: exact commands + the `eval/results/` paths behind each number (traceability is a strength — show it).

---

## 8. Figure & table master inventory (build these)
**Figures:** 3.1 architecture · 3.2 deterministic-verification flow · 3.3 M5 black-box URL-scan web form · 4.1 M2 web report · 4.2 M3 web report · 4.3 M4 web report · 4.4 M5 web report · 4.5 recall-by-model chart · 4.6 SAST/LLM/union bar · 4.7 SEVRA recall-vs-frontier.
**Tables:** 4.1 RQ0 · 4.2 RQ1 · 4.3 RQ2 · 4.4 RQ3 · 4.5 RQ5 · (4.6 optional RQ4). Each table = the evidence-map row(s) with N, model, CI, and the limitation column kept.

## 9. Write order & milestones (recommended)
1. **Ch. 4 Experiments** (numbers are fresh/verified; the screenshots exist). Draft §4.2–4.3 methodology + setup → §4.4–4.9 per RQ → §4.10 limitations → §4.1 walkthrough last.
2. **Ch. 3 Design** (follows from the system that produced the results).
3. **Ch. 2 Background** (largely assembled in `related_work.md`).
4. **Ch. 1 Introduction** + outline.
5. **Ch. 5 Conclusion.**
6. **Front matter + abstract**, then one editing pass for cross-references, figure/table numbering, and IEEE citations.

**Per-chapter done bar:** every figure/table referenced in prose and discussed; every number traceable to `report_evidence_map.md`; every strong claim paired with its limitation; chapter opens with an overview and closes with a summary.

## 10. Before submission
- Re-capture the web screenshots to a **durable** folder (not scratchpad) and commit them under `docs/figures/`.
- Verify each number against its `eval/results/` artifact one more time.
- Confirm with the advisor: Project III page limit, application-vs-research rubric, and that the ĐATN Application-EN template is the right shell.
