# secai — Project III report: master plan

**One consolidated plan** merging `report_format_and_plan.md` (HUST/SoICT format),
`report_outline_detailed.md` (section-by-section outline) and `report_evidence_map.md`
(RQ → number → data ledger). Read this first; the three source docs stay as detail.

- **Program:** HUST — SoICT, IT-E15 Cyber Security. Project III now, grows into the ĐATN.
- **Orientation:** application (định hướng ứng dụng) with a substantial experiments chapter.
- **Language:** English. **Toolchain:** LaTeX on the official SoICT *application* template
  (`overleaf.com/read/hdnvvbzqhtwy`, copy to edit).
- **Framing:** feasibility + foundation, honest about limitations (advisor-approved).
- **Length:** Project III ~30–50 pp (follow instructor); abstract ≤ 300 words.

---

## 1. Format checklist (HUST house style)
- A4; Times New Roman 13 pt; line spacing 1.2; first-line indent 1 cm; 6 pt paragraph skip.
- Margins: left 3.5, right 2.5, top 2, bottom 2 cm.
- Headings: chapter 16 pt bold centred; section 14 pt bold; subsection 13 pt bold italic.
- Captions 12 pt italic — **figure caption below**, **table caption above**. Every figure/table
  must be referenced and discussed in the text.
- Citations: **IEEE numbered (IEEEtran)**.
- Each chapter opens with a 5–10 line overview and closes with a summary.

## 2. Document structure (template order)
**Front matter:** Cover → Task sheet → Evaluation forms → Acknowledgements + Abstract →
Signed pledge → ToC → Abbreviations → List of figures → List of tables.
**Body:** Ch1 Introduction → Ch2 Background → Ch3 Design → Ch4 Experiments → Ch5 Conclusion →
References (IEEE) → Appendices.

## 3. Chapters, page targets, source material, write order

| Ch | Title | Pages | Draw from (in repo) | Write order |
|---|---|---|---|---|
| 1 | Introduction | 4–6 | `de_cuong.md` §1–2 | 4th |
| 2 | Background & related work | 8–12 | `related_work.md`, `open_source_map.md` | 3rd |
| 3 | System analysis & design | 12–18 | `chuong3_thiet_ke_he_thong.md`, Fig 3.1/3.2 (`docs/figures/architecture.md`) | 2nd |
| 4 | Implementation & experiments | 18–28 | `chuong4_ket_qua_thuc_nghiem.md` + `report_evidence_map.md` + `tong_ket_ket_qua.md` + `chapter4_experiments_draft_en.md` | **1st (backbone)** |
| 5 | Conclusion & future work | 3–5 | `chuong4 §4.9`, framing memo | 5th/last |

**Rule:** keep `report_evidence_map.md` open while drafting Ch4 so each claim carries its
number, N, CI, data pointer and limitation.

## 4. Research questions → evidence (the backbone)

| RQ | Claim | Headline number | N | Model | Status |
|---|---|---|---|---|---|
| RQ0 | Policy selection beats a baseline | 0.776 vs 0.625 (McNemar p≈0); LLM-among-uncertain F2 0.904 | 192 / 581 | — | ✅ |
| RQ1 | Design review + STRIDE | M3 recall 0.894 pipeline / 0.848 agent (baseline 0.364); M2 84% correct among decided, 2.8% wrong | 4×3; 425 cells | DeepSeek (M3) / **Gemini (M2)** | ✅ (M2 strong-model = future work) |
| RQ2 | Code / PR review | SAST 0.54 / LLM 0.31 / **union 0.70**; SEVRA real-PR agent 0.824 > pipeline 0.689, union 0.882 vs frontier 0.407; benign-twin FP 0.136/0.259, 0 fabrications | 100 / 119 | DeepSeek | ✅ |
| RQ3 | Dynamic pentest with oracles | oracle 14/14 + 0/28; vuln_shop 18/18, DSVW 9/13 (8 confirmed + 2 leads one run), VFA 7/9, XBOW 1/8; **0 fabricated FP** | per-target | DeepSeek | ✅ |
| RQ4 | Oracle / taint layer works | cookie TPR 1.0 / FPR 0; taint 0.45→0.7 | — | — | ✅ |
| RQ5 | Agent vs pipeline | tie on bounded tasks (CI includes 0), agent leads on real/unbounded (SEVRA 0.824 vs 0.689); extra cost ~4× calls / ~2× FP; root cause of bounded weakness = `--verify` over-prune | — | DeepSeek | ✅ |

**Can claim:** feasibility; LLM complements SAST (union > either); 0-FP dynamic testing with
oracles; agent helps on real unbounded targets.
**Cannot claim:** SOTA; "agent always wins"; statistical power (N small — feasibility, not a
powered benchmark); human-independent ground truth (single AI-assisted annotator, no kappa).

## 5. Figures & tables inventory

| Figure | Content | Source | Status |
|---|---|---|---|
| 3.1 | System architecture | `docs/figures/architecture.md` (mermaid) | ✅ drafted |
| 3.2 | Module pipeline / verification flow | same | ✅ drafted |
| 4.1 | M2 design review (web) | `docs/figures/m2_design.png` | ✅ |
| 4.2 (a–d) | M3 STRIDE threats (web) | `m3_threat*.png` | ✅ |
| 4.3 | M4 code review (web) | `m4_code.png` | ✅ |
| 4.4 (a,b) | M5 dynamic scan (web) | `m5_pentest.png`, `m5_pentest_dsvw.png` | ✅ |
| 4.5–4.7 | recall-by-model bar; SAST/LLM/union; SEVRA vs frontier | build from eval data (dataviz skill) | ⛔ to build |

| Table | Content |
|---|---|
| 4.1 | RQ0 selection vs baseline (McNemar) |
| 4.2 | M3 recall (pipeline/agent/baseline) + M2 criteria |
| 4.3 | M4 union (N=100) + SEVRA + benign-FP |
| 4.4 | M5 per-target (oracle, vuln_shop, DSVW, VFA, XBOW) |
| 4.5 | RQ5 agent vs pipeline, cost/FP columns |

## 6. Status & what remains
- **Results:** ready to write — all RQs have numbers (feasibility framing).
- **M2 strong-model (DeepSeek):** blocked by per-IP saturation of the free AgentRouter gateway
  (confirmed across keys). Reported on Gemini; strong-model comparison = future work. Not a blocker.
- **Housekeeping done:** report screenshots saved durably (`docs/figures/`), DSVW re-captured
  from the 10-finding run, Fig 3.1/3.2 drafted.
- **To do before submission:** build charts 4.5–4.7; confirm page limit + rubric with advisor;
  copy the SoICT LaTeX template and pour in Ch4 first.

## 7. Source URLs
- SoICT templates: `https://soict.hust.edu.vn/template_datn` (application EN: `overleaf.com/read/hdnvvbzqhtwy`).
