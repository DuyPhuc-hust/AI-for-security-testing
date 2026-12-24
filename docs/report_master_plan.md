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
| 3 | System analysis & design | 12–18 | **`chapter3_design_draft_en.md`** (EN draft), Fig 3.1/3.2/**3.3**; M5 grey-box/black-box modes (pluggable `TargetHTTP` transport, host-pin, 3 safety gates) | 2nd |
| 4 | Implementation & experiments | 18–28 | **`chapter4_experiments_draft_en.md`** + **`chapter4_tables.md`** (Tables 4.1–4.5) + `report_evidence_map.md` | **1st (backbone)** |
| 5 | Conclusion & future work | 3–5 | `chuong4 §4.9`, framing memo | 5th/last |

**Rule:** keep `report_evidence_map.md` open while drafting Ch4 so each claim carries its
number, N, CI, data pointer and limitation.

## 4. Research questions → evidence (the backbone)

| RQ | Claim | Headline number | N | Model | Status |
|---|---|---|---|---|---|
| RQ0 | (a) LLM step adds recall to selection; (b) written criteria improve judging | (a) F2 0.904 vs 0.878 deterministic, but 0.919 for select-everything-uncertain; (b) 0.776 vs 0.625 (McNemar p<0.001) | (a) 581; (b) 192 | Gemini | ✅ |
| RQ1 | Design review + STRIDE | M3 recall 0.894 pipeline / 0.848 agent (baseline 0.364); M2 decides 22.4%, defers 77.6%; 84% correct among decided; false-pass 2.8% of violated cells | 4×3; 425 cells | DeepSeek (M3) / **Gemini (M2)** | ✅ (M2 strong-model = future work) |
| RQ2 | Code / PR review | SAST 0.54 / LLM 0.31 / **union 0.70** (precision 0.42); SEVRA reconstructed-PR agent 0.824 > pipeline 0.689, union 0.882 vs frontier 0.407; benign-twin FP 0.136/0.259, 0 of 50 comments adjudicated wrong | 100 / 119 | DeepSeek | ✅ |
| RQ3 | Dynamic pentest with oracles | oracle 14/14 + 0/28; vuln_shop 18/18, DSVW 9/13 (8 confirmed + 2 leads one run), VFA 7/9, **0 fabricated** on these three; XBOW 1/8 | per-target | DeepSeek (XBOW: flash-lite) | ✅ |
| RQ3′ | Black-box URL mode (no source): applicability, not a recall number | host-pin + authz gate verified **fail-closed** (independent review + real-server test); seed login works end-to-end; **recall not measured by design** | — | — (no scan run) | ✅ built, ⚠️ recall = future work |
| RQ4 | What secai's own SAST rules add | cookie rule TPR 1.0 / FPR 0; taint rules recall 0.45→0.7 but FPR 0.09→0.30, Youden unchanged | 220 + 673 files | none | ⚠️ partial (SAST layer only) |
| RQ5 | Agent vs pipeline: no general winner | M3 tie; OWASP PRs with `--verify` 0.04 vs 0.46 (artifact: test code ruled out of scope); SEVRA without it 0.824 vs 0.689; ~4× calls / ~2× FP | — | DeepSeek | ✅ |

**Can claim:** feasibility; LLM complements SAST in recall (union > either); no fabricated dynamic
finding on three applications; agent leads on SEVRA; **M5 applies black-box (URL-only), not just
white-box — the host-pin and authorisation safety properties are verified fail-closed**.
**Cannot claim:** SOTA; "agent always wins"; statistical power (N small — feasibility, not a
powered benchmark); human-independent ground truth (single AI-assisted annotator, no kappa);
**a black-box recall number (unmeasured by design — future work)**.

## 5. Figures & tables inventory

| Figure | Content | Source | Status |
|---|---|---|---|
| 3.1 | System architecture | `docs/figures/architecture.md` (mermaid) | ✅ drafted |
| 3.2 | Module pipeline / verification flow | same | ✅ drafted |
| 3.3 | M5 black-box URL-scan web form (grey-box vs black-box; authorise + seed) | `docs/figures/web_blackbox_scan_card_{light,dark}.png`, `web_blackbox_scan_runtab_{light,dark}.png` | ✅ |
| 4.1 | M2 design review (web) | `docs/figures/m2_design.png` | ✅ |
| 4.2 (a–d) | M3 STRIDE threats (web) | `m3_threat*.png` | ✅ |
| 4.3 | M4 code review (web) | `m4_code.png` | ✅ |
| 4.4 (a,b) | M5 dynamic scan (web) | `m5_pentest.png`, `m5_pentest_dsvw.png` | ✅ |
| 4.5–4.7 | recall-by-model bar; SAST/LLM/union; SEVRA vs frontier | `fig4_5/4_6/4_7*.png` (dataviz, validated palette) | ✅ built |

| Table | Content |
|---|---|
| 4.1a, 4.1b | RQ0 selection (F2); judging with/without criteria (McNemar) |
| 4.2 | M3 recall (pipeline/agent/baseline) + M2 criteria |
| 4.3 | M4 union (N=100) + SEVRA + benign-FP |
| 4.4 | M5 per-target (oracle, vuln_shop, DSVW, VFA, XBOW) |
| 4.5 | RQ5 agent vs pipeline, cost/FP columns |

## 6. Status & what remains
- **Results:** ready to write — all RQs have numbers (RQ4 only partially; feasibility framing).
- **M2 strong-model (DeepSeek):** the free AgentRouter gateway stopped answering (cause not
  established). Reported on Gemini; strong-model comparison = future work. Not a blocker.
- **Housekeeping done:** report screenshots saved durably (`docs/figures/`), DSVW re-captured
  from the 10-finding run, Fig 3.1/3.2 drafted.
- **M5 black-box URL mode (new, merged to main):** scan a live URL with no source, via a pluggable
  host-pinned `TargetHTTP` transport; safety verified fail-closed (independent review + real-server
  test). Goes in Ch3 (design/implementation, Fig 3.3) + a §5 future-work line. **Recall unmeasured
  by design** — the claim is applicability (white-box no longer required), not a number.
- **Black-box §3 paragraph: done** — `chapter3_design_draft_en.md` §3.7 now carries two present-tense
  paragraphs ("Grey-box and black-box targets" + "Testing a live target safely", Fig 3.3). Only the
  **§5 future-work line** ("measure black-box vs grey-box recall on a labelled target") remains, and it
  lands when Ch5 is written.
- **To do before submission:** confirm page limit + rubric with advisor;
  copy the SoICT LaTeX template and pour in Ch4 first; write Ch1/Ch2/Ch5 from their source docs.

## 7. Source URLs
- SoICT templates: `https://soict.hust.edu.vn/template_datn` (application EN: `overleaf.com/read/hdnvvbzqhtwy`).
