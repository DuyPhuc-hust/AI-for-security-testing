# Report format & writing plan — HUST SoICT, application orientation, English (2026-12-18)

Planning reference for the Project III report (which will grow into the graduation thesis / ĐATN).
Institution assumed **HUST — School of Information and Communication Technology (SoICT)** (to confirm
with the advisor). Researched from the official SoICT template page and the HUST house-style LaTeX
rules; see the source URLs at the end.

## 0. Locked decisions
- **Orientation: application (định hướng ứng dụng)** — secai is a working system — **with a substantial experiments/evaluation chapter**. (Application orientation is confirmed by the author; worth a one-line confirmation from the advisor since it affects the grading rubric.)
- **Language: English** (required for the Cyber Security / ICT / DS-AI / LTU programs at SoICT; also the author's choice).
- **Framing: feasibility + foundation**, honest about limitations (advisor-approved — see `project_p3_report_framing_approved` memory). Project III now; ĐATN later builds on the same structure.
- **Toolchain: LaTeX**, using the **official SoICT Overleaf template** (not the GitHub one used below only to read the house-style format).

## 1. Official template (use this to write)
Source: SoICT page `https://soict.hust.edu.vn/template_datn`. Four Overleaf templates:

| Orientation | Vietnamese | English |
|---|---|---|
| Research (nghiên cứu) | overleaf.com/read/xtwzcxqbgyyj | overleaf.com/read/tbbgxbdhrsgm |
| **Application (ứng dụng)** | overleaf.com/read/vwyvykhjhzmx | **overleaf.com/read/hdnvvbzqhtwy ← use this** |

- These are read-only links; copy into a new Overleaf project to edit.
- **Project III has no separate SoICT template** (confirmed: not on the SoICT forms page) — follow the instructor's brief; reuse the ĐATN structure below, shorter.

## 2. Formatting (HUST house style)
- A4; **Times New Roman 13pt**; line spacing **1.2**; first-line indent 1 cm; paragraph skip 6 pt.
- Margins: **left 3.5 cm, right 2.5 cm, top 2 cm, bottom 2 cm** (two-sided; binding margin stays on the spine).
- Headings: chapter 16 pt bold centred; section 14 pt bold; subsection 13 pt bold italic. Captions 12 pt italic — **figure caption below the figure, table caption above the table**. Every figure/table must be referenced and discussed in the text.
- Citations: **IEEE numbered style (IEEEtran)**.
- Length: **50–150 pages** excluding appendices for the ĐATN; Project III is lighter (follow the instructor; typically ~30–50 pp). Abstract ≤ 300 words; acknowledgements ~100–150 words.
- Binding/submission (ĐATN): two-sided print, soft cover with gloss outer sheet, thermal-glue spine; spine text = `term – major – full name – student ID`; 2 signed copies to the department office ≥ 1 week before defense; groups up to 3 students.

## 3. Required document structure
**Front matter (in order):** Cover (Bìa) → Thesis task sheet (Phiếu nhiệm vụ) → Evaluation forms (advisor + reviewer) → Acknowledgements + Abstract (Lời cảm ơn + Tóm tắt) → Pledge/declaration, signed (Lời cam đoan) → Table of contents → List of symbols & abbreviations → List of figures → List of tables.

**Main body:** every chapter opens with a 5–10 line overview and closes with a summary.
Introduction (Mở đầu) → Background/theory → one or more Design chapters → Experiments chapter → Conclusion (Kết luận) → References (IEEE) → Appendices.

## 4. secai → chapter mapping (the plan)

| Chapter | Content | Draw from (already in repo) | Status |
|---|---|---|---|
| **Introduction** | Problem (AI-for-security is inherently hard), objectives, scope (5 modules, feasibility), methodology (research OSS → adopt as "adopted AI review" → measure), contributions, report outline | `de_cuong.md §1-2` | write new, short |
| **Ch. Background & related work** | LLM-based review landscape, STRIDE, SAST, the surveyed open-source projects, the "AI proposes, code verifies" principle | `related_work.md`, `open_source_map.md` | **rich material exists** |
| **Ch. System analysis & design** | 5-module pipeline, architecture, deterministic oracle layer, sandbox/scope, per-module design | `chuong3_thiet_ke_he_thong.md` | **English draft exists** |
| **Ch. Implementation & experiments** | Eval methodology (datasets, ground truth, scorers, models Gemini/DeepSeek, gateway) then results per RQ0–RQ5 | `chuong4_ket_qua_thuc_nghiem.md` + `report_evidence_map.md` + `tong_ket_ket_qua.md` | **current & verified** (module 2 strong-model pending) |
| **Conclusion & future work** | Feasibility achieved; limitations (§4.9 + gateway infrastructure); ĐATN direction | `chuong4 §4.9`, approved framing | write new |
| **Appendices** | Prompts, checklists, ground truth, generated tests | `eval/`, `secai/` | extract |

Note: the Introduction's RQ0–RQ5 and the Experiments chapter are the backbone; keep `report_evidence_map.md` open while drafting so each result has its number, N, CI, data pointer and limitation at hand.

## 5. Write order & status
1. **Experiments chapter first** — numbers are fresh and verified (modules 1,3,4,5 on the strong model; module 2 on Gemini with DeepSeek framed as future Gemini↔DeepSeek comparison).
2. Design chapter (follows from the system that produced the results).
3. Background & related work (largely assembled already).
4. Introduction + overview.
5. Conclusion last.

**Blocking / pending:** module 2 on DeepSeek (gateway-throttled, checkpointed at 1/12) — not a writing blocker; write module 2 with the Gemini result now and add the two-model comparison when the run completes.

## 6. Open items to confirm (not blockers)
- Advisor sign-off that **application orientation** (vs research) is the right rubric for a system-plus-heavy-evaluation project.
- Institution/program confirmation (HUST SoICT, Cyber Security / ICT) so the cover page, English rule and template choice are correct.
- The Project III page limit and any instructor-specific report brief (SoICT publishes none centrally).

## 7. Source URLs (official first)
- SoICT forms & rules: https://soict.hust.edu.vn/bieu-mau-va-quy-dinh-danh-cho-sinh-vien.html
- SoICT ĐATN template page (serves the .docx with the 4 Overleaf links + binding rules): https://soict.hust.edu.vn/template_datn
- SoICT LaTeX writing guide (SharePoint, login-gated): linked from the template page
- Student handbook: https://sv-ctt.hust.edu.vn/#/so-tay-sv ; SoICT procedures: https://soict.hust.edu.vn/sv_cntt_canbiet
- Undergraduate training regulations 2025: https://ctt.hust.edu.vn/DisplayWeb/DisplayBaiViet?baiviet=44533
- House-style format cross-checked against a HUST LaTeX template (SEEE-flavoured, **not** SoICT — used only to read margins/font/IEEE): https://github.com/ledangquangdangquang/GraduationThesisTemplate
