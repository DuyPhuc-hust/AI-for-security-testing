# Đề cương Đồ án 3 — Ứng dụng AI trong kiểm thử bảo mật phần mềm

**Tên đề tài (đề xuất):** Xây dựng quy trình kiểm thử bảo mật phần mềm có hỗ trợ mô hình ngôn ngữ lớn:
yêu cầu bảo mật, rà soát thiết kế, threat model, rà soát mã nguồn/PR và xác nhận lỗ hổng bằng kiểm thử.

**Liên hệ đồ án tốt nghiệp:** Đồ án 3 xây dựng nền tảng (công cụ, bộ dữ liệu, phương pháp đánh giá)
trên một ứng dụng mẫu. Đồ án tốt nghiệp mở rộng sang dự án thực tế/nhiều ngôn ngữ, tích hợp CI/CD
và đánh giá trên benchmark lớn hơn.

## 1. Đặt vấn đề
- Threat modeling khi thiết kế chủ yếu làm thủ công, phụ thuộc chuyên gia, hay bị bỏ qua.
- SAST truyền thống (Semgrep, Bandit) dựa trên luật: báo nhầm nhiều, không hiểu ngữ cảnh,
  bỏ sót lỗi logic (thiếu phân quyền, IDOR, business logic).
- Cảnh báo tĩnh chưa chứng minh lỗi khai thác được; viết test bảo mật thủ công tốn công.
- Câu hỏi nghiên cứu:
  - **RQ0 (Requirements):** Chính sách do AI sinh/đề xuất có kiểm chứng được và phù hợp với dự án không (so với bộ chọn tay của chuyên gia: precision/recall của việc chọn chính sách)?
  - **RQ1 (Design review + threat model):** LLM tìm được bao nhiêu lỗi thiết kế và threat so với danh sách chuẩn do người lập?
  - **RQ-M (Mô hình):** Kết quả thay đổi thế nào giữa các nhà cung cấp/mô hình (Claude, mô hình khác, mô hình cục bộ qua Ollama) về precision/recall, tỷ lệ từ chối và chi phí?
  - **RQ2 (Code review):** LLM đọc mã nguồn có giảm false positive của SAST và tìm thêm lỗi SAST bỏ sót không? Review PR có nhận ra đúng lỗi đã được vá không?
  - **RQ3 (Security testing):** Test do LLM sinh xác nhận được bao nhiêu lỗ hổng khi chạy thật,
    và bao nhiêu test là hợp lệ (fail trên bản lỗi, pass trên bản đã vá)?
  - **RQ4 (Kiểm chứng xác định):** Các cơ chế kiểm chứng không dùng LLM — kiểm tra bằng chứng, verifier đối nghịch kèm
    trace nguồn→sink, loại trừ nhiễu, luật SAST bổ sung — giảm báo nhầm được bao nhiêu và mất bao nhiêu recall?
  - **RQ5 (Chế độ agent):** Để mô hình tự chọn bước kế tiếp (thay vì một lượt gọi) có cho kết quả tốt hơn không,
    với chi phí token và số bước bao nhiêu, trong khi vẫn giữ được các ràng buộc an toàn?

## 2. Mục tiêu và phạm vi
- Xây dựng **ứng dụng web** `secai` theo mô hình AWS Security Agent, gồm 5 module: **1. Security requirements → 2. Design review → 3. Threat model (STRIDE) → 4. Code review (code base và pull request) → 5. Findings (sinh và chạy test xác nhận lỗi)**.
- Chính sách quản lý theo **thư viện mẫu → chọn khi kiểm thử**: 49 mẫu có sẵn (OWASP ASVS 4.0, 16 category), AI sinh thêm hàng loạt (draft, duyệt trước khi dùng), chọn bằng preset / bộ lọc / AI đề xuất theo dự án; mỗi lần chạy lưu snapshot lựa chọn. Chính sách đã chọn là đầu vào cho module 2, 4 và quyết định finding nào được sinh test ở module 5.
- Mỗi module có hai chế độ: **một lượt** (mặc định) và **agent** (`--agent`: vòng lặp công cụ có giới hạn cứng về bước,
  token, thời gian; công cụ là danh sách cho phép; kết quả vẫn ép qua cùng schema). **Với module 5 (dò quét động),
  agent là chế độ chính** (tự dò attack surface, tự đào sâu, tự cầm tool quét, tự xác nhận); chế độ một lượt được
  giữ làm **baseline xác định, đo được** để đối chiếu, không bị thay thế.
- Học từ các dự án mã nguồn mở có giấy phép cho phép (Cloudflare security-audit-skill, Anthropic
  claude-code-security-review, PR-Agent, Gitleaks, OWASP pytm và ASVS) — phần nào chép nguyên, phần nào chuyển mã, phần
  nào chỉ lấy ý tưởng được ghi ở `THIRD_PARTY_NOTICES.md` và `docs/related_work.md` §11; dự án copyleft hoặc giấy phép
  không phải mã nguồn mở không được chép.
- Phạm vi: ứng dụng web Python/Flask; phân loại lỗi theo CWE.
- Kiểm thử động chỉ chạy trên ứng dụng mẫu trong sandbox Docker, không tấn công hệ thống thật.

## 3. Cơ sở lý thuyết (Chương 2)
1. Kiểm thử bảo mật: SAST, DAST, security regression test; OWASP Top 10, CWE, OWASP ASVS.
2. Threat modeling: STRIDE, DFD, trust boundary, attack surface; rủi ro = likelihood × impact.
3. LLM: transformer, prompt engineering, structured output, giới hạn (hallucination, context window).
4. Rủi ro khi dùng LLM: prompt injection (OWASP Top 10 for LLM), chạy code do AI sinh, rò rỉ dữ liệu.
5. Nghiên cứu liên quan: LLM phát hiện lỗ hổng, LLM triage cảnh báo SAST, LLM sinh test.

## 4. Thiết kế hệ thống (Chương 3)
**Kiến trúc:** trình duyệt (giao diện thuần JS) ⇄ FastAPI ⇄ SQLite (chính sách, project, kết quả) + thư mục project;
module chạy nền, test sinh ra chạy trong Docker.
```
 Thư viện chính sách (49 mẫu + AI sinh thêm, draft → duyệt)
        │  preset / bộ lọc / AI recommend  →  chọn cho từng project (snapshot mỗi lần chạy)
        ▼
 design.md ─▶ [2] Design review ─▶ lỗi thiết kế + checklist theo chính sách đã chọn
           └▶ [3] Threat model  ─▶ threat STRIDE
 source.zip ▶ [4a] Code review: Semgrep+Bandit ─▶ LLM triage, attack surface
 patched.zip ▶ [4b] PR review: diff source↔patched, comment theo dòng, theo dõi lỗi đã vá
        findings (CWE ∈ chính sách đã chọn) + threats ─▶ [5] LLM sinh test ─▶ kiểm tra AST ─▶ Docker (no network)
                                                      └▶ chạy lại trên bản vá ─▶ độ hợp lệ của test
```
- Mọi phản hồi LLM bị ràng buộc bằng JSON schema (Pydantic) → luôn parse được.
- Chống prompt injection: nội dung phân tích (code, thiết kế, mô tả PR) bọc trong thẻ `<artifact>`, prompt coi là dữ liệu;
  thẻ đóng giả trong nội dung bị vô hiệu hóa.
- Kết luận của mô hình luôn được kiểm bằng code xác định: dòng trích dẫn phải có thật, `confirmed` phải có trace khớp
  file thật, "đã xét" phải có lượt đọc thật (coverage ledger), id bịa bị loại.
- PR review: phân tầng rủi ro, PR lớn chia lô, và trạng thái finding qua các lần push (mới / còn mở / đã giải quyết).
- Review PR: comment được gắn vào dòng thay đổi (kiểm tra bằng diff); id lỗi do AI bịa ra bị loại.
- An toàn khi chạy code AI sinh: kiểm tra AST, container không mạng/không mount, user không phải root, giới hạn tài nguyên;
  chỉ chạy trên ứng dụng mẫu có harness.
- Test khẳng định hành vi an toàn → fail = lỗ hổng tồn tại; sau khi vá trở thành regression test.

## 5. Thực nghiệm và đánh giá (Chương 4)
- **Dữ liệu:** `vuln_shop` (10 lỗ hổng gài sẵn + 3 decoy) và `vuln_shop_fixed` (bản đã vá);
  tài liệu thiết kế mẫu có điểm yếu. Mở rộng: **OWASP Benchmark for Python đã chạy thật** (SAST only, 220
  file/14 CWE — xem README "Kết quả hiện có"; hạ tầng `scripts/fetch_targets.sh` + `eval/make_benchmark_truth.py`
  có sẵn từ đầu nhưng tới giờ mới chạy). Thêm hai bộ PR-review mới (2026-11-23/24): **OpenSSF CVE Benchmark**
  (121 cặp CVE thật của dự án JS/TS, 242 PR dựng từ commit vá/chưa vá — đã đo thử 31/40 ca, xem
  [chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md) §4.4) và **track Java** (OWASP BenchmarkJava,
  176 ca, hạ tầng xong nhưng chưa chạy vì target chưa fetch).
- **RQ1 — đã chạy thật với Gemini 3.8-flash:** recall threat theo STRIDE so với danh sách chuẩn (10 design
  flaw + 11 threat, người viết) — [eval/ground_truth_design.yaml](../eval/ground_truth_design.yaml),
  [eval/evaluate_design.py](../eval/evaluate_design.py). Kết quả: design flaw recall 0.80 (8/10), threat
  recall 0.82 (9/11) — chi tiết và các trường hợp đã đọc tay xem README "Kết quả hiện có".
- **RQ2 — đã đo đủ cả hai phía, toàn bộ 222 PR (2026-11-17/18):** Precision / Recall / F1, số decoy bị báo nhầm — so sánh SAST
  only và SAST + LLM, qua công cụ riêng (`eval/pr_cases.py`, `run_pr_eval.py`, `evaluate_pr.py`; 222 PR có đáp án chuẩn). SAST
  không LLM (222/222 ca): recall 0,54 (0,45-0,62), precision grounded 0,53, PR sạch bị báo 0,21, verdict chấp nhận được 0,75.
  SAST + LLM, Gemini `gemini-3.5-flash-lite` (219/222 ca; 3 ca lỗi schema thật của model, không phải hết hạn mức): recall
  0,57 (0,48-0,65), precision grounded **0,49** (thấp hơn SAST không LLM), PR sạch bị báo **0,32** (cao hơn rõ rệt SAST
  không LLM 0,21), verdict chấp nhận được 0,74. Chi tiết và lịch sử đo ở mẫu nhỏ hơn trước đó: README "Kết quả hiện có" và
  [docs/chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md) §4.4.3.
- **RQ3 — đã đo lần đầu (2026-11-19, `vuln_shop`, Gemini 3.5-flash-lite, Docker thật):** module 4a (review) → module 5a
  (sinh test): 8 test sinh ra, **4/8 hợp lệ** (fail trên bản gốc, pass trên bản đã vá: IDOR xóa user, auth bypass qua
  header `X-Forwarded-For` giả, mass assignment tự thăng quyền, stored XSS); 1 không bắt được lỗi, 2 lỗi code, 1 bị
  chặn vì không an toàn. Xác nhận thêm **2/18** lỗ hổng ground-truth bằng runtime so với 0/18 của module 4a đơn thuần.
  Chi tiết: [docs/chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md) §4.5. Chưa so với bộ test tham chiếu
  do người viết (`eval/reference_tests.py`), chưa lặp lại để biết phương sai.
- **Ablation (từ công trình liên quan, xem related_work.md):** SAST only → + LLM → + kiểm tra bằng chứng → + lượt lọc thứ hai; chỉ số Youden và FPR trên mẫu an toàn; mỗi cấu hình chạy ≥ 3 lần, báo cáo trung bình ± độ lệch chuẩn.
- **Chi phí:** token, thời gian; so sánh mức `effort` (low / medium / high).
- **RQ4 — đã đo một phần (chỉ lớp SAST, không LLM)** trên OWASP Benchmark for Python, hai mẫu (phát triển 220 file, giữ
  riêng 673 file): luật cookie CWE-614 thêm vào mặc định đạt TPR 1,0/FPR 0; 8 luật taint tăng recall (~0,45 lên ~0,7)
  nhưng báo nhầm tăng gần bằng (Youden gần như không đổi), nên được đặt làm *ứng viên cho LLM lọc*; sửa nhãn CWE của
  Bandit cho `eval`/`exec` làm báo cáo đúng hơn nhưng số đo xấu đi nhẹ. Chi tiết và cách tái hiện:
  `docs/open_source_map.md` §2c. **Luật ứng viên khi có LLM — đã đo (2026-11-16, cùng mẫu 220 file, cùng ngày):** SAST
  only Youden 0,30 → SAST + LLM Youden 0,47 (recall 0,94, DecoyFPR không giảm vì LLM giữ lại báo động trên CWE mà cú
  pháp không phân biệt được sạch/bẩn). **Chưa đo**: giá trị riêng của verifier, loại trừ nhiễu, hunter, ledger khi có
  LLM tách biệt khỏi nhau (candidate rules đo gộp chung các thành phần khác) — cần hạn mức API.
- **RQ5 — chưa đo.** Đã chạy `--agent review` thật một lần trên `vuln_shop` (4 bước, ~22k token, tìm 3 lỗi logic có bằng
  chứng xác minh đúng dòng); `--agent scan` đã chạy tới 21 bước nhưng chưa lần nào nộp được báo cáo đầy đủ vì hết hạn mức
  API của gói miễn phí. Các sửa lỗi rút ra từ những lần chạy dở (retry, hết quota, schema sai, lịch sử phình) có test.
  **Khung chấm điểm theo nấc** (`eval/milestone_scoring.py`, 2026-11-23): 4 mốc entry_point_probed → hypothesis_tested
  → weakness_confirmed → reported_with_evidence cho 14/18 lỗi của `vuln_shop` có oracle xác nhận được, đè lên (không
  thay) cách chấm nhị phân cũ để phản ánh đúng hơn trường hợp agent xác nhận được lỗ hổng nhưng hết bước trước khi
  kịp ghi vào báo cáo. Mới kiểm bằng fixture giả, **chưa chạy trên vết agent thật**.
- **Kết quả hiện có:**
  - SAST only: P = 0.64, R = 0.70, F1 = 0.67, Youden = 0.03 (2/3 mẫu an toàn bị báo nhầm); bỏ sót IDOR, thiếu phân quyền, brute-force.
  - Bộ test tham chiếu (người viết): 7/7 lỗ hổng xác nhận trên bản lỗi, 8/8 pass trên bản vá
    → harness và sandbox hoạt động đúng, sẵn sàng đo test do AI sinh.
- **Vấn đề báo nhầm RQ2 — hướng vote đa số đã thử và đo đủ quy mô (vòng nghiên cứu 2026-11-18 → 2026-11-23, xem
  `related_work.md` §21-22):** báo nhầm của SAST+LLM tệ hơn SAST thuần khi đo đủ 222 PR là vấn đề đã biết của review
  bằng LLM nói chung, không riêng secai (SWR-Bench, arXiv:2509.01494). Hướng khả thi nhất lúc đó — **nhiều lượt phát
  hiện độc lập rồi vote đa số** (Cursor Bugbot báo đây là cải tiến hiệu quả nhất của họ cho đúng vấn đề này, khác
  với cơ chế cũ của secai: một lượt phát hiện + một lượt phản chứng riêng cho mỗi comment, `--verify`) — nay đã
  triển khai thành `--vote N` và đo đủ **toàn bộ 222 PR** (`--vote 3 --tiered --verify`, 199/222 ca, 2026-11-23):
  recall 0,63 (0,54-0,71) so với 0,57 (0,48-0,65) không vote; precision grounded 0,56 (0,47-0,64) so với 0,49; PR
  sạch bị báo 0,23 (0,16-0,32) so với 0,32 — cả ba chỉ số cùng cải thiện ở quy mô đầy đủ, đổi lại ~2,3 lần chi phí
  token (11,6 triệu vào / 539 nghìn ra, ~55s/ca). `vote_merge()`/`review_pr_voted()` đã có tham số `quorum` tách
  biệt `votes` (một bài 02/2026, arXiv:2602.18492, thí nghiệm chính trên text-to-SQL không phải code review bảo
  mật, lập luận đồng thuận tuyệt đối hợp lý hơn đa số khi chi phí chấp nhận nhầm cao hơn từ chối nhầm — đúng tình
  huống RQ2), nhưng **vẫn chưa lộ `quorum` tuỳ chỉnh ra CLI**; hạ tầng ghi log từng lượt
  (`--vote-raw-passes-dir` + `eval/quorum_experiment.py`, tái hợp nhất majority/unanimous offline không tốn thêm
  lượt gọi LLM) đã xong nhưng **chưa thu dữ liệu để so hai cách chốt quorum**. Chi tiết:
  [chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md) §4.4.3.
- **Một ensemble thứ hai, độc lập với `--vote` (2026-11-24):** `--verify-rounds`/`--verify-quorum` vote trên bước
  *phản chứng* (`--verify`) thay vì bước phát hiện — ý tưởng "Refute-or-Promote" (arXiv:2604.19049, chưa xác minh
  độc lập ngoài phần tóm tắt). Viết xong, có test đơn vị, **chưa đo với model thật**.

## 6. Kế hoạch 8 tuần

| Tuần | Công việc | Sản phẩm |
|---|---|---|
| 1 | Chốt đề tài với GVHD; đọc tài liệu (STRIDE, ASVS, LLM cho bảo mật) | Đề cương duyệt |
| 2 | Chạy 3 giai đoạn với API key, sửa lỗi | Bản chạy đầu tiên (khung đã có ✅) |
| 3 | Lập danh sách threat chuẩn cho thiết kế; thêm 1–2 ứng dụng mẫu + bản vá | Bộ dữ liệu đánh giá |
| 4 | Thực nghiệm RQ1 + RQ2, tinh chỉnh prompt | Bảng kết quả design + code review |
| 5 | Thực nghiệm RQ3, so với test người viết; đo chi phí theo effort | Bảng kết quả security testing |
| 6 | Hoàn thiện giao diện web (đã có điều khiển cho các tùy chọn mới, chưa kiểm trong trình duyệt thật), chạy thử workflow review PR trên GitHub (workflow đã viết lại để cập nhật tại chỗ, chưa chạy thật); chuẩn bị demo | Web app + kịch bản demo |
| 7 | Viết báo cáo chương 1–4 | Bản nháp báo cáo |
| 8 | Hoàn thiện báo cáo, slide, quay video demo dự phòng | Nộp |

## 7. Cấu trúc báo cáo dự kiến
1. Mở đầu: lý do chọn đề tài, mục tiêu, phạm vi, phương pháp
2. Cơ sở lý thuyết
3. Phân tích và thiết kế hệ thống
4. Cài đặt và thực nghiệm
5. Kết luận và hướng phát triển (→ đồ án tốt nghiệp)

Tài liệu tham khảo · Phụ lục: prompt, checklist, ground truth, test sinh ra
