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

## 2. Mục tiêu và phạm vi
- Xây dựng **ứng dụng web** `secai` theo mô hình AWS Security Agent, gồm 5 module: **1. Security requirements → 2. Design review → 3. Threat model (STRIDE) → 4. Code review (code base và pull request) → 5. Findings (sinh và chạy test xác nhận lỗi)**.
- Chính sách quản lý theo **thư viện mẫu → chọn khi kiểm thử**: 49 mẫu có sẵn (OWASP ASVS 4.0, 16 category), AI sinh thêm hàng loạt (draft, duyệt trước khi dùng), chọn bằng preset / bộ lọc / AI đề xuất theo dự án; mỗi lần chạy lưu snapshot lựa chọn. Chính sách đã chọn là đầu vào cho module 2, 4 và quyết định finding nào được sinh test ở module 5.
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
- Chống prompt injection: nội dung phân tích (code, thiết kế, mô tả PR) bọc trong thẻ `<artifact>`, prompt coi là dữ liệu.
- Review PR: comment được gắn vào dòng thay đổi (kiểm tra bằng diff); id lỗi do AI bịa ra bị loại.
- An toàn khi chạy code AI sinh: kiểm tra AST, container không mạng/không mount, user không phải root, giới hạn tài nguyên;
  chỉ chạy trên ứng dụng mẫu có harness.
- Test khẳng định hành vi an toàn → fail = lỗ hổng tồn tại; sau khi vá trở thành regression test.

## 5. Thực nghiệm và đánh giá (Chương 4)
- **Dữ liệu:** `vuln_shop` (10 lỗ hổng gài sẵn + 3 decoy) và `vuln_shop_fixed` (bản đã vá);
  tài liệu thiết kế mẫu có điểm yếu. Mở rộng: **OWASP Benchmark for Python đã chạy thật** (SAST only, 220
  file/14 CWE — xem README "Kết quả hiện có"; hạ tầng `scripts/fetch_targets.sh` + `eval/make_benchmark_truth.py`
  có sẵn từ đầu nhưng tới giờ mới chạy).
- **RQ1 — đã chạy thật với Gemini 3.8-flash:** recall threat theo STRIDE so với danh sách chuẩn (10 design
  flaw + 11 threat, người viết) — [eval/ground_truth_design.yaml](../eval/ground_truth_design.yaml),
  [eval/evaluate_design.py](../eval/evaluate_design.py). Kết quả: design flaw recall 0.80 (8/10), threat
  recall 0.82 (9/11) — chi tiết và các trường hợp đã đọc tay xem README "Kết quả hiện có".
- **RQ2:** Precision / Recall / F1, số decoy bị báo nhầm — so sánh SAST only và SAST + LLM.
- **RQ3:** số lỗ hổng được xác nhận khi chạy, tỷ lệ test hợp lệ / lỗi / bị chặn,
  so sánh với bộ test tham chiếu do người viết (`eval/reference_tests.py`).
- **Ablation (từ công trình liên quan, xem related_work.md):** SAST only → + LLM → + kiểm tra bằng chứng → + lượt lọc thứ hai; chỉ số Youden và FPR trên mẫu an toàn; mỗi cấu hình chạy ≥ 3 lần, báo cáo trung bình ± độ lệch chuẩn.
- **Chi phí:** token, thời gian; so sánh mức `effort` (low / medium / high).
- **Kết quả hiện có:**
  - SAST only: P = 0.64, R = 0.70, F1 = 0.67, Youden = 0.03 (2/3 mẫu an toàn bị báo nhầm); bỏ sót IDOR, thiếu phân quyền, brute-force.
  - Bộ test tham chiếu (người viết): 7/7 lỗ hổng xác nhận trên bản lỗi, 8/8 pass trên bản vá
    → harness và sandbox hoạt động đúng, sẵn sàng đo test do AI sinh.

## 6. Kế hoạch 8 tuần

| Tuần | Công việc | Sản phẩm |
|---|---|---|
| 1 | Chốt đề tài với GVHD; đọc tài liệu (STRIDE, ASVS, LLM cho bảo mật) | Đề cương duyệt |
| 2 | Chạy 3 giai đoạn với API key, sửa lỗi | Bản chạy đầu tiên (khung đã có ✅) |
| 3 | Lập danh sách threat chuẩn cho thiết kế; thêm 1–2 ứng dụng mẫu + bản vá | Bộ dữ liệu đánh giá |
| 4 | Thực nghiệm RQ1 + RQ2, tinh chỉnh prompt | Bảng kết quả design + code review |
| 5 | Thực nghiệm RQ3, so với test người viết; đo chi phí theo effort | Bảng kết quả security testing |
| 6 | Hoàn thiện giao diện web, chạy thử review PR trên GitHub (workflow đã có); chuẩn bị demo | Web app + kịch bản demo |
| 7 | Viết báo cáo chương 1–4 | Bản nháp báo cáo |
| 8 | Hoàn thiện báo cáo, slide, quay video demo dự phòng | Nộp |

## 7. Cấu trúc báo cáo dự kiến
1. Mở đầu: lý do chọn đề tài, mục tiêu, phạm vi, phương pháp
2. Cơ sở lý thuyết
3. Phân tích và thiết kế hệ thống
4. Cài đặt và thực nghiệm
5. Kết luận và hướng phát triển (→ đồ án tốt nghiệp)

Tài liệu tham khảo · Phụ lục: prompt, checklist, ground truth, test sinh ra
