# Chương 4 - Kết quả thực nghiệm (bản nháp khung)

Mọi con số dưới đây lấy từ các lần chạy đã có trong repo (README "Kết quả hiện có", `docs/de_cuong.md`,
`docs/open_source_map.md` §2c); không số nào được ước lượng. Ô ghi **CHƯA ĐO** là chỗ phải chạy với API key rồi điền.
Mỗi mục có lệnh tái hiện để người đọc kiểm lại.

## 4.1 Thiết lập

- Mô hình: Gemini 3.8-flash cho các lần chạy có LLM đã thực hiện (gói miễn phí, hạn mức theo ngày). Lần chạy lớn hơn
  **CHƯA ĐO** vì hết hạn mức.
- Dữ liệu: `targets/vuln_shop` (ứng dụng do nhóm viết, đáp án do người viết); OWASP Benchmark for Python
  (mẫu phát triển 220 file seed 42; mẫu giữ riêng 673 file seed 7); 222 PR có đáp án (`eval/pr_cases.py`).
- Chỉ số: precision, recall, F1; tỷ lệ báo nhầm trên mã an toàn (DecoyFPR); Youden = recall − FPR (cách chấm của
  OWASP Benchmark); khoảng tin cậy Wilson 95%.
- Hạn chế chung cần nêu: (1) đáp án vuln_shop do chính nhóm viết; (2) mẫu nhỏ; (3) chưa lặp nhiều lần để đo độ dao
  động của LLM.

## 4.2 RQ0 - Chọn chính sách

**CHƯA ĐO.** Cần bộ chọn tay của chuyên gia để so precision/recall của việc chọn chính sách.

## 4.3 RQ1 - Design review và threat model (đã đo)

| Chỉ số | Kết quả |
|---|---|
| Design flaw recall | 0,80 (8/10); sót "admin panel không tách mạng", "không mã hoá lúc nghỉ" |
| STRIDE threat recall | 0,82 (9/11); sót Spoofing và Tampering trên link Shop API → Payment service |

Đáp án: `eval/ground_truth_design.yaml`; chấm: `eval/evaluate_design.py`. Các mục model báo mà script không khớp
từ khoá được đọc tay: phần lớn là phát hiện thật, diễn đạt khác đáp án. Thảo luận: cả hai điểm sót cùng nằm ở một
link, gợi ý lỗ hổng ở cách mô hình xử lý luồng ra dịch vụ ngoài. **Cần kiểm chứng bằng nhiều thiết kế hơn một.**

## 4.4 RQ2 - Code review và PR review

### 4.4.1 Code review trên vuln_shop

| Cấu hình | TP | FP | FN | P | R | F1 | Youden |
|---|---|---|---|---|---|---|---|
| Chỉ SAST | 7 | 4 | 3 | 0,64 | 0,70 | 0,67 | 0,03 |
| SAST + LLM (Gemini 3.8-flash) | 9 | 0 | 1 | 1,00 | 0,90 | 0,95 | 0,90 |

LLM khử 4 false positive, bắt thêm IDOR và admin không phân quyền; sót brute-force (lỗi thiếu cơ chế, không có dòng
mã để chỉ). **Lưu ý khi viết luận văn:** đáp án do nhóm tự viết nên số này có xu hướng lạc quan.

### 4.4.2 OWASP Benchmark for Python (SAST, không LLM)

| Mẫu | Kết quả |
|---|---|
| Phát triển 220 file (109 lỗi + 111 an toàn) | TP 28, FP 17, FN 81; P 0,62, R 0,26, DecoyFPR 0,15, Youden 0,10 |
| SAST + LLM | **CHƯA ĐO** |

Lệnh tái hiện: `scripts/fetch_targets.sh`, `eval/make_benchmark_truth.py`, `eval/evaluate.py`.

### 4.4.3 PR review (222 PR có đáp án, baseline không LLM)

| Chỉ số | Kết quả |
|---|---|
| Lỗi cần bắt tìm được | 58/119, recall 0,49 (0,40–0,58) |
| Precision grounded | 0,31 (0,25–0,38) |
| PR sạch bị báo | 34% |
| Finding đã vá được nhận ra | recall 0,80 (8/10), precision 1,00 |
| Recall theo CWE | 0,0 ở 22 (0,11), 79, 90, 501, 601, 611, 643 |

Reviewer LLM: **CHƯA ĐO** (`eval/run_pr_eval.py --reviewer llm --benchmark --sample 40`). Quy đổi chi phí ước tính
nằm ở README.

## 4.5 RQ3 - Security testing

**CHƯA ĐO** ở quy mô đủ để báo cáo (tỷ lệ test hợp lệ / lỗi / bị chặn, số lỗ hổng xác nhận khi chạy thật, so với test
do người viết, chi phí theo effort).

## 4.6 RQ4 - Kiểm chứng xác định (đã đo một phần, chỉ lớp SAST)

| Thay đổi | Kết quả |
|---|---|
| Luật cookie `secure` (CWE-614), luôn bật | TPR 1,0 / FPR 0 trên OWASP Benchmark |
| 8 luật taint Flask làm "ứng viên" | recall ~0,45 → ~0,7, báo nhầm tăng gần bằng, Youden gần như không đổi; vì vậy chỉ bật khi có LLM lọc |
| Sửa nhãn Bandit `eval`/`exec` từ CWE-78 sang CWE-94 | báo cáo đúng hơn; số đo xấu đi nhẹ |

Chi tiết và cách tái hiện: `docs/open_source_map.md` §2c. **CHƯA ĐO** khi có LLM: giá trị của luật ứng viên,
verifier đối nghịch, loại trừ nhiễu, hunter chuyên biệt, coverage ledger, quét bí mật Gitleaks.

## 4.7 RQ5 - Chế độ agent

**CHƯA ĐO.** Đã có: một lần `--agent review` trên vuln_shop (4 bước, ~22k token, 3 lỗi logic có bằng chứng xác
minh đúng dòng) - đó là ví dụ minh hoạ, **không** phải phép đo. `--agent scan` chạy tới 21 bước nhưng chưa lần nào
nộp được báo cáo đầy đủ vì hết hạn mức gói miễn phí. Các lỗi rút ra từ lần chạy dở (retry, hết quota, schema sai,
lịch sử phình) đã có test. Thiết kế phép đo đề xuất: cùng mẫu, so một lượt gọi với agent về số lỗi tìm được, chi
phí token và tỷ lệ bằng chứng hợp lệ.

## 4.8 Kiểm thử chính hệ thống

324 test tự động (LLM giả lập, không tốn API), CI mô phỏng không có thư mục `targets/`; gói `pip install` được kiểm
bằng cách giải nén wheel ở nơi không có repo (`scripts/check_wheel.py`); giao diện web được mở và thao tác bằng
Chrome headless, phát hiện và sửa lỗi CSP chặn style nội tuyến. Hai workflow GitHub (test, PR review) **chưa chạy
thật trên GitHub**.

## 4.9 Đe doạ tính hợp lệ và việc còn lại

- Đáp án vuln_shop và design do nhóm viết; mẫu nhỏ; chưa lặp để đo dao động LLM.
- Benchmark tổng hợp (OWASP) không đại diện đầy đủ cho mã thật.
- Danh sách chạy khi có key, theo thứ tự rẻ → đắt: PR benchmark LLM (~0,2–0,4 USD ước tính), `evaluate.py` có LLM
  trên hai mẫu Benchmark, `--agent scan`/`--agent test` đầy đủ, hai workflow GitHub.
