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

## 4.2 RQ0 - Chọn chính sách và chất lượng bộ chính sách

**Phần đo được (cơ học, không LLM):** `secai requirements --audit` (`secai/policy_audit.py`). Heuristic về từ ngữ lấy từ
tài liệu chất lượng yêu cầu (ISO 29148, requirement smells của Femmer và cộng sự; độ chính xác của loại bộ phát hiện
này chỉ cỡ 59%, nên đây là **cảnh báo để đọc, không phải kết luận**).

| Kiểm tra | 57 policy tay (`catalog.yaml`) | 345 mục ASVS 5.0 (nguyên văn) |
|---|---|---|
| Một nghĩa vụ mỗi yêu cầu | 100% (trước: 67%; 16 policy có 2 "must" nay có tiêu chí liệt kê từng điều kiện riêng nên không tách ID) | 97% |
| Không từ mơ hồ | 92% | 95% |
| Nêu được thứ kiểm chứng (số, thuật toán, header, chuẩn) | **44%** | 51% |
| Tham chiếu ASVS có ghi phiên bản | 100% (trước khi sửa: **4%**, 47/49 dùng đánh số 4.0 mà không ghi; nay ghi `ASVS 4.0.3 x.y.z`) | 100% |
| Có mã CWE | 100% | 59% |

Truy vết với ASVS 5.0 mức L1 (70 mục): 50 mục được phủ qua mã CWE chung, tham chiếu tường minh hoặc `criteria_source`, **3 mục có CWE nhưng chưa policy nào khớp** (3.5.3 phương thức HTTP, 4.1.1 Content-Type, 6.2.6 ô nhập mật khẩu; để ngoài phạm vi vì là chi tiết giao diện/giao thức), 17 mục không có CWE nên không đối chiếu được bằng CWE (cần tham chiếu tay). Độ phủ trên phần đối chiếu được: **94%** (trước: 36/70, 69%; 8 policy mới POL-51..58 đóng 13 lỗ hổng, `criteria_source` tính là truy vết). Cảnh báo: 44 policy có tiêu chí (mọi policy có phạm vi thiết kế; 13 policy chỉ dành cho code không cần vì tiêu chí chỉ dùng trong design review), cả 44 chưa ai duyệt (`criteria_reviewed: false`).

Hạn chế: đối chiếu theo CWE là xấp xỉ (một policy có thể phủ một phần mục); các cảnh báo từ ngữ là heuristic;
đây chỉ đo chất lượng của **văn bản** policy.

**Chọn policy tất định trước, AI sau (`secai/applicability.py`).** Mỗi policy khai báo `requires_any` (đặc điểm
dự án, ví dụ jwt, file_upload), `system_types` và mức (`level`, suy từ severity nếu để trống: cao/nghiêm trọng = 1,
trung bình = 2, thấp = 3; mức cộng dồn như ASVS). Bộ phát hiện quét **toàn bộ** tài liệu thiết kế và mọi file mã
(từ điển từ khoá, ghi lại đoạn trích làm bằng chứng). Policy có đặc điểm được tìm thấy thì được chọn kèm bằng chứng;
policy đòi đặc điểm không tìm thấy là "chưa chắc" và mới được hỏi AI (không còn gì để hỏi thì không gọi AI).
Trên `vuln_shop`: 32 policy chọn tất định, 17 chưa chắc, và khi đặt mức L1 còn 16 chọn + 10 chưa chắc. Bộ phát hiện
là từ điển từ khoá nên có thể bỏ sót hoặc nhận nhầm (ví dụ "token" xuất hiện ở nhiều nơi); **độ chính xác của lựa
chọn này CHƯA ĐO** so với đáp án chuẩn.

**Kiểm tra bộ phát hiện trên 4 dự án công khai** (pygoat, vulpy, httpie, damn-vulnerable-llm-agent; chưa có đáp án,
chỉ xem bằng chứng): bản đầu chọn tất định 41-47 trên 49 policy, kể cả cho `httpie` (công cụ dòng lệnh), vì từ khoá mơ
hồ ("dump" khớp `json.dump` nên có "backup", "checkout" khớp `git checkout` nên có "payments", "html", "prompt", "order");
đã bỏ các từ đó. Sau các lần sửa (bỏ từ mơ hồ; bỏ mã bên thứ ba, test, docs; bỏ chú thích; tính năng và loại hệ thống phải có ở ít nhất 2 file; bỏ qua câu phủ định; loại hệ thống nhận diện bằng bằng chứng trực tiếp — một import framework hoặc route là đủ cho 1 file; bỏ file đã nén; từ "android" đứng một mình không còn nghĩa là ứng dụng di động) trên 57 policy còn: httpie 23, vulpy 38, pygoat 47, dvla 20, NodeGoat 33, DVWA 44, WebGoat 52, juice-shop 53, vapi 34, InsecureBankv2 23 (trước đó 18: backend Flask chỉ có 1 file `app.py` bị luật "≥2 file" bỏ sót, nên dự án bị coi là chỉ-di-động và 14 policy phía máy chủ bị loại oan; nay nhận đúng là di động + web, không policy nào bị loại); độ rộng vẫn lớn (nhiều dự án luyện tập cố ý cài đủ lỗi nên có thể là đúng; không biết khi chưa có nhãn). Cũ: 41-47 trên 49: bộ phát hiện chọn nhiều
hơn cần thiết, và **chưa chỉnh thêm vì chưa có đáp án chuẩn để đo**. Định hướng: *preset* (một gói requirement, như AWS Security Agent) là cách chọn chính; gợi ý tự động là phần mở rộng, **chưa đánh giá độ chính xác** (chỉnh khi không có số đo là đoán mò). Bộ công cụ
đáp án chuẩn: `eval/selection_kit.py` (10 dự án khác loại, bảng chấm không hiện kết quả của secai để tránh thiên lệch,
hệ số Cohen's kappa giữa hai người chấm, precision/recall/F2 so với đường cơ sở "chọn hết" và "chỉ bước tất định").

**Tiêu chí đạt/không đạt cho policy (theo schema requirement của AWS Security Agent).** Mỗi policy có thể khai báo
`not_applicable_when` (điều kiện mà *tài liệu* phải thể hiện; im lặng không bao giờ là "không áp dụng") và
`compliance_criteria` ("đạt nếu thiết kế chứng minh... / không đạt nếu... / chưa đủ bằng chứng nếu..."). Đã viết cho 10
policy từ nguyên văn requirement và các mục ASVS 5.0 (`criteria_source`); bộ kiểm toán bảo đảm đủ ba mệnh đề và **mọi
con số/thuật toán trong tiêu chí đều có trong văn bản nguồn** (chặn ngưỡng bịa); cả 10 qua kiểm toán và còn ghi
`criteria_reviewed: false` (lúc đó chưa duyệt; nay đã duyệt, xem mục Duyệt tiêu chí). Lượt chấm (`secai/criteria_judge.py`): mỗi policy một lượt, model chỉ trả
lời từng điều kiện (có / không / không nêu) kèm trích dẫn nguyên văn, còn **kết luận do code suy ra**: đạt chỉ khi mọi
điều kiện đạt đều có trích dẫn tìm thấy trong tài liệu; không đạt chỉ khi điều kiện vi phạm có trích dẫn; không áp dụng
chỉ khi tài liệu thể hiện điều kiện; còn lại là `needs_review`. Trích dẫn không có trong tài liệu bị coi là "không nêu".
**Giá trị CHƯA ĐO.** Bộ đo trước/sau: `eval/criteria_eval.py` + 4 thiết kế mẫu do nhóm viết (`eval/design_samples/`,
có ca im lặng, không áp dụng, vi phạm rõ), 40 ô chấm, tỉ lệ cho nhầm "đạt", tỉ lệ đổi kết quả giữa các lần chạy,
McNemar chính xác. Với cỡ này chỉ phát hiện được chênh lệch cỡ 10-15 điểm; thiết kế do chính nhóm viết nên đây là thí điểm.

**CHƯA ĐO:** độ chính xác của bước AI chọn policy và chất lượng policy do AI soạn. Cần đáp án chuẩn: 10-15 dự án
công khai, hai người chấm độc lập từng policy là áp dụng hay không (xem kế hoạch trong phần nghiên cứu).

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

#### Reviewer LLM (đã đo một lần, mẫu nhỏ)

Gemini 3.1-flash-lite (gói miễn phí), 37 PR được chấm ở cả ba cấu hình (mẫu phân tầng 40 PR, seed 42; 3 PR lỗi do giới
hạn tốc độ hoặc sai schema nên **không được chấm**, không tính là "không tìm thấy"). Một lần chạy mỗi cấu hình.

| Chỉ số | SAST | LLM một lượt | LLM + `--verify --exclusions` |
|---|---|---|---|
| Lỗi tìm được | 15/29 (0,52) | 22/29 (0,76) | 22/29 (0,76) |
| Precision grounded | 0,33 | 0,54 | **0,69** (0,51–0,82) |
| PR sạch bị báo | 6/17 (0,35) | 11/17 (0,65) | **7/17 (0,41)** |
| Verdict chấp nhận được | 0,76 | 0,70 | **0,81** |
| Token vào / ra | - | 160k / 11k | 261k / 27k (~1,6x) |

Kết luận có điều kiện: bước phản chứng riêng cho từng comment giữ nguyên recall và giảm báo nhầm trên PR sạch từ 0,65
xuống 0,41, với chi phí token ~1,6 lần. **Chưa đủ để khẳng định**: 37 PR, khoảng tin cậy chồng lấn, một lần chạy, verifier
là chính model nhỏ đó. Cả ba cấu hình đều sót CWE-307, 639, 862 (lỗi logic và phân quyền). Một lần chạy 10 PR trước đó
cho precision 0,79 cho LLM một lượt, **sai lệch so với 0,54 ở mẫu 37 PR**: mẫu nhỏ cho kết luận sai.

Agent loop (`--agent`, 10 PR, cùng model): recall 0,79 bằng chế độ một lượt, nhưng báo nhầm 5/5 PR sạch, ~2,4 lần token
và ~2,5 lần thời gian; tác tử chỉ dùng trung bình 4,3 bước theo một đường cố định, `read_file` 1 lần trong 10 PR (xem 4.7).
Chế độ agent **chưa được đo cùng bước kiểm chứng**.

#### Rà soát module 4 (2026-11-02): lỗi tìm thấy và đã sửa

Một agent độc lập đọc mã module 4 và báo 12 lỗi; tôi chạy lại độc lập các lỗi nghiêm trọng nhất trên một repo git tạm trước khi sửa, và cả sáu đều tái hiện được.
Phần lớn là lỗi xử lý đầu vào khiến một PR có lỗi vẫn được báo "APPROVE" mà không có ghi chú:

- file vừa đổi tên vừa sửa không bao giờ được review (bộ lọc `--diff-filter=AM` thiếu `R`); file có tên không phải ASCII bị loại vì git trả về đường dẫn dạng quote;
- số dòng lệch khi file chứa form feed hoặc U+2028 (`str.splitlines` tách ở những ký tự đó, git thì không), nên bình luận neo sai dòng, và kẻ tấn công cố ý làm được;
- một dòng được thêm bắt đầu bằng `++ ` bị đọc như header file khác; file không phải UTF-8 làm cả review sập;
- kiểm tra bằng chứng nhận chuỗi 4 ký tự hoặc dời comment 290 dòng; vết kiểm chứng không bị buộc phải ở gần dòng đã báo;
- bộ loại trừ từ khóa xét cả phần gợi ý sửa, nên một lỗi SQL injection nghiêm trọng bị loại vì phần gợi ý có chữ "denial of service"; phán quyết tự thành "approve" khi còn lỗi đang mở;
- trạng thái giữa các lần chạy ghi "đã giải quyết" chỉ vì model không báo lại lần này; ký tự Unicode ẩn (bidi, vùng tag) tới model nguyên vẹn; đường dẫn do model sinh có thể thoát khỏi thư mục dự án.

Sau đó là vòng nghiên cứu các dự án tương tự (`docs/related_work.md` mục 13), thay phần tự viết bằng cách làm đã được kiểm chứng: `unidiff` đọc diff, giải mã đường dẫn của reviewdog,
danh sách ký tự ẩn của ruff và rustc, kiểm tra tác giả comment trạng thái của PR-Agent, tiền lệ của Anthropic trong bước xác minh. Tổng cộng 27 test mới (`tests/test_pr_input.py` và bổ sung cho
`test_pr_verify.py`, `test_pr_state.py`, `test_verify.py`, `test_workflow.py`). **Chưa đo lại** recall và tỷ lệ báo nhầm sau các thay đổi này (hết hạn mức API trong ngày); các số trong 4.4 ở trên
là của phiên bản trước rà soát.


#### Rà soát module 4 lần hai (2026-11-03): 8 lỗi tái hiện được, đã sửa

Một agent độc lập đọc lại mã module 4 (không gọi model, chỉ stub) và báo 8 lỗi không trùng với 12 lỗi vòng trước; tôi chạy lại từng lệnh tái hiện trên máy và cả tám đều tái hiện trước khi sửa. Mỗi lỗi có test hồi quy trong `tests/test_module4_audit2.py` (11 test). **Không có lần chạy model nào; đây là kiểm toán mã, không phải số đo hiệu quả.**

- **Verdict do mã quyết, không do model:** một câu "approve" của model (kể cả do prompt injection) vẫn đi qua dù có comment critical. Giờ `enforce_verdict` không để verdict nhẹ hơn comment nặng nhất, và không để "approve" khi còn comment mở, có file bị bỏ qua (`skipped`), hoặc có file CI/script/Dockerfile/deploy chưa được đọc. Tài liệu và ảnh chưa đọc không chặn approve.
- **`split_diff` và `parse_added_lines`:** đường dẫn có khoảng trắng, chứa " b/", hoặc được git bọc trong dấu nháy làm mất hunk của file (model không thấy mã mà vẫn approve), và một file mới trong thư mục có khoảng trắng làm cả review dừng. Giờ tên file lấy từ dòng `---`/`+++`.
- **Agent bị cắt bởi giới hạn bước/token/thời gian** vẫn được tính là review đầy đủ và làm finding cũ thành RESOLVED. Giờ đó là review một phần: không approve, không resolve.
- **Ký tự ẩn trong tên file** tới model nguyên dạng và không bị báo. Giờ hiển thị `<U+...>` và có comment CWE-1007 do mã tạo.
- **Văn bản của model trong comment PR:** một `<!--` không đóng che mất phần còn lại cho tới marker trạng thái. Giờ `<!--` và `-->` trong các trường model viết được escape.
- **Bằng chứng chứa credential nằm trong marker công khai của trạng thái PR** (còn lại sau force-push). Giờ chỉ lưu hash; finding vẫn coi là còn khi file còn credential.

**Nghi ngờ, chưa tái hiện (cần chạy trên GitHub thật), chưa sửa:** workflow chạy mã `secai` của chính nhánh PR cùng khoá API (chỉ người có quyền ghi nhánh); workflow không dùng `--fail-on-request-changes` nên kết quả chỉ mang tính tư vấn; bộ lọc tác giả `github-actions` nhận comment từ workflow khác; đường agent gọi `verify_evidence` không ưu tiên dòng đã thay đổi.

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

**Mới có phép thử sơ bộ, chưa đủ kết luận** (10 PR, một lần, model nhỏ): trên review PR agent không hơn chế độ một lượt (cùng recall, báo nhầm 5/5 PR sạch, ~2,4x token); xem 4.4.3. Ngoài ra: một lần `--agent review` trên vuln_shop (4 bước, ~22k token, 3 lỗi logic có bằng chứng xác
minh đúng dòng) - đó là ví dụ minh hoạ, **không** phải phép đo. `--agent scan` chạy tới 21 bước nhưng chưa lần nào
nộp được báo cáo đầy đủ vì hết hạn mức gói miễn phí. Các lỗi rút ra từ lần chạy dở (retry, hết quota, schema sai,
lịch sử phình) đã có test. Thiết kế phép đo đề xuất: cùng mẫu, so một lượt gọi với agent về số lỗi tìm được, chi
phí token và tỷ lệ bằng chứng hợp lệ.

## 4.8 Kiểm thử chính hệ thống

408 test tự động (LLM giả lập, không tốn API), CI mô phỏng không có thư mục `targets/`; gói `pip install` được kiểm
bằng cách giải nén wheel ở nơi không có repo (`scripts/check_wheel.py`); giao diện web được mở và thao tác bằng
Chrome headless, phát hiện và sửa lỗi CSP chặn style nội tuyến. Hai workflow GitHub (test, PR review) **chưa chạy
thật trên GitHub**.

## 4.9 Đe doạ tính hợp lệ và việc còn lại

- Đáp án vuln_shop và design do nhóm viết; mẫu nhỏ; chưa lặp để đo dao động LLM.
- Benchmark tổng hợp (OWASP) không đại diện đầy đủ cho mã thật.
- Danh sách chạy khi có key, theo thứ tự rẻ → đắt: PR benchmark LLM (~0,2–0,4 USD ước tính), `evaluate.py` có LLM
  trên hai mẫu Benchmark, `--agent scan`/`--agent test` đầy đủ, hai workflow GitHub.

**Ghi chú về số policy.** Các số đo ở trên (57 policy, 44 có tiêu chí) lấy trước khi thêm POL-59..61 (đóng 3 khoảng trống trong ánh xạ 19 lỗi thiết kế: xác thực lại, thu hồi quyền, đường xác thực yếu hơn). Catalog hiện có 61 policy (thêm POL-62 che dữ liệu nhạy cảm khi hiển thị, tách khỏi POL-33), 48 có tiêu chí (47 do AI duyệt, POL-62 mới viết nên chưa duyệt); độ phủ 19 lỗi của preset `design-review` là 19/19 kiểm trực tiếp (`secai --preset design-review requirements --flaw-coverage`). Ánh xạ này do nhóm tự lập, chưa người duyệt; các số chọn policy theo dự án chưa đo lại với catalog 61.

**Duyệt tiêu chí.** AI đóng vai kỹ sư bảo mật cao cấp duyệt 47 policy ngày 2026-10-31 và POL-62 ngày 2026-11-01 (nguồn ASVS-14.2.6). Ngày 2026-11-01 chủ đề tài (`DuyPhuc-hust`) xem lại sau khi tự tra cứu và chấp nhận toàn bộ đánh giá đó; cả 48 policy ghi `criteria_reviewer: DuyPhuc-hust, 2026-11-01, adopts the AI review ...`, nên `human_reviewed` trong báo cáo audit là 48. Cần hiểu đúng: đây là người **chấp nhận** đánh giá do AI soạn, không phải người tự duyệt độc lập; luận văn phải nói rõ như vậy. Việc duyệt đối chiếu từng tiêu chí với nguyên văn mục ASVS 5.0, NIST SP 800-63B-4 và OWASP Forgot Password cheat sheet; kết quả: 10 policy đã sửa (nguồn, nhánh chỉ-xác-thực của POL-14, tách backup khỏi POL-13), 3 policy bị giữ lại lần đầu (POL-15 quá nhiều điều kiện nối nhau, POL-25 từ mơ hồ, POL-33 gộp hai việc) đã được viết lại rồi duyệt lại: POL-15 chỉ còn vị trí lưu, tên do server sinh, không công khai, header tải về (kiểm loại tệp và kích thước thuộc POL-36); POL-25 nêu bốn header cụ thể; POL-33 chỉ còn mã hóa at-rest và quản lý khóa, phần che dữ liệu sang POL-62 (tiêu chí mới viết, chưa duyệt). Với POL-15, `nosniff` và bucket public-read không có mục ASVS khớp chính xác. Một số tham số là lựa chọn của tổ chức, không phải của chuẩn: 12 ký tự mật khẩu (ASVS 8/15, NIST 15 với một yếu tố), hạn một giờ của token đặt lại mật khẩu (OWASP không nêu số). POL-42, 45, 46, 50 không có mục ASVS tương ứng. Nhãn chuẩn 192 ô (4 thiết kế mẫu x 48 policy) do AI gán theo yêu cầu của chủ đề tài sau khi đọc lại từng thiết kế với tiêu chí mới nhất (123 insufficient, 45 not_applicable, 13 compliant, 11 non_compliant; 14 ô ranh giới ghi `B:`); mỗi ô đã quyết định (69 ô) kèm câu trích nguyên văn từ thiết kế (kiểm tự động) và mục ASVS của policy, nên kiểm chứng được; tuy vậy đây không phải nhãn độc lập: chủ đề tài đã xem lại và chấp nhận ngày 2026-11-01 (cột `notes` của từng ô ghi rõ), nhưng người và AI không gán nhãn riêng rẽ rồi so với nhau. Hai ô được sửa sau khi thấy kết quả của mô hình, mỗi ô có lý do trong `notes`: POL-58 ở `d1` (insufficient → compliant, vì phiên nằm ở server) và POL-33 ở `d3` (insufficient → non_compliant, vì khóa ký nằm trong repo). Vì thế độ khớp bên dưới thiên vị lên một chút, và muốn có độ chính xác tin cậy vẫn cần một người thứ hai điền độc lập ít nhất 30 ô để tính độ đồng thuận.

**Đo thật, chế độ agent (Gemini `gemini-3.5-flash-lite`, một lần chạy mỗi design, so với nhãn trên).** d1: 45 → 44 → 46 → 45/48 qua bốn lần chạy với các phiên bản bộ chấm khác nhau; d2: 42 → 41 → 44/48; d3: 41/48 (phiên bản giữa); d4: 23 → 30/48 (phiên bản giữa, chưa chạy lại với bản cuối vì hết hạn mức Gemini 500 request/ngày). Mỗi lần chạy lộ ra một kiểu lỗi và đã sửa trong `secai/criteria_judge.py`: (a) điều kiện không-áp-dụng ngược nghĩa với chữ của chính sách (POL-28, POL-25); (b) câu trả lời `no` hoặc không-áp-dụng kèm câu trích không nói về điều kiện (POL-49, POL-33, POL-50); (c) loại điều kiện (compliant / non_compliant / not_applicable) gán sai (POL-33, POL-49); (d) quy tắc câu trích của chính tôi quá chặt làm d4 tụt xuống 23/48, sau đó nới có kiểm soát. Ở hai lần chạy cuối của d1 và d2 các chỗ lệch còn lại gần như đều theo hướng thận trọng (`needs_review` thay cho `not_applicable`, `non_compliant` hoặc `compliant`); riêng POL-47 ở d2 hệ thống `pass` còn nhãn `insufficient`, chưa kiểm tra bên nào đúng. Không có chính sách nào bị chấm lỗi oan hay loại oan ở hai lần chạy này. Giới hạn: một lần chạy, một model nhỏ, d3 và d4 chưa chạy bằng bản bộ chấm cuối, nhãn không độc lập.
