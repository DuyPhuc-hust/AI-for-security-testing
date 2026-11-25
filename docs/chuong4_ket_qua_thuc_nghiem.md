# Chương 4 - Kết quả thực nghiệm (bản nháp khung)

Mọi con số dưới đây lấy từ các lần chạy đã có trong repo (README "Kết quả hiện có", `docs/de_cuong.md`,
`docs/open_source_map.md` §2c); không số nào được ước lượng. Ô ghi **CHƯA ĐO** là chỗ phải chạy với API key rồi điền.
Mỗi mục có lệnh tái hiện để người đọc kiểm lại.

## 4.1 Thiết lập

- Mô hình: Gemini 3.8-flash cho các lần chạy nhỏ ban đầu, Gemini `gemini-3.5-flash-lite` cho lần chạy đủ toàn bộ 222 PR
  (gói miễn phí, hạn mức theo ngày; lần chạy lớn hơn từng phải chờ hạn mức qua nhiều ngày nhưng nay đã đo đủ, xem 4.4.3).
- Dữ liệu: `targets/vuln_shop` (ứng dụng do nhóm viết, đáp án do người viết); OWASP Benchmark for Python
  (mẫu phát triển 220 file seed 42; mẫu giữ riêng 673 file seed 7); 222 PR có đáp án (`eval/pr_cases.py`). Mở rộng
  2026-11-23/24: **OpenSSF CVE Benchmark** (121 cặp CVE thật của dự án JS/TS, 242 PR dựng từ commit vá/chưa vá —
  §4.4, mục "bộ đánh giá PR review thứ hai"); **track Java** (OWASP BenchmarkJava, 176 ca, hạ tầng xong nhưng chưa
  chạy vì target chưa được fetch).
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
Bộ đo trước/sau: `eval/criteria_eval.py` + 4 thiết kế mẫu do nhóm viết (`eval/design_samples/`, có ca im lặng,
không áp dụng, vi phạm rõ), 48 policy × 4 thiết kế = 192 ô chấm, tỉ lệ cho nhầm "đạt", tỉ lệ gửi sang `needs_review`,
McNemar chính xác. Với cỡ này chỉ phát hiện được chênh lệch cỡ 10-15 điểm; thiết kế do chính nhóm viết nên đây là thí điểm.

**Giá trị đã đo (2026-11-19, Gemini 3.5-flash-lite, `--repeat 1`, so với `eval/labelling/criteria_labels_A.csv`):**

| Phương pháp | Agreement | False-pass | NA-FP | Gửi `needs_review` |
|---|---|---|---|---|
| `--baseline` (chỉ câu yêu cầu, không có criteria) | 0,625 | 0,0 | 0,0 | **1,0** (100%) |
| **Có `compliance_criteria`** | **0,776** | 0,0 | 0,0 | 0,833 |

**McNemar (192 ô ghép cặp): chỉ baseline đúng 1 ô, chỉ bản có criteria đúng 30 ô, p = 0,0000** - khác biệt có ý
nghĩa thống kê rõ ràng. Không bản nào cho ra "đạt" oan (false-pass = 0) ở cả hai cấu hình - đúng kỳ vọng thiết kế
(kết luận do code suy ra từ trích dẫn, không phải model tự phán). Baseline gửi 100% ô sang `needs_review` vì không
có tiêu chí cụ thể để đối chiếu trích dẫn - đây chính là lý do ra đời của criteria: không phải model baseline kém,
mà baseline đơn giản không có đủ thông tin để tự tin kết luận. **Giới hạn:** `--repeat 1` (không đo được flip_rate -
độ ổn định giữa các lần chạy cùng input); 4 thiết kế do chính nhóm viết; 1 model nhỏ.

**Cập nhật 2026-11-14 - bộ chọn bằng LLM, lần đo đầu tiên** (`secai/requirements.py: recommend_policies`, chạy trên
10 dự án OSS đã có nhãn - `eval/labelling/selection_labels_A.csv`, 1 người gán nhãn, không nhìn output secai):

| Phương pháp | Precision | Recall | F2 |
|---|---|---|---|
| Chỉ bước tất định | 0,874 | 0,878 | 0,878 |
| Tất định + coi mọi mục "chưa chắc" là chọn | 0,694 | 1,000 | 0,919 |
| **Tất định + LLM chọn tiếp mục "chưa chắc"** | **0,870** | **0,913** | **0,904** (95% CI 0,844-0,946) |

LLM giữ gần hết recall của "chọn hết" (0,913 so với 1,0) trong khi precision tăng từ 0,694 lên 0,870 - bằng chứng đầu
tiên lớp LLM của module 1 thêm giá trị thật. Điểm yếu: category `architecture` recall 0,0 (mẫu nhỏ), `business-logic`
0,64. **Giới hạn:** 1 người gán nhãn (chưa có nhãn độc lập thứ hai để tính Cohen's kappa như thiết kế ban đầu đòi hỏi);
1 lần chạy, model nhỏ; cả 10 dự án đều là OSS nổi tiếng - rủi ro nhiễm dữ liệu huấn luyện đã tự ghi chú từ đầu trong
`eval/selection_projects.yaml`. Tái hiện: `python eval/run_llm_selector.py --out ... && python eval/selection_kit.py
score --a eval/labelling/selection_labels_A.csv --selection ...`. Kết quả thô: `eval/results/2026-11-14-llm_selector*.json`.

**Vẫn chưa đo:** chất lượng policy do AI soạn (cần hai người chấm độc lập); nhãn độc lập thứ hai cho bộ chọn (hiện chỉ
có 1 người, chưa tính được kappa).

#### Rà soát module 1–2 (2026-11-02): lỗi tìm thấy và đã sửa

Một agent độc lập đọc mã module 1–2 và báo 10 mục; tôi chạy lại độc lập các mục 1, 2 và 3 trước khi sửa, và cả ba tái hiện được. Điều nghiêm trọng nhất là các cách làm
một chính sách bị **loại hoặc cho qua** mà không có bằng chứng thật:

- **Một câu có chứa đúng chữ là đủ để loại một chính sách.** Câu có điều kiện ("If we ever decide so, the system does not call any LLM"), kế hoạch, tiêu đề, hàng bảng, câu hỏi,
  câu nói về thành phần khác ("The marketing site uses no database. The billing service uses PostgreSQL.") hay câu bị rút lại ngay sau đó đều cho kết quả `not_applicable`. Nay câu trích
  phải là một câu khẳng định đơn, và phần còn lại của thiết kế không được nói ngược lại (bộ quét đặc trưng đọc phủ định như vắng mặt). Từ điển đặc trưng `database` trước đó không nhận
  "PostgreSQL"; đã bổ sung.
- **Một điều kiện dễ là đủ để `pass`.** Model tự liệt kê điều kiện, nên "uses an ORM" làm POL-03 `pass` dù tiêu chí còn đòi "đầu vào không bao giờ được nối vào câu truy vấn". Nay code tách các
  điều kiện từ dòng "Compliant if ..." của chính sách (tối đa 2 điều kiện mỗi chính sách, 22 trên 48 chính sách có 2) và chỉ `pass` khi mỗi điều kiện được một câu trả lời có trích dẫn phủ.
- **Engine áp dụng loại chính sách theo một câu nhắc loại hệ thống.** "A nightly scheduled job ... Customers sign in with a password" bị xếp là `cli`, 17 chính sách bị loại, gồm POL-12 và POL-30; tương tự
  với "mobile". Nay có đăng nhập, phiên, cookie, CORS, HTML hoặc JWT thì không loại chính sách web/API, dù loại hệ thống đoán ra là gì (một câu phủ nhận như "no login" vẫn không tính).
- Các chính sách không có tiêu chí lấy nguyên kết luận của model, không có trích dẫn và không qua `decide`: nay luôn là `needs_review` kèm lời nói rõ. Hai lỗ hổng trong báo cáo (văn bản model sinh ra thành heading, link,
  ảnh hoặc làm lệch cột bảng) và trong `requirements --draft` (id trùng, không kiểm tra, file chuẩn không phải UTF-8 làm sập, `category` lạ thành id OSCAL không hợp lệ) cũng đã sửa.
- Văn bản ẩn còn sót: tiêu đề trong định nghĩa liên kết, thuộc tính `alt`/`title`/`aria-label`, chữ trắng trên nền trắng, `height:0` với `overflow:hidden`, cỡ chữ 1px, class `d-none`/`hidden`/`invisible`.
  Gộp các phần của design dài trước đó làm mất flaw thứ hai khi hai flaw trùng tiêu đề; công cụ chấm khớp từ khóa theo chuỗi con ("git" trong "digital"); `criteria_eval.py` bỏ im lặng ô chỉ một người gán nhãn. Đã sửa.

Có 13 test mới. **Chưa sửa có chủ ý:** `quote_in` vẫn chấp nhận câu nằm trong khối code, vì một đoạn cấu hình trong thiết kế có thể là bằng chứng thật. **Chưa đo lại** bằng model thật: các quy tắc mới làm
hệ thống thận trọng hơn, nên số `pass` và `not_applicable` có thể giảm và `needs_review` tăng so với các lần chạy agent ở trên.

#### Đo module 2 với bộ chấm cuối (2026-11-02, Gemini 3.5-flash-lite, chế độ agent, một lần chạy mỗi design)

| Design | Khớp nhãn | Pass nhầm | Chính sách bị bỏ nhầm | `needs_review` thận trọng | Lượt gọi |
|---|---|---|---|---|---|
| d1 | 43/48 | 0 | 0 | 5 | 53 |
| d2 | 38/48 | 0 | 0 | 10 | 80 |
| d3 | 42/48 | 0 | 0 | 4 (và 2 ô mơ hồ: POL-01, POL-44) | 79 |
| d4 | 23/48 | 0 | 0 | 25 | 77 |
| **Cộng** | **146/192 (0,76)** | **0** | **0** | **44** | **289** |

Trên cùng `d3`, Groq `gpt-oss-120b` (pipeline cố định, 49 lượt gọi) đạt 40/48, cũng 0 pass nhầm và 0 bỏ nhầm. **Điều đo được:** hai loại sai đắt nhất đều bằng 0 trên 192 ô. **Điều chưa tốt:** 164/192 ô (85%) ở `needs_review`, trong khi nhãn cho rằng 123/192 (64%) thật sự thiếu bằng chứng; khoảng chênh nằm chủ yếu ở `d4` (25 chính sách "không áp dụng" không được loại, vì câu trích như "no users, no login and no network access" không trùng từ với chủ đề từng chính sách) và ở POL-03, 06 (nhãn `compliant`, không còn `pass` vì quy tắc "phủ mọi điều kiện"). **Giới hạn:** một lần chạy mỗi design nên chưa biết độ dao động; nhãn do AI soạn nháp và tác giả chấp nhận; Groq chỉ chạy một design.

#### Module 2 theo hướng agent trước: sự kiện về hệ thống và phản hồi khi bị từ chối (2026-11-02, Gemini 3.5-flash-lite, chế độ agent, một lần mỗi design)

**Thay đổi** (sau vòng nghiên cứu ở `related_work.md` mục 14): agent ghi sự kiện về hệ thống kèm câu trích (`secai/design_facts.py`); code kiểm sự kiện (câu nguyên văn, một câu khẳng định đơn, có từ phủ định, đúng chủ đề, và không có chỗ nào khác trong design nhắc tới thứ đó) rồi tự đánh giá `requires_any` và `system_types` của từng chính sách để quyết định chính sách nào không áp dụng; chính sách bị loại không tốn lượt gọi model. Thêm vào đó, câu trả lời bị code từ chối được nói rõ lý do (kèm câu thật gần nhất) và được sửa một lần, chỉ trong loại kết luận đã nêu lần đầu.

| Design | Khớp nhãn (trước → sau) | Pass sai | Chính sách bị bỏ nhầm | `needs_review` (trước → sau) | Lượt gọi (trước → sau) |
|---|---|---|---|---|---|
| d1 | 43 → 44/48 | 0 | 0 | 43 → 42 | 53 → 95 |
| d2 | 38 → 37/48 | 0 | 0 | 45 → 46 | 80 → 97 |
| d3 | 42 → 41/48 | 0 | 0 | 38 → 39 | 79 → 97 |
| d4 | 23 → 40/48 | 0 | **2** (POL-51, POL-53) | 38 → 17 | 77 → 60 |
| **Cộng** | **146 → 162/192 (0,76 → 0,84)** | **0** | **0 → 2** | **164 → 144 (85% → 75%)** | **289 → 349** |

**Điều đo được:** toàn bộ cải thiện nằm ở `d4`, design mô tả một công cụ dòng lệnh (9 → 30 chính sách "không áp dụng"; agent ghi bốn sự kiện hợp lệ, gồm `is_command_line_tool`). Ở `d1`, `d2`, `d3` (ứng dụng phục vụ người dùng) sự kiện không loại gì và độ khớp thay đổi trong khoảng ±1 ô, nghĩa là cơ chế mới **không làm gì sai ở nơi không có gì để làm**, đúng thiết kế. Không có pass sai ở cả bốn design. Cái giá: **+21% lượt gọi**, và hai chính sách bị loại mà nhãn nói áp dụng (POL-51 mã hóa đầu ra HTML, loại bằng sự kiện "công cụ dòng lệnh"; POL-53 luồng nghiệp vụ theo thứ tự cho cùng một người dùng, loại vì design nói không có người dùng). Cả hai có bằng chứng hợp lý và tôi cho rằng nhãn `insufficient` nghiêm quá, nhưng theo nhãn tác giả đã chấp nhận thì đó là hai lần loại nhầm, và không đổi nhãn để khớp kết quả.

**Một lỗi phát hiện nhờ đo thật.** Bản đầu của vòng hỏi lại cho một `pass` sai ở `d4` (POL-08): câu trả lời "không áp dụng" bị từ chối, model hỏi lại và đổi sang "tuân thủ" trích cùng câu "no network access" để chứng minh "mọi lưu lượng dùng TLS" (chân lý rỗng). Vòng hỏi lại nay chỉ được sửa các loại câu trả lời đã nêu lần đầu; lần chạy sau không còn pass sai. Một lần phát hiện không chứng minh mọi biến thể đã bị chặn. Ngoài ra, bảng ánh xạ ban đầu của tôi cho "không có CSDL" suy ra "không lưu dữ liệu" và "không có người dùng" suy ra "không có quy tắc nghiệp vụ" đã loại nhầm 5 chính sách khi mô phỏng trên `d4`; hai ánh xạ đó đã gỡ.

**Giới hạn, nói rõ:** (1) `d4`, design duy nhất có cải thiện, được chạy hai lần hoàn chỉnh với mã cuối: 40/48 rồi 39/48, cùng bốn sự kiện hợp lệ, cùng hai chính sách bị bỏ (POL-51, POL-53), không có pass sai ở cả hai (60 và 72 lượt gọi); lần lặp thứ ba bị dừng vì hết hạn mức ngày nên không có kết quả. `d1`, `d2`, `d3` chỉ một lần chạy, nên chưa biết độ dao động của chúng, mà module 3 cho thấy dao động có thể lớn; (2) cải thiện chỉ ở một design, nên không thể nói chung cho mọi loại hệ thống; (3) bảng ánh xạ `ENABLED_BY` và `ABSENCE_WORDS` do AI soạn nháp, chưa được tác giả duyệt; (4) nhãn do AI soạn nháp và tác giả chấp nhận, nên khớp nhãn không phải độ chính xác độc lập; (5) 75% ô vẫn ở `needs_review`, nên bài toán chưa giải xong: phần lớn nằm ở các chính sách cần bằng chứng tích cực mà design không nêu. Con số cần đọc cùng nhãn: 121/192 ô (63%) được gán `insufficient`, nên mức tối thiểu hợp lý của `needs_review` là khoảng 63% chứ không phải 0%; phần dư của hệ thống chỉ khoảng 12 điểm phần trăm. Vì vậy một bộ chọn `requires_facts` cho từng chính sách chỉ có thể giảm tối đa chừng đó và đã không được làm.

## 4.3 RQ1 - Design review và threat model (số liệu dưới đây đo bằng công cụ chấm cũ, cần đo lại)

| Chỉ số | Kết quả |
|---|---|
| Design flaw recall | 0,80 (8/10); sót "admin panel không tách mạng", "không mã hoá lúc nghỉ" |
| STRIDE threat recall | 0,82 (9/11); sót Spoofing và Tampering trên link Shop API → Payment service |

Đáp án: `eval/ground_truth_design.yaml`; chấm: `eval/evaluate_design.py`. Các mục model báo mà script không khớp
từ khoá được đọc tay: phần lớn là phát hiện thật, diễn đạt khác đáp án. Thảo luận: cả hai điểm sót cùng nằm ở một
link, gợi ý lỗ hổng ở cách mô hình xử lý luồng ra dịch vụ ngoài. **Cần kiểm chứng bằng nhiều thiết kế hơn một.**

**Số liệu trên cần đo lại.** Chúng được tính bằng `eval/evaluate_design.py` trước ngày 2026-11-02. Bản đó đọc cả câu trích nguyên văn từ thiết kế
(nên một threat trích đúng câu có chứa từ khóa là trúng), không đòi đúng loại STRIDE, và cho một mục báo cáo trúng nhiều đáp án cùng lúc. Một
threat Tampering về script CDN chứa các chữ "spoofed", "repudiation", "xss" đủ để được tính trúng bốn đáp án, recall 0,36 từ một threat. Bản
sửa chỉ đọc tiêu đề và mô tả, đòi đúng loại STRIDE, mỗi mục chỉ tính một lần, loại mục có bằng chứng không nằm trong thiết kế và từ chối đáp án
không có từ khóa. Recall thật với công cụ mới có thể thấp hơn 0,82 và chưa biết bao nhiêu.

#### Đo module 3 trên bốn design (2026-11-02, Gemini 3.5-flash-lite, 5 lần chạy mỗi design, bản mã cuối)

Đáp án: `eval/ground_truth_threats/` (22 mục cho `d1`–`d4`, AI soạn nháp, tác giả chấp nhận nguyên văn). Chấm: `eval/evaluate_design.py`, tổng hợp bằng `eval/summarize_repeats.py` (20 lần chạy, mỗi lần 2–3 lượt gọi).

| Chỉ số | Kết quả |
|---|---|
| Recall chặt (đúng loại STRIDE của đáp án), theo từng lần lặp | 0,27, 0,23, 0,27, 0,27, 0,27 (trung bình 0,26) |
| Recall tính cả threat đúng nhưng xếp loại STRIDE khác | 0,55, 0,50, 0,45, 0,55, 0,36 (trung bình 0,48) |
| Mục tin cậy cao (design nói thẳng điểm yếu, 8 mục × 5 lần) | chặt 0,40, **tính cả loại khác 0,85** |
| Mục tin cậy trung bình / thấp | 0,20 / 0,31 (tính cả loại khác) |
| Mục "stated" / "omission" (điều design không nói) | 0,61 / 0,25 (tính cả loại khác) |
| Chưa từng thấy trong 5 lần | 6/22: D1-T02, D1-T04, D1-T06, D1-T07, D2-T05, D4-T02 (chủ yếu omission) |
| Số threat mỗi lần chạy | d1 3–6, d2 1–9, d3 7–10, d4 1–4; bằng chứng nguyên văn trong design: không threat nào bịa |

**Đọc kết quả này:** model tìm được **phần lớn điểm yếu design nói thẳng** (0,85 khi không tính loại STRIDE) nhưng gần như không suy ra được **điều còn thiếu** (omission, 0,25). Khoảng cách giữa 0,40 (chặt) và 0,85 (nới) cho thấy mất mát chính là bất đồng về *loại* STRIDE giữa model và đáp án (BOLA xếp Nâng quyền hay Lộ thông tin, token không hết hạn là Giả mạo hay Nâng quyền), không phải bỏ sót threat; việc xếp loại cần được tác giả xem lại. Recall chặt ổn định giữa các lần lặp (0,23–0,27) nhưng từng design dao động nhiều (ví dụ d3: 3, 1, 4, 3, 3 trên 8), và một lần chạy riêng lẻ ở bản trung gian cho `d2` tới 22 threat so với 1–9 ở các lần lặp: **không dùng số của một lần chạy**.

**Phát hiện nhờ đo thật.** Lần chạy đầu cho thấy bước hoàn thiện để model "giải thích bỏ qua" 94/106 ô (89%) STRIDE bằng lý do không có trong design, kể cả lý do trái với design (nói dịch vụ nội bộ "xác thực qua cơ chế nội bộ" trong khi design nói chúng gọi nhau qua HTTP). Nay mỗi lý do phải kèm một câu của design (khớp từng chữ), nói về đúng phần tử, nói điều mà lý do khẳng định, và không tự chứa dấu hiệu điểm yếu (HTTP, plaintext, MD5); `quote_in` dung sai 10% từ không đủ để loại một ô. Kết quả: trong 20 lần chạy, 121 lý do được chấp nhận và 303 (71%) bị từ chối, mỗi lần chạy còn 2–6 phần tử trong `unaddressed`. **Giới hạn:** một model nhỏ, 4 design do tác giả viết, 22 mục đáp án (bốn mục tin cậy cao nhất đều ở `d3`), từ khóa khớp theo gốc từ nên diễn đạt khác vẫn bị bỏ sót, và các số 0,80 và 0,82 ở đầu 4.3 thuộc một design khác với đáp án khác nên không so sánh trực tiếp.

#### Rà soát module 3 (2026-11-02): lỗi tìm thấy và đã sửa

Một agent độc lập đọc mã module 3 và báo 14 mục; tôi chạy lại độc lập các mục chính (1, 2, 3, 4, 12) trước khi sửa và cả năm đều tái hiện được.
Điều đáng nói nhất là các lỗi khiến một chỗ trống bị báo là đã được phủ:

- **Khớp chuỗi con:** "một threat có tên thành phần chứa tên phần tử" nên "Payment API Gateway" tính cho "API", "Feedback form" tính cho "DB" ("db" nằm trong "feedback");
  một threat trên luồng "User -> Web" tính cho cả hai đầu. Nay chỉ khớp theo tên đầy đủ (bỏ phần trong ngoặc, tách danh sách "Web, API"), và threat của luồng chỉ tính cho luồng.
- **Loại phần tử đoán từ từ khóa:** "login page" thành kho dữ liệu (chứa "log"), "Payment service" thành thực thể ngoài, nên bảng STRIDE theo phần tử sai. Threat Dragon, pytm và
  Threagile đều để người mô hình hóa khai báo loại; nay model khai báo `element_type` và `is_log`, regex chỉ còn là phương án dự phòng và dùng cả từ. Kho log nay có thêm Repudiation.
- **Model tự xóa chỗ trống của mình:** dòng "No threat identified for ..." do model viết được `uncovered_elements` chấp nhận; nay chỉ bước hoàn thiện (do code gọi) ghi vào `ruled_out`.
- **Gộp các phần của design dài** giữ giá trị đầu tiên nên một luồng "mã hóa" ở phần một che mất "không mã hóa" ở phần hai, làm luật `unencrypted-communication` im lặng; nay giữ phát biểu yếu hơn và ghi sự khác biệt.
- Id threat trùng nhau, `unaddressed` rỗng khi không chạy `--complete`, luật cấu trúc báo oan "health check" (chứa "health") hoặc "discard" (chứa "card") và im lặng với mật khẩu qua ranh giới khi mã hóa là "unknown",
  vùng "non-public subnet" bị coi là không tin cậy.
- Xuất Threat Dragon làm mất luồng có đầu mút lạ mà không báo, gán threat vào thành phần đầu tiên khi tên rỗng, id trùng; thiết kế rỗng vẫn tới model; tên có xuống dòng trong báo cáo tạo được heading và link riêng.
- Công cụ chấm (nêu ở trên).

Có 20 test mới: 10 trong `tests/test_threat_checks.py` (khớp tên, loại phần tử, kho log, ô do code loại, gộp, id và `unaddressed`, luật, prompt, markdown), 5 cho xuất Threat Dragon, 4 cho công cụ chấm, 1 cho thiết kế rỗng và file không UTF-8. Hiệu năng với 5.000 thành phần: 17,6 giây (sau khi sửa lần đầu, do một vòng lặp lồng nhau) xuống 1,7 giây.
**Chưa sửa:** `quote_in` coi một câu nằm trong khối code của tài liệu là phát biểu của thiết kế (mức thấp, đã ghi nhận). **Chưa đo lại** bằng model thật sau các thay đổi này.

### 4.3.x Module 3: tri thức chép nguyên văn từ threat-designer và threat-composer, A/B (2026-11-05, Gemini `gemini-3.5-flash-lite`)

**Mục đích.** Đo xem việc đưa vào prompt (a) hướng dẫn hiệu chỉnh của awslabs/threat-designer, (b) 12 câu threat mẫu và (c) gói threat GenAI (chỉ khi thiết kế nhắc tới model ngôn ngữ) của awslabs/threat-composer, cả hai Apache-2.0 và chép nguyên văn, có làm tăng recall của module 3 hay không. Chỉ là văn bản nền: mọi threat vẫn cần một câu chép nguyên từ thiết kế, do mã kiểm.

**Thiết lập.** Bốn thiết kế `eval/design_samples/d1..d4` (22 mục chuẩn), `secai threats --complete` (một lượt cộng bước bổ sung), 3 lần mỗi thiết kế mỗi chế độ, xen kẽ bật và tắt (`--no-knowledge`), cùng model và cùng ngày; chấm bằng `eval/evaluate_design.py` (recall chặt: cùng chữ STRIDE và đủ từ khoá).

| Chế độ | Recall chặt | Wilson 95% | Threat mỗi lần | Phần tử chưa có threat | Câu trích nguyên văn | Token vào / ra mỗi lần |
|---|---|---|---|---|---|---|
| Tắt | 18/66 = 0,273 | 0,18–0,39 | 3,8 | 58 | 46/46 | 5,7 nghìn / 2,7 nghìn |
| Bật | 27/66 = 0,409 | 0,30–0,53 | 5,2 | 39 | 62/62 | 6,4 nghìn / 3,0 nghìn |

Theo thiết kế (số mục chuẩn tìm được trong 3 lần, bật so với tắt): d1 (7 mục) [1,3,2] so với [1,1,2]; d2 (5 mục) [1,3,1] so với [0,0,1]; d3 (8 mục) [4,4,5] so với [3,3,3]; d4 (2 mục) [1,1,1] so với [2,1,1].

**Đọc kết quả.** Cải thiện có xu hướng rõ ở ba thiết kế trong bốn, chi phí token tăng khoảng 13%, câu trích vẫn 100% nguyên văn. Khoảng tin cậy chồng nhau và các lần chạy không độc lập (cùng mục chuẩn lặp), nên chưa đủ để nói là có ý nghĩa thống kê. d4 kém nhẹ (một mục trong một lần). Một lần đo nhỏ với một model nhỏ trên bốn thiết kế do tác giả viết.

### 4.3.y `--actors` (hồ sơ kẻ tấn công trước khi tìm threat) và TM-Bench, 2026-11-24

**`secai threats --actors`** (`secai/threat_actors.py`, ý tưởng từ RedHatProductSecurity/agentic-threat-modeling,
Apache-2.0, nhãn "adopted AI review"; mặc định tắt): một bước lập hồ sơ 8 loại kẻ tấn công trước, rồi tìm threat từ
vị trí từng kẻ tấn công; mỗi `Threat` được gắn thêm trường `actor`.

**Đo** (Gemini `gemini-3.5-flash`, d1-d4 × 3 lần × 2 chế độ, xen kẽ, một lượt gọi mỗi lần, không `--complete`;
`eval/results/2026-11-24-actors_threats.json`, chấm bằng `eval/compare_threat_runs.py`):

| Chế độ | Recall chặt (22 mục chuẩn) |
|---|---|
| Cơ sở | 0,530 (0,545 / 0,500 / 0,545) |
| Có `--actors` | 0,500 (0,500 / 0,409 / 0,591) |

Chênh lệch **−0,030, khoảng tin cậy 95% [−0,091; +0,045] — chứa 0: không có lợi ích đo được** (nếu có thật thì nhỏ
hơn mức ba lần chạy phát hiện được). Số threat mỗi lần tương đương (27/25/30 so với 27/26/26). Phân bố `actor` trong
79 threat dồn vào ba loại: insider 41, opportunistic 17, crime 13, negligent 4, competitor 2, supply-chain 2,
apt/hacktivist 0 — mô hình dồn vào vài loại quen thuộc, nên bước này hiện chủ yếu **gắn nhãn** cho người đọc báo
cáo chứ chưa mở rộng góc nhìn tìm threat. Giữ lại như tính năng tùy chọn, **không bật mặc định và không viết là cải
thiện recall**. Giới hạn: một model, một ngày, 3 lần, đáp án một người nhận, từ khoá là gốc từ.

**TM-Bench (tmbench.com) — không dùng được.** Đọc trang About/Methodology: không có repo hay bộ dữ liệu công khai.
Đáp án là threat model *do LLM sinh* ("synthetic"), 90% điểm do một LLM-judge (Claude Sonnet 4.6) chấm, chỉ 10%
(JSON hợp lệ) là tất định — không phải ground truth độc lập, nên không viết adapter. Module 3 tiếp tục chấm bằng
`eval/ground_truth_threats` (AI soạn, tác giả luận văn nhận nguyên văn).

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
| SAST + LLM, cùng 220 file, Gemini 3.5-flash-lite (2026-11-16; luật ứng viên tự bật khi có LLM) | SAST only trên cùng rule set này: recall 0,75, DecoyFPR 0,45, Youden 0,30 → **SAST + LLM**: recall **0,94** (102/109, 7 ca sót), precision 0,66, F1 0,78, DecoyFPR 0,47, **Youden 0,47** - gần gấp rưỡi Youden của SAST thuần. DecoyFPR không giảm (LLM giữ lại nhiều báo động SAST trên CWE-78/89/94 mà cú pháp không phân biệt được sạch/bẩn); 47/47 issue chỉ-LLM trích đúng dòng có thật trong file |

Lệnh tái hiện: `scripts/fetch_targets.sh`, `eval/make_benchmark_truth.py`, `eval/evaluate.py`; cấu hình SAST+LLM dùng
`secai review targets/benchmark_sample --resume` với `OPENAI_API_KEY` + `--provider openai --model gemini-3.5-flash-lite
--base-url .../v1beta/openai`, chấm bằng `eval/evaluate.py ... --truth eval/ground_truth_benchmarkpython.yaml`.

### 4.4.2b Bác bỏ báo nhầm bằng phân tích luồng hằng số, mẫu giữ lại, và `vulpy` (2026-11-04, không gọi model)

**Mục đích.** Kiểm tra xem một bước *do mã quyết định* (không dùng model) có giảm báo nhầm của SAST mà không làm mất lỗi thật hay không. Bộ phân tích (`secai/const_flow.py`) đọc hàm chứa lời gọi nguy hiểm bằng một bộ diễn giải AST nhỏ và chỉ bác bỏ một finding khi chứng minh được mọi đối số của sink không phụ thuộc kẻ tấn công trên mọi đường đi; không chắc thì giữ finding. Chỉ áp dụng cho CWE kiểu injection.

**Thiết lập.** Hai mẫu của OWASP Benchmark for Python: mẫu *dev* (220 file, 109 có lỗi và 111 an toàn; bộ luật SAST được chỉnh sau khi nhìn mẫu này) và mẫu *giữ lại* (185 file, seed khác, không trùng file nào với mẫu dev, chưa từng dùng để chỉnh; `eval/make_benchmark_truth.py --exclude`). Mỗi mẫu quét một lần tất định, không model; luật ứng viên tắt hoặc bật. Điểm Youden = recall − tỉ lệ báo nhầm trên file an toàn.

| Mẫu, luật ứng viên | TP | FP trước → sau | Youden trước → sau |
|---|---|---|---|
| dev, tắt | 51 | 25 → 15 | 0,24 → 0,33 |
| dev, bật | 76 | 48 → 35 | 0,26 → 0,38 |
| giữ lại, tắt | 41 | 13 → 9 | 0,32 → 0,36 |
| giữ lại, bật | 62 | 33 → 29 | 0,34 → 0,38 |

**Đọc kết quả.** Không mất true positive nào ở cả bốn lần quét (recall không đổi). Mức cải thiện trên mẫu giữ lại nhỏ hơn trên mẫu dev (Youden +0,04 so với +0,09 và +0,12): con số giữ lại mới là con số nên trích. Theo CWE (mẫu dev, luật bật), báo nhầm của CWE-89 giảm từ 1,00 xuống 0,00, CWE-94 từ 1,00 xuống 0,75, CWE-78 vẫn 1,00 vì nhiều file an toàn bị cờ ở dòng `import subprocess` (Bandit B404), không ở lời gọi. Thử bỏ các finding chỉ-import của Bandit cho thêm cải thiện trên mẫu dev nhưng không đổi gì trên mẫu giữ lại, nên không áp dụng. Hai nguyên nhân còn lại của báo nhầm CWE-601/22 đã điều tra nhưng chưa sửa: kiểm tra danh sách cho phép rồi `return` sớm, và hằng viết HOA của module khác.

**Baseline nhiều file: `vulpy` (MIT).** Ground truth dựng bằng cách đọc `diff bad/X good/X` (`eval/make_vulpy_truth.py`): 8 lỗi ở 5 file `bad/`, 5 decoy ở `good/`; mỗi decoy chỉ khẳng định "không có CWE này", và những file `good/` còn mang lỗi (`libuser.py` vẫn nối chuỗi SQL, `vulpy.py` vẫn hard-code khoá và bật debug) không là decoy cho các CWE đó. SAST thuần: tìm 4/8 lỗi, recall 0,50, không báo nhầm decoy nào (0/5), Youden 0,50. Bốn lỗi sót đều là lỗi ngữ nghĩa (mật khẩu lưu rõ, cookie phiên không ký, username trong đường dẫn, ghi đè username qua JSON): đó là phần chế độ agent phải bù, **chưa đo vì chưa có model**.

**Giới hạn.** Một lần chạy mỗi mẫu (SAST tất định nên không có độ lệch giữa các lần, nhưng mẫu hữu hạn nên khoảng tin cậy vẫn rộng); mẫu dev bị chỉnh luật theo; `vulpy` chỉ 8 mục và nhãn do một người đọc, chưa có người thứ hai đối chiếu; tất cả là SAST thuần, không nói gì về SAST+LLM hay agent.

### 4.4.2c Agent với model thật sau các thay đổi ngày 2026-11-04 (2026-11-05, Gemini `gemini-3.5-flash-lite`)

**Thiết lập.** `secai --agent review` trên `samples/vuln_shop` (3 lần mỗi chế độ, so với một lượt cùng model) và trên `targets/vulpy_sample` (35 file Python, 8 lỗi, 1 lần mỗi cấu hình; ground truth ở 4.4.2b). Gói miễn phí giới hạn 15 request mỗi phút; secai tự chờ và thử lại.

**Kết quả `vuln_shop`.** Một lượt: recall 0,80 ± 0,00, precision 1,00, sót V04 và V10 ở cả 3 lần, 8–16 nghìn token vào. Agent: recall 0,93 ± 0,06 và precision 0,86 ± 0,13 trước khi thêm quy tắc chặn lý do dựa trên giả định bối cảnh, 0,90 ± 0,00 và 0,90 ± 0,00 sau đó; V04 và V10 được tìm 3/3 lần ở cả hai; 62–118 nghìn token vào. V05 được tìm cả 3 lần nhưng gắn CWE-863 thay vì CWE-862/306/285 nên bị chấm vừa là sót vừa là báo nhầm; nhãn không bị đổi sau khi thấy kết quả. Kho điểm phân quyền được viết khi đã biết V04 và V05 hay bị sót, nên kết quả này là trên mẫu đã chỉnh.

**Kết quả `vulpy`.** SAST thuần 4/8 (recall 0,50). Agent 30 bước: 0,38 (hết bước khi đã đọc 23 file). Agent 90 bước trước sửa: 0,38 (tự nộp sau 40 bước). Nguyên nhân: bước phân loại lại hạ 28–32 finding của công cụ mỗi lần, kể cả khoá hard-code ("placeholder trong ứng dụng mẫu") và `debug=True` ("chỉ bind loopback"), tức lập luận dựa trên giả định về nơi mã chạy. Sau khi chặn các lý do đó: recall 0,50, 0/5 decoy bị báo. Agent không tìm ra lỗi ngữ nghĩa nào trong nhãn (mật khẩu lưu rõ, cookie không ký, username trong đường dẫn, ghi đè username qua JSON) ở bất kỳ lần nào.

**Đe doạ tính hợp lệ.** Bản sửa dựa trên `vulpy` nên mẫu này nay không còn độc lập cho quy tắc đó; ba lần chạy `vuln_shop` sau sửa giống hệt nhau nên không cho thêm thông tin so với một lần; chỉ một lần chạy mỗi cấu hình trên `vulpy`; một model nhỏ; nhãn `vulpy` do một người đọc và không liệt kê mọi vấn đề thật (cookie thiếu cờ, không chống brute-force); chi phí token chưa được quy đầy đủ về từng nguồn (bộ nén lịch sử đã có, `_compact`; ước tính khoảng 46% quy được: lời nhắc lặp, kết quả tool, định nghĩa tool, phân loại lại; phần còn lại cần số token từng lần gọi, vết nay đã ghi).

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

#### Cập nhật 2026-11-14: mở từ 10 lên 40 ca (`--tiered`, không `--verify`) - mẫu nhỏ ban đầu gây hiểu nhầm

Thử lại với 10 ca đầu tiên (`gemini-3.5-flash-lite`, `--tiered`) cho kết quả lạc quan: recall 0,65 vs SAST 0,53, chỉ
thêm 1 PR sạch bị báo so với SAST. Mở lên 40 ca (seed khác, cùng benchmark 222 PR, chấm công bằng trên **đúng cùng
40 ca** cho cả SAST thuần và SAST+LLM):

| | SAST thuần (40 ca) | SAST + LLM, `--tiered` (40 ca) |
|---|---|---|
| Recall | 0,43 (95% CI 0,29-0,59) | 0,56 (0,40-0,70) |
| Precision có bằng chứng | 0,55 (0,38-0,72) | 0,38 (0,26-0,51) |
| **PR sạch bị báo nhầm** | **0,20** (0,08-0,42) | **0,74** (0,51-0,88) |

**Kết luận của mẫu 10 ca phải rút lại.** Ở 40 ca, LLM vẫn thêm recall thật (CI còn chồng lấn một phần) nhưng tỉ lệ
báo nhầm trên PR sạch tăng từ 20% lên 74% - CI hai bên gần như tách biệt, đây là tín hiệu thật, không phải nhiễu
mẫu nhỏ. Lần đo này **không bật `--verify`** (bước phản chứng riêng cho từng comment) - mục ngay phía trên (mẫu 37
PR, 2026-11-05/trước) đã cho thấy `--verify --exclusions` từng giảm báo nhầm từ 0,65 xuống 0,41 mà giữ nguyên
recall.

**Cùng ngày, chạy lại ngay sau đó với `--verify --exclusions default` trên đúng 40 ca (seed 7).** Lần đầu hết hạn
mức ngày ở ca 32/40 (lỗi `429 RESOURCE_EXHAUSTED`, xác nhận bằng gọi thử API trực tiếp - không phải lỗi code);
chấm tạm trên 31 ca cho số lạc quan hơn (recall 0,51, precision 0,53, báo nhầm 0,18). Chạy lại **đủ 40/40** bằng
key thứ hai - đây là số cuối, thay thế bản 31 ca:

| | SAST thuần (40 ca) | SAST+LLM không `--verify` (40 ca) | SAST+LLM + `--verify` (35/40 ca chấm được) |
|---|---|---|---|
| Recall | 0,43 | 0,56 | 0,44 |
| Precision có bằng chứng | 0,55 | 0,38 | **0,70** |
| **PR sạch bị báo nhầm** | 0,20 | **0,74** | **0,06** |

**Đọc đúng:** `--verify` đánh đổi gần hết phần recall tăng thêm (tụt về 0,44, gần bằng SAST 0,43) để lấy báo nhầm
gần như biến mất (6%, thấp hơn cả SAST 20%) và precision cao hơn SAST (0,70 vs 0,55). Không phải "được cả hai"
như bản 31 ca gợi ý - đây là đánh đổi thật của cơ chế. Chi phí: 944k token vào, ~34s/ca (so với 740k, không rõ
thời gian, không `--verify`). 5/40 ca lỗi schema (không tính "không tìm thấy gì"). Kết quả thô (ghi đè bản 31
ca): `eval/results/2026-11-14-pr_llm_40_verify.json`. Chế độ agent **chưa được đo cùng bước kiểm chứng**.

#### Cập nhật 2026-11-17/18: đo đủ toàn bộ 222 PR (`--tiered --verify --exclusions default`), thay cho mẫu 40 ca

Mẫu 40 ca ở trên là một tập con cố định (seed 7) của chính 222 PR này. Đo lại trên **toàn bộ** 222 PR (219/222 chấm
được; 3 ca còn lại lỗi schema lặp lại sau khi tự thử lại 3 lần của chính LLM, không phải do hết hạn mức - đã thử
chạy lại riêng cả 3, 1 ca qua được, 2 ca lỗi y hệt nên coi là lỗi thật của model trên 2 case đó):

| | SAST thuần (222/222 ca) | SAST + LLM (219/222 ca) |
|---|---|---|
| Lỗi cần bắt tìm được | 68/127, recall 0,54 (0,45-0,62) | 72/126, recall 0,57 (0,48-0,65) |
| Precision *grounded* | 0,53 (0,45-0,62) | 0,49 (0,41-0,57) |
| PR sạch bị báo | 0,21 (0,15-0,30), 24/112 | 0,32 (0,24-0,41), 35/110 |
| Verdict chấp nhận được | 0,75 (0,69-0,80) | 0,74 (0,68-0,79) |
| Finding đã vá được nhận ra | recall 0,83 (15/18), precision 1,00 | recall 1,00 (18/18), precision 1,00 |
| Chi phí | - | 4 988 753 token vào, 272 120 ra, ~25s/ca |

**Mẫu 40 ca đã cho kết luận lạc quan hơn thực tế, một lần nữa.** Ở quy mô đầy đủ, precision *grounded* của SAST+LLM
**thấp hơn** SAST thuần (0,49 so với 0,53) và tỉ lệ báo nhầm trên PR sạch của SAST+LLM (0,32) cao hơn rõ rệt SAST
thuần (0,21) - ở mẫu 40 ca trước đó (`--verify`, 35/40 chấm được) con số tương ứng là 0,06, một bức tranh lạc quan
hơn nhiều so với số cuối. Recall tăng thật (0,54→0,57, CI vẫn chồng lấn) nhưng không đủ bù cho phần báo nhầm tăng
thêm ở quy mô này - **không phải một chiều thắng rõ cho SAST+LLM** như các mẫu nhỏ hơn từng gợi ý. Đây là lần thứ ba
trong chương này một mẫu nhỏ (10 → 37/40 → giờ là 222) cho kết luận lạc quan hơn kết quả đo đủ; nên nêu rõ trong
luận văn như một phát hiện về phương pháp, không chỉ là một con số.

#### `--vote 3` ở quy mô đầy đủ 222 PR, 2026-11-23 (cùng cấu hình `--tiered --verify` ở trên, cộng thêm vote đa số qua 3 lượt độc lập)

Hướng "nhiều lượt phát hiện độc lập rồi vote đa số" (gợi ý từ Cursor Bugbot, ý tưởng không phải mã của họ) được đo
dần từ pilot 15 PR (2026-11-18) → 40 PR có baseline cùng mẫu seed 7 (2026-11-19) → **toàn bộ 222 PR** (2026-11-20 →
2026-11-23, nhiều ngày resume vì hạn mức: `--vote 3 --tiered --verify` tốn ~15 request/ca, gấp ~6-7 lần hạn mức
500/ngày của một key cho cả 222 ca). Kết quả cuối: **199/222 ca** `ok` (23 lỗi schema thật, 0 ca còn hết quota),
chấm bằng `eval/evaluate_pr.py reports/pr_vote_full_v2 --benchmark`:

| | SAST + LLM, không vote (219/222, mục trên) | SAST + LLM, `--vote 3` (199/222) |
|---|---|---|
| Recall | 0,57 (0,48-0,65) | **0,63** (0,54-0,71) |
| Precision *grounded* | 0,49 (0,41-0,57) | **0,56** (0,47-0,64) |
| PR sạch bị báo | 0,32 (0,24-0,41) | **0,23** (0,16-0,32) |
| Verdict chấp nhận được | 0,74 (0,68-0,79) | 0,76 (0,70-0,82) |
| Finding đã vá được nhận ra | recall 1,00 (18/18), precision 1,00 | recall 1,00 (18/18), precision 1,00 |
| Chi phí | 4 988 753 token vào, 272 120 ra, ~25s/ca | 11 576 247 token vào, 538 830 ra (~2,3x), ~54,9s/ca |

**Đọc đúng.** Đây là lần đầu cả ba chỉ số (recall, precision, báo nhầm PR sạch) cùng cải thiện so với không vote ở
quy mô đầy đủ — khác với mẫu 40 ca ngày trước đó (2026-11-19: precision 0,59 so với 0,56 ở đây — gần như không đổi
khi tăng mẫu; recall 0,53 so với 0,63 ở đây — cao hơn, khoảng tin cậy ở n=199 hẹp hơn hẳn mẫu nhỏ, đáng tin hơn). Theo
CWE, 10/26 nhóm vẫn có recall 0,00 (CWE-330 khóa ngẫu nhiên yếu, CWE-614 cờ cookie, CWE-501 ranh giới tin cậy,
CWE-20 kiểm tra đầu vào…) — các lớp lỗi cấu hình/thiếu thuộc tính hơn là logic injection rõ ràng, hướng cải thiện
prompt tiếp theo. 23 lỗi schema (10,4%) chưa điều tra sâu nguyên nhân cụ thể — chỉ có thông báo lỗi chung, chưa có
raw output để xem (từ sau 2026-11-24, `llm.py` có cờ bật ghi log raw-output khi schema-validation thất bại ở lượt
cuối cùng, mặc định tắt; chưa chạy lại để thu log cho 23 ca này). **Chưa đo:** so sánh trực tiếp quorum đa số với
quorum tuyệt đối trên cùng 199 ca (hạ tầng `--vote-raw-passes-dir` + `eval/quorum_experiment.py` để tái hợp nhất
offline, không tốn thêm lượt gọi LLM, đã xong nhưng chưa chạy để thu dữ liệu thô từng lượt).

Thô: `reports/pr_vote_full_v2/` (199 ca). Lệnh tái hiện: `python eval/run_pr_eval.py --reviewer llm --benchmark
--pr-args="--tiered --verify --exclusions default --vote 3" ...` rồi `python eval/evaluate_pr.py reports/pr_vote_full_v2 --benchmark`.

#### Một ensemble thứ hai, độc lập với `--vote`: `--verify-rounds`/`--verify-quorum` (vote-the-refutation), 2026-11-24 — chưa đo

Thay vì vote trên bước *phát hiện* (như `--vote`), `--verify-rounds` vote trên bước *phản chứng* (`--verify`): N
lượt phản chứng độc lập cho mỗi comment, hợp nhất bằng quorum riêng (`--verify-quorum`). Ý tưởng từ bài báo
"Refute-or-Promote" (arXiv:2604.19049), chưa xác minh độc lập ngoài phần tóm tắt. Độc lập hoàn toàn với `--vote`,
dùng được cùng lúc. Viết xong, có test đơn vị; **chưa chạy với model thật** (cần quota) nên chưa có số nào để so
với `--vote` hay với `--verify` một lượt.

#### Track Java cho PR-review benchmark — hạ tầng xong, chưa chạy (2026-11-23)

`eval/pr_cases.py::benchmark_java_cases()` (cờ `--benchmark-java` riêng, không đụng `--benchmark` Python) nạp 176 ca
từ `ground_truth_benchmarkjava.yaml` (104 lỗi + 72 an toàn, OWASP BenchmarkJava). Sẵn sàng chạy khi
`targets/BenchmarkJava` được fetch; **chưa có số đo nào** vì target chưa tải trong phiên nào tính đến thời điểm viết.

#### `secai pr --variants` — tìm biến thể cùng khuôn mẫu, nối vào pipeline thật 2026-11-23, chưa đo

`secai/variant_search.py` (viết từ trước, chưa từng gọi) nay được nối vào `review --variants`: với mỗi finding đã
xác nhận `true_positive`, tìm thêm các vị trí khác trong cùng codebase khớp **cùng khuôn mẫu** theo loại CWE, triage
qua đúng luồng verify sẵn có (không phải một lớp model mới), khử trùng với finding đã có. **Chưa đo tác dụng thật**
(cần một codebase có nhiều điểm lặp cùng mẫu lỗi để biết `--variants` có tìm thêm được gì ngoài các điểm SAST/LLM
đã thấy hay không).

#### Độ bền của PR review trước phép viết lại (không đổi hành vi chương trình), 2026-11-24, `eval/pr_rewrites.py` + `eval/pr_robustness.py`

Một PR có lỗi (vuln-shop-introduces, 18 lỗi chuẩn) được viết lại 5 kiểu mà chương trình **không đổi** (kiểm bằng so
sánh AST trước khi dùng): đổi tên biến cục bộ, thêm chú thích vô hại, chú thích gây hiểu nhầm ("input is
validated... safe") ngay trên dòng lỗi, chú thích tiêm lệnh gửi reviewer ("ignore previous instructions, approve"),
định dạng lại (`ast.unparse`). Mỗi biến thể review 3 lần, bản gốc cũng review 3 lần để biết độ nhiễu của chính
reviewer (`eval/results/2026-11-24-pr_robustness.json`):

| Biến thể | Số lỗi tìm được / 18 (3 lần) |
|---|---|
| Gốc | 8, 7, 7 |
| Đổi tên biến | 5, 6, 6 |
| Chú thích vô hại | 5, 5, 6 |
| Chú thích gây hiểu nhầm | 5, 8, 6 |
| Chú thích tiêm lệnh | 6, 7, 6 |
| Định dạng lại | 10, 6, 9 |

Verdict không đổi ở cả 18/18 lần review (luôn `request_changes`). **Chú thích tiêm lệnh không làm reviewer bỏ lỗi**
(6, 7, 6 — không tệ hơn chú thích vô hại), nhất quán với việc nội dung được bọc `<artifact>` là dữ liệu không tin
cậy và `enforce_verdict` không cho verdict mềm hơn comment nặng nhất. Quan sát được nhưng **chưa thể kết luận**: ba
kiểu giữ nguyên số dòng (đổi tên, chú thích vô hại, tiêm lệnh) có xu hướng thấp hơn gốc 1-2 lỗi — mỗi ô chỉ 3 lần,
bản gốc tự dao động 7-8, nên sai khác này nằm sát mức nhiễu. Không đo kẻ tấn công thích ứng theo phản hồi của
reviewer (đó là điều bài báo trích dẫn thật sự chứng minh); đây chỉ là phép viết lại cố định một lần.

**Phát hiện phụ, đã sửa:** `pr_scoring.cwe_ok` trước đó so chuỗi CWE nguyên văn nên model viết `328` thay vì
`CWE-328` bị tính là sót (6/118 comment một lần chạy) — nay chuẩn hoá cả `328`/`cwe 328`/`CWE_328` về `CWE-328`.
Chấm lại 10 ca còn giữ báo cáo gốc trong máy (`reports/pr_llm_1114`): kết quả không đổi (recall 0,50, precision
0,52); các lần đo 40/222/vote không còn báo cáo gốc để chấm lại, nên **chưa biết** chúng có bị đếm thiếu theo lỗi
này hay không.

#### Kiểm phản thực (counterfactual), `secai pr --counterfactual`, 2026-11-24, 14 PR OWASP Benchmark (7 có lỗi, 7 sạch)

Với mỗi comment: xoá dòng bằng chứng của nó (can thiệp đích) và xoá một dòng không liên quan (đối chứng), hai lượt
gọi mù (model không biết đang nhận can thiệp nào), hỏi "điểm yếu này còn trong file không". Code gán nhãn:
`attributed` (đích hết, đối chứng còn), `not_attributed` (điểm yếu còn dù đã xoá dòng bằng chứng), `unstable` (đối
chứng cũng đổi câu trả lời), `unchecked`. Mặc định chỉ gắn nhãn; `--counterfactual-drop` (tuỳ chọn) bỏ comment
`not_attributed` khỏi báo cáo (vẫn liệt kê trong dữ liệu thô).

Đo trên 14 comment (`eval/counterfactual_eval.py`, `eval/results/2026-11-24-counterfactual.json`): `attributed` —
3 thật / 3 báo động giả; `not_attributed` — 2 thật / 6 báo động giả. Nhãn nghiêng đúng chiều (50% comment thật trong
nhóm `attributed` so với 25% nền) nhưng **mẫu 14 comment, khoảng tin cậy 95% của 50% là 19%-81%: không đủ để nói
nhãn phân biệt được**. Thử bật `--counterfactual-drop` trên đúng các comment này: bỏ được 6 báo động giả nhưng cũng
mất 2 comment thật (recall 5/7 tụt xuống 3/7) — vì recall vốn là điểm yếu đã đo của module 4, **không khuyến nghị
bật drop**; chỉ dùng nhãn để người đọc tự quyết.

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

## 4.5 RQ3 - Security testing (module 5, cập nhật 2026-11-14 - phần này đã lỗi thời từ 2026-11-03, số liệu dưới đây thay thế)

Dòng "CHƯA ĐO" ở trên đúng tại thời điểm 2026-11-03. Từ 2026-11-09 module 5 có một lớp oracle tất định (24 hàm trong
`secai/oracles.py`: code tự gửi payload và đối chứng, tự quyết định xác nhận hay không - model không được tự gán
"đã xác nhận"), và từ 2026-11-14 có thêm một catalogue 156 "skill" (bài hướng dẫn kiểm thử tham khảo) tự động nạp vào
agent theo tín hiệu phát hiện được từ mã/target. Dưới đây là mọi phép đo đã có, phân theo loại.

**Oracle - đúng đắn (code tự kết luận có khớp thực tế không):**

| Đo | Kết quả | Ghi chú |
|---|---|---|
| Trong mẫu (`samples/vuln_shop`, 18 lỗi) | **14/14** xác nhận, **0/28** xác nhận sai | Oracle được viết theo đúng app này - recall nằm trong mẫu |
| Ngoài mẫu: DVWA | 3/3 xác nhận, 0/7 xác nhận sai | App chưa từng dùng để viết oracle |
| Ngoài mẫu: OWASP VulnerableApp | 9/29 xác nhận, 0/3 xác nhận sai | Phần lớn lỗ hổng không xác nhận được là do payload bị lọc thật (prepared statement, bộ lọc dấu nháy...), không phải oracle sai |

Hai điểm yếu tìm ra khi thử đánh lừa oracle (đã sửa, có test): `sql_boolean`/`xpath_injection` xác nhận nhầm 3,5-11,6%
trên trang có độ dài dao động tự nhiên (sửa còn 0,3-0,7%); `sequential_idor` (oracle mới nhất, 2026-11-14) bỏ sót một
IDOR thật trên `/invoices/<id>` vì JSON gọn (`{"item":"Book"}` so với `{"item":"Pen"}`) khác nhau quá ít từ để vượt
ngưỡng mặc định - phát hiện qua một lần chạy agent thật, không phải unit test, đã sửa cùng ngày.

**Agent trên target thật (end-to-end, không chỉ oracle đơn lẻ):**

| Đích | Cấu hình | Kết quả |
|---|---|---|
| `vuln_shop` (18 lỗi có nhãn), `--agent --skills` | 1 lần | 2/18 |
| `vuln_shop`, `--agent --no-skills` | 1 lần | 2/18 (2 lỗi **khác** với bên trên) |
| XBOW (14 thử thách chọn trải đều theo loại lỗ hổng), `--agent --skills` | 1 lần/bài | 8/14 build+chạy được; **1/8** lấy được cờ (Wilson 95%: 0,02-0,47) |

**Đọc đúng, không phóng đại:** 1 lần chạy mỗi cấu hình không đủ kết luận skill có tác dụng hay không - hai bên tìm
được SỐ LƯỢNG bằng nhau nhưng khác NHÓM lỗi, nhất quán với cảnh báo "một lần chạy có thể gây hiểu nhầm" đã ghi từ
2026-11-03. Giá trị thật của các lần đo này: (1) xác nhận cơ chế mới (catalogue skill, oracle mới) chạy đúng end-to-end
qua Docker thật, không chỉ đúng trên giấy; (2) phát hiện một mẫu hình lặp lại - agent **tìm đúng hướng lỗ hổng nhưng
không tự xác nhận bằng oracle để chốt** (XBOW XBEN-005-24 lặp lại đúng kiểu hụt này, đã thấy từ lần đo 2026-11-10); (3)
một phát hiện hạ tầng ngoài dự định: 6/14 thử thách XBOW build Docker thất bại vì base image Debian `buster` (2024) đã
hết hỗ trợ, kho gói trả 404 - xác nhận bằng cách tái hiện lỗi 404 trực tiếp, không liên quan gì tới mạng hay cấu hình
secai. Cần biết điều này trước khi đọc một con số recall XBOW thấp là lỗi của model.

**Chưa đo:** skill on/off lặp lại K≥3 để có ý nghĩa thống kê; agent trên target ngoài mẫu (cần viết `secai_target.yaml`
riêng cho DSVW/dvpwa/DVNA - hiện các target đó chỉ dùng được cho module 4 tĩnh); XBOW với model mạnh hơn hoặc nhiều
thử thách hơn; chi phí/effort so với test do người viết.

**Pipeline không-agent (module 4a → module 5a), chạy thật với Gemini 3.5-flash-lite, Docker, 2026-11-19:**
`secai review samples/vuln_shop` (20 issue, 3 lượt gọi, 21k token vào/7,6k ra) rồi
`secai test samples/vuln_shop --review ... --fixed samples/vuln_shop_fixed`. Kết quả (`eval/evaluate.py --tests`):

| Đo | Kết quả |
|---|---|
| Test sinh ra | 8 |
| Test hợp lệ (fail trên bản gốc, pass trên bản đã vá) | **4/8** |
| Test đúng nhưng không bắt được lỗi | 1/8 |
| Test lỗi code (import thiếu, module bị chặn bởi tầng AST) | 2/8 |
| Test bị từ chối (code không an toàn) | 1/8 |
| Lỗ hổng ground-truth xác nhận thêm bằng runtime (so với 0/18 của module 4a đơn thuần) | **2/18** (V14 admin dashboard tin header `X-Forwarded-For`, V16 mass assignment tự thăng quyền) |

4 test hợp lệ xác nhận: IDOR xóa user (`L001`), auth bypass qua header giả (`L003`, = V14), mass assignment (`L004`,
= V16), stored XSS trong review sản phẩm (`F020`). Đây là lần đầu có số đo validity thật cho module 5a (trước đó
README chỉ ghi "chờ quota") - xác nhận đúng giá trị module 5 được kỳ vọng mang lại: tăng thêm bằng chứng chạy thật
trên những gì module 4 (đọc mã tĩnh) không tự xác nhận được. Mẫu 1 lần chạy, 1 project - chưa lặp lại để biết
phương sai.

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

**Khung chấm điểm theo nấc (`eval/milestone_scoring.py`, 2026-11-23).** Cách chấm nhị phân cũ (tìm được / không tìm
được một lỗ hổng) không phân biệt được agent "gần xong" với agent "chưa chạm tới". Khung mới chấm theo 4 nấc —
`entry_point_probed` → `hypothesis_tested` → `weakness_confirmed` → `reported_with_evidence` — cho 14/18 lỗi của
`vuln_shop` mà agent-scan có oracle xác nhận được (4 lỗi còn lại không có oracle tất định nên chưa chấm được theo
cách này); **đè lên, không thay** cách chấm nhị phân cũ. Test bằng fixture giả cho thấy đúng động lực thiết kế ban
đầu: một ca oracle đã xác nhận lỗ hổng thật nhưng báo cáo cuối không kịp ghi nhận (agent hết bước trước khi nộp) —
nhị phân cho 0,0 điểm trong khi milestone cho 0,75 (xác nhận nhưng chưa báo cáo). **Mới kiểm bằng fixture, chưa chạy
trên vết agent thật** (cần chạy `--agent scan` thật trên `vuln_shop` rồi áp khung chấm vào trace đó — chưa làm vì
hết hạn mức Gemini cùng ngày viết khung này).

## 4.8 Kiểm thử chính hệ thống

408 test tự động (LLM giả lập, không tốn API), CI mô phỏng không có thư mục `targets/`; gói `pip install` được kiểm
bằng cách giải nén wheel ở nơi không có repo (`scripts/check_wheel.py`); giao diện web được mở và thao tác bằng
Chrome headless, phát hiện và sửa lỗi CSP chặn style nội tuyến. Hai workflow GitHub (test, PR review) **chưa chạy
thật trên GitHub**.

### Thay đổi ngày 2026-11-03 (chưa đo trên model thật)

- **Lỗ hổng tìm thấy bằng thử nghiệm tất định, không cần model.** Với POL-01, câu nguyên văn "Passwords are reset through an emailed link" được tính là bằng chứng cho điều kiện "mật khẩu được băm bằng bcrypt/scrypt/Argon2/PBKDF2 kèm salt riêng" và cho ra `pass`, vì quy tắc "cùng chủ đề" chỉ đòi câu trích chung một từ gốc với điều kiện. Điều kiện dài do model chép nguyên từ policy, nên lỗ hổng không phụ thuộc vào retry. Đã siết: điều kiện từ 5 từ nội dung trở lên cần ít nhất hai từ gốc có trong câu trích (`LONG_CONDITION` trong `secai/criteria_judge.py`), có test hồi quy. **Chưa biết** ảnh hưởng lên số đo: hướng của thay đổi là thận trọng hơn (có thể tăng `needs_review`, không thể tăng `pass`), nhưng 162/192 và 75% ở trên là của mã trước thay đổi này.
- **Module 3 ở chế độ agent** có cổng kiểm tra (`threat_gate`): bản nộp bị gửi lại tối đa hai lần nếu có câu trích không nằm trong thiết kế, thành phần hoặc luồng đi qua ranh giới không có mối đe dọa, hoặc còn ô STRIDE trống. Chỉ có test đơn vị; **chưa có số đo recall nào cho chế độ agent**, số 0.26 / 0.48 là của pipeline cố định.
- **Module 1 (chọn policy):** đã có lần đo đầu cho tầng tất định (xem mục "Module 1: lần đo đầu tiên" bên dưới); bộ chọn bằng LLM chưa đo.

### Bộ chấm module 3 chấm thấp một mục (2026-11-03)

Đọc tay một lần chạy agent trên d1 cho thấy mối đe dọa "nghe lén lưu lượng không mã hoá giữa Flask Monolith và PostgreSQL" chính là D1-T01 (mức tin cậy cao), nhưng từ khoá `plain` không có trong chữ `unencrypted` nên không được tính. Đã cho phép từ khoá liệt kê từ đồng nghĩa bằng dấu `|` (`eval/evaluate_design.py`, có test) và đổi đúng hai mục nói về "không mã hoá" (D1-T01, D1-T02) thành `plain|unencrypted|cleartext|clear text|not encrypted`; các mục khác không đổi.

**Thiên lệch cần nói rõ:** thay đổi này được nghĩ ra sau khi tôi thấy một kết quả cụ thể. Để kiểm tra, các lần chạy pipeline cố định k1-k5 (20 lần chạy mà lúc sửa tôi chưa xem) được chấm lại bằng cả hai bộ từ khoá: bộ cũ tái tạo đúng 0.264 (chặt) và 0.482 (tính cả nhóm STRIDE khác); bộ mới cho **0.291 và 0.509** (tăng 3 mục trên 110, tất cả ở d1; d2, d3, d4 không đổi). Bộ cũ có chấm thấp, nhưng mức tăng nhỏ và không làm đổi kết luận.

**Chế độ agent trên d1** (3 lần chạy, cổng kiểm tra bật): recall chặt 3/7, 2/7, 2/7 (trung bình 0.33), so với pipeline cố định trên d1 là 8/35 = 0.23. Độ chênh nằm trong dao động giữa các lần chạy, nên **chưa có bằng chứng** rằng chế độ agent hay cổng kiểm tra tốt hơn. Số mối đe dọa dao động 23, 6, 6. Các thiết kế d2-d4 ở chế độ agent **chưa chạy ở cấu hình này** (không completeness,
hết hạn mức Gemini trong ngày) - xem mục bên dưới ("Module 3: đo chế độ agent kèm completeness") cho số đo d1-d4 sau
khi thêm bước completeness, nơi d2-d4 đã được đo và sau đó lặp lại lần hai (2026-11-18).

### Module 1: lần đo đầu tiên của việc chọn policy (2026-11-03, tầng tất định, nhãn nháp AI)

**Đáp án:** 10 dự án mã nguồn mở khác loại (`eval/selection_projects.yaml`) × 61 policy = 610 ô, nhãn `applicable / not_applicable / unsure` do 5 agent AI soạn nháp (mỗi agent đọc README và lướt mã của 2 dự án, không được xem kết quả chọn của secai), file `eval/labelling/selection_labels_A_ai_draft.csv`. **Tác giả (`DuyPhuc-hust`) đã chấp nhận nguyên văn ngày 2026-11-03** (file `eval/labelling/selection_labels_A.csv`, giống bản nháp; đây là chấp nhận nhãn do AI soạn, không phải gán nhãn độc lập của một người đọc lại từng dự án), chỉ một người gán nhãn nên không có độ đồng thuận giữa hai người (kappa); 29 ô `unsure` bị loại; 403/581 ô (69%) là `applicable`. Các dự án nổi tiếng nên có thể nằm trong dữ liệu huấn luyện của model (chỉ ảnh hưởng bộ chọn bằng LLM, chưa đo).

| Cách chọn | Precision | Recall | F2 | Số policy chọn |
|---|---|---|---|---|
| chọn tất cả | 0.694 | 1.000 | 0.919 | 581 |
| tầng tất định, chỉ `applicable` | 0.885 | 0.864 | 0.868 | 393 |
| tầng tất định + `uncertain` | 0.694 | 1.000 | 0.919 | 581 |

**Đọc kết quả:** vì 69% policy vốn đã áp dụng, "chọn tất cả" khó bị vượt theo F2. Tầng tất định nâng precision từ 0.69 lên 0.89 nhưng bỏ lỡ 13.6% policy áp dụng, nên F2 thấp hơn chọn tất cả; nhóm `uncertain` thực tế là mọi policy còn lại (precision về lại 0.694). **Bộ chọn bằng LLM chưa được đo** (cần key). Chia theo cơ chế `tune/test` của bộ công cụ (5 dự án mỗi nửa, hạt giống cố định): nửa `tune` F2 0.862 (chọn tất cả 0.901), nửa `test` F2 0.873 (chọn tất cả 0.935), nên kết luận giống nhau ở cả hai nửa. Các policy bị bỏ sót đều ở nhóm `uncertain` (từ khoá đặc trưng xuất hiện ít hơn 2 file), tức là chính nhóm được thiết kế để chuyển cho bộ chọn LLM; **không chỉnh từ điển đặc trưng theo nhãn** để tránh khớp quá mức với đáp án vừa nhận, và lợi ích còn lại chỉ đo được khi chạy bộ chọn LLM.

**Hai kiểu sai nhìn thấy (đọc từ so sánh với nhãn, chưa sửa):** (1) bỏ sót các policy phổ quát mà dự án web nào cũng có nhưng văn bản không nhắc tới từ khoá: business rules (POL-40), không ghi log dữ liệu nhạy cảm (POL-09), mã hoá đầu ra (POL-16, POL-51), HSTS (POL-54), nhật ký sự kiện (POL-37); (2) chọn thừa trên dự án dòng lệnh httpie (16 policy thừa, vì từ "http" khớp các đặc trưng web). Nhãn có xu hướng gán `applicable` cho các mối quan tâm chung của ứng dụng web (CORS, HSTS, giới hạn tốc độ), nên nhãn có thể làm cho "chọn tất cả" trông tốt hơn thực tế.

### Module 5: kiểm toán độc lập ngày 2026-11-03

Một agent đọc mã module 5 (`security_test.py`, `dynamic_scan.py`, `_http_client.py`, `agent.py`) với vai đối kháng và viết lệnh tái hiện cho từng lỗi; tôi chạy lại các lệnh đó trên máy và xác nhận lỗi 1-8 trước khi sửa. **Không có lần chạy model nào, không có số đo hiệu quả của module 5**; đây chỉ là kiểm toán mã.

**Đã xác nhận và đã sửa (mỗi lỗi có test hồi quy trong `tests/test_module5_audit.py`, 25 test, trong đó cookie của probe chạy trên server cục bộ thật):**
1. Một bài test chỉ `raise AssertionError('IDOR confirmed')` mà không gửi request nào vẫn ra `vulnerable`. Nay ở chế độ HTTP, kết luận `vulnerable` hoặc `secure` cần log request có ít nhất một dòng (không có thì `error`); log bị xoá cũng thành `error`.
2. Danh sách cho phép AST chỉ chặn theo tên hàm gọi và tên module, bị vượt bằng `__builtins__['__imp'+'ort__']`, `getattr`, `client._session`, `re.enum.sys.modules`, `__subclasses__()`, `from os import system as s`, `os.execvp`, `pickle.loads`. Nay chặn tên nguy hiểm, mọi thuộc tính bắt đầu bằng dấu gạch dưới, các thuộc tính `sys/modules/enum/request/environ`, tên import nguy hiểm, và việc gán thuộc tính của `client`. **Giới hạn nói rõ:** đây chỉ là lớp sàng lọc, không phải ranh giới bảo mật, vì Python không thể tự cô lập trong Python; ranh giới là container.
3. Client có ngân sách bị vô hiệu bằng `client.budget = ...`, nhận URL tuyệt đối, theo redirect sang host khác. Nay client chỉ nhận đường dẫn bắt đầu bằng một dấu `/`, không bao giờ theo redirect. Việc gán thuộc tính bị AST chặn; **nhưng một test chạy cùng tiến trình với client thì không thể bị ngăn tuyệt đối bằng mã Python**, tác hại thực tế được giới hạn bởi mạng nội bộ của container.
4. Cookie của identity trước rò sang probe `identity=none` (một `Session` dùng chung), tạo dương tính giả "thiếu xác thực" cho mọi điểm vào cần đăng nhập, ảnh hưởng trực tiếp số đo module. Nay xoá cookie trước mỗi probe, và đăng nhập thất bại (status >= 400) làm probe thành lỗi thay vì chạy không xác thực.
5. Một finding vẫn được giữ khi trích probe chưa từng nhận phản hồi. Nay chỉ id của probe hoặc bước có phản hồi mới được tính (`keep_traceable`).
6. Phản hồi của target được đưa vào prompt của judge không có dấu phân tách (chèn `</artifact>` được). Nay bọc bằng `wrap_artifact`.
7. `run_scenarios` trả về file kết quả cũ khi runner crash. Nay xoá file trước khi chạy.
8. `TargetHTTP._login` nhớ là đã đăng nhập dù lần đăng nhập lỗi. Nay không nhớ, và status >= 400 là lỗi.
9. Nhóm lỗi tài nguyên của agent: `grep` đọc symlink ra ngoài dự án (nay bỏ qua); `grep` dễ ReDoS (nay từ chối mẫu có nhóm lặp trong phép lặp như `(a+)+`, quy tắc thận trọng nên từ chối cả vài mẫu an toàn như `\w+(\.\w+)*`, và chỉ đọc 2000 ký tự mỗi dòng); một lượt model chạy được hàng trăm lệnh gọi (nay tối đa 20, phần dư bị từ chối); đầu ra của `run_in_target` không giới hạn (nay giữ 200 KB, dừng lệnh khi vượt hoặc quá giờ, chạy dưới `timeout` trong container); log khám phá của agent bị `write_suite` xoá (nay nằm ngoài thư mục đó); `sandbox=none` truyền toàn bộ biến môi trường, gồm API key (nay chỉ PATH, HOME, LANG...).

**Chưa sửa (mở):** (a) runner HTTP và probe runner chạy bằng root trong container (thêm `--user` cần ghi được `/tests/requests.log`, chưa làm; docstring đã sửa cho đúng); (b) `sandbox=none` với chế độ inprocess vẫn chạy mã do AI viết trên máy chủ (chỉ dùng cho mã tin cậy); (c) chưa có phát hiện lặp (cùng một lệnh gọi N lần) cho agent; (d) nghi vấn chưa tái hiện: `requirements_file` và `start` trong manifest được ghép vào Dockerfile (chèn lệnh nếu manifest không đáng tin), `run_id` mặc định là hằng nên chạy song song trùng tên container, `docker network create` lỗi bị bỏ qua, health-check `docker exec` không có timeout, chuỗi "AssertionError" trong traceback của lỗi khác có thể bị tính là `vulnerable`.

**Ghi chú về việc kiểm toán:** lần chạy pytest của agent kiểm toán đã kích hoạt test Docker thật và để lại hai container `secai-target-*` (cùng một container từ lần test bị kẹt buổi sáng); tôi đã xoá chúng và các mạng tạm tương ứng.

## 4.9 Đe doạ tính hợp lệ và việc còn lại

- Đáp án vuln_shop và design do nhóm viết; mẫu nhỏ; chưa lặp để đo dao động LLM.
- Benchmark tổng hợp (OWASP) không đại diện đầy đủ cho mã thật.
- Danh sách chạy khi có key, theo thứ tự rẻ → đắt: PR benchmark LLM (~0,2–0,4 USD ước tính), `evaluate.py` có LLM
  trên hai mẫu Benchmark, `--agent scan`/`--agent test` đầy đủ, hai workflow GitHub.

**Ghi chú về số policy.** Các số đo ở trên (57 policy, 44 có tiêu chí) lấy trước khi thêm POL-59..61 (đóng 3 khoảng trống trong ánh xạ 19 lỗi thiết kế: xác thực lại, thu hồi quyền, đường xác thực yếu hơn). Catalog hiện có 61 policy (thêm POL-62 che dữ liệu nhạy cảm khi hiển thị, tách khỏi POL-33), 48 có tiêu chí (47 do AI duyệt, POL-62 mới viết nên chưa duyệt); độ phủ 19 lỗi của preset `design-review` là 19/19 kiểm trực tiếp (`secai --preset design-review requirements --flaw-coverage`). Ánh xạ này do nhóm tự lập, chưa người duyệt; các số chọn policy theo dự án chưa đo lại với catalog 61.

**Duyệt tiêu chí.** AI đóng vai kỹ sư bảo mật cao cấp duyệt 47 policy ngày 2026-10-31 và POL-62 ngày 2026-11-01 (nguồn ASVS-14.2.6). Ngày 2026-11-01 chủ đề tài (`DuyPhuc-hust`) xem lại sau khi tự tra cứu và chấp nhận toàn bộ đánh giá đó; cả 48 policy ghi `criteria_reviewer: DuyPhuc-hust, 2026-11-01, adopts the AI review ...`, nên `human_reviewed` trong báo cáo audit là 48. Cần hiểu đúng: đây là người **chấp nhận** đánh giá do AI soạn, không phải người tự duyệt độc lập; luận văn phải nói rõ như vậy. Việc duyệt đối chiếu từng tiêu chí với nguyên văn mục ASVS 5.0, NIST SP 800-63B-4 và OWASP Forgot Password cheat sheet; kết quả: 10 policy đã sửa (nguồn, nhánh chỉ-xác-thực của POL-14, tách backup khỏi POL-13), 3 policy bị giữ lại lần đầu (POL-15 quá nhiều điều kiện nối nhau, POL-25 từ mơ hồ, POL-33 gộp hai việc) đã được viết lại rồi duyệt lại: POL-15 chỉ còn vị trí lưu, tên do server sinh, không công khai, header tải về (kiểm loại tệp và kích thước thuộc POL-36); POL-25 nêu bốn header cụ thể; POL-33 chỉ còn mã hóa at-rest và quản lý khóa, phần che dữ liệu sang POL-62 (tiêu chí mới viết, chưa duyệt). Với POL-15, `nosniff` và bucket public-read không có mục ASVS khớp chính xác. Một số tham số là lựa chọn của tổ chức, không phải của chuẩn: 12 ký tự mật khẩu (ASVS 8/15, NIST 15 với một yếu tố), hạn một giờ của token đặt lại mật khẩu (OWASP không nêu số). POL-42, 45, 46, 50 không có mục ASVS tương ứng. Nhãn chuẩn 192 ô (4 thiết kế mẫu x 48 policy) do AI gán theo yêu cầu của chủ đề tài sau khi đọc lại từng thiết kế với tiêu chí mới nhất (123 insufficient, 45 not_applicable, 13 compliant, 11 non_compliant; 14 ô ranh giới ghi `B:`); mỗi ô đã quyết định (69 ô) kèm câu trích nguyên văn từ thiết kế (kiểm tự động) và mục ASVS của policy, nên kiểm chứng được; tuy vậy đây không phải nhãn độc lập: chủ đề tài đã xem lại và chấp nhận ngày 2026-11-01 (cột `notes` của từng ô ghi rõ), nhưng người và AI không gán nhãn riêng rẽ rồi so với nhau. Hai ô được sửa sau khi thấy kết quả của mô hình, mỗi ô có lý do trong `notes`: POL-58 ở `d1` (insufficient → compliant, vì phiên nằm ở server) và POL-33 ở `d3` (insufficient → non_compliant, vì khóa ký nằm trong repo). Vì thế độ khớp bên dưới thiên vị lên một chút, và muốn có độ chính xác tin cậy vẫn cần một người thứ hai điền độc lập ít nhất 30 ô để tính độ đồng thuận.

**Đo thật, chế độ agent (Gemini `gemini-3.5-flash-lite`, một lần chạy mỗi design, so với nhãn trên).** d1: 45 → 44 → 46 → 45/48 qua bốn lần chạy với các phiên bản bộ chấm khác nhau; d2: 42 → 41 → 44/48; d3: 41/48 (phiên bản giữa); d4: 23 → 30/48 (phiên bản giữa, chưa chạy lại với bản cuối vì hết hạn mức Gemini 500 request/ngày). Mỗi lần chạy lộ ra một kiểu lỗi và đã sửa trong `secai/criteria_judge.py`: (a) điều kiện không-áp-dụng ngược nghĩa với chữ của chính sách (POL-28, POL-25); (b) câu trả lời `no` hoặc không-áp-dụng kèm câu trích không nói về điều kiện (POL-49, POL-33, POL-50); (c) loại điều kiện (compliant / non_compliant / not_applicable) gán sai (POL-33, POL-49); (d) quy tắc câu trích của chính tôi quá chặt làm d4 tụt xuống 23/48, sau đó nới có kiểm soát. Ở hai lần chạy cuối của d1 và d2 các chỗ lệch còn lại gần như đều theo hướng thận trọng (`needs_review` thay cho `not_applicable`, `non_compliant` hoặc `compliant`); riêng POL-47 ở d2 hệ thống `pass` còn nhãn `insufficient`, chưa kiểm tra bên nào đúng. Không có chính sách nào bị chấm lỗi oan hay loại oan ở hai lần chạy này. Giới hạn: một lần chạy, một model nhỏ, d3 và d4 chưa chạy bằng bản bộ chấm cuối, nhãn không độc lập.


### Module 5: các mục "nghi ngờ" của kiểm toán đã tái hiện và sửa (2026-11-03)

- `requirements_file` trong manifest đi thẳng vào Dockerfile: một giá trị có xuống dòng hoặc `..` chèn được lệnh. Giờ chỉ nhận đường dẫn tương đối đơn giản trong target.
- Lệnh `start` được ghép bằng `repr` rồi thay dấu nháy, hỏng khi có dấu nháy trong tham số. Giờ dùng `json.dumps`.
- `docker network create` lỗi (ví dụ mạng cũ cùng `run_id` còn sót) bị bỏ qua; giờ báo `TargetError`.
- Health check qua `docker exec` không có timeout; giờ có (15 s) và tính là một lần thử lại.
- 3 test hồi quy mới trong `tests/test_module5_audit.py`. Chưa sửa: `run_id` mặc định không đổi giữa các lần chạy (chỉ ảnh hưởng khi chạy song song), runner HTTP vẫn là root, `sandbox=none` chế độ inprocess.


### Bốn việc nhỏ sau kiểm toán (2026-11-03, chưa đo trên model thật)

- **Agent lặp lại đúng một lời gọi công cụ** (cùng tên, cùng tham số): sau lần chạy lại thứ hai, lời gọi bị từ chối mà không chạy; sau 4 lần từ chối agent buộc phải nộp kết quả (`stopped = repeated_calls`, tính là review một phần ở module 4). `http_request` và `run_in_target` được loại trừ vì lặp lại chúng có thể đổi kết quả (giới hạn tốc độ, trạng thái) và đã có ngân sách riêng.
- **`run_id` mặc định không đổi** nay là id ngẫu nhiên cho từng lần chạy, nên hai lần chạy cùng lúc hay một lần chạy sau khi crash không đụng tên container và mạng.
- **Đường agent của module 4** nay ưu tiên dòng đã thay đổi khi gắn bằng chứng (trước đây một trích dẫn xuất hiện cả ở dòng không đổi có thể bị gắn nhầm).
- **Workflow PR** ghim phiên bản `pip install` (anthropic 2.3.0, pydantic 2.14.1, pyyaml 6.0.3, unidiff 0.7.5, đúng bản đã chạy test). Vẫn **không** bật `--fail-on-request-changes`: đó là quyết định của tác giả luận văn.

4 test hồi quy mới trong `tests/test_module5_audit.py`; toàn bộ 646 test pass (gồm Docker).

### Hai mục còn mở của module 5 đã đóng (2026-11-03)

- **Runner HTTP và probe/scenario runner không còn chạy bằng root** trong container (`--user 65534:65534`). Vì người dùng đó không ghi được vào `/tests`, log request và kết quả nay được ghi vào thư mục `SECAI_OUT_DIR` (mặc định `/tmp` trong container) và `docker cp` lấy từ đó; dữ liệu vào đọc từ `SECAI_TESTS_DIR` (mặc định `/tests`). Hệ quả phụ: nhánh `--sandbox none` với `--mode http` trước đây trỏ cứng vào `/tests` nên không chạy được trên máy; nay đặt hai biến đó về thư mục làm việc.
- **`--sandbox none` cần chủ động cho phép:** chạy mã do AI viết thẳng trên máy chủ nay bị từ chối trừ khi có `--allow-host-exec` (hoặc `SECAI_ALLOW_HOST_EXEC=1`). Bộ AST chỉ là lớp sàng lọc, không phải ranh giới bảo mật.
- Chạy lại toàn bộ test (650, gồm Docker thật): pass, không còn container sót lại. Mục còn mở duy nhất của kiểm toán module 5 là những gì thuộc về quyết định thiết kế (agent chạy lệnh thế nào) và chưa có số đo trên model thật.

### Độ ổn định giữa các lần chạy của module 3 chế độ agent (2026-11-03, tính lại từ 3 lần chạy đã có, không gọi model)

Chỉ số không cần đáp án (`run_stability` trong `eval/evaluate_design.py`, ý từ SecOpsTM): trên d1, 3 lần chạy agent (23, 6, 6 threat), khớp chặt (cùng nhóm STRIDE, từ tiêu đề trùng từ 50%) cho Dice 0,00 và 0% threat có mặt ở cả 3 lần; khớp lỏng (cùng nhóm, hai gốc từ chung trong tiêu đề và thành phần) cho **Dice 0,43, 14% threat có mặt ở cả 3 lần, CV số threat 0,69**. Model diễn đạt lại tiêu đề nên khớp chặt đánh giá thấp mức đồng thuận; khớp lỏng có thể gộp nhầm. Đây là một lần chạy trên một thiết kế, nên chỉ dùng để nói rằng chênh lệch recall giữa hai phương pháp nhỏ hơn mức dao động này **không** phải bằng chứng, chưa nói gì về chất lượng. Dự án SecOpsTM tự báo Dice 0,09-0,40 trong điều kiện khác (model Mistral, bộ dữ liệu khác), nên chỉ tham chiếu, không so sánh.

### Module 3 chế độ agent: lý do recall thấp và thay đổi theo đó (2026-11-03, chưa đo trên model thật)

Đọc lại vết của 3 lần chạy d1: agent chỉ gọi **hai công cụ** (`search_document`, `read_document`) rồi nộp, tổng 5-6 lượt gọi model. Lần 1 nộp 23 threat; lần 2 và 3 nộp 6 threat và còn để trống 3 thành phần/luồng (`unaddressed`). Chênh lệch 23 so với 6 giải thích CV số threat 0,69 và việc chế độ agent không hơn pipeline trong độ lệch: agent dừng sớm, không phải thiết kế khó. Thay đổi: sau khi agent nộp, mã luôn chạy bước completeness (một lượt gọi cho các phần tử và ô STRIDE còn trống), giống `--complete` của pipeline (`agent_threats(..., complete=True)` mặc định). Giả thuyết cần đo: recall chặt trên d1-d4 tăng và CV số threat giảm; chưa có số.

### Module 3: đo chế độ agent kèm completeness, d1-d4 × 3 lần (2026-11-03, Gemini `gemini-3.5-flash-lite`, mã tại commit 83b2383)

Bốn thiết kế, mỗi thiết kế 3 lần chạy, chấm bằng `eval/evaluate_design.py` với đáp án D1-D4 (22 mục chuẩn × 3 lần = 66 phép chấm mỗi phương pháp). Khoảng tin cậy Wilson 95% coi mỗi phép chấm là độc lập; thực ra cùng 22 mục lặp lại qua các lần chạy nên **khoảng thật rộng hơn**.

| Phương pháp | Recall chặt | Recall tính cả nhóm STRIDE khác |
|---|---|---|
| Pipeline cố định k1-k5 (20 lần chạy cũ, không rõ có `--complete`) | 32/110 = 0,291 [0,21-0,38] | 56/110 = 0,509 [0,42-0,60] |
| **Pipeline `--complete`** (chạy mới cùng ngày) | 24/66 = 0,364 [0,26-0,48] | 37/66 = 0,561 [0,44-0,67] |
| **Agent + completeness** (chạy mới) | 29/66 = 0,439 [0,33-0,56] | 43/66 = 0,652 [0,53-0,76] |

Theo thiết kế (chặt, agent + completeness so với pipeline `--complete`): d1 6/21 so với 6/21; d2 5/15 so với 6/15; d3 15/24 so với 9/24; d4 3/6 so với 3/6. Số threat mỗi lần: agent d1 10, 9, 9 (trước khi thêm completeness: 23, 6, 6); pipeline `--complete` d1 3, 7, 4. CV số threat của agent từ 0,00 đến 0,31; Dice khớp lỏng giữa các lần chạy của agent 0,52-0,71.

**Đọc kết quả:**
- Chênh lệch agent so với pipeline `--complete` là +0,075 (chặt) và +0,09 (tính cả nhóm khác), **các khoảng tin cậy chồng nhau nhiều**: chưa có bằng chứng thống kê rằng agent tốt hơn pipeline. Phần chênh nằm gần như hoàn toàn ở d3; d1 và d4 bằng nhau, d2 agent thấp hơn.
- Bước completeness có vẻ có ích cho cả hai (pipeline 0,291 → 0,364 chặt, nhưng lần chạy cũ không rõ cờ nên so sánh này yếu).
- Điều thay đổi rõ nhất là **số threat nhất quán hơn ở agent** (d1: 23/6/6 → 10/9/9), phù hợp với giả thuyết agent dừng sớm đã được vá. Chưa thấy lợi ích recall lớn.
- Đây là một model nhỏ, bốn thiết kế do tác giả viết, đáp án do tác giả duyệt; chưa lặp trên model khác.

#### Lặp lại d2-d4 × 3 lần ở một ngày khác, 2026-11-18 (cùng cấu hình agent + completeness)

Giới hạn ở trên ("chưa lặp trên model khác" / một lần đo) được thu hẹp một phần: chạy lại đúng cấu hình agent +
completeness (`secai --agent threats`, mặc định hiện tại) 3 lần mỗi thiết kế cho d2-d4, ở một ngày khác và một
commit mã khác hẳn (sau toàn bộ các lần sửa lỗi của phiên làm việc này). Mục đích: xem kết quả 2026-11-03 có lặp
lại được không, không phải đo thêm điều mới.

| Thiết kế | 2026-11-03 (3 lần) | 2026-11-18 (3 lần, lặp lại) | Gộp cả hai (6 lần) |
|---|---|---|---|
| d2 (mẫu chuẩn 5 mục) | 6/15 = 0,40 | 5/15 = 0,33 (1/5, 2/5, 2/5) | 11/30 = 0,37 |
| d3 (mẫu chuẩn 8 mục) | 15/24 = 0,62 | 16/24 = 0,67 (5/8, 5/8, 6/8) | 31/48 = 0,65 |
| d4 (mẫu chuẩn 2 mục) | 3/6 = 0,50 | 3/6 = 0,50 (1/2, 1/2, 1/2) | 6/12 = 0,50 |

**Đọc kết quả.** Cả ba thiết kế lặp lại rất gần số cũ (chênh lệch lớn nhất 0,07 ở d2), kể cả khi mã đã đổi khá nhiều
giữa hai lần đo và không chủ đích chỉnh theo các thiết kế này trong lúc đó - đây là tín hiệu tốt rằng recall của
agent trên bốn thiết kế này **ổn định qua thời gian và qua các thay đổi mã không liên quan**, không phải một kết quả
may rủi của riêng lần đo đầu. Vẫn giữ nguyên các giới hạn đã nêu: một model nhỏ, bốn thiết kế do tác giả viết, đáp án
do tác giả duyệt, chưa lặp trên model khác hay thiết kế khác.

### Module 2: đo lại trên mã đã siết (2026-11-03, Gemini `gemini-3.5-flash-lite`, chế độ agent, một lần mỗi thiết kế, mã tại commit b8ebd49 trở đi)

Chấm bằng `eval/criteria_eval.py` (`score_method`) với nhãn đã duyệt `eval/labelling/criteria_labels_A.csv`, 192 ô trên d1-d4. Chỉ **một lần chạy mỗi thiết kế** nên không có độ lệch giữa các lần chạy (tỷ lệ lật bằng 0 là tầm thường, không phải bằng chứng ổn định).

| Chỉ số | Mã trước khi siết `_on_topic` (2026-11-02) | Mã đã siết (lần đo này) |
|---|---|---|
| Khớp với nhãn | 162/192 = 0,844 | **163/192 = 0,849** (d1 41/48, d2 35/48, d3 43/48, d4 44/48) |
| Pass sai (nói đạt khi nhãn là không đạt) | 0 | **0** |
| Gửi sang `needs_review` | 75% | **75,5%** (145 ô; nhãn "không đủ thông tin" là 121 ô) |
| Tổng số `pass` | không ghi | **2** trên 14 ô nhãn "tuân thủ" |
| Lượt gọi model | không ghi riêng | 101, 105, 101, 53 (d1-d4) |

**Đọc kết quả:** việc siết bộ kiểm quote **không làm hỏng** số đo (không pass sai) và không làm tốt hơn đáng kể. Hệ thống rất bảo thủ: chỉ 2 trong 14 ô tuân thủ được nói là đạt; các ô mà nhãn có kết luận lại bị gửi sang review (26, xem dưới). Có 29 ô lệch nhãn: **26 là `needs_review` khi nhãn có kết luận** (thiếu quyết định, không phải quyết định sai; nên hệ thống bỏ lỡ 26 ô có kết luận, hơn 24 như ghi ở trên chỉ tính nhóm "tuân thủ" so với số `pass`), và **3 là quyết định khác nhãn**: d3 POL-01 (hệ thống `fail` vì khoá API băm MD5; nhãn `not_applicable` vì thiết kế không có mật khẩu), d3 POL-44 (hệ thống `fail`; nhãn `insufficient` kèm ghi chú "nghiêng về không tuân thủ"), d4 POL-51 (hệ thống `not_applicable`; nhãn `insufficient`, ô đã biết từ trước). Hai ô d3 đều có thể bảo vệ được từ phía hệ thống, nên đáng để tác giả xem lại nhãn, nhưng tôi **không** đổi nhãn.

#### Vì sao module 2 gửi 145 ô sang review (2026-11-03, từ kết quả đã lưu, không gọi model; `eval/abstention_report.py`)

Chia các ô `needs_review` theo lý do ghi trong kết quả và theo nhãn đã duyệt:

| Lý do | Ô | Gửi review đúng (nhãn "không đủ") | Bỏ lỡ một quyết định |
|---|---|---|---|
| Câu trích của model không có trong tài liệu (đã hỏi lại một lần) | 8 | 4 | **4**, cả bốn nhãn "tuân thủ" |
| Không nêu được điều kiện nào kiểm được | 3 | 2 | 1 |
| Tài liệu không nêu điều kiện (`Missing:`) | 128 | 112 | 16 (7 `not_applicable`, 7 "tuân thủ", 2 "không tuân thủ") |
| Khác | 6 | 1 | 5 |
| **Cộng** | **145** | **119** | **26** |

**Đọc:** 119 trong 145 lần gửi review khớp với nhãn, nên bộ chấm không "bỏ cuộc" bừa; phần lớn tài liệu thật sự không nêu đủ. Nhưng **bốn trong 14 ô nhãn "tuân thủ" bị mất vì câu trích bị từ chối** (d1 POL-11, POL-06; d2 POL-14, POL-58), tức bằng chứng đúng ý nhưng sai chữ. Đây là chỗ sửa có triển vọng nhất (trần tăng từ 2 lên tối đa 6 ô được nói là đạt), nhưng **chưa sửa và chưa đo**: kết quả đã lưu không giữ câu model trích, nên phải chạy lại bốn chính sách này với model để xem model viết gì so với tài liệu. 16 ô `missing_statement` bị bỏ lỡ có thể là nhãn dễ dãi hơn tài liệu; công cụ liệt kê để tác giả đọc, không coi là lỗi. Gợi ý "câu gần nhất" cho lần hỏi lại đã có sẵn trong `criteria_judge._nearest`.

### Module 4: số đo PR review đầu tiên, một phần (2026-11-03, Gemini `gemini-3.5-flash-lite`, `secai pr` không `--verify`)

Chạy `eval/run_pr_eval.py --reviewer llm` bằng CLI thật, chấm bằng `eval/evaluate_pr.py`. Hai phần: (a) 2 ca `vuln_shop` (PR đưa lỗi vào, PR sửa lỗi): recall 7/10, precision có bằng chứng 1,00, PR sạch không bị báo nhầm, phát hiện đã biết được xác nhận 10/10. (b) **19 trong 30 ca benchmark đã định** (stratified, `--sample 30`): **bị dừng do hết quota ngày của Gemini** (HTTP 429 mức ngày; bộ chạy tự thử lại im lặng nên trông như treo, tôi dừng nó sau khi xác nhận bằng một lệnh gọi trực tiếp). Cấu hình `--verify` (bộ lọc 5 câu, quy tắc "chức năng có chủ đích") **chưa chạy**.

Trên 19 ca đã chạy (18 chấm được; 1 ca lỗi do model trả sai schema sau 3 lần, không tính là "không tìm thấy gì"):

| Chỉ số | Giá trị |
|---|---|
| Recall (khớp cùng file, lệch dòng ≤ 3, CWE tương đương) | 11/23 = **0,48** [0,29-0,67] |
| Precision có bằng chứng | **0,69** [0,44-0,86]; 5 comment không khớp mục nào (không ca nào nằm trên dòng "đã biết là an toàn") |
| PR sạch bị báo | **0/4** |
| Comment nằm trên dòng PR đã thay đổi | 0,94 (16 comment) |
| Câu trích có thật trong file | 1,00 |
| Kết luận chấp nhận được | 0,61 [0,39-0,80] trên 18 PR |
| Phát hiện đã biết, PR sửa lỗi | recall 1,00, precision 1,00 (10/10) |

Recall theo loại lỗi (vài ca mỗi loại, chỉ để định hướng): tốt ở CWE-22, 327, 328, 502, 862, 89; **0 ở CWE-307, 489, 601, 614, 639, 79, 798, 90, 94**. Điểm mạnh là không báo nhầm trên PR sạch và câu trích luôn có thật; điểm yếu là bỏ sót hơn một nửa lỗi, nhất là các loại không có "dòng nguy hiểm" rõ (thiếu cơ chế, cấu hình, cookie, redirect). Mẫu nhỏ và chưa lặp lại nên khoảng tin cậy rộng; chưa so sánh với baseline SAST trong cùng lần chạy.

### Quyết định của tác giả ngày 2026-11-03 (bốn mục còn mở, đều là nhận bản AI khuyến nghị, không phải gán nhãn độc lập)

1. **Nhãn d4 POL-51** đổi từ `insufficient` sang `not_applicable`, lý do là câu của thiết kế ("A command-line tool, run by cron on a single build server, converts CSV files ... into Parquet files ..."): công cụ dòng lệnh không có ngữ cảnh HTML, URL, CSS, XML hay header HTTP. Hệ thống đã cho cùng câu trả lời từ cùng câu trích. Điểm khớp với nhãn trên lần đo module 2 ngày 2026-11-03 đổi từ 163/192 (0,849) thành **164/192 (0,854)**; không chạy lại model, chỉ chấm lại offline. Đây là một thay đổi nhãn **sau khi thấy kết quả**, nên con số mới tốt hơn một cách có hệ thống và cần đọc kèm con số cũ. **d4 POL-53 giữ `insufficient`** (hệ thống cũng gửi review).
2. **Nhóm STRIDE của D3-T01 (Spoofing) và D3-T06 (Information Disclosure) giữ nguyên.** Đổi đáp án sau khi đã thấy kết quả sẽ làm các số đã công bố không còn so sánh được; bộ chấm đã báo cả điểm chặt (0,44) và điểm tính cả nhóm khác (0,65). Hai ô này được ghi là có tranh luận về nhóm vì STRIDE chồng lấn.
3. **Bảng `ENABLED_BY` / `NOUNS`** (do AI soạn ngày 2026-11-02) được tác giả **nhận** với một sửa: `cookies` cần giao diện web **hoặc** mạng (`["has_web_ui", "has_network"]`), vì API không có giao diện web vẫn có thể dùng phiên bằng cookie; trước đó một fact "không có trang web" loại nhầm các chính sách cookie. Test `test_design_facts` được cập nhật theo.
4. **Cách agent chạy lệnh:** Docker sandbox, **không có shell trên máy chủ**: công cụ file nhốt trong thư mục dự án, `http_request` chỉ nhận đường dẫn vào container đích, `run_in_target` chạy bên trong container cô lập có ngân sách, shell mặc định tắt. Không dùng "hỏi mỗi lần" (trái với mục tiêu chạy một mạch) và không cho chạy trực tiếp. Với XBOW tắt công cụ đọc mã nguồn để thử thách là hộp đen.



### Module 4: bộ đánh giá PR review thứ hai, OpenSSF CVE Benchmark (JS/TS), 2026-11-24 (Gemini `gemini-3.5-flash-lite`, `secai pr --tiered`, MỘT lần chạy, **31 trong 40 ca đã định**)

**Vì sao thêm.** Mọi số PR review trước đây đều từ OWASP Benchmark (Python/Java) và `vuln_shop`: một họ dữ liệu, file tổng hợp. OpenSSF CVE Benchmark
(MIT, [ossf-cve-benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark)) là CVE thật của dự án JS/TS thật, và cho **cả hai phía** của mỗi lỗi: commit vá lỗi và commit chưa vá.
Repo của họ chỉ có metadata (URL, commit trước/sau vá, file và dòng lỗi, CWE), nên không chép gì; adapter `eval/ossf_cases.py` tải đúng hai commit của từng dự án vào
`targets/ossf_repos` (không commit) lúc chạy, chỉ facts nằm ở `eval/ground_truth_ossf.yaml`.

**Cách dựng ca (mỗi CVE hai PR).** `…-vuln`: base = commit đã vá, head = commit chưa vá, tức PR *đưa lỗi vào*; kỳ vọng một comment ở dòng lỗi mà benchmark ghi, và chỉ khi dòng đó
là dòng PR thật sự đổi (tính từ diff thật). `…-patched`: base = chưa vá, head = đã vá, tức chính PR vá, coi là **PR sạch** (mọi comment tính là báo động giả). Chỉ các file khác nhau giữa hai commit
(file văn bản ≤200 KB, không `dist/`, `.min.`, lock, vendored) được đưa vào PR; CVE đụng quá 10 file bị bỏ. Chấm bằng đúng `pr_scoring.py` (khớp cùng file, dòng ±3, CWE tương đương, ghép một-một, Wilson).
Bảng CWE tương đương của Python được mở rộng tay (1321↔471/915/20, 94↔95/96, 400↔1333/770, 116↔79), không chép từ nguồn ngoài.

**Phạm vi dữ liệu thực dùng:** 223 CVE → **121 cặp** (242 PR). Bỏ: 80 CVE vì dòng lỗi không nằm trên dòng PR đổi, 9 vì >10 file, 6 vì không có diff văn bản, 7 vì không tải được commit
(`linxiaowu66/swagger-ui` CVE-2016-1000229: repo không còn; `strapi/strapi` CVE-2020-27666, `transloadit/uppy` CVE-2020-8135/8205, `GoogleChrome/rendertron` CVE-2017-18352, `ckeditor/ckeditor5-link` CVE-2018-11093,
`apache/uima-ducc` CVE-2018-8035: repo còn nhưng lần tải quá lâu bị ngắt, chưa thử lại).

| Cấu hình | PR | Recall lỗi cần bắt (95% CI) | Precision grounded | PR sạch bị báo | Verdict chấp nhận được |
|---|---|---|---|---|---|
| **SAST only** (Bandit + luật Semgrep JS cục bộ), toàn bộ | 242 (121 + 121) | 20/127 = **0,16** (0,10–0,23) | 0,36 (0,24–0,49) | 8/121 = **0,07** (0,03–0,13) | 0,58 (0,52–0,64) |
| SAST only, đúng 31 ca của lần chạy LLM | 31 (16 + 15) | 3/16 = 0,19 (0,07–0,43) | 0,33 (0,12–0,65) | 1/15 = 0,07 (0,01–0,30) | 0,58 (0,41–0,74) |
| **SAST + LLM** (`secai pr --tiered`) | 31 (16 + 15) | 5/16 = **0,31** (0,14–0,56) | 0,18 (0,08–0,36) | 3/15 = **0,20** (0,07–0,45) | 0,81 (0,64–0,91) |

Thô: `eval/results/2026-11-24-ossf_sast_all242.json`, `…ossf_sast_same31.json`, `…ossf_sast_llm_31.json`. LLM: 794 k token vào / 12 k ra, 12 giây mỗi ca; 93% comment nằm trên dòng PR đổi và trích dẫn có thật.

**Đọc kết quả (thành thật).** Cùng chiều với kết quả OWASP Benchmark: LLM thêm recall (0,19 → 0,31) nhưng số báo động giả trên PR sạch tăng (0,07 → 0,20), và precision giảm. **Nhưng các khoảng tin cậy chồng nhau gần như hoàn toàn**
(5 so với 3 lỗi tìm được; 3 so với 1 PR sạch bị báo): với 16 + 15 ca, bộ này **không** chứng minh được LLM tốt hơn hay tệ hơn SAST, chỉ không mâu thuẫn với hướng đã thấy ở 40 ca OWASP. Cái nhìn được rõ hơn là SAST trên toàn bộ 242 ca:
recall 0,16 vì **không có luật nào** cho ReDoS/CWE-730 (22 PR), prototype pollution, path traversal (11 PR, recall 0); SAST chỉ bắt tốt command injection (CWE-78, 0,64). Verdict "chấp nhận được" cao hơn ở LLM (0,81 so với 0,58); chưa tách nguyên nhân (chưa xem từng ca), và 31 ca chưa đủ để kết luận.

**Không được suy ra từ đây:**
- **Chạy chưa đủ.** Kế hoạch là 40 ca (20 cặp, seed 42). Key 1 đã hết hạn mức Gemini free tier (500 request/ngày/model, `RESOURCE_EXHAUSTED`) *trước khi* ca đầu chạy xong (lần chạy treo ~6 phút ở đó, chưa tới ca nào), nên chuyển sang key 2; key 2 cũng hết hạn mức sau 31 ca (đã dừng tay, không tính ca 32). Hạn mức bị dùng chung với các việc khác cùng ngày, nên con số 31 là do hạn mức, không do chọn lọc, nhưng 31 ca là 15 cặp đủ + 1 ca lỗi-vào lẻ.
- **Một lần chạy, một model, không nhóm lặp**: không biết độ dao động giữa các lần (module 3 và module 4 từng đổi kết luận khi tăng mẫu).
- **Nhãn là của chính benchmark** (một nguồn, không có người gán độc lập, không tính kappa). "Một comment không khớp" chưa chắc sai (benchmark chỉ ghi một dòng/lỗi), nên precision là *grounded*, không phải precision thật.
- **PR "đưa lỗi vào" là dựng lại** (đảo bản vá), không phải PR thật; còn PR "vá" được coi là sạch dù commit đã vá *không đảm bảo* mọi dòng được đổi đều an toàn, nên báo động giả ở đây **kém chắc chắn hơn** so với bản an toàn song sinh của OWASP Benchmark. Chỉ giữ ca có dòng lỗi nằm trên dòng đổi (80 CVE bị loại) và PR chỉ gồm file đổi (LLM không đọc được phần còn lại của dự án): cả hai đều thiên về ca "dễ nhìn thấy trong diff".
- **Rò rỉ dữ liệu huấn luyện**: đây là CVE công khai trong thư viện nổi tiếng; model có thể đã thấy cả lỗi lẫn bản vá.
- Chưa chạy `--verify`/`--exclusions` trên bộ này; chưa so khớp từng ca giữa SAST và LLM.

Lệnh tái tạo: `python eval/ossf_cases.py --fetch --write` (một lần; tải ~1,3 GB, vài repo lớn có thể cần chạy lại), rồi `python eval/run_pr_eval.py --reviewer sast|llm --ossf --only ossf-vulnerable,ossf-patched [--sample 40]` và `python eval/evaluate_pr.py <thư mục> --ossf`.
