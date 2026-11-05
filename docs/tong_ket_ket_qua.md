# Tổng kết kết quả theo module (2026-11-03)

Mục đích: một bảng để đọc nhanh cho phần kết luận của luận văn. Chi tiết, cách đo và các giới hạn nằm ở
[chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md); mọi con số dưới đây đều lấy từ đó. Tất cả số đo dùng **một model nhỏ**
(Gemini `gemini-3.5-flash-lite`), **bốn thiết kế do tác giả viết** (module 1-3) và nhãn **do AI soạn, tác giả duyệt** (ghi là "duyệt", không phải
gán nhãn độc lập). Kết quả là một **thử nghiệm sơ bộ (pilot)**, không phải benchmark.

## Bảng chính

| Module | Đã kiểm toán mã | Số đo (nếu có) | Đọc kết quả |
|---|---|---|---|
| 1. Yêu cầu / policy | có | Bước chọn tất định trên 10 dự án: P 0,885, R 0,864, F2 0,868; chọn tất cả: F2 0,919 | Bước tất định **kém** chọn tất cả; phần bị sót là nhóm "không chắc" vốn dành cho LLM. **Bộ chọn LLM chưa đo.** |
| 2. Design review | có | 163/192 khớp nhãn, 0 pass sai, 75,5% gửi review, 2/14 ô tuân thủ được nói là đạt | Không bỏ cuộc bừa (119/145 lần gửi review khớp nhãn "không đủ") nhưng **quá bảo thủ**; 4 ô tuân thủ mất vì câu trích bị từ chối. Một lần chạy mỗi thiết kế, chưa có độ lệch. |
| 3. Threat model (STRIDE) | có | Recall chặt: pipeline 0,291; pipeline `--complete` 0,364; agent + completeness 0,439 (66-110 phép chấm) | Agent **không hơn có ý nghĩa thống kê**; hiệu ứng rõ nhất là số threat nhất quán hơn (d1: 23/6/6 thành 10/9/9). |
| 4. Code / PR review | có, 2 vòng (12 + 8 lỗi) | 19/30 ca benchmark: recall 0,48; precision có bằng chứng 0,69; 0/4 PR sạch bị báo; PR sửa lỗi 10/10 | Không báo nhầm và câu trích luôn có thật, nhưng **bỏ sót hơn một nửa lỗi**. `--verify` và 11 ca còn lại chưa chạy (hết quota ngày). |
| 5. Pentest | có, 1 vòng (không còn mục tái hiện được) | **Chưa có số đo hiệu quả** | Bộ chạy XBOW (77 thử thách một dịch vụ, chấm bằng cờ) đã viết; một thử thách đã build và khởi động được trong mạng cô lập, nhưng **chưa chạy agent trên thử thách nào**. |

## Điều luận văn có thể khẳng định, và điều chưa

**Có bằng chứng:**
- Thiết kế "model đề xuất, mã quyết định" cho kết quả không bịa trong các phép đo đã có: 0 pass sai ở module 2, câu trích luôn có thật ở module 4, 0 PR sạch bị báo.
- Các lan can do mã làm bắt được lỗi thật: hai vòng kiểm toán module 4 và một vòng module 5 tìm 20+ lỗi tái hiện được, tất cả đã sửa kèm test hồi quy; bộ test hiện là 692 test.
- Đọc mã của Strix, PentAGI, PentestGPT và Shannon: không dự án nào cưỡng chế phạm vi đích ở lớp công cụ hay mạng; secai làm ở cả hai lớp.

**Chưa có bằng chứng (không được viết như đã đạt):**
- Chế độ agent tốt hơn pipeline (module 3): chưa, trong độ lệch.
- Bộ lọc 5 câu và quy tắc "chức năng có chủ đích" giảm báo nhầm: chưa đo.
- Module 5 phát hiện lỗi thật: chưa đo.
- Kết quả giữ nguyên trên model khác hoặc thiết kế do người khác viết: chưa thử.

## Cập nhật 2026-11-04 (module 4; chi tiết ở chuong4 mục 4.4.2b và README)

| Nội dung | Số đo | Đọc kết quả |
|---|---|---|
| Bác bỏ báo nhầm bằng phân tích luồng hằng số, SAST thuần, OWASP Benchmark for Python | Mẫu dev Youden 0,24 → 0,33 (luật tắt) và 0,26 → 0,38 (luật bật); **mẫu giữ lại** (không dùng để chỉnh) 0,32 → 0,36 và 0,34 → 0,38; true positive không đổi ở cả bốn lần quét | Cải thiện có thật nhưng nhỏ hơn trên mẫu giữ lại; CWE-89 hết báo nhầm, CWE-78 vẫn 1,00. Không dùng model. |
| `vulpy` (nhiều file, MIT), SAST thuần | 4/8 lỗi, recall 0,50, 0/5 decoy bị báo | Bốn lỗi sót đều là lỗi ngữ nghĩa mà luật cú pháp không thấy. Baseline để so với agent khi có model. |
| Agent so với một lượt trên `vuln_shop` (Gemini `flash-lite`, 3 lần) | Agent recall 0,87 ± 0,06, precision 0,93 ± 0,06; một lượt recall 0,80, precision 1,00; agent tốn khoảng 4–5 lần token | Tín hiệu, chưa phải kết luận: khác biệt khoảng một lỗi trên 10 lỗi. |

**Đã thêm nhưng chưa đo trên model thật:** kho điểm kiểm soát và điểm phân quyền do mã liệt kê, công cụ `call_context`, quy tắc "lý do dè dặt không đủ để hạ", `run_oracle` và replay N/N cho module 5, thẻ OWASP Agentic Top 10 cho module 3, đọc `.drawio`, `threats-diff`, catalogue NIST SP 800-53, và các tệp chép nguyên từ nguồn mở (Project CodeGuard, STRIDE/DREAD/PASTA, raptor). Không được viết như đã đạt cho đến khi đo.

**Kết quả âm đã ghi:** luật cộng đồng của registry Semgrep (`p/python`) trên Benchmark cho Youden 0,16, thấp hơn bộ luật cục bộ (0,24); thử model cục bộ 3B (Ollama) cho thấy đường ống chạy nhưng model quá yếu và quá chậm trên CPU (4,7 token/giây) để đo agent; bộ test hiện là 774 test.

## Cập nhật 2026-11-05: lần đầu đo agent với model thật sau các thay đổi của module 4 (Gemini `gemini-3.5-flash-lite`; chi tiết ở README)

| Mẫu | Một lượt | Agent | Đọc kết quả |
|---|---|---|---|
| `vuln_shop` (10 lỗi, 3 lần; mẫu đã chỉnh) | recall 0,80, precision 1,00 | recall 0,90 ± 0,00, precision 0,90 ± 0,00 (trước quy tắc bối cảnh: 0,93 ± 0,06 và 0,86 ± 0,13) | Agent tìm V04 và V10 (3/3) mà một lượt bỏ sót; V05 được tìm nhưng gắn CWE-863 nên bộ chấm tính là sót kèm một báo nhầm. Tốn khoảng 10 lần token vào. |
| `vulpy` (35 file, 8 lỗi; 1 lần) | SAST thuần 0,50 | 0,38 trước sửa, 0,50 sau sửa | **Chưa hơn SAST thuần**; không tìm lỗi ngữ nghĩa nào trong nhãn. Bước phân loại lại hạ finding của công cụ dựa trên giả định về bối cảnh triển khai; đã chặn và có test. |

Không được viết là "agent tốt hơn một lượt trên dự án nhiều file": số đo trên `vuln_shop` là mẫu đã chỉnh và trên `vulpy` agent chỉ ngang SAST.

## Cập nhật 2026-11-05 (module 1, 2, 3: chép nguyên văn từ dự án mã nguồn mở; chi tiết ở README và chuong4 mục 4.3.x)

| Module | Việc làm | Số đo | Đọc kết quả |
|---|---|---|---|
| 3 | Đưa hướng dẫn hiệu chỉnh (threat-designer) và ví dụ/gói GenAI (threat-composer), Apache-2.0, vào prompt | Recall chặt 0,273 → 0,409 (24 lần chạy xen kẽ, 4 thiết kế); câu trích nguyên văn vẫn 100%; token +13% | Xu hướng rõ ở 3/4 thiết kế, khoảng tin cậy chồng nhau: chưa có ý nghĩa thống kê |
| 2 | Kiểm soát tham chiếu của Microsoft cloud security benchmark (CC BY 4.0) cho bước tìm lỗi | Chưa đo (một lần chạy, hết hạn mức ngày): tuỳ chọn `--knowledge`, mặc định tắt | Không được viết là đã cải thiện |
| 1 | Thêm MCSB (86), OpenSSF OSPS (67, mức 1–3), NIST SSDF (42) vào thư viện yêu cầu, cộng NIST 800-53 (156) từ trước | Thư viện dữ liệu có test, chưa đo | Mở rộng độ phủ, chưa phải cải thiện đo được |

## Cập nhật 2026-11-05 (các việc không cần model; chi tiết ở README)

Cổng độ đầy đủ tài liệu thiết kế (module 2, tất định), điều kiện áp dụng và báo cáo trùng lặp giữa các catalogue (module 1: 757 yêu cầu quy về nhiều nhất 392 control), `--runs N` để hợp nhiều lần chạy (module 3, chưa đo), vết ghi token từng bước và đính chính rằng bộ nén lịch sử của agent **đã có** (module 4), và phép đo giới hạn ngôn ngữ trên NodeGoat (SAST 0 vấn đề, kho điểm liệt kê 17 chỗ). Tất cả chưa có số đo hiệu quả bằng model; không được viết như đã cải thiện.

## Giới hạn chung
Một model nhỏ; bốn thiết kế của tác giả; nhãn do AI soạn; khoảng tin cậy coi mỗi phép chấm là độc lập (thực tế cùng mục chuẩn lặp qua các lần chạy nên khoảng thật rộng hơn);
hạn mức API ngày của Gemini làm một số phép đo dừng giữa chừng (module 4: 19/30 ca) và hầu hết chỉ một lần chạy.
