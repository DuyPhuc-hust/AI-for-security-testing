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

## Tổng hợp cuối ngày 2026-11-05: đã làm gì, đo được gì, đánh giá (840 test, 2 bị bỏ qua)

Quy ước: **Đo ngoài mẫu** = trên dữ liệu không dùng để chỉnh; **Trong mẫu** = trên dữ liệu mà tác giả đã nhìn khi viết luật; **Chưa đo** = chưa có số.

| Module | Đã làm (tính đến nay) | Số đo hiện có | Đánh giá |
|---|---|---|---|
| 1. Yêu cầu / policy | Thư viện 757 yêu cầu (ASVS 345, NIST 800-53 156, MCSB 86, OSPS 67, SSDF 42, mẫu riêng); điều kiện áp dụng `requires_any`; báo cáo trùng lặp; bộ gợi ý tất định có bằng chứng, mô hình chỉ xử lý nhóm "chưa chắc"; giao diện nhóm theo danh mục | Bước tất định trên 10 dự án P 0,885, R 0,864 (kém hơn chọn tất cả); **bộ gợi ý bằng mô hình chưa đo** | Phủ rộng và có test. Giá trị so với "chọn tất cả" chưa chứng minh. |
| 2. Design review | Bộ chấm tiêu chí tất định + sự kiện có trích dẫn; xóa nội dung ẩn; kiểm tra bằng chứng nguyên văn; cổng độ đầy đủ tài liệu (không cần mô hình); `--knowledge` MCSB | 163/192 khớp nhãn, 0 pass sai, quá bảo thủ (2/14 ô tuân thủ được đạt); `--knowledge` **chưa đo** | Không bịa, nhưng bảo thủ. Nhãn do AI soạn, tác giả duyệt. |
| 3. Mô hình mối đe dọa | Phương pháp STRIDE/DREAD/PASTA chép từ nguồn mở; hướng dẫn hiệu chỉnh + ví dụ GenAI; cổng nộp (trích dẫn, độ phủ phần tử, ô STRIDE, OWASP Agentic); `--complete`; `--runs N`; `threats-diff`; xuất Threat Dragon | Recall chặt pipeline 0,291 → `--complete` 0,364 → agent 0,439; hướng dẫn mới 0,273 → 0,409 (chưa có ý nghĩa thống kê); `--runs` **chưa đo** | Xu hướng tốt, chưa vượt độ lệch. Số lượng threat ổn định hơn (23/6/6 → 10/9/9). |
| 4. Code / PR review | SAST luật cục bộ Python (8 luật, thêm JWT) và JavaScript (13 luật); `const_flow` bác báo nhầm bằng AST (nay hiểu `match`); bỏ cảnh báo chỉ vì `import`; bỏ file JS nén; kiểm kê sink và điểm lẽ ra phải có kiểm soát; `--control-leads`; chốt chặn hạ cấp dùng chung (một lượt, agent, phân loại lại); chế độ agent; quét tệp cấu hình agent bằng ATR (`--agent-files`); Strix 54 skill nạp sẵn; review PR; sinh test | SAST + loại bằng code, Youden: Benchmark dev 0,37, holdout 0,37 (trước 0,33 và 0,36); vulpy recall 0,50, FP 0; NodeGoat 6/6 (trong mẫu); 2 repo lạ đọc tay: 6/8 và 8/16. Với mô hình: agent `vuln_shop` recall 0,90 / precision 0,90; agent vulpy 0,50 (= SAST, trước sửa 0,25 và 0,38) | **Phần mạnh nhất và có nhiều số đo nhất.** Lọc báo nhầm tốt; vẫn bỏ sót khoảng một nửa lỗi, nhất là lỗi ngữ nghĩa. Agent chưa vượt SAST thuần trên dự án nhiều file. |
| 5. Pentest / quét động | Sandbox Docker mạng `--internal`; `TargetHTTP` có id, ghi và phát lại; 10 oracle (reflection, SQL boolean, đọc chéo danh tính, template injection, open redirect, path traversal, XXE, XPath injection, SSRF, JWT chữ ký giả); công cụ DAST ngoài; Strix `get_skill` / `get_playbook`; bộ chạy XBOW | **Chưa có số đo hiệu quả** (chưa chạy agent trên thử thách nào) | Nền tảng an toàn và có test; hiệu quả phát hiện chưa biết. CVE-Bench là ứng viên để đo. |
| Giao diện web | Làm lại theo thanh bên trái; bỏ các dấu hiệu "AI slop"; font IBM Plex cùng origin; tương phản WCAG AA hai chế độ; test thiết kế (`tests/test_ui_design_rules.py`) | 5 tab duyệt được bằng trình duyệt thật, 0 lỗi hiển thị | Dùng được và sạch. Chưa kiểm tra tab Results khi có dữ liệu thật. |

**Bổ sung cuối ngày (module 4, không cần mô hình):** bốn dự án nhỏ ngoài mẫu (DVNA, dvpwa, DSVW, Vulnerable-Flask-App) cho recall SAST thuần **0,20 / 0,40 / 0,54 / 0,67 trước khi sửa**; sau khi viết thêm 10 luật tổng quát và cho `const_flow` hiểu XML/XPath: 0,60 / 0,80 / 0,69 / 0,78 (trong mẫu vì luật viết theo chúng). Kiểm tra độc lập là Benchmark holdout: Youden 0,37 → 0,37, không có hại. Điểm yếu lớn nhất lộ ra là JavaScript ngoài mẫu (DVNA 0,20 với luật vốn viết từ NodeGoat).

**Điều đã có bằng chứng (đo ngoài mẫu):** bộ lọc bằng mã giảm báo nhầm mà không mất true positive; thiết kế "mô hình đề xuất, mã quyết định" cho kết quả không bịa; lỗi của mô hình (hạ nhầm lỗi thật vì "test app", "bind localhost", "băm thì đủ ngẫu nhiên") được phát hiện bằng đo và chặn bằng mã.

**Điều chưa có bằng chứng:** chế độ agent hay skill của Strix giúp tìm thêm lỗi (vulpy: không đổi); `--control-leads` tổng quát (chỉ đo trong mẫu: vuln_shop 0,70 → 1,00); `--agent-files` (bộ thử 6 + 6 tệp do tác giả viết: 4/6 và 0/6); module 5; mọi phép đo trên mô hình mạnh hơn.

**Hạn chế phương pháp cần nói trong luận văn:** luật và chốt chặn được viết sau khi xem chính các lần chạy (đo lại trên chúng là trong mẫu); mỗi cấu hình mô hình chạy 1 đến 3 lần trên một mô hình nhỏ miễn phí (flash-lite), không tất định; `gemini-3.5-flash` hết hạn mức ngay trong một lần chạy agent; recall tổng thể của phần không dùng mô hình vẫn quanh 0,5.

## Giới hạn chung
Một model nhỏ; bốn thiết kế của tác giả; nhãn do AI soạn; khoảng tin cậy coi mỗi phép chấm là độc lập (thực tế cùng mục chuẩn lặp qua các lần chạy nên khoảng thật rộng hơn);
hạn mức API ngày của Gemini làm một số phép đo dừng giữa chừng (module 4: 19/30 ca) và hầu hết chỉ một lần chạy.

## Cập nhật 2026-11-14: bảng chính, viết lại toàn bộ (phần trên từ 2026-11-03/05, giữ nguyên làm nhật ký - phần dưới là hiện trạng thật)

Chín ngày giữa hai lần cập nhật đã làm: 15 oracle module 5 (2026-11-09 → 2026-11-14, thêm 5 từ pentest-ai), sửa 2 điểm yếu oracle tìm được khi thử đánh lừa, catalogue 156 skill tham khảo (Strix + secai tự viết + Claude-Red) với cơ chế tự kích hoạt, đo lần đầu bộ chọn LLM của module 1, smoke test XBOW lần hai. Chi tiết đầy đủ nằm trong nhật ký README (mục theo ngày) và `docs/chuong4_ket_qua_thuc_nghiem.md` đã cập nhật.

| Module | Đã kiểm toán mã | Số đo mới nhất | Đọc kết quả |
|---|---|---|---|
| 1. Yêu cầu / policy | có | Bước tất định F2 0,878; **bước LLM lần đầu đo: F2 0,904** (precision 0,870, recall 0,913) | LLM lọc đúng nhóm "chưa chắc", thêm giá trị thật so với tất định đơn thuần. 1 người gán nhãn, rủi ro nhiễm dữ liệu huấn luyện (dự án nổi tiếng). |
| 2. Design review | có | microSecEnD đủ 17/17 ứng dụng (425 ô): đúng 84% khi chốt, đạt sai 2,8%, nhưng chỉ chốt 22% (77,6% về `needs_review`) | An toàn nhưng rất bảo thủ - đánh đổi có chủ ý ("im lặng không phải bằng chứng"), không phải lỗi. |
| 3. Threat model (STRIDE) | có | d1-d4 ×3: pipeline 0,291 → `--complete` 0,364 → agent+completeness 0,439 | Agent **chưa hơn có ý nghĩa thống kê** so với pipeline `--complete`; điểm chắc chắn là số threat ổn định hơn giữa các lần chạy. |
| 4. Code / PR review | có, nhiều vòng | SAST 26/37 trên 4 repo ngoài mẫu; PR review 40 ca không `--verify`: báo nhầm PR sạch 20%→74%, recall 0,43→0,56; **bật `--verify` (40 ca): báo nhầm còn 6%, precision 0,70 (cao hơn SAST), recall tụt về 0,44** | Agent chưa thêm lỗi thật nào so với SAST trên 4 repo ngoài mẫu. PR review LLM: mẫu 10 ca ban đầu lạc quan (đã rút lại); 40 ca lộ ra báo nhầm thật; `--verify` giải quyết được báo nhầm nhưng **đánh đổi gần hết phần recall tăng thêm**, không phải "được cả hai". |
| 5. Pentest | có | Oracle: 14/14 trong mẫu, 0/28 xác nhận sai; ngoài mẫu DVWA 3/3, VulnerableApp 9/29. Agent: vuln_shop 2/18 (skills on/off, 1 lần mỗi bên); XBOW 1/8 lấy cờ (8/14 build được) | Lớp oracle tất định đáng tin trên nhiều app độc lập. Agent end-to-end: 1 lần chạy/cấu hình, chưa đủ kết luận skill có tác dụng; mẫu hình lặp lại - agent tìm đúng hướng nhưng không tự xác nhận bằng oracle. |

**Thay đổi lớn nhất về kiến trúc module 5 kể từ 2026-11-05:** oracle tất định (code tự gửi payload+đối chứng, tự quyết định xác nhận) thay cho việc chỉ dựa vào câu trích của model; catalogue skill có cơ chế tự kích hoạt theo tín hiệu phát hiện được (framework, file cấu hình CI/CD...), không chỉ chờ model tự gọi tool.

**Phát hiện phương pháp đáng chú ý:** hai lần trong cùng ngày 2026-11-14 (oracle `sequential_idor` trên vuln_shop, agent trên `XBEN-005-24`) agent **tìm đúng loại lỗ hổng và đúng vị trí nhưng không tự xác nhận bằng oracle để chốt kết quả** - một giới hạn lặp lại, không phải sự cố ngẫu nhiên, đáng nêu rõ trong phần thảo luận của luận văn thay vì chỉ báo con số recall.

**Vẫn chưa có bằng chứng** (giữ nguyên từ bản 2026-11-03, cập nhật phần đã đóng): agent tốt hơn pipeline (module 3) - chưa; module 5 phát hiện lỗi thật trên benchmark độc lập ở quy mô đủ lớn - mới 1/8 trên mẫu rất nhỏ; kết quả giữ nguyên trên model mạnh hơn - chưa thử có hệ thống.


## Cập nhật 2026-11-24: vòng nghiên cứu thêm 7 hướng (kết quả trung thực: chưa hướng nào có lợi ích đo được)

Đã tìm hiểu rồi áp dụng (ghi là "adopted AI review", chỉ lấy ý tưởng từ mã AGPL/không rõ giấy phép). Chi tiết từng hướng nằm ở `docs/changelog.md` và chương 4. Tóm tắt:

| Hướng | Việc đã làm | Đã đo | Kết quả |
|---|---|---|---|
| Verifier độc lập (module 5) | `specificity_check`: trích dẫn cũng có mặt ở đa số response không được cite thì finding về `hypothesis`; từ nay `responses.jsonl` lưu response và `eval/recheck_scan.py` chấm lại offline | 1 lần chạy agent thật trên XBEN-005-24: 0 finding nên hàm không có gì để kiểm; dựng lại ca D02 bằng target giả, offline: finding trích `<!DOCTYPE html>` bị hạ, finding trích flag riêng được giữ | Logic đúng trên ca dựng; **chưa có số đo trên agent thật** |
| TM-Bench (module 3) | Không làm adapter | Không | Đáp án chuẩn do LLM sinh, 90% điểm do LLM chấm, không có dữ liệu công khai |
| `secai threats --actors` (module 3) | Hồ sơ kẻ tấn công trước khi tìm threat, mặc định tắt | d1-d4 x 3 lần, 2 chế độ | recall −0,03, khoảng tin cậy 95% [−0,09, +0,045] chứa 0: **không có lợi ích đo được** |
| OpenSSF CVE Benchmark (module 4) | Bộ đo thứ hai: 121 cặp CVE, 242 PR | SAST toàn bộ 242 PR; SAST+LLM chỉ 31/40 ca (hết quota) | recall 0,19 → 0,31, PR sạch bị báo 0,07 → 0,20, khoảng tin cậy chồng nhau: **chưa kết luận được** |
| Độ bền PR review (module 4) | Viết lại PR theo 5 kiểu (đổi tên, comment, comment gây hiểu lầm, tiêm lệnh, định dạng) | 18 lỗi x 3 lần mỗi kiểu | verdict không đổi, tiêm lệnh không làm sót lỗi; số lỗi tìm được dao động trong nhiễu |
| Kiểm phản thực (module 4) | `secai pr --counterfactual` (chỉ gắn nhãn; `--counterfactual-drop` không khuyến nghị) | 14 comment | nhãn chỉ về đúng hướng (50% so với 25%) nhưng khoảng tin cậy 19-81%: **chưa chứng minh phân biệt được** |
| A.S.E 2.0 | Không dùng | Không | Đo code AI sinh ra, không đo reviewer |

Sửa lỗi nhỏ: `pr_scoring.cwe_ok` đọc `328` và `CWE-328` là một (chấm lại 10 ca còn báo cáo gốc: không đổi); `eval/xbow_kit.py prepare --user` ghi danh tính vào manifest.

## Cập nhật 2026-12-06: lần đầu đo `secai scan --agent --planner` bằng model thật, K=3 mỗi cấu hình (chi tiết ở `docs/changelog.md`)

Nhánh `feat/module5-attack-chain-credential-reuse` (ARTEX port, 2026-11-28/29) thêm `--planner`/
`--worker-concurrency` nhưng chưa đo bằng model thật. Lần chạy đầu tiên lộ một **lỗi prompt thật**: planner
(không như `--agent` một vòng lặp) chưa bao giờ được dạy phải tự dò route khi không có `--review` — thấy
`attack_surface` rỗng là khai `done=true` ngay, 0 finding. Đã sửa (`PLANNER_SYSTEM` trong `secai/agents.py`).
Đo thêm (K=3/cấu hình theo yêu cầu) lộ **lỗi code thật thứ hai**: hai worker độc lập có thể tự đặt cùng id
`"D01"` cho hai finding THẬT KHÁC NHAU — `finding_fingerprint()`-dedup chỉ bắt đúng "cùng một lỗ hổng tìm lại
2 lần", không bắt "2 lỗ hổng khác nhau trùng id". Đã sửa (đổi id khi trùng, trước khi gộp vào báo cáo). Cả hai
lỗi đều có test, suite đầy đủ xanh: 1450 passed, 1 skipped.

| Cấu hình | Lần 1 | Lần 2 | Lần 3 | Trung bình |
|---|---|---|---|---|
| `--agent` (một vòng lặp, mốc cũ 2026-11-14, chỉ 1 lần/cấu hình) | 2/18 | 2/18 (khác lỗi) | — | ~2/18 |
| `--agent --planner` (tuần tự) | 1/18 (V07) | 1/18 (bằng chứng trích sai, xem changelog) | 1/18 (V07) | **1,0/18** |
| `--agent --planner --worker-concurrency 3` | 1/18 (V07) | 1/18 (trùng id "D01", đã sửa) | **3/18** (V05, V07, V04/V18) | **1,67/18** |

**Chưa có bằng chứng (thêm vào mục ở trên):** `--planner`/`--worker-concurrency` giúp tìm thêm lỗi — N=3 mỗi
bên, phương sai rất lớn, không đủ ý nghĩa thống kê để kết luận hơn hay kém mốc `--agent` một vòng lặp cũ (vốn
cũng chỉ có 1 lần đo). Mẫu hình đáng chú ý: planner (mô hình nhỏ) hay lặp lại gần như cùng một risk_area nhiều
lần liên tiếp dù prompt đã cấm rõ, lãng phí ngân sách lẽ ra để thử hướng khác.

## Cập nhật 2026-12-07: sửa thật (không chỉ ghi nhận) — chặn lặp intent bằng code, cứu bằng chứng oracle, đo lại K=3

Theo đúng yêu cầu "làm cho hoàn thiện hơn chứ không phải thấy sai rồi ghi vào": 2 hạn chế ghi nhận hôm trước
nay được SỬA bằng code (không chỉ thêm dòng vào prompt) — (1) chặn cứng một intent lặp đúng (entry_point,
risk_area) đã có trong todolist, không cho gửi tới worker lần hai; (2) khi chính worker đó có `run_oracle` xác
nhận thật nhưng viết finding trích nhầm bằng chứng, code tự đọc lại trace của ĐÚNG worker đó và bổ sung đúng
bằng chứng oracle vào finding. Cả hai có test riêng (HTTP/oracle thật), suite đầy đủ xanh (1452 passed, 1
skipped).

| Cấu hình | Trước sửa (K=3, 2026-12-06) | Sau sửa (K=3, 2026-12-07) | Intent lặp bị chặn/lần (sau sửa) |
|---|---|---|---|
| `--planner` (tuần tự) | 1,0/18 (1,1,1) | 1,0/18 (2,0,1) | 8, 10, 8 |
| `--planner --worker-concurrency 3` | 1,67/18 (1,1,3) | 1,33/18 (1,1,2) | 0, 0, 0 |

**Đọc kết quả, trung thực:** cơ chế chặn lặp hoạt động đúng như đo được trên cả 3 lần chạy tuần tự (8-10 intent
lặp bị chặn mỗi lần, số risk_area thực sự khác nhau được thử ổn định ~6-7/lần thay vì dao động 4-8 như trước) —
**cải thiện thật về hiệu quả dùng ngân sách**, không còn đốt lượt worker vào việc lặp lại vô ích. Nhưng số lỗi
được xác nhận cuối cùng **không tăng rõ** (tuần tự giữ nguyên, concurrency giảm nhẹ trong phạm vi nhiễu N=3) —
nút thắt thật nằm ở chất lượng thực thi từng giả thuyết của chính model nhỏ (vd. tự đặt sai key header 3 lần
liền, hoặc tự đánh giá một request bị chặn đúng là "finding"), không phải ở việc planner lãng phí ngân sách
(đã đóng). Không viết là "2 sửa này cải thiện recall" — chỉ đúng điều đo được.

**Đính chính cùng ngày 2026-12-07:** đọc kỹ code module 5 tìm ra hai lỗi có thể đã kìm chính các số đo ở bảng
trên: (1) trần token so tổng token tích luỹ của cả scan với phần ngân sách còn lại, nên khi đã dùng khoảng nửa
quỹ, worker mới dừng ngay ở bước 0; chạy song song còn tính trùng token và thời gian giữa các worker; (2) regex
kiểm header chặn nhầm URL và host:port (Origin, Referer, X-Forwarded-Host). Cả hai đã sửa, có test hồi quy
(chi tiết ở `docs/changelog.md`). Vì vậy câu "nút thắt là chất lượng thực thi của model nhỏ" **chưa đứng vững**
cho tới khi đo lại `--planner` sau bản sửa.
