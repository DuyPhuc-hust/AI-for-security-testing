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

## Giới hạn chung
Một model nhỏ; bốn thiết kế của tác giả; nhãn do AI soạn; khoảng tin cậy coi mỗi phép chấm là độc lập (thực tế cùng mục chuẩn lặp qua các lần chạy nên khoảng thật rộng hơn);
hạn mức API ngày của Gemini làm một số phép đo dừng giữa chừng (module 4: 19/30 ca) và hầu hết chỉ một lần chạy.
