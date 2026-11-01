# Hướng dẫn duyệt và gán nhãn (module 1 và 2)

Có hai file CSV. Mở bằng Excel hoặc Google Sheets, điền, lưu lại dạng CSV (UTF-8).

## 1. criteria_review.csv - duyệt tiêu chí (47 dòng, mỗi policy một dòng)
Đọc `requirement`, `source_text` (nguyên văn mục ASVS làm nguồn), `compliance_criteria`, `not_applicable_when`.
`audit_findings` là kết quả kiểm tra máy (hiện đều "none"), bạn tập trung vào ý nghĩa. Trả lời mỗi câu ok / fix / no:
- q1: mọi điều kiện trong tiêu chí có trong nguồn hoặc trong requirement (không có số, thuật toán tự thêm)?
- q2: ba nhánh Compliant / Non-compliant / Insufficient không chồng chéo?
- q3: `not_applicable_when` chỉ áp dụng khi tài liệu nói rõ (im lặng thì needs_review)?
- q4: từng điều kiện model trả lời được bằng một câu trích nguyên văn?
Cột `approve`: gõ `yes` nếu cả bốn câu ok. Nếu fix thì ghi vào `notes` cần sửa gì.
Sau đó chạy: `python eval/apply_criteria_review.py eval/labelling/criteria_review.csv` (chỉ các dòng `yes` đổi sang `criteria_reviewed: true`).
Gợi ý: duyệt trước các policy xác thực, session, kiểm soát truy cập, nhập liệu; ghi trong luận văn đúng số đã duyệt.

## 2. criteria_labels_A.csv - nhãn chuẩn (192 dòng = 4 thiết kế mẫu x 48 policy)
Đọc thiết kế trong `eval/design_samples/<design>.md` và điền cột `label`: compliant / non_compliant / not_applicable /
insufficient (thiết kế không nói đủ để kết luận). QUY TẮC: điền trước, KHÔNG xem kết quả của model.
Để tính độ đồng thuận giữa hai người, nhờ người thứ hai điền độc lập ít nhất 30 dòng trên bản sao (đổi tên thành criteria_labels_B.csv).
Khi có key: `python eval/criteria_eval.py run --out crit.json --repeat 3` rồi `score --a eval/labelling/criteria_labels_A.csv crit.json`.
Các thiết kế do nhóm tự viết: coi đây là thí điểm.

## Bản nháp do AI điền (đọc trước khi dùng)
- `criteria_review.csv`: các cột q1-q4 và `notes` đã được AI điền ("AI suggests: yes" / "fix before approving" kèm lý do). Cột `approve` CỐ Ý để trống: chỉ bạn gõ `yes`, vì `criteria_reviewed: true` nghĩa là người đã duyệt.
- `criteria_labels_A_ai_draft.csv`: nhãn do AI điền cho 188 ô, nguyên tắc: `compliant` chỉ khi thiết kế nêu đủ mọi điều kiện; `non_compliant` khi thiết kế nêu điều trái; `not_applicable` khi các câu thiết kế nêu ra buộc điều kiện NA phải đúng; còn lại `insufficient`. Ô nào đáng ngờ có `B:` trong `notes` (13 ô): xem trước.
- Nhãn AI KHÔNG phải nhãn chuẩn độc lập. Nếu dùng chính một model để điền rồi chấm model, số đo bị vòng tròn (cùng một kiểu suy luận, cùng thiên lệch). Cách dùng đúng: bạn duyệt từng ô (sửa chỗ sai, nhất là 13 ô `B:`), đổi tên thành `criteria_labels_A.csv`, và ghi trong luận văn rằng nhãn là "AI soạn nháp, người duyệt". Số đo chỉ đáng tin sau khi người sửa.

- `criteria_labels_A.csv` hiện đã được điền (192 ô) bởi Claude theo yêu cầu của chủ đề tài, sau khi đọc lại từng thiết kế mẫu với tiêu chí mới nhất (cột `notes` ghi rõ). Phân bố: 123 insufficient, 45 not_applicable, 13 compliant, 11 non_compliant (thiết kế mẫu ngắn nên đa số là "chưa đủ thông tin"). Đây vẫn là nhãn do AI gán, KHÔNG độc lập: nếu chấm chính model của Claude bằng nhãn này thì số đo thiên lệch. Luận văn phải ghi "nhãn do AI gán, chủ đề tài tham vấn". Muốn có số đo đáng tin: nhờ một người điền độc lập ít nhất 30 ô vào `criteria_labels_B.csv` và tính độ đồng thuận.

- Mỗi ô đã quyết định (compliant / non_compliant / not_applicable, 69 ô) có thêm cột `design_quote`: câu nguyên văn trong thiết kế làm căn cứ (test kiểm câu này có trong thiết kế), và cột `standard_ref`: mục ASVS 5.0 của policy đó (hoặc "none" nếu policy chưa có mục ASVS khớp). Nhờ vậy người xem chỉ cần đối chiếu câu trích với tiêu chí, không phải tin lời AI. Ô insufficient không có câu trích vì đó là chỗ thiết kế im lặng.

## Trạng thái hiện tại (2026-11-01)
Chủ đề tài đã xem lại sau khi tự tra cứu và **chấp nhận** toàn bộ tiêu chí (48 policy) và nhãn (192 ô) do AI soạn. Đó là chấp nhận, không phải gán nhãn độc lập: chưa có người thứ hai điền riêng rồi so với AI. Hai ô nhãn (POL-58 ở d1, POL-33 ở d3) được sửa sau khi thấy kết quả của mô hình; lý do ghi trong cột `notes`. Ô mơ hồ còn lại: POL-44 ở d3, POL-47 ở d2.
