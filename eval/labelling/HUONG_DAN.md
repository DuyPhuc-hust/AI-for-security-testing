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

## 2. criteria_labels_A.csv - nhãn chuẩn (188 dòng = 4 thiết kế mẫu x 47 policy)
Đọc thiết kế trong `eval/design_samples/<design>.md` và điền cột `label`: compliant / non_compliant / not_applicable /
insufficient (thiết kế không nói đủ để kết luận). QUY TẮC: điền trước, KHÔNG xem kết quả của model.
Để tính độ đồng thuận giữa hai người, nhờ người thứ hai điền độc lập ít nhất 30 dòng trên bản sao (đổi tên thành criteria_labels_B.csv).
Khi có key: `python eval/criteria_eval.py run --out crit.json --repeat 3` rồi `score --a eval/labelling/criteria_labels_A.csv crit.json`.
Các thiết kế do nhóm tự viết: coi đây là thí điểm.
