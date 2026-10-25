# Công trình liên quan và những gì đã áp dụng

Tài liệu này dùng cho chương "Công trình liên quan" của báo cáo. Các dự án bên dưới đã được **đọc mã nguồn**
(clone, chỉ đọc, không chạy) để rút ra ý tưởng. **Không có dòng code hay prompt nào được sao chép**: mọi prompt và
code trong `secai` do nhóm tự viết lại; ý tưởng được ghi công ở đây. Giấy phép được đọc trực tiếp từ file LICENSE
của từng repo (ngày commit đã xem: 2026-10).

## 1. Dự án tham khảo

| Dự án | Giấy phép | Điều học được | Áp dụng trong secai |
|---|---|---|---|
| [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) | MIT, © 2025 Anthropic | Pipeline hai bước: tìm lỗi rồi một lượt riêng để loại false positive, có độ tin cậy và lý do; chỉ báo lỗi do PR mới thêm vào | `--second-pass` / tùy chọn "Second sceptical pass" ([code_scan.py](../secai/code_scan.py)); prompt tự viết |
| [mrwadams/stride-gpt](https://github.com/mrwadams/stride-gpt) | MIT, © 2024 Matt Adams | Kiểm tra bằng chứng bằng code (không tốn token) rằng đoạn mã AI trích dẫn có thật; DFD, điểm rủi ro, tách module | [evidence.py](../secai/evidence.py); DFD Mermaid + điểm rủi ro trong [report.py](../secai/report.py) |
| [awslabs/threat-designer](https://github.com/awslabs/threat-designer) | Apache-2.0, © Amazon | Schema threat có kiểu (asset, data flow, trust boundary), cú pháp mô tả threat, phân tích thiếu sót (gap) | Thêm `DataFlow`, `trust_boundaries`, cú pháp threat trong prompt; ma trận bao phủ STRIDE xác định (không dùng LLM) |
| [iris-sast/iris](https://github.com/iris-sast/iris) | MIT, © 2024 Ziyang Li, Saikat Dutta | LLM lọc kết quả của công cụ phân tích tĩnh; gợi ý riêng theo từng CWE trong prompt lọc; cặp mã lỗi/đã vá trong benchmark | [cwe_hints.yaml](../policies/cwe_hints.yaml) (28 gợi ý tự viết); cặp `vuln_shop`/`vuln_shop_fixed` đã có từ trước |
| [protectai/vulnhuntr](https://github.com/protectai/vulnhuntr) | **AGPL-3.0** | Lấy thêm ngữ cảnh theo từng vòng cho repo lớn | **Chỉ ý tưởng, không dùng code/prompt** do copyleft. Chưa triển khai (xem mục 4) |
| [OWASP ASVS](https://github.com/OWASP/ASVS) | **CC BY-SA 4.0** | Yêu cầu bảo mật dạng máy đọc được (CSV/JSON) | Chính sách trong `catalog.yaml` chỉ *tham chiếu mã* ASVS (hiện là ASVS 4.0) và dùng lời diễn đạt riêng; **chưa ánh xạ sang ASVS 5.0** |

Không xem xét kỹ: OWASP Threat Dragon (chưa clone, không kiểm tra giấy phép), OWASP Benchmark (chưa kiểm tra
giấy phép; chỉ mượn cách chấm điểm). Công cụ pentest tự động nhắm vào hệ thống đang chạy nằm ngoài phạm vi đồ án.

> Vòng nghiên cứu thứ hai (theo từng module, kèm đích đánh giá bên ngoài): xem [open_source_map.md](open_source_map.md).

## 2. Điểm khác biệt của secai
- Test bảo mật do AI sinh **được thực thi thật** trong sandbox Docker không mạng, khẳng định hành vi *an toàn*
  (fail = có lỗi), và được **kiểm tra tính hợp lệ** bằng cách chạy lại trên bản đã vá. STRIDE GPT chỉ sinh test dạng
  văn bản (Gherkin) và không chạy.
- Chính sách là **thư viện chọn được** (preset / bộ lọc / AI đề xuất / AI sinh có duyệt), và chọn chính sách quyết
  định finding nào được sinh test.
- Đánh giá có **ground truth, mẫu code an toàn (decoy) và chỉ số Youden**, trong khi claude-code-security-review chỉ có
  harness chạy thử trên một PR, không có điểm chuẩn.

## 3. Tài liệu học thuật (đã đối chiếu trang arXiv)
- Z. Li, S. Dutta, M. Naik. *IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities*. arXiv:2405.17238
  (v3, 2025). CodeQL phát hiện 27/120 lỗ hổng của CWE-Bench-Java, IRIS + GPT-4 phát hiện 55. *Trang arXiv không nêu
  hội nghị; hãy kiểm tra nơi công bố chính thức trước khi trích dẫn.*
- Y. Ding et al. *Vulnerability Detection with Code Language Models: How Far Are We?* (PrimeVul). ICSE 2025,
  arXiv:2403.18624. Mô hình 7B giảm từ 68.26% F1 (BigVul) xuống 3.09% (PrimeVul); đề xuất đánh giá theo **cặp mã lỗi/đã vá**.
- G. P. Bhandari, A. Naseer, L. Moonen. *CVEfixes: Automated Collection of Vulnerabilities and Their Fixes from
  Open-Source Software*. PROMISE 2021, arXiv:2107.08760. 5,365 CVE, 5,495 commit sửa lỗi.

**Chưa xác minh** (agent nghiên cứu nhắc tới nhưng mình chưa đối chiếu nguồn; kiểm tra trước khi dùng): CVE-Genie
(arXiv:2509.01835), LLM4FPM (arXiv:2411.03079), ZeroFalse (arXiv:2510.02534), arXiv:2601.18844, các con số trong
OWASP Benchmark và Juliet/SARD.

## 4. Chưa làm (hướng cho đồ án tốt nghiệp)
- **Lấy ngữ cảnh theo vòng** cho file/repo lớn (hiện file > 60k ký tự bị bỏ qua và ghi vào báo cáo).
- **Tập dữ liệu ngoài — một phần đã làm.** "10 lỗi trên một ứng dụng là điểm yếu lớn nhất khi bảo vệ" vẫn
  đúng cho module 2/3/5, nhưng module 4 giờ có baseline SAST-only thật trên **OWASP Benchmark for Python**
  (220 file, 14 CWE — xem README "Kết quả hiện có"): P 0.62, R 0.26, F1 0.36, Youden 0.10. Hạ tầng
  (`scripts/fetch_targets.sh`, `eval/make_benchmark_truth.py`, `eval/ground_truth_benchmarkpython.yaml`) đã
  có sẵn từ commit đầu nhưng chưa từng chạy thật cho tới lần này; chạy nó mới lộ ra một bug thật đáng kể của
  chính secai (semgrep bị `.gitignore` của repo bao ngoài âm thầm chặn hoàn toàn trên các thư mục như
  `data/`/`targets/` — đã vá, xem commit "Fix semgrep silently scanning zero files..."). **Còn thiếu:** chạy
  lại với LLM bật (SAST+LLM trên benchmark) khi có API key, và cặp mã lỗi/đã vá Python từ CVEfixes cho
  module 2/3/5 như đề xuất ban đầu.
- Ánh xạ chính sách sang yêu cầu **ASVS 5.0** (cần tôn trọng ShareAlike nếu chép lời văn của ASVS).
- Cache theo hash(nội dung file + bộ chính sách + phiên bản prompt) để giảm chi phí; pass phân tích thiếu sót (gap) bằng LLM.

## 6. Kiểm thử HTTP thật trong mạng cô lập (module 5, chế độ `http`)

Ngoài chế độ `inprocess` (Flask test client), module 5 có thêm chế độ `http`: ứng dụng của người dùng được
build thành image riêng (`secai/http_target.py`) và chạy trên mạng Docker `--internal` — không có gateway, không
có đường ra internet, không publish port ra máy host. Test do AI sinh gửi HTTP thật qua một client Python bị
giới hạn cứng số request và ghi log từng request (`secai/_http_client.py`); import `requests`/`socket`/
`urllib.request` trực tiếp trong code AI sinh bị cấm ở bước kiểm tra AST, nên không có đường nào để tự mở kết nối
ngoài client đó.

**Ranh giới cố ý giữ lại so với các agent pentest tự động mã nguồn mở** (ví dụ Strix — tự động dò, tự chọn kỹ
thuật tấn công, tự khai thác, tích hợp nhiều công cụ tấn công): secai KHÔNG sao chép kiến trúc đó. Test ở chế độ
`http` chỉ được sinh ra để xác nhận lỗi mà module 4 (code review) đã tìm thấy — không có bước tự do khám phá,
không tự tra cứu exploit/CVE, không gọi công cụ tấn công ngoài. Đây là lựa chọn phạm vi có chủ đích cho một đồ án
về công cụ phòng thủ, không phải hạn chế kỹ thuật.

Đã kiểm chứng bằng Docker thật (`tests/test_http_mode.py`): 2 test tham chiếu (SQL injection, IDOR) xác nhận đúng
trên `vuln_shop`, cả 2 pass trên `vuln_shop_fixed`, mẫu an toàn không bị báo nhầm; log request được nhúng vào báo
cáo để tái hiện.

## 7. Module 5b: dynamic scan — dò và báo cáo lỗ hổng trên toàn bộ attack surface

Đối chiếu trực tiếp với mô tả chính thức của **AWS Security Agent (nay là một phần của AWS Continuum)**, hạng
mục "Continuum for penetration testing": agent hiểu ứng dụng qua code + tài liệu, thực hiện chuỗi tấn công nhiều
bước để tìm và xác nhận lỗi mà công cụ quét tự động không thấy, tạo báo cáo có bằng chứng và cách tái hiện, tạo
PR chứa bản vá.

**Những gì secai làm theo tinh thần đó:**
- Dò toàn bộ attack surface đã trích xuất ở module 4 (mọi entry point), không chỉ lỗi đã gắn cờ trước đó.
- Kết quả là **báo cáo lỗ hổng** có bằng chứng (request/response thật), cách tái hiện, cách khắc phục, mức độ
  tin cậy — đúng tinh thần "sinh report, chỉ ra lỗ hổng" mà người dùng yêu cầu, không phải khai thác gây hại.

**Khác biệt có chủ đích so với mô tả của AWS và các agent pentest tự động mã nguồn mở (Strix và tương tự):**
- **Không sinh code để thực thi ở bước dò quét.** AI chỉ đề xuất *dữ liệu* probe (method, path, body, định danh
  đăng nhập) có giới hạn số lượng cứng theo từng entry point và tổng số; `secai` tự gửi các request đó bằng
  Python, không có bước nào AI tự quyết định sẽ "làm gì tiếp theo" dựa trên kết quả vừa nhận — đây là khác biệt
  cốt lõi so với một agent tự động điều khiển chuỗi tấn công nhiều bước.
- **Không tự tra cứu CVE/exploit, không gọi công cụ tấn công ngoài** (sqlmap, nuclei...).
- **Không tự tạo PR chứa bản vá** (đã ghi vào mục 3, "chưa làm", là hướng cho đồ án tốt nghiệp).
- **Phạm vi luôn hữu hạn và biết trước**: tập entry point là tập đã trích xuất tĩnh từ code, không phải không
  gian tấn công mở; mọi request đều ghi log, chạy trong mạng Docker `--internal` không có đường ra internet, chỉ
  nhắm vào ứng dụng của chính người dùng.
- Payload luôn vô hại (không xóa, không sửa dữ liệu thật, không gây từ chối dịch vụ).

**Dò nhiều vòng có giới hạn, đào sâu thật sự (đòn bẩy hiệu năng):** mặc định `rounds=2`, chỉnh được tới `rounds=5`
(`secai scan --rounds N`). Đây không còn là đúng một lần follow-up cố định mà là một **vòng lặp thật**: vòng 1 dò
toàn bộ attack surface; mỗi vòng sau chỉ đào sâu các entry point vòng trước thấy khả nghi (có finding hoặc tín
hiệu chưa rõ ràng), dùng định danh/tham số khác để xác nhận thêm hoặc đo thêm quy mô — không bao giờ mở rộng
sang entry point đã bị loại là an toàn hoặc chưa từng được dò ở vòng 1. Vòng lặp **tự dừng sớm** trước khi chạm
`rounds` ngay khi một vòng không còn gì để thử (LLM trả về danh sách probe rỗng) hoặc ngân sách request/probe hết
— `rounds` chỉ là trần tối đa, không phải một hạn mức bắt buộc phải tiêu hết. Mỗi vòng dùng tiền tố id riêng
(`R2-`, `R3-`, ...) để không bao giờ lẫn bằng chứng giữa các vòng khi gộp lại cho bước diễn giải cuối cùng.

Đây chính là phần "đào sâu như agent" được làm thật, không phải placeholder: thay vì một agent tự do quyết định
bước kế tiếp của chính nó bằng cách viết/chạy code, secai lặp lại đúng chu trình "lập kế hoạch dữ liệu → secai tự
gửi → LLM đọc bằng chứng thật → quyết định có đào tiếp hay dừng" nhiều lần, mỗi lần chỉ thu hẹp dần vào đúng phần
bề mặt tấn công còn nghi vấn. Không có gì trong vòng lặp này vượt ra ngoài tập entry point đã biết trước, và
không có bước nào để AI tự viết mã.

**Đo quy mô ảnh hưởng (`scale`):** mỗi finding giờ có trường `scale` — khi nhiều hơn một id/định danh được dò cho
cùng một lỗi (ví dụ vòng 1 và vòng 2 cùng xác nhận một lỗi IDOR qua hai cặp người dùng khác nhau), báo cáo nêu rõ
"bao nhiêu trên bao nhiêu" lần thử thành công, thay vì chỉ nói "có lỗi". Đây vẫn là dữ liệu probe do secai tự gửi.

**Đã kiểm chứng bằng Docker thật** (`tests/test_dynamic_scan.py`): dò 3 entry point trên `vuln_shop`
(orders — IDOR, admin delete — thiếu phân quyền, products — an toàn), phát hiện đúng 2 lỗ hổng từ response thật,
không báo nhầm trên entry point an toàn, cả hai lỗi đều có `scale` vì được xác nhận qua ≥ 2 bằng chứng (vòng 1 +
vòng 2); chạy lại cùng kế hoạch probe trên `vuln_shop_fixed` không còn phát hiện nào. Mã nguồn:
[secai/dynamic_scan.py](../secai/dynamic_scan.py).

**Về việc "sao chép Strix":** đã clone và đọc source thật (commit `fde37a1`, Apache-2.0 — xác minh được, không
còn là "chưa rõ giấy phép" như lần nhận định trước). Dù giấy phép cho phép, secai vẫn không sao chép, vì lý do
kỹ thuật/phạm vi: Strix để AI tự viết và tự chạy code khai thác (shell tool, "Custom Exploit Runtime"), còn
sandbox của Strix bảo vệ runtime của chính nó (có thêm route về host theo mặc định), kiểm soát phạm vi chủ yếu là
pháp lý ("chỉ test hệ thống được ủy quyền"). secai chọn kiến trúc khác: probe luôn là dữ liệu, secai tự thực thi,
mạng cô lập không có đường ra internet — tự thiết kế, không vay mượn kiến trúc agent tự do tấn công của Strix.

**Lưu ý về giới hạn gặp trong quá trình thực hiện:** có thử mở rộng sang module cho AI tự viết và tự chạy code
khai thác thật (`exploit_dev.py`, mô phỏng theo ý tưởng "Custom Exploit Runtime"); công cụ Claude Code tự động
chặn hành động này ở tầng hệ thống (phân loại "Create RCE Surface") trong quá trình phát triển. Module đó đã bị
gỡ bỏ, không đưa vào secai. Bài học: ranh giới giữ "probe là dữ liệu, không phải code" không chỉ là lựa chọn thiết
kế của nhóm mà còn được một lớp kiểm soát độc lập xác nhận là hợp lý cho một công cụ phòng thủ.

Tóm lại: tự thiết kế lại pipeline "lập kế hoạch dữ liệu → thực thi xác định → diễn giải từ bằng chứng thật" vừa
an toàn hơn (không có code AI sinh nào được thực thi) vừa là đóng góp kỹ thuật riêng để viết trong báo cáo, thay
vì chỉ là một bản sao của công cụ đã tồn tại. Các mục 8–9 dưới đây triển khai thiết kế này thêm cho module 5b;
mục 7b ngay sau đây mới là nơi quyết định "không sao chép kiến trúc Strix" ở trên **được cân nhắc lại** cho một
backend riêng, module 5c.

## 7b. Quyết định lại: tích hợp Strix làm module 5c (sau khi đánh giá thực tế)

Nhận định ở mục 7 ("secai không sao chép kiến trúc Strix") vẫn đúng cho **lõi** của đồ án — module 5a/5b/8/9:
probe luôn là dữ liệu, secai tự thực thi, AI không viết hay chạy code. Tuy nhiên, sau khi cài đặt và chạy thử
Strix thật (không chỉ đọc source) nhắm vào sandbox của chính đồ án, nhóm nhận thấy nó phát hiện được nhiều lớp
lỗ hổng hơn hẳn phạm vi cố ý thu hẹp của 5b (khai thác thật có PoC thay vì chỉ tín hiệu từ response, trinh sát
sâu hơn, không giới hạn vào tập entry point trích xuất tĩnh), và hiệu năng/độ ổn định khi chạy thực tế đáp ứng
được nhu cầu kiểm thử của đồ án. Nhóm quyết định **tích hợp Strix như một backend tùy chọn, tắt mặc định**
(`secai strix <target>`, [secai/strix_scan.py](../secai/strix_scan.py)) thay vì coi đây là ranh giới tuyệt đối
không được vượt qua — đây là một lựa chọn phạm vi được xem lại có chủ đích, không phải đảo ngược do áp lực hay
sơ suất.

**Ranh giới vẫn giữ khi tích hợp** (khác với việc sao chép toàn bộ kiến trúc agent tự do của Strix vào lõi
secai):
- Strix chạy như một **tiến trình/công cụ tách biệt**, không phải một nhánh mới trong pipeline "chỉ dữ liệu" của
  5a/5b — secai không tự viết lại hay nhúng engine tấn công của Strix vào trong, chỉ gọi CLI của nó và đọc kết
  quả (`vulnerabilities.json`) về đúng schema `ScanReport`/`ScanFinding` sẵn có.
- **Không có đường dẫn nào nhận URL bên ngoài từ người dùng làm mục tiêu.** `run_strix_scan()` luôn tự khởi
  động đúng sandbox Docker của secai cho target đó (`secai/http_target.py`, `load_manifest` + `secai_target.yaml`
  có sẵn) và chỉ đưa URL của sandbox đó cho Strix.
- Mạng của target container vẫn giữ `--internal` (không route ra internet); điểm khác duy nhất so với 5a/5b là
  cổng được publish thêm ra `127.0.0.1` (tham số `publish=True` mới của `running_target`), vì tiến trình Strix
  chạy ngoài mạng nội bộ đó nên cần một đường vào — đây là lỗ hổng một chiều (chỉ cho vào, không cho ra), có chủ
  đích và tối thiểu.
- Mọi lần gọi đều chèn một dòng **scope bắt buộc** (`SCOPE_INSTRUCTION` trong `strix_scan.py`) trước bất kỳ
  `--instruction` nào người dùng cung cấp, buộc Strix chỉ test đúng URL sandbox và không được pivot sang host
  khác.
- Strix vẫn là một công cụ **active-exploitation** thật (tự viết/chạy PoC) — tài liệu CLI của chính nó cảnh báo
  "Authorized use only". Phạm vi dùng trong đồ án giữ nguyên nguyên tắc đã có cho toàn bộ dự án: chỉ nhắm vào
  sample/sandbox của chính người dùng (`samples/vuln_shop`, `vuln_shop_fixed`, hoặc target tự host có
  `secai_target.yaml`), không phải một kẽ hở để quét hệ thống của bên thứ ba.

Nói cách khác: mục 7 ghi lại lý do ban đầu không tích hợp; mục 7b ghi lại lý do và cách tích hợp lại sau khi có
dữ liệu thực tế — cả hai đều là một phần hợp lệ của quá trình ra quyết định kỹ thuật, không mâu thuẫn nếu đọc
theo đúng thứ tự thời gian.

## 8. Scenario engine (mini-DSL): mở rộng probe một bước thành nhiều bước

Triển khai đúng thiết kế đã chốt cho lõi 5b sau khi cân nhắc ở mục 7 (xem mục 7b về quyết định lại riêng cho
module 5c). Vẫn giữ nguyên
nguyên tắc "probe là dữ liệu, secai tự thực thi, AI không viết code": `Scenario` (`secai/models.py`) là danh sách
`Step` theo đúng 4 thao tác `send`/`extract`/`assert`/`repeat`, được diễn giải bởi một trình thông dịch Python
xác định (`secai/_scenario_runner.py`) — không có nhánh `eval`/`exec`/import động nào trong toàn bộ module.

**Khoảng trống được lấp:** Probe một bước không thể kiểm thử lỗi cần giá trị động (ID vừa tạo, token CSRF từ
response trước) hay chuỗi lặp có giới hạn mà không liệt kê thủ công từng request (như brute-force trước đây phải
liệt kê N probe riêng). Scenario giải quyết cả hai bằng 4 thao tác tối giản: `extract` đọc giá trị từ response
thật (status/header/json_path/regex/text_contains), `assert` so sánh (gồm so hai bước với nhau, gộp luôn vai trò
"compare" thay vì thêm một động từ riêng), `repeat` lặp có giới hạn cứng (`MAX_REPEAT=10`, tổng bước
`MAX_STEPS=12`).

**Kiểm chứng:** 27 test đơn vị (không cần Docker, dùng client giả) cho từng loại extractor/assert/repeat/giới hạn
ngân sách; 2 test Docker thật trên `vuln_shop`: chứng minh IDOR bằng cách trích owner id thật từ response
`/orders/1` (của alice) rồi so với owner id thật của `/orders/2` (của bob) — một việc Probe một bước không biểu
diễn được; và xác nhận cơ chế chống bịa bằng chứng hoạt động đúng với cả evidence đến từ scenario (id bước không
có thật bị loại khỏi finding, giống hệt cơ chế đã có cho probe).

**Tổng kết đối chiếu "mạnh bằng Strix":** không bằng ở phạm vi (raw socket, trinh sát internet), nhưng mạnh hơn
ở tính đo được và tái hiện được — mọi finding trỏ thẳng tới `requests.log` thật, không có bước nào dựa vào lời
tường thuật của AI.

**Vulnerability chain (PoC xuyên nhiều route, không chỉ một lỗ hổng đơn lẻ):** `Scenario.steps` không bị ràng
buộc vào một route — mỗi `send` step có `path` riêng, nên một scenario có thể dùng giá trị rò rỉ ở route A
(IDOR tại `/orders/<id>`) để thực hiện hành động có đặc quyền ở route B (`/admin/users/<id>/delete`), chứng
minh **impact đầy đủ** thay vì chỉ sự tồn tại của từng lỗ hổng riêng lẻ. `SCENARIO_PLAN_SYSTEM` yêu cầu rõ:
khi một giá trị rò rỉ ở một entry point cho phép kiểm thử impact ở entry point khác, phải chain chúng trong
cùng một scenario; `JUDGE_SYSTEM` yêu cầu `reproduction` thuật lại toàn bộ chain theo thứ tự khi các bước
`send` chạm nhiều path khác nhau. `ScenarioStepResult` ghi lại `method`/`path` **thật** (đã thay thế biến) của
mỗi lần gửi, để cả judge lẫn báo cáo đều thấy chính xác request nào đã thật sự được gửi ở từng bước — không chỉ
suy luận từ lời tường thuật. Kiểm chứng bằng test Docker thật: alice đọc được `user_id` của bob qua IDOR ở
`/orders/2`, giá trị đó được dùng để xóa tài khoản của bob qua `/admin/users/2/delete` (không cần đăng nhập) —
thành công trên `vuln_shop`, bị chặn trên `vuln_shop_fixed` (ownership check làm bước 1 thất bại, khiến giá trị
rò rỉ không tồn tại để dùng ở bước 2). Vẫn không có dòng code AI nào được thực thi — toàn bộ chain vẫn chỉ là
`send`/`extract`/`assert` do `_scenario_runner.py` diễn giải.

## 8b. Coverage ledger: "negative space" của báo cáo

Đọc kỹ hơn source thật của Strix theo yêu cầu (`strix/tools/coverage/tools.py`, `strix/tools/agents_graph/tools.py`,
`strix/tools/todo`, `strix/tools/notes`) để tìm thêm cơ chế có thể áp dụng mà không kéo theo rủi ro thực thi.
Kết luận cho từng phần:

- `agents_graph` (agent cha tự spawn agent con song song): phần orchestration thuần túy (nhiều lượt LLM chuyên
  biệt, chia sẻ trạng thái) đã lấy ý tưởng ở mục 9 dưới; phần còn lại gắn chặt với việc mỗi agent con có vòng
  lặp tool-use riêng gồm cả shell/exploit tool — không mang vào **lõi 5b** (vẫn giữ ranh giới "chỉ dữ liệu" của
  mục 7); năng lực đó giờ đến từ việc gọi thẳng Strix làm backend riêng ở mục 7b thay vì tái tạo trong 5b.
- `todo`/`notes`: bộ nhớ/to-do cho một agent chạy vòng lặp mở, tự quyết định nhiều lượt — không áp dụng được vì
  secai không chạy vòng lặp agent mở, pipeline là plan→run→judge có cấu trúc cố định.
- **`coverage` ledger: áp dụng được trực tiếp.** Mỗi agent của Strix phải ghi lại từng surface + risk area đã
  xét, với outcome bắt buộc thuộc `reported/no_issue_found/ruled_out/not_applicable/needs_follow_up`, và
  evidence bắt buộc nếu outcome khác "reported". Mục đích nêu rõ trong docstring gốc: *"Findings answer what
  did we find. Coverage answers what did we look at, and how did each one close — the negative space a client
  report needs in order to be trustworthy."* Đây là mô hình **dữ liệu báo cáo thuần túy**, không liên quan thực
  thi code.

secai áp dụng (schema/wording tự viết, không copy text): thêm `CoverageEntry` (`entry_point`, `risk_area`,
`outcome` ∈ `no_issue_found/ruled_out/not_applicable/needs_follow_up`, `evidence`) và field `coverage:
list[CoverageEntry]` vào `ScanReport` (`secai/models.py`), bổ sung thêm bên cạnh `secure_entry_points`/
`not_probed` cũ (không phá tương thích ngược). `JUDGE_SYSTEM` yêu cầu LLM điền một dòng coverage cho mỗi
(entry_point, risk area) thực sự đã xét trong bằng chứng thật, nêu rõ kiểm soát nào đã loại trừ rủi ro hoặc vì
sao chưa kết luận được — thay vì chỉ nói "an toàn" một cách chung chung. `scan_markdown` render thêm bảng
"Coverage - what was checked and how it closed". Đây chính là phần giải quyết trực tiếp yêu cầu "kiểm thử sâu
và chi tiết": báo cáo giờ nêu rõ *đã kiểm tra risk gì, loại trừ bằng cơ chế nào*, không chỉ liệt kê entry point
"an toàn".

## 9. Lập kế hoạch chuyên môn hóa theo nhóm lỗi (`plan_probes_multi`)

Ý tưởng duy nhất mượn được từ "cơ chế điều phối agent" của Strix mà không kéo theo rủi ro thực thi code: Strix
tổ chức kiến thức tấn công theo từng nhóm lỗ hổng (`skills/vulnerabilities/*.md`) và giao cho các worker khác
nhau phụ trách từng nhóm thay vì một agent tổng quát làm tất cả. secai áp dụng đúng tinh thần đó cho bước lập kế
hoạch probe (`secai/dynamic_scan.py`), không vay mượn source code hay khả năng gọi công cụ của Strix:

- `plan_probes()` nhận thêm tham số `category_hint` — nối thêm một đoạn hướng dẫn tập trung vào một nhóm lỗ hổng
  vào `PLAN_SYSTEM`, thay vì đổi cơ chế gọi LLM.
- `plan_probes_multi()` gọi `plan_probes` (qua `_plan_probes_raw`, phần chưa áp giới hạn) một lần cho mỗi nhóm
  trong `CATEGORY_HINTS`, rồi gộp tất cả probe lại và áp đúng một lần giới hạn `max_per_entry`/`max_total` trên
  tập đã gộp, giống hệt giới hạn một lần gọi `plan_probes()` thông thường sẽ áp dụng.
- `dynamic_scan(..., specialize_by_category=True)` (mặc định `False`, không phá test cũ) dùng
  `plan_probes_multi` thay cho `plan_probes` ở vòng lập kế hoạch đầu tiên; mọi phần còn lại của pipeline (thực
  thi, judge, lọc theo bằng chứng thật) giữ nguyên.

Vẫn không có agent nào tự quyết định bước tiếp theo của chính nó, không có tool-use, không có vòng lặp điều
khiển bởi AI — đây đơn thuần là nhiều lượt gọi LLM có prompt hẹp hơn, hợp nhất kết quả bằng cùng một hàm giới
hạn (`_cap_probes`) đã dùng cho lập kế hoạch một lượt. Kiểm chứng bằng unit test (FakeLLM): số lượt gọi chuyên
môn hóa đúng số nhóm, mỗi lượt mang đúng hint vào prompt, kết quả gộp từ nhiều lượt vẫn bị giới hạn đúng như một
lượt gọi `plan_probes()` duy nhất; và một test nối dây xác nhận `dynamic_scan(specialize_by_category=True)` gọi
đúng hàm chuyên môn hóa thay vì hàm lập kế hoạch đơn.

**Mở rộng kiến thức kỹ thuật tấn công (vẫn chỉ là dữ liệu, không phải khả năng mới):** `CATEGORY_HINTS` ban đầu
chỉ có 3 nhóm (access control, auth/session, injection), mở rộng thêm 2 nhóm kỹ thuật pentest kinh điển, viết
dựa trên kiến thức OWASP Testing Guide công khai, không copy từ Strix:
- `request_tampering`: mass assignment (thêm field server không công bố vào JSON body, ví dụ `role`/`is_admin`),
  parameter pollution (lặp key trong query/body), HTTP verb tampering, và gửi lại JWT đã có từ response trước
  với `alg` bị đổi thành `none`/chữ ký bị cắt bỏ — chỉ kiểm tra server có chấp nhận chữ ký yếu/thiếu hay không,
  **không tự tạo chữ ký hợp lệ mới**.
- `business_logic_and_race`: tái sử dụng mã một lần/coupon, bỏ qua bước trong luồng nhiều bước, số lượng/giá âm
  hoặc bằng 0, và gửi lặp lại cùng một request thay đổi trạng thái qua `Scenario.repeat` có giới hạn cứng để dò
  tín hiệu race condition/double-spend.
- `prompt_injection` (OWASP LLM Top 10 #1): chỉ áp dụng khi một entry point đưa input người dùng vào tính năng
  LLM (chatbot, tóm tắt AI, search ngữ nghĩa...). Payload vẫn chỉ là text đặt trong field request bình thường —
  chỉ thị cố ép model của app đích bỏ qua system prompt của chính nó, lộ system prompt/ngữ cảnh ẩn, hoặc in ra
  một chuỗi canary mà tính năng thật không bao giờ tạo ra. Finding cần RESPONSE thật cho thấy injection thành
  công; model từ chối hoặc giữ đúng nhiệm vụ = an toàn. **Lưu ý tách bạch:** đây là secai _kiểm thử_ prompt
  injection trên app đích — hoàn toàn khác với việc _tiêm_ prompt kiểu refusal-avoidance vào chính model của
  secai (đã từ chối ở mục 7); cái trước là năng lực phát hiện, cái sau là tắt phán xét của AI.

Mỗi kỹ thuật này vẫn chỉ là dữ liệu request cụ thể (method/path/header/body) nằm trong field sẵn có của `Probe`,
không có field hay cơ chế thực thi mới nào được thêm — việc "mạnh hơn" đến từ việc baked kiến thức tấn công vào
prompt lập kế hoạch, không phải từ việc nới ranh giới thực thi.

**Không hardcode — thư viện dữ liệu, giống hệt policy catalog:** `CATEGORY_HINTS` ban đầu là một dict Python
cứng trong `secai/dynamic_scan.py`. Theo đúng kiến trúc đã chọn từ đầu dự án cho module 1 ("chính sách là một
thư viện lớn các template, không gắn cứng, được chọn khi kiểm thử" — xem `policies/catalog.yaml` +
`secai/library.py`), nhóm/kỹ thuật tấn công cho module 5b được chuyển ra `policies/scan_categories.yaml` và nạp
bằng `load_category_hints()` — thêm, sửa, xóa một nhóm kỹ thuật chỉ cần sửa file YAML, không đụng code Python.
Đây là cách "học theo Strix" ở điểm tổ chức kiến thức theo file thay vì hardcode trong source (Strix có
`skills/vulnerabilities/*.md`, nạp động bằng `load_skill`) mà vẫn giữ nguyên lõi 5b "chỉ dữ liệu, secai tự thực
thi" (mục 7) — agent tự quyết định tải skill nào, tự gọi shell/exploit tool, không được mang vào **5b**; phần
năng lực tự khai thác đó nay có trong đồ án qua backend Strix thật ở mục 7b, tách biệt khỏi 5b.

## 10. Đẩy mạnh lõi 5b thay vì chỉ dựa vào Strix làm backend ngoài

Sau mục 7b (tích hợp Strix làm backend 5c), yêu cầu tiếp theo là làm cho **chính module pentest của đồ án**
(5b) mạnh gần bằng một agent pentest chuyên biệt, không phải chỉ có một lối đi tắt sang công cụ ngoài. Thực
hiện đúng khuôn kiến trúc đã có — nới số lượng và phạm vi kiến thức, không nới ranh giới thực thi:

- **Giới hạn cứng được nâng đáng kể**, vẫn là số hữu hạn ghi rõ trong source (không có chế độ "không giới
  hạn"): `DEFAULT_MAX_PROBES_PER_ENTRY` 3→5, `DEFAULT_MAX_TOTAL_PROBES` 60→120, `DEFAULT_MAX_REQUESTS` 400→800,
  `DEFAULT_MAX_SCENARIOS` 5→8 (`secai/dynamic_scan.py`); `MAX_STEPS` 12→16, `MAX_REPEAT` 10→15
  (`secai/_scenario_runner.py`); `--rounds` mặc định 2→3, trần tối đa 5→8 (`secai/cli.py`). Mỗi lần nâng vẫn
  đi kèm test khóa giá trị (`tests/test_dynamic_scan.py::test_scan_bounds_are_still_hard_caps_but_raised_for_thoroughness`)
  để một thay đổi vô tình sau này không âm thầm nới hay siết lại các con số đã được cân nhắc.
- **Mở rộng `policies/scan_categories.yaml` từ 6 lên 12 nhóm kỹ thuật** (vẫn chỉ là văn bản hint nối vào
  `PLAN_SYSTEM`, viết dựa trên OWASP Testing Guide công khai, không copy Strix): thêm `ssrf` (chỉ trỏ vào
  địa chỉ trong mạng sandbox cô lập, không bao giờ ra ngoài), `security_misconfig` (header bảo mật thiếu,
  banner debug, path cấu hình bị lộ), `csrf_clickjacking`, `open_redirect`, `insecure_deserialization_xxe`
  (chỉ kiểm tra bằng entity/payload vô hại, không khai thác XXE thật để đọc file), `info_disclosure` (lộ
  stack trace, id-enumeration qua khác biệt 403/404, field JSON thừa so với UI).
- Không có field hay cơ chế thực thi mới: mọi kỹ thuật trên vẫn nằm gọn trong `Probe`/`Scenario` sẵn có
  (method/path/header/body, `send`/`extract`/`assert`/`repeat`); "mạnh hơn" đến từ số lượng được phép dò sâu
  hơn và kiến thức tấn công rộng hơn trong prompt lập kế hoạch, đúng công thức đã áp dụng nhất quán từ mục 9.

## 11. Đọc toàn bộ source Strix (không chỉ README) — cái gì học được, cái gì không

Theo yêu cầu đọc kỹ toàn bộ dự án Strix, đã clone thật (`git clone --depth 1`, không chỉ đọc tài liệu) và liệt
kê hết `strix/tools/*` (17 nhóm tool) và `strix/skills/*` (9 thư mục, ~50 file). Dưới đây là toàn bộ bản đồ và
quyết định cho từng phần — áp dụng nhất quán nguyên tắc đã giữ xuyên suốt mục 7/7b: ranh giới nằm ở **năng lực**
(agent tự viết/tự chạy code tấn công, tự điều khiển shell/browser để khai thác), không nằm ở việc có copy văn
bản/code hay không. Tái tạo lại từ đầu một năng lực đã từ chối vẫn là từ chối, dù không chép một dòng nào.

**Nhóm tool KHÔNG mang sang** (đây chính xác là phần tạo ra "agent pentest tự động" mà mục 7 đã từ chối từ
đầu, dù đọc bằng source thật thay vì suy đoán):
- `tools/shell`: cho agent chạy lệnh shell bất kỳ trong sandbox của chính Strix — đúng định nghĩa "AI tự viết
  và tự chạy code", y hệt thứ đã bị tầng an toàn của Claude Code chặn khi nhóm thử làm `exploit_dev.py` (mục 7).
- `tools/agent_browser`: trình duyệt thật do agent điều khiển để *thực hiện* XSS/CSRF/clickjacking (không chỉ
  quan sát response) — là hành vi khai thác thật, không phải quan sát bằng chứng.
- `tools/proxy` (Caido): chặn và *sửa* lưu lượng HTTP sống theo quyết định của agent tại thời điểm chạy — khác
  bản chất với secai gửi đúng request đã lập kế hoạch trước và không sửa gì giữa chừng.
- `tools/apply_patch`: tự sinh diff và áp thẳng vào codebase người dùng — đã ghi nhận là hướng tương lai riêng
  (mục 4 "chưa làm"), không nằm trong module pentest, và tự áp patch không qua review là rủi ro khác hẳn.
- `tools/mcp`, `tools/agents_graph`: cho phép agent tự nạp thêm tool từ server ngoài và tự spawn agent con có
  vòng lặp tool-use riêng (gồm cả các tool ở trên) — đúng mô hình "agent tự quyết định bước kế tiếp của chính
  nó" mà toàn bộ kiến trúc plan→run→judge của secai được thiết kế để tránh.
- `tools/load_skill`, `tools/todo`, `tools/notes`, `tools/thinking`, `tools/wait_for_user`, `tools/finish`: bộ
  nhớ/điều phối cho một agent chạy vòng lặp mở, tự quyết định đọc skill nào và làm gì tiếp — không áp dụng vì
  secai không chạy vòng lặp agent mở (đã ghi ở mục 8b cho riêng `todo`/`notes`).
- `tools/web_search`, `tools/view_image`, `tools/threat_model`: tiện ích hỗ trợ TUI/trinh sát ngoài phạm vi một
  scan nhắm vào sandbox nội bộ không có internet của secai.

**Ý tưởng mang sang được (dữ liệu/kỷ luật phán đoán, không phải năng lực thực thi):**
- `skills/analysis/counterevidence.md`: kỷ luật "đóng candidate" của Strix — một finding phải qua được việc
  *chủ động tìm lý do nó KHÔNG đúng/KHÔNG nghiêm trọng* trước khi được báo cáo, và việc không tìm ra lý do đó
  cũng phải được ghi lại, không được bỏ qua. secai áp dụng bằng field mới `ScanFinding.counterevidence` (own
  wording, `secai/models.py`) và một đoạn hướng dẫn mới trong `JUDGE_SYSTEM`
  (`secai/dynamic_scan.py`) yêu cầu AI chủ động tìm phản chứng trước khi file finding, ghi rõ đã kiểm tra gì
  dù kết quả là "không tìm thấy gì hạn chế nó".
- `skills/analysis/severity_calibration.md`: nguyên tắc "đã chứng minh được gì thì chấm mức đó, không chấm
  theo kịch bản tệ nhất tưởng tượng ra" — secai thêm một đoạn hiệu chỉnh mức độ nghiêm trọng ngắn (own
  wording) vào `JUDGE_SYSTEM`: critical/high cần đường đi thật đã chứng minh, không cần giả định chưa kiểm
  chứng; một finding bị giới hạn bởi điều kiện xác nhận được (chỉ admin mới gọi được, tiền đề hẹp) hạ xuống
  medium và nêu rõ điều kiện đó trong `counterevidence`, không phải xóa finding.
- `skills/analysis/source_aware_discovery.md` (dò lỗi trong code tĩnh — thuộc phạm vi module 4, không phải
  5b): nguyên tắc "một root cause có nhiều điểm gọi độc lập là nhiều candidate, không phải một" và "safe
  sibling không chứng minh được gì cho call site khác" là ý tưởng tốt cho `code_scan.py`/`policy.py`, nhưng
  **chưa áp dụng ở vòng này** — nằm ngoài phạm vi "module pentest" của yêu cầu lần này, ghi lại đây như một
  hướng mở rộng tiếp theo cho module 4.
- `report/dedupe.py`: Strix dùng hẳn một lượt gọi LLM riêng chỉ để gộp finding trùng. secai không cần thêm một
  lượt gọi LLM mới cho việc này vì kiến trúc đã khác: `JUDGE_SYSTEM` của secai luôn nhìn thấy TOÀN BỘ bằng
  chứng của mọi vòng trong một lần gọi duy nhất (không có nhiều lượt JUDGE rời rạc cần gộp lại sau), nên chỉ
  cần thêm đúng một câu chỉ dẫn ("một root cause tại một entry point là một finding, dù bao nhiêu probe/vòng
  xác nhận nó") vào `JUDGE_SYSTEM` thay vì xây cả một bước hậu xử lý mới.

Tóm lại: đọc toàn bộ, học đúng phần là kỷ luật phán đoán/lập luận (không execution), bỏ đúng phần là năng lực
agent tự viết/tự chạy/tự điều khiển môi trường thật — nhất quán với mọi quyết định trước đó trong tài liệu
này, chỉ khác là lần này dựa trên việc đã đọc hết source thay vì chỉ các file đã đọc trước (coverage,
agents_graph, skill loading ở mục 8b/9).
