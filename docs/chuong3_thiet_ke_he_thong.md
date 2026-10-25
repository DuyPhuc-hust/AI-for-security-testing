# Chương 3 — Phân tích và thiết kế hệ thống

> Tài liệu này mô tả chi tiết kiến trúc thật của `secai` (không phải thiết kế dự kiến) — mọi tham chiếu file,
> tham số, giới hạn đều lấy trực tiếp từ source code tại thời điểm viết. Dùng cùng với
> [de_cuong.md](de_cuong.md) (mục tiêu, câu hỏi nghiên cứu) và [related_work.md](related_work.md) (đối chiếu
> công trình liên quan, các quyết định thiết kế đã cân nhắc).

## 3.1. Tổng quan kiến trúc

`secai` là một pipeline 5 module lấy cảm hứng từ mô hình AWS Security Agent, áp dụng cho một dự án phần mềm
đơn lẻ: **(1) Security requirements → (2) Design review → (3) Threat model (STRIDE) → (4) Code review (code
base và pull request) → (5) Security testing (sinh/chạy test xác nhận lỗi, dò quét động, backend Strix tùy
chọn)**. Mỗi module là một hàm Python thuần (không trạng thái ẩn), nhận đầu vào + chính sách + một đối tượng
`StructuredLLM`, trả về một đối tượng Pydantic đã được validate.

```
                    ┌─────────────────────────────────────────┐
                    │   Thư viện chính sách (policies/*.yaml)  │
                    │   49 mẫu, 16 category, 9 preset          │
                    └───────────────────┬───────────────────────┘
                                        │ preset / filter / AI recommend
                                        │ (snapshot theo từng lần chạy)
                                        ▼
  design.md ──▶ [2] Design review ──▶ DesignFlaw[] + checklist theo chính sách
            └──▶ [3] Threat model  ──▶ STRIDE Threat[] (DataFlow, trust boundary)
  source/   ──▶ [4a] Code review: Semgrep + Bandit ──▶ LLM triage + attack-surface map
  patched/  ──▶ [4b] PR review: diff source↔patched, comment theo dòng
            findings (CWE ∈ chính sách) + threats
                                        │
                    ┌───────────────────┼────────────────────────┐
                    ▼                   ▼                        ▼
            [5a] Security test   [5b] Dynamic scan        [5c] Strix (tùy chọn)
            sinh test từ          dò toàn bộ attack        gọi agent pentest
            finding đã biết,      surface, probe dữ liệu   thật, sandbox riêng
            AST-checked,          thuần, secai tự gửi,     của target, khóa
            chạy Docker           LLM đọc response thật    cứng vào sandbox đó
```

**Giao diện web** (`secai serve`, `secai/web.py` + `secai/store.py`): trình duyệt (JS thuần, không framework)
⇄ FastAPI ⇄ SQLite (chính sách, project, run) + thư mục project trên đĩa. Mỗi lần chạy module là một "run"
lưu trong SQLite, thực thi trong một `ThreadPoolExecutor(max_workers=2)` nền (hoặc đồng bộ khi `inline=True`
cho test), không bao giờ để một run treo hoặc rò traceback ra client (`execute()` bắt mọi exception, chuyển
thành `status="error"` kèm thông điệp đã redact key).

### Hai bất biến thiết kế áp dụng cho mọi module

1. **Đầu ra luôn là JSON có kiểu, không phải văn bản tự do.** Mọi lệnh gọi LLM đi qua một interface chung
  `StructuredLLM.structured(system, user, schema) -> T` (`secai/llm.py` cho Claude thật,
  `secai/providers.py` cho các endpoint tương thích OpenAI). Hai triển khai này có cơ chế retry khác nhau
  nhưng cùng một hợp đồng: nếu model trả refusal thì raise `LLMRefusal` (bỏ qua đúng phần đó, không dừng cả
  pipeline); nếu JSON không khớp schema thì re-ask tối đa vài lần kèm lỗi validate, rồi mới raise `LLMError`.
  Pydantic `model_json_schema()` là nguồn chân lý duy nhất cho hình dạng output — không có parser tay.
2. **Nội dung cần phân tích luôn được bọc như dữ liệu, không bao giờ là chỉ thị.** `wrap_artifact()` bọc code/
  design/PR diff trong thẻ `<artifact name="...">`, và `UNTRUSTED_NOTE` (nối vào mọi system prompt) yêu cầu
  model coi nội dung trong thẻ đó là dữ liệu cần xét, không phải lệnh cần theo — kể cả khi nội dung đó cố
  tình chứa chỉ thị (phòng prompt injection từ chính code/design đang được review).

### Đa nhà cung cấp LLM

`secai/settings.py` + `secai/providers.py` cho phép chạy với Anthropic (mặc định, `secai/llm.py`, dùng tính
năng structured-output gốc `output_config` của Claude) hoặc bất kỳ endpoint tương thích OpenAI nào
(`--provider openai --base-url ...`): OpenAI thật, Ollama/vLLM cục bộ, hoặc Gemini/DeepSeek qua lớp tương
thích OpenAI của họ. `OpenAICompatLLM` dùng `response_format={"type": "json_object"}` thay vì `.parse()`
nghiêm ngặt của SDK, vì nhiều endpoint không-OpenAI trả lỗi khó hiểu ở chế độ nghiêm ngặt; cả hai triển khai
đều retry khi gặp JSON sai schema (đã xác minh thật với Gemini 3.8-flash) hoặc response rỗng (`message=None`)
— một lỗi tạm thời phổ biến ở Gemini được xác nhận bằng thực nghiệm thật (gọi lại y hệt thường thành công),
không phải lúc nào cũng là từ chối thật.

## 3.2. Module 1 — Security requirements (`secai/library.py`, `secai/requirements.py`)

Chính sách được tổ chức như **một thư viện lớn, không phải danh sách cố định**: `policies/catalog.yaml` có
49 mẫu chính sách (16 category, gắn mã OWASP ASVS 4.0), `policies/presets.yaml` có 9 preset (baseline,
web-app, api, auth-and-sessions, data-protection, file-handling, owasp-top10, ai-features, full). Mỗi chính
sách (`Policy` trong `models.py`) có `id`, `title`, `requirement`, `applies_to` (design/code/...), `severity`,
`category`, `tags`, `cwe`.

- **Chọn chính sách** cho một dự án: theo preset (`select_by_preset`), theo bộ lọc (`filter_policies`: category/
  tag/severity/applies_to/từ khóa), hoặc để AI đề xuất (`recommend_policies`, đọc tóm tắt dự án rồi chọn tập
  phù hợp kèm lý do). Mỗi lần chạy lưu lại **snapshot đúng tập chính sách đã dùng** (không đọc lại file toàn
  cục sau này) — trừ run `recommend`, cố ý đọc tập chính sách *đang active* tại thời điểm chạy vì đó chính là
  việc nó làm.
- **AI soạn thêm chính sách**: `draft_requirements()` nhận một văn bản chuẩn bảo mật prose, sinh ra các
  `Policy` mới (đánh số tiếp từ chính sách hiện có), ở trạng thái `draft` — phải duyệt thủ công (chuyển
  `active`) trước khi được dùng để chấm.
- **Validate**: `validate_policies()` kiểm tra tĩnh (không qua LLM): id trùng, `applies_to` rỗng, yêu cầu quá
  ngắn — chặn chính sách hỏng trước khi nó lọt vào bất kỳ module nào khác.

## 3.3. Module 2 & 3 — Design review và Threat model (`secai/design_review.py`)

Cả hai module đọc **cùng một** design document, một lượt gọi LLM mỗi module, cùng dùng `UNTRUSTED_NOTE`.

**Module 2 (`review_design`)**: so khớp design với từng chính sách có `"design" in applies_to`; với mỗi chính
sách trả về đúng một `PolicyResult` (`fail`/`pass`/`needs_review`/`not_applicable`, có trích dẫn). Lỗi thiết
kế (`DesignFlaw`: id, title, severity, description, `design_evidence` trích từ chính văn bản, recommendation,
`policy_ids` vi phạm) được sắp theo mức nghiêm trọng giảm dần. Nếu model bỏ sót một chính sách trong checklist,
secai tự điền `needs_review` thay vì để thiếu — không bao giờ để checklist ngắn hơn số chính sách yêu cầu.

**Module 3 (`threat_model`)**: dựng mô hình STRIDE — trước tiên liệt kê `DataFlow` (nguồn, đích, dữ liệu, giao
thức, có qua trust boundary không, có mã hóa không) và `trust_boundaries`, sau đó với mỗi component/data flow
xét đủ 6 hạng mục STRIDE (Spoofing/Tampering/Repudiation/Information Disclosure/Denial of Service/Elevation
of Privilege) — hạng mục nào thật sự không áp dụng thì ghi vào `assumptions` thay vì bịa threat. Mỗi `Threat`
có `design_evidence` trích dẫn, `likelihood`/`impact` (nghiêm trọng = likelihood × impact), `references` (CWE/
ASVS). **Kết quả thật đã đo được** (RQ1, `eval/evaluate_design.py` + `eval/ground_truth_design.yaml` — 10
design flaw/11 threat do người viết, không qua AI): design flaw recall 0.80, threat recall 0.82 trên 6/6 hạng
mục STRIDE có mặt trong ground truth (chi tiết: README "Kết quả hiện có").

## 3.4. Module 4a — Code review (`secai/code_scan.py`, `secai/policy.py`, `secai/evidence.py`)

Pipeline ba bước trên mỗi file nguồn (`iter_source_files`, bỏ qua `.git/.venv/node_modules/...`, file >
60.000 ký tự bị báo "skipped" thay vì cắt bớt):

1. **SAST**: Semgrep (`rules/python-security.yaml` + luật tùy chỉnh được, luôn kèm `--no-git-ignore` — phát
  hiện thật trong lúc chạy benchmark: thiếu cờ này khiến Semgrep âm thầm quét 0 file bất kỳ lúc nào thư mục
  đích nằm trong một nhánh bị `.gitignore` của repo bao ngoài, kể cả `data/` mặc định của chính web app) và
  Bandit, kết quả chuẩn hóa về một kiểu `Finding` chung rồi gộp trùng (`dedupe`: cùng file/dòng(±3)/CWE).
2. **LLM triage** (`triage_file`, một lệnh gọi cho *toàn bộ* finding + source của một file, không phải một
  lệnh/finding): với mỗi finding của tool, model trả verdict `true_positive`/`false_positive`/`uncertain`
  kèm lý do cụ thể trong ngữ cảnh thật của file; đồng thời tự lập **bản đồ attack surface** (entry point, auth
  check, input người dùng, sink) và báo thêm `new_issues` — lỗi logic SAST không bắt được (IDOR, thiếu phân
  quyền, business-logic) — với dòng code trích dẫn nguyên văn.
3. **Kiểm chứng bằng chứng** (`verify_evidence`, không tốn token): dòng code model trích dẫn cho một
  `new_issue` được so khớp thật với nội dung file; nếu không tìm thấy, finding bị loại khỏi báo cáo thay vì
  tin lời model. Cùng lúc, `check_policies()` chấm các chính sách còn lại (`"code" in applies_to`) dựa trên
  toàn bộ source + gợi ý tĩnh theo CWE từ các finding đã có.

Tùy chọn `--second-pass`: một lượt lọc hoài nghi thứ hai (`FILTER_SYSTEM`), giữ/loại từng candidate theo điều
kiện khai thác cụ thể trong chính code đó — giảm báo nhầm, đổi lấy thêm token.

**Kết quả thật**: trên `vuln_shop` (10 lỗi cố ý + 3 decoy), SAST-only P 0.64/R 0.70/F1 0.67/Youden 0.03 (gần
đoán mò, báo nhầm 2/3 decoy); SAST+LLM (Gemini 3.8-flash) P 1.00/R 0.90/F1 0.95/**Youden 0.90**, khử sạch toàn
bộ false positive và bắt thêm IDOR + thiếu phân quyền admin. Trên OWASP Benchmark for Python thật (mẫu phân
tầng 220 file/14 CWE, SAST-only, không cần LLM): P 0.62/R 0.26/F1 0.36/Youden 0.10 — recall thấp hơn hẳn vì
bộ luật Semgrep cục bộ (7 luật) được viết riêng cho bộ lỗi của `vuln_shop`, chưa phủ 14 CWE của Benchmark.

## 3.5. Module 4b — PR review (`secai/pr_review.py`)

So sánh hai bản source (base/patched) bằng git diff thật (`_make_pr_repo` dựng repo tạm hai nhánh), comment
chỉ được gắn vào **dòng thật sự thay đổi** trong bản mới (`parse_added_lines` kiểm tra bằng diff — comment
trỏ vào dòng không đổi bị loại, chặn việc model "bịa" vị trí). Theo dõi được việc một finding đã biết (từ lần
`review` gần nhất) có được PR vá hay chưa (`fixed_finding_ids`), và đưa ra verdict tổng
(`approve`/`request_changes`/`comment`) — `--fail-on-request-changes` cho CI.

## 3.6. Module 5a — Security test generation (`secai/security_test.py`)

Sinh **test khẳng định hành vi an toàn**: test fail = lỗ hổng còn tồn tại; sau khi vá, cùng test đó phải pass
và trở thành regression test. Kiến trúc:

1. `generate_tests()`: gửi **một lệnh gọi LLM duy nhất** chứa toàn bộ finding `reported=True` (+ threat nếu
  có) và toàn bộ source liên quan, để model viết test pytest cho từng finding. Chỉ khi model từ chối *cả
  batch* (`LLMRefusal`), code mới rơi vào nhánh dự phòng — gọi lại **từng finding một** để một lần từ chối
  không làm mất hết các finding còn lại (tối đa 1 + N lệnh gọi, N = số finding).
2. `validate_test()`: kiểm tra tĩnh bằng AST trước khi cho chạy — allow-list import (`ALLOWED_IMPORTS`/
  `ALLOWED_IMPORTS_HTTP`), cấm xóa file/`exec`/`eval`/mở socket trực tiếp, tên test phải khớp quy ước. Test
  không qua được kiểm tra này bị loại, không bao giờ chạy.
3. **Thực thi**: hai chế độ —
  - `inprocess` (mặc định): `secai_harness.py` của chính target dựng app qua Flask test client, không mạng,
    không mount thư mục máy host (code được copy vào container), container không có đường ra internet,
    user không phải root, giới hạn RAM/CPU/số process.
  - `http`: target được build thành image riêng, chạy trên mạng Docker `--internal` (không gateway, không
    route internet, không publish port ra host); test gửi HTTP thật qua một client Python bị giới hạn cứng
    số request (`--max-requests`) và ghi log từng request.
  - `--sandbox none`: chạy trực tiếp trên máy, có cảnh báo rõ ràng — không phải mặc định, và là nhánh duy
    nhất từng bị chính tầng an toàn của Claude Code chặn trong quá trình phát triển dự án này (xem
    `related_work.md` mục 7).
4. **Đo độ hợp lệ**: cùng một bộ test được chạy lại trên bản đã vá (`--fixed`); test hợp lệ = fail trên bản
  gốc **và** pass trên bản vá (`SecurityTestResult.valid`).

## 3.7. Module 5b — Dynamic scan (`secai/dynamic_scan.py`, `secai/_scenario_runner.py`)

Khác module 5a (xác nhận lỗi *đã biết*), module 5b **dò toàn bộ attack surface** đã trích xuất ở module 4a,
kể cả phần chưa có finding nào. Kiến trúc ba bước, không có bước nào để AI tự viết/chạy code:

1. **PLAN** (LLM): đề xuất một danh sách `Probe` — dữ liệu thuần (method, path, query/body/headers, định
  danh đóng vai) — có giới hạn cứng: `DEFAULT_MAX_PROBES_PER_ENTRY=5`, `DEFAULT_MAX_TOTAL_PROBES=120`,
  `DEFAULT_MAX_REQUESTS=800`. Tùy chọn `--specialize` chia lượt lập kế hoạch thành **12** lệnh gọi LLM chuyên
  biệt theo nhóm kỹ thuật (`policies/scan_categories.yaml`: access control, auth/session, injection, request
  tampering, business logic & race, SSRF, security misconfiguration, CSRF/clickjacking, open redirect,
  insecure deserialization/XXE, information disclosure, prompt injection) thay vì một lượt tổng quát, rồi gộp
  và áp đúng một lần giới hạn như lượt đơn.
2. **RUN** (tất định, không LLM): secai tự gửi đúng các probe đã lập kế hoạch, trong mạng Docker cô lập
  (giống hệt chế độ `http` của module 5a), qua client bị giới hạn request.
3. **JUDGE** (LLM): đọc **response thật** (status/header/đoạn body), quyết định có phải lỗ hổng không, kèm
  bằng chứng (`evidence_probe_ids`), cách tái hiện, mức độ nghiêm trọng, và **`counterevidence`** — model
  phải chủ động tìm lý do phản bác chính finding của mình trước khi báo cáo (kỷ luật phán đoán học được từ
  việc đọc source thật của Strix, viết lại bằng lời riêng — không execution). Severity được hiệu chỉnh theo
  bằng chứng đã chứng minh được, không theo kịch bản tưởng tượng.

**`--rounds` (mặc định 3, tối đa 8)**: vòng lặp đào sâu thật — mỗi vòng sau chỉ nhắm vào entry point còn khả
nghi, dùng định danh/tham số khác để xác nhận thêm quy mô (`scale`), tự dừng sớm khi không còn gì để thử dù
`--rounds` cho phép nhiều hơn. **Scenario mini-DSL** (`_scenario_runner.py`): khi một request không đủ (cần
giá trị từ response trước, hoặc một chuỗi lặp có giới hạn) — 4 thao tác cố định `send`/`extract`/`assert`/
`repeat` (`MAX_STEPS=16`, `MAX_REPEAT=15`), diễn giải bởi một trình thông dịch Python xác định của chính
secai, không có nhánh `eval`/`exec` nào. Đã chứng minh được **vulnerability chain xuyên nhiều route** (rò rỉ
ID qua IDOR ở route A, dùng ngay ở route B để thực hiện hành động có đặc quyền) bằng Docker thật.

## 3.8. Module 5c — Strix backend tùy chọn (`secai/strix_scan.py`)

Backend thay thế, **mạnh hơn và chủ đích kém an toàn hơn** 5b: gọi thẳng [Strix](https://github.com/usestrix/strix)
(agent pentest mã nguồn mở thật, tự viết/tự chạy exploit) thay vì tự thực thi bằng Python như 5b. Ranh giới
giữ lại khi tích hợp (chi tiết lý do: `related_work.md` mục 7b, 11):

- `run_strix_scan()` luôn tự khởi động đúng sandbox Docker của secai cho target đó
  (`secai/http_target.py`) và chỉ đưa cho Strix URL của sandbox đó — không có đường nào nhận URL ngoài từ
  người dùng.
- Mạng target vẫn `--internal` (không route internet); điểm khác duy nhất với 5b là cổng được publish thêm
  ra `127.0.0.1` (`running_target(..., publish=True)`), vì tiến trình Strix chạy ngoài mạng nội bộ đó.
- Mọi lần gọi chèn một dòng scope bắt buộc trước `--instruction` của người dùng, buộc Strix chỉ test đúng URL
  sandbox. Mặc định `--scan-mode deep` (chế độ sâu nhất của Strix, 1–4 giờ/lần, `--max-budget 15`).
- Kết quả (`vulnerabilities.json`) được ánh xạ vào **cùng schema** `ScanReport`/`ScanFinding` như 5b, dùng
  chung report writer — người đọc báo cáo không cần biết backend nào đã chạy.

## 3.9. Web app (`secai/web.py`, `secai/service.py`, `secai/store.py`, `secai/uploads.py`)

FastAPI, không xác thực người dùng (chủ đích chạy cục bộ — `secai serve` cảnh báo nếu bind ra ngoài
`127.0.0.1`), bảo vệ bằng: kiểm tra `Host` header + header `X-SecAI` chống CSRF/DNS-rebinding, CSP header,
escape toàn bộ nội dung báo cáo phía giao diện. Upload project qua file zip (`uploads.extract_zip`): chặn path
traversal, symlink, thư mục `.git`, giới hạn số file và dung lượng giải nén, và bắt gọn mọi lỗi zip hỏng/giả
mạo metadata thành thông báo rõ ràng thay vì để lộ traceback.

Mỗi lần chạy module là một **run**: `POST /api/projects/{pid}/runs` validate `options` ngay tại API boundary
(`service.validate_options` — cùng giới hạn số với CLI) trước khi tạo run, rồi chạy nền và không bao giờ để
run "treo" hoặc rò lỗi thật ra client. Chính sách dùng cho mỗi run là **snapshot tại thời điểm tạo run**
(trừ `recommend`, đọc tập đang active).

## 3.10. Tổng kết ranh giới an toàn xuyên suốt

| Lớp | Cơ chế |
|---|---|
| Đầu vào cho LLM | Mọi artifact bọc `<artifact>`, `UNTRUSTED_NOTE` ở mọi system prompt |
| Đầu ra từ LLM | Luôn ép qua Pydantic schema, không parser tay, retry có giới hạn khi sai schema |
| Code AI sinh (module 5a) | Bắt buộc qua `validate_test` (AST allow-list) trước khi chạy, luôn trong Docker trừ khi tự ý `--sandbox none` (có cảnh báo) |
| Probe/Scenario (module 5b) | Luôn là dữ liệu (method/path/header/body, 4 thao tác cố định), secai tự thực thi — AI không viết/chạy code ở bước này |
| Backend Strix (module 5c) | Tool tách biệt thật, khóa cứng vào sandbox của chính target, không nhận URL ngoài |
| Mạng | Mạng Docker `--internal` cho mọi chế độ HTTP thật (5a `http`, 5b, 5c) — không route internet |
| Giới hạn | Số request/probe/vòng/bước luôn là hằng số hữu hạn ghi trong source, có test khóa giá trị |

---

*Tài liệu phục vụ chương 3 báo cáo đồ án. Số liệu thực nghiệm chi tiết: xem README.md "Kết quả hiện có" và
chương 4 (thực nghiệm). Lý do các quyết định thiết kế, đối chiếu công trình liên quan: xem related_work.md.*
