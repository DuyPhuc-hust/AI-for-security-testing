# Chương 3 — Phân tích và thiết kế hệ thống

> Tài liệu này mô tả chi tiết kiến trúc thật của `secai` (không phải thiết kế dự kiến) — mọi tham chiếu file,
> tham số, giới hạn đều lấy trực tiếp từ source code tại thời điểm viết. Dùng cùng với
> [de_cuong.md](de_cuong.md) (mục tiêu, câu hỏi nghiên cứu) và [related_work.md](related_work.md) (đối chiếu
> công trình liên quan, các quyết định thiết kế đã cân nhắc).

## 3.1. Tổng quan kiến trúc

`secai` là một pipeline 5 module lấy cảm hứng từ mô hình AWS Security Agent, áp dụng cho một dự án phần mềm
đơn lẻ: **(1) Security requirements → (2) Design review → (3) Threat model (STRIDE) → (4) Code review (code
base và pull request) → (5) Security testing (sinh/chạy test xác nhận lỗi, dò quét động, có playbook Strix cho
planner/judge)**. Mỗi module là một hàm Python thuần (không trạng thái ẩn), nhận đầu vào + chính sách + một đối tượng
`StructuredLLM`, trả về một đối tượng Pydantic đã được validate. Mỗi module có **hai chế độ chạy**: *một lượt*
(mặc định, mô tả ở các mục 3.2–3.7) và *agent* (`--agent`, mục 3.1.1) trong đó mô hình tự chọn bước kế tiếp
trong một vòng lặp công cụ có giới hạn cứng, nhưng vẫn kết thúc bằng đúng cùng schema đầu ra.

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
            [5a] Security test   [5b] Dynamic scan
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

### Ba bất biến thiết kế áp dụng cho mọi module

1. **Đầu ra luôn là JSON có kiểu, không phải văn bản tự do.** Mọi lệnh gọi LLM đi qua một interface chung
  `StructuredLLM.structured(system, user, schema) -> T` (`secai/llm.py` cho Claude thật,
  `secai/providers.py` cho các endpoint tương thích OpenAI). Hai triển khai này có cơ chế retry khác nhau
  nhưng cùng một hợp đồng: nếu model trả refusal thì raise `LLMRefusal` (bỏ qua đúng phần đó, không dừng cả
  pipeline); nếu JSON không khớp schema thì re-ask tối đa vài lần kèm lỗi validate, rồi mới raise `LLMError`.
  Pydantic `model_json_schema()` là nguồn chân lý duy nhất cho hình dạng output — không có parser tay.
2. **Nội dung cần phân tích luôn được bọc như dữ liệu, không bao giờ là chỉ thị.** `wrap_artifact()` bọc code/
  design/PR diff trong thẻ `<artifact name="...">`, và `UNTRUSTED_NOTE` (nối vào mọi system prompt) yêu cầu
  model coi nội dung trong thẻ đó là dữ liệu cần xét, không phải lệnh cần theo — kể cả khi nội dung đó cố
  tình chứa chỉ thị (phòng prompt injection từ chính code/design đang được review). `wrap_artifact` còn
  **vô hiệu hóa thẻ `</artifact>` giả** nằm trong nội dung (chèn ký tự zero-width), vì nếu không, một file
  chứa sẵn thẻ đóng sẽ kết thúc khối dữ liệu sớm và phần sau đọc như chỉ thị đáng tin. Đây là lỗ hổng thật của
  phiên bản đầu, phát hiện khi đối chiếu với reviewer của Cloudflare.
3. **Kết luận quan trọng luôn được kiểm chứng bằng code xác định, không tin lời model.** Đoạn code model trích
  dẫn phải có thật gần dòng đã nêu (`verify_evidence`); một finding gọi là `confirmed` phải có trace nguồn→sink
  khớp file thật (`trace_check.py`); mọi tuyên bố "đã xét" phải có một lượt đọc thật đứng sau
  (`ledger.py`); request id, finding id, đường dẫn do model nêu mà không có thật đều bị loại. Ở module 5b, bất
  biến này đi xa nhất: với các lớp lỗi có cách xác nhận tất định, `run_oracle` (`secai/oracles.py`, mục 3.1.1 và
  3.7) tự gửi request và tự so sánh response bằng code — model không được tự tuyên bố "đã xác nhận", chỉ chọn
  loại oracle và tham số. Nhóm kiểm tra này không tốn token và không phụ thuộc vào model nào đang chạy.

### 3.1.1. Chế độ agent (`secai/agent.py`, `secai/agents.py`)

Chế độ `--agent` thay một lượt gọi bằng một **vòng lặp công cụ** dùng chung cho mọi module: mô hình gọi một công
cụ, secai thực thi, trả kết quả, lặp lại, cho tới khi mô hình gọi `submit_result` với một payload qua được
`model_validate` của schema Pydantic của chính module đó. Vì vậy báo cáo, SARIF và giao diện web không đổi; chỉ có
thêm một **vết từng bước** (`*_agent_trace.md/json`).

```
 task + system ─▶ ┌────────────────────────────── AgentLoop ──────────────────────────────┐
                  │ agent_turn(history, tools) ─▶ gọi công cụ?  ──▶ secai thực thi ──┐    │
                  │         ▲                          │ submit_result                  │    │
                  │         └──── kết quả công cụ ◀────┼────────────────────────────────┘    │
                  │   giới hạn cứng: max_steps · max_tokens · timeout (hết thì chỉ còn submit) │
                  └──────────────────────────────────────┬─────────────────────────────────────┘
                                                         ▼  model_validate(schema của module) ─▶ báo cáo như cũ
```

- **Công cụ là danh sách cho phép theo module**: `list_files`/`read_file`/`grep` giới hạn trong thư mục dự án
  (không `..`, không thoát qua symlink); `list_policies`/`get_policy`; đọc tài liệu theo đoạn; với PR: `get_diff`,
  đọc bản base/head, `git grep`. Module động (5a, 5b) có thêm `http_request`: **chỉ nhận path** (scheme, host,
  port cố định bởi kênh truyền), có ngân sách request cứng, cookie giữ riêng theo từng định danh, không theo
  redirect, mỗi request có id `R01…`. Request đi vào bằng `docker exec` **bên trong container target** trên mạng
  `--internal`, vì Docker không cho publish port của mạng nội bộ ra host.
- **`run_oracle`** (`secai/oracles.py`, chỉ module 5b): công cụ thứ ba, riêng cho việc **xác nhận lỗ hổng bằng code
  xác định** thay vì để model tự phán. 27 loại oracle (`KINDS`, thêm `cross_identity_write` 2026-11-24 — vế ghi
  của `cross_identity_read`, cho trường hợp route GET kiểm quyền nhưng route POST cạnh nó thì không — `padding_oracle`
  cùng ngày, cho cookie/token tự chế bằng AES-CBC mà server lộ ra server có kiểm padding PKCS7 hợp lệ hay không, đủ
  để giải mã từng byte không cần khoá — CWE-310 — và `path_traversal_known_file` cùng ngày, cho app mà traversal
  không ra khỏi cây thư mục của chính nó: model tự nêu file/marker đã biết chắc là có thật thay vì đoán tên nhạy
  cảm chung):
  reflection, sql_boolean, cross_identity_read, cross_identity_write,
  sequential_idor, missing_role_check, csrf_missing, race_condition, mass_assignment, stored_xss,
  trusted_header_bypass, host_header_poisoning, jwt_weak_key_forgery, ssrf, xxe, command_injection, padding_oracle,
  path_traversal_known_file… Mỗi loại tự
  gửi một cặp (hoặc chuỗi) request payload + control rồi so sánh response bằng code, trả `confirmed`/
  `not_confirmed`/lỗi tham số — model không tự quyết "đã xác nhận", chỉ chọn loại oracle và tham số. `scan_gate`
  (mục 3.1.1, cổng `gate` của vòng lặp) **ép buộc** mọi finding CWE-639 (IDOR) phải trích ít nhất 2 id của cùng
  một lần gọi `run_oracle` IDOR mới được chấp nhận nộp — không cho mượn id từ một lần gọi không liên quan.
- **Chặn tài nguyên**: `max_steps` (30), `max_tokens` (600k), `timeout` (1800s). Chạm trần thì lượt cuối chỉ nhận
  `submit_result`, kết quả đánh dấu rõ lý do dừng.
- **Chịu lỗi nhà cung cấp** (tất cả đều rút ra từ lần chạy thật với Gemini và Groq): lỗi tạm thời (429 theo
  phút, 5xx, mất kết nối) thử lại có backoff; hết quota *theo ngày* thì dừng ngay và báo rõ (thử lại vô ích);
  một tool call bị nhà cung cấp từ chối vì sai schema được báo ngược cho model tự sửa; bị cắt vì quá dài (đường
  OpenAI-compatible) thì yêu cầu viết ngắn và nộp lại; nộp sai schema 3 lần thì chuyển sang đường `structured()` có sẵn với bằng chứng đã
  thu thập; khi lỗi giữa chừng, vết các bước đã làm vẫn được lưu (`*_partial_agent_trace`). Kết quả công cụ cũ
  trong lịch sử bị rút gọn để lời nhắc không phình theo số bước (giới hạn token mỗi phút của gói miễn phí).
  Với Gemini 3 phải gửi lại `thought_signature` của từng tool call, nếu không nhà cung cấp trả 400.
- **Mỗi agent làm gì**: `recommend`/`design`/`threats` đọc tài liệu theo đoạn và tra chính sách; `review` chạy
  SAST trước rồi đọc code nhiều file, và chỉ tính một file là "đã xét" nếu agent thật sự mở nó bằng `read_file`;
  `pr` đọc diff và hai phiên bản file; `test` viết test rồi secai kiểm AST và chạy trong Docker, agent **sửa test
  lỗi/bị từ chối/không tái hiện** tối đa 2 vòng; `scan` tự chọn request kế tiếp dựa trên response trước.
- **Điều agent mode không làm**: không chạy mã tùy ý trên máy chủ. Test do agent viết vẫn qua `validate_test`
  (AST allow-list) và chạy trong Docker; `http_request` không đổi được host. Bất biến "AI không viết/chạy code ở
  bước dò quét" của 5b vẫn đúng ở agent mode (agent chỉ chọn *request kế tiếp*, dữ liệu thuần).
- **Số liệu**: module 3 chế độ agent đã đo trên d1-d4 × 3 lần (chương 4, mục "Module 3: đo chế độ agent kèm
  completeness"); `--agent scan`/`--agent test` và module 4/5 chưa có số đo với model thật.
- **Bất biến của vòng lặp**: cổng `gate` có thể gửi một bản nộp trở lại tối đa 2 lần; lời gọi công cụ trùng
  hệt bị từ chối sau 2 lần chạy lại (`http_request`/`run_in_target` sau 5 lần, và khi đó trả lại câu trả lời cũ);
  sau 4 lần bị từ chối vì lặp, agent buộc phải nộp (`stopped = repeated_calls`, tính là review một phần). Với module 3, bước
  completeness do mã chạy luôn sau khi agent nộp.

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
- **Validate**: `requirements.validate()` kiểm tra tĩnh (không qua LLM): id hoặc tiêu đề trùng, `applies_to` rỗng,
  yêu cầu quá ngắn *hoặc không có động từ kiểm chứng được* (`must`, `verify that`…), CWE sai dạng (một CWE như
  `CWE89` âm thầm không bao giờ khớp finding nào), tag không viết thường hoặc trùng — chặn chính sách hỏng
  trước khi nó lọt vào bất kỳ module nào khác. Chạy trên cả catalog gốc (49 mẫu) lẫn ASVS (345 yêu cầu): 0 vấn đề.
- **OWASP ASVS 5.0.0** (`policies/asvs_5.0.yaml`, sinh bởi `scripts/import_asvs.py` từ dữ liệu chính thức giữ trong
  `third_party/asvs/`): 345 yêu cầu, mức L1/L2/L3 thành tag, preset cộng dồn `asvs-l1` (70), `asvs-l2` (253),
  `asvs-l3` (345); 204 yêu cầu có CWE theo ánh xạ chính thức của OWASP (bảng đó đánh số theo bản tiền phát hành nên
  phải đi qua bảng chuyển đổi *be → 5.0.0*). File chép nguyên văn yêu cầu nên mang giấy phép **CC BY-SA 4.0**
  (ghi ở đầu file); phần còn lại của secai không bị ràng buộc ShareAlike. Dùng: `--requirements
  policies/asvs_5.0.yaml --preset asvs-l1`.
- **Bốn cờ CLI khác, không qua LLM, cũng thuộc module 1** (`cli.py`): `--audit` (kiểm tra máy móc file chính
  sách: câu chữ có mùi mơ hồ, thiếu tham chiếu, gần trùng nhau, và mức phủ so với `--standard`, mặc định ASVS
  5.0); `--flaw-coverage` (đối chiếu chính sách đã chọn với 19 "security design flaw" của Tuma et al., xem lỗ
  hổng catalog nào đã kiểm, có chạm tới, hay còn là khoảng trống); `--overlap` (gộp trùng giữa nhiều catalog
  theo id NIST/CWE/ASVS/OpenCRE dùng chung, cho nhiều file hoặc `all`); `--oscal` (xuất tập chính sách đã chọn
  ra định dạng OSCAL catalog/profile của NIST). Module 2/3 cũng có cờ riêng ngoài phạm vi §3.3: design có
  `--knowledge` (thêm control tham chiếu của Microsoft cloud security benchmark, tắt mặc định vì hiệu quả chưa
  đo); threats có `--runs` (hỏi model tối đa 5 lần, hợp các threat lại, mỗi threat vẫn bị code kiểm riêng - tốn
  gấp số lần đó) và `--no-knowledge` (bỏ hướng dẫn hiệu chỉnh/ví dụ/threat tham khảo GenAI chép từ
  awslabs/threat-designer và threat-composer, để đo tác dụng của chúng).

## 3.3. Module 2 & 3 — Design review và Threat model (`secai/design_review.py`)

Cả hai module đọc **cùng một** design document, một lượt gọi LLM mỗi module (hoặc vòng lặp công cụ ở chế độ agent), cùng dùng `UNTRUSTED_NOTE` và `NOISE_RULES`.

**Module 2 (`review_design`)**: so khớp design với từng chính sách có `"design" in applies_to`; với mỗi chính
sách trả về đúng một `PolicyResult` (`fail`/`pass`/`needs_review`/`not_applicable`, có trích dẫn). Lỗi thiết
kế (`DesignFlaw`: id, title, severity, description, `design_evidence` trích từ chính văn bản, recommendation,
`policy_ids` vi phạm) được sắp theo mức nghiêm trọng giảm dần. Nếu model bỏ sót một chính sách trong checklist,
secai tự điền `needs_review` thay vì để thiếu — không bao giờ để checklist ngắn hơn số chính sách yêu cầu.
Tùy chọn `--guides` thêm **luật "thế nào mới tính là lỗi" theo miền** (web/auth, client side, AI/LLM, cô lập dữ
liệu, cloud — khối *core discipline* trong `third_party/security-audit-skill/`, MIT, Cloudflare) cho đúng các
miền mà tài liệu thiết kế nhắc tới (`secai/guides.py` phát hiện bằng từ khóa).

**Module 3 (`threat_model`)**: dựng mô hình STRIDE — trước tiên liệt kê `DataFlow` (nguồn, đích, dữ liệu, giao
thức, có qua trust boundary không, có mã hóa không) và `trust_boundaries`, sau đó với mỗi component/data flow
xét đủ 6 hạng mục STRIDE (Spoofing/Tampering/Repudiation/Information Disclosure/Denial of Service/Elevation
of Privilege) — hạng mục nào thật sự không áp dụng thì ghi vào `assumptions` thay vì bịa threat. Mỗi `Threat`
có `design_evidence` trích dẫn, `likelihood`/`impact` (nghiêm trọng = likelihood × impact), `references` (CWE/
ASVS). **Báo cáo khoảng trống catalog** (`secai/threatlib.py`, không dùng LLM, luôn có trong báo cáo): đối chiếu mô hình
vừa sinh với 113 mẫu threat của OWASP pytm (`third_party/pytm/threats.json`, MIT), liệt kê threat mức High/Very
High dành cho loại thành phần có trong mô hình mà không threat nào của mô hình dường như phủ (khớp theo CAPEC/CWE
hoặc từ khóa tiêu đề). Một khoảng trống là gợi ý để hỏi "thiết kế có lộ ra không", không phải finding; điều kiện
`condition` của pytm không được thực thi (chúng truy vấn mô hình đối tượng riêng của pytm). `--catalog` còn đưa
danh mục vào prompt dưới dạng "hãy cân nhắc, nhưng chỉ báo nếu thiết kế này ủng hộ". **Kết quả thật đã đo được** (RQ1, `eval/evaluate_design.py` + `eval/ground_truth_design.yaml` — 10
design flaw/11 threat do người viết, không qua AI): design flaw recall 0.80, threat recall 0.82 trên 6/6 hạng
mục STRIDE có mặt trong ground truth (chi tiết: README "Kết quả hiện có").

**`--actors` (hồ sơ kẻ tấn công, tùy chọn, tắt mặc định, `secai/threat_actors.py`)**: ý tưởng từ
RedHatProductSecurity/agentic-threat-modeling (Apache-2.0, nhãn "adopted AI review") — một bước lập hồ sơ 8 loại kẻ
tấn công trước khi tìm threat, rồi tìm threat từ vị trí từng kẻ tấn công; mỗi `Threat` được gắn thêm trường `actor`.
**Đã đo** (d1-d4 × 3 lần × 2 chế độ, 2026-11-24): recall chặt không đổi có ý nghĩa so với không bật (chênh −0,030,
khoảng tin cậy 95% chứa 0 — chi tiết chương 4, mục 4.3.y) và phân bố `actor` dồn vào vài loại quen thuộc, nên tính
năng này hiện chủ yếu gắn nhãn cho người đọc báo cáo, giữ làm tùy chọn chứ không bật mặc định.

## 3.4. Module 4a — Code review (`secai/code_scan.py`, `secai/policy.py`, `secai/evidence.py` và các module bổ sung)

Đường xử lý trên mỗi file nguồn (`iter_source_files`, bỏ qua `.git/.venv/node_modules/...`, file >60.000 ký tự bị
báo "skipped" và ghi vào ledger là *deferred*, không cắt bớt). Các bước đánh dấu *(tùy chọn)* mặc định tắt.

1. **SAST và quét secret** (không LLM):
   - **Semgrep** với `rules/python-security.yaml` (8 luật luôn bật: 7 luật gốc cho bộ lỗi của `vuln_shop` và một
     luật cookie thiếu `secure`, CWE-614), luôn kèm `--no-git-ignore` — phát hiện thật khi chạy benchmark: thiếu
     cờ này khiến Semgrep âm thầm quét 0 file khi thư mục đích nằm trong nhánh bị `.gitignore` của repo bao ngoài.
   - **Luật ứng viên** `rules-candidates/python-taint.yaml`: 8 luật taint cho Flask (CWE-22, 79, 94, 601, 611, 643,
     90, 501), tự viết (các bộ luật cộng đồng có giấy phép không cho chép). Recall cao, báo nhầm nhiều, nên **chỉ
     nạp khi có LLM lọc kết quả** hoặc `--candidate-rules on`.
   - **Bandit**, với một sửa nhãn: `eval`/`exec` (B307/B102) Bandit gắn CWE-78 (lệnh hệ điều hành), đúng ra là
     CWE-94 (chèn mã); nhãn sai làm hướng dẫn theo CWE đưa cho model nói về shell thay vì chèn mã.
   - **Luật secret của Gitleaks** (`secai/secrets.py`, 222 luật nguyên bản của họ, MIT; trình thông dịch Python
     do nhóm viết: keyword pre-filter, entropy, allowlist theo secret/match/line, stop-words). Secret luôn được
     che trong báo cáo. Kết quả gộp trùng (`dedupe`: cùng file/dòng(±3)/CWE) về một kiểu `Finding`.
2. **LLM triage** (`triage_file`, một lệnh gọi cho *toàn bộ* finding + source của một file): verdict
   `true_positive`/`false_positive`/`uncertain` kèm lý do trong ngữ cảnh file; **bản đồ attack surface** (entry
   point, auth, input, sink); và `new_issues` — lỗi logic SAST không bắt được (IDOR, thiếu phân quyền…) với dòng
   code trích dẫn nguyên văn. Prompt có phần **"đừng báo cái gì"** (`NOISE_RULES`) dùng chung với PR review, design
   review và verifier: chỉ báo điều khai thác được trong chính hệ thống này, bỏ rủi ro lý thuyết, lời khuyên
   defense-in-depth khi đã có kiểm soát chính, code test/ví dụ, lỗi phong cách. File dài hơn `MAX_FILE_CHARS`
   (60 000 ký tự) trước đây bị **bỏ qua hoàn toàn** (không gửi model); từ 2026-11-24 `triage_large_file` đọc
   theo từng phần ranh giới dòng (`code_windows`, cùng ý tưởng module 2/3 đã dùng từ trước), mỗi phần chỉ thấy
   finding/dòng của chính nó, gộp lại bằng `_merge_triage_batches` (threat_checks giữ trạng thái mạnh nhất, verdict
   khử trùng theo finding_id) — vẫn giữ đúng số dòng tuyệt đối của file gốc. Thợ săn theo loại lỗi (mục 4 dưới) và
   lượt lọc thứ hai vẫn bỏ qua file loại này (chưa chia phần).
3. **Review theo threat model** *(tùy chọn, `--threat-model`)*: mỗi file được đối chiếu với từng threat của module 3
   (`confirmed_in_code` / `mitigated` / `not_in_this_file`); báo cáo có mục "Threat coverage". Threat mà không file
   nào xác nhận hay giảm thiểu được ghi là `not_found_in_code` — một khoảng trống cần xem, không phải bằng chứng an toàn.
4. **Thợ săn theo loại lỗi** *(tùy chọn, `--hunt`)* (`secai/hunters.py`, `secai/guides.py`): một lượt riêng cho mỗi
   (file × loại lỗi) — injection, access control, file/resource, crypto/secrets, business logic, feature abuse (và
   `chained` nếu chọn) — với hướng dẫn của Cloudflare cho đúng loại đó và phần luật theo miền khi file chạm tới
   (web/auth, AI/LLM…). Chi phí: số file × số loại. Phát hiện trùng với finding đã có (cùng CWE trong ±3 dòng) bị bỏ.
5. **Các bộ lọc xác định, không tốn token**:
   - `verify_evidence`: dòng code trích dẫn phải có thật gần dòng đã nêu (sửa được lệch nhỏ); nếu không, finding
     mang `evidence_verified=false` và báo cáo hiện cảnh báo "quoted code not found in file".
   - **Loại trừ nhiễu** (`secai/exclusions.py`, `--exclusions off|default|strict`): DoS chung chung, khuyến nghị rate
     limit, rò rỉ tài nguyên, ReDoS, log spoofing, file test và tài liệu (adapt từ claude-code-security-review của
     Anthropic, MIT). Open redirect và SSRF chỉ ở mức `strict` vì OWASP Benchmark chấm CWE-601. Mặc định chỉ bật khi
     có LLM, để số baseline SAST đã công bố không đổi. Finding bị loại **không bị xóa**: nằm ở mục "filtered" của báo
     cáo kèm quy tắc đã loại nó.
6. **Lọc lần hai** — hai cơ chế: `--second-pass` (một lượt hoài nghi gộp cho cả file, có từ trước) và
   **`--verify`** (`secai/verify.py`): một lượt gọi *riêng cho từng finding*, ngữ cảnh sạch, nhiệm vụ là **bác bỏ**
   nó, trả `confirmed` / `needs_validation` / `rejected` (thiết kế của security-audit-skill của Cloudflare; prompt do nhóm
   viết). `needs_validation` nghĩa là "chưa chứng minh, chưa bác bỏ" kèm đúng một sự kiện còn thiếu. **Một verdict
   `confirmed` phải kèm trace entrypoint → propagation → sink** và `trace_check.py` (chuyển mã từ
   `validate-findings.cjs`) kiểm tra nó với file thật: đường dẫn tương đối an toàn, file thuộc dự án, dòng nằm trong
   file, đoạn code trích dẫn nằm gần dòng đó; trace không đứng vững thì `confirmed` bị hạ xuống `needs_validation`.
7. **Coverage ledger** (`secai/ledger.py`, chuyển thiết kế từ Cloudflare): mỗi (entry point × loại lỗi) là một đơn vị,
   gieo sẵn `planned` không cần LLM, chỉ thành `covered`/`candidate` khi một lượt đọc thật đứng sau; có bảng trạng
   thái cứng (trạng thái nào được hoặc không được kèm bằng chứng), `coverage_id` mã hóa phần trăm không mất thông
   tin, và bộ kiểm tra. Báo cáo có **ma trận đã xét / chưa xét**, nên "không thấy lỗi" luôn đi kèm "đã nhìn vào đâu".
   `--prior-ledger code_review.json`: chạy lại tăng dần — cặp (file, loại lỗi) đã phủ trên file *không đổi byte nào*
   không bị săn lại.
8. **Chấm chính sách** (`check_policies()`): các chính sách `"code" in applies_to` dựa trên toàn bộ source và gợi ý
   tĩnh theo CWE từ các finding đã có.
9. **Tìm biến thể cùng khuôn mẫu** *(tùy chọn, `--variants`, `secai/variant_search.py`)*: với mỗi finding đã xác
   nhận `true_positive`, tìm thêm các vị trí khác trong cùng codebase khớp **cùng khuôn mẫu** theo loại CWE, triage
   qua đúng luồng verify sẵn có (không phải một lớp model riêng), khử trùng với finding đã có. Mã viết từ trước,
   nối vào pipeline thật 2026-11-23. **Chưa đo tác dụng thật.**

**Kết quả thật.** Trên `vuln_shop` (10 lỗi cố ý + 3 decoy; đo ở các phiên trước): SAST-only P 0.64/R 0.70/F1
0.67/Youden 0.03 (gần đoán mò, báo nhầm 2/3 decoy); SAST+LLM (Gemini 3.8-flash) P 1.00/R 0.90/F1 0.95/**Youden
0.90**, khử sạch toàn bộ false positive và bắt thêm IDOR + thiếu phân quyền admin.

Trên OWASP Benchmark for Python thật, **chỉ SAST, không LLM**, khớp CWE nới lỏng theo bảng tương đương của dự án (tái
hiện bằng đúng lệnh trong `docs/open_source_map.md` §2): hai mẫu — *phát triển* (220 file, dùng để viết luật) và *giữ
riêng* (673 file khác, chỉ dùng để báo cáo, đo 6 lần):

| Cấu hình | Phát triển: recall · FPR · Youden | Giữ riêng: recall · FPR · Youden |
|---|---|---|
| Trước khi thêm luật (Bandit + 7 luật cục bộ) | 0,32 · 0,15 · 0,17 | 0,36 · 0,02 · 0,34 |
| Mặc định hiện tại | 0,47 · 0,23 · 0,24 | 0,45 · 0,09 · 0,37 |
| + luật ứng viên taint (cùng điều kiện) | 0,70 · 0,43 · 0,26 | 0,67 · 0,30 · 0,37 |

Luật cookie (CWE-614) là cải thiện sạch duy nhất (TPR 1,0, FPR 0). Sửa nhãn `eval`/`exec` làm báo cáo đúng hơn nhưng
làm số đo SAST xấu đi nhẹ (Bandit cờ cả ca lỗi lẫn bản an toàn). Luật taint tăng recall và báo nhầm gần như bằng nhau
(Youden gần như không đổi) vì khác biệt giữa ca lỗi và bản an toàn song sinh nằm ở guard, nhánh hằng và phép cắt lát
mà engine taint của Semgrep không giải được: chúng là *ứng viên* để LLM lọc. **Giá trị của chúng khi có LLM chưa đo
được** (hết hạn mức API), và mọi thành phần ở bước 3–7 mới được kiểm bằng test offline với LLM giả lập.

## 3.5. Module 4b — PR review (`secai/pr_review.py`)

So sánh hai bản source (base/patched) bằng git diff thật (`_make_pr_repo` dựng repo tạm hai nhánh), comment
chỉ được gắn vào **dòng thật sự thay đổi** trong bản mới (`parse_added_lines` kiểm tra bằng diff — comment
trỏ vào dòng không đổi bị loại, chặn việc model "bịa" vị trí). Theo dõi được việc một finding đã biết (từ lần
`review` gần nhất) có được PR vá hay chưa (`fixed_finding_ids`), và đưa ra verdict tổng
(`approve`/`request_changes`/`comment`) — `--fail-on-request-changes` cho CI. Các bổ sung:

- **Phân tầng rủi ro** (`--tiered`, `classify_risk`): thay đổi nhỏ (≤10 dòng, ≤5 file) chạy một reviewer; vừa chạy thêm
  hai reviewer chuyên biệt (injection, access control); **lớn (>100 dòng hoặc >20 file) hoặc chạm đường dẫn nhạy
  cảm** (`auth`, `crypto`, `db`, `admin`, `session`, `upload`…) chạy thêm bốn. Một dòng đổi trong code xác thực không
  phải thay đổi tầm thường. Kết quả được **gộp xác định** (`merge_reviews`): một comment cho mỗi (file, dòng, CWE) với
  mức nghiêm trọng cao nhất, verdict tính lại từ các comment còn lại; sổ sách "đã vá/còn lại" chỉ lấy từ reviewer
  chung. Thiết kế theo reviewer của Cloudflare (nhiều reviewer hẹp + một bước hợp nhất); phần gộp của secai
  không dùng LLM.
- **PR lớn được chia lô theo file** thay vì bị từ chối (trước đây diff >120.000 ký tự báo lỗi): mỗi lô có diff và
  nội dung file riêng, các lô được review rồi gộp; một file đơn lẻ quá lớn bị ghi vào `change.skipped`, không cắt bớt.
  Thiết kế riêng của secai.
- **Trạng thái finding qua các lần push** (`secai/pr_state.py`, dẫn xuất từ `review_finding_state.py` và
  `inline_comment_dedup.py` của PR-Agent, MIT): workflow trước đây đăng một comment mới *mỗi lần push*. Giờ comment
  mang một marker HTML ẩn có phiên bản (đã escape `-->` để một đoạn diff trích dẫn không phá comment); lần chạy sau
  đọc nó (`--previous`), đối chiếu và ghi rõ finding nào **mới / còn mở / đã giải quyết bằng push này / mở lại**.
  Finding được nhận diện bằng *file + CWE + dòng code trích dẫn* (không phải câu chữ, nên model diễn đạt lại vẫn là
  cùng một finding). Quy tắc giải quyết **thận trọng**: chỉ coi là đã giải quyết khi review đầy đủ (không file nào
  bị bỏ) trên một commit khác commit trước; marker hỏng hoặc trùng lặp bị coi là không đáng tin chứ không phải
  "không có trạng thái". Workflow `.github/workflows/secai-pr-review.yml` cập nhật đúng comment cũ bằng `gh api`.
  *Chưa chạy thật trên GitHub*, chỉ kiểm cú pháp YAML và chạy đầu-cuối qua CLI trên repo git tạm.
- **`--vote N` (vote đa số qua N lượt review độc lập, mặc định tắt)**: chạy toàn bộ pipeline review (kể cả
  `--tiered`/`--verify` nếu bật cùng lúc) N lần độc lập cho cùng PR, `vote_merge()` hợp nhất bằng quorum đa số
  (`votes // 2 + 1`; tham số `quorum` tách biệt `votes` đã có sẵn trong code nhưng **chưa lộ ra CLI** để so quorum
  đa số với quorum tuyệt đối). Ý tưởng "nhiều lượt phát hiện độc lập rồi vote" từ Cursor Bugbot (chỉ lấy ý tưởng,
  không phải mã hay kiến trúc của họ). Ghi log từng lượt riêng *(tùy chọn, `--vote-raw-passes-dir`)* để
  `eval/quorum_experiment.py` tái hợp nhất offline (majority so với unanimous) mà không tốn thêm lượt gọi LLM nào —
  hạ tầng xong, **chưa thu dữ liệu**. **Đã đo ở quy mô đầy đủ 222 PR** (chương 4, mục "`--vote 3` ở quy mô đầy đủ"):
  cải thiện cả recall, precision và tỉ lệ báo nhầm trên PR sạch cùng lúc, đổi lại ~2,3 lần chi phí token.
- **`--verify-rounds`/`--verify-quorum` (ensemble thứ hai, độc lập hoàn toàn với `--vote`)**: thay vì vote trên bước
  *phát hiện*, vote trên bước *phản chứng* (`--verify`) — N lượt phản chứng độc lập cho mỗi comment, hợp nhất bằng
  quorum riêng. Ý tưởng "Refute-or-Promote" (arXiv:2604.19049, chưa xác minh độc lập ngoài phần tóm tắt). Viết
  2026-11-24, **chưa đo**.
- **`--counterfactual` (`secai/pr_counterfactual.py`)**: với mỗi comment, xoá dòng bằng chứng của nó (can thiệp
  đích) và xoá một dòng không liên quan (đối chứng), hỏi lại model (mù, không biết đang nhận can thiệp nào) "điểm
  yếu này còn không". Gán nhãn `attributed`/`not_attributed`/`unstable`/`unchecked`; `--counterfactual-drop` *(tùy
  chọn)* bỏ comment `not_attributed` khỏi báo cáo (mặc định chỉ gắn nhãn, không bỏ gì). Đo pilot 14 comment: nhãn
  nghiêng đúng chiều nhưng mẫu quá nhỏ để khẳng định phân biệt được (chương 4, mục "kiểm phản thực").

## 3.6. Module 5a — Security test generation (`secai/security_test.py`)

Sinh **test khẳng định hành vi an toàn**: test fail = lỗ hổng còn tồn tại; sau khi vá, cùng test đó phải pass
và trở thành regression test. Kiến trúc:

1. `generate_tests()`: gửi **một lệnh gọi LLM duy nhất** chứa toàn bộ finding `reported=True` (+ threat nếu
  có) và toàn bộ source liên quan, để model viết test pytest cho từng finding. Chỉ khi model từ chối *cả
  batch* (`LLMRefusal`), code mới rơi vào nhánh dự phòng — gọi lại **từng finding một** để một lần từ chối
  không làm mất hết các finding còn lại (tối đa 1 + N lệnh gọi, N = số finding).
2. `validate_test()`: kiểm tra tĩnh bằng AST trước khi cho chạy — allow-list import (`ALLOWED_IMPORTS`/
  `ALLOWED_IMPORTS_HTTP`), cấm xóa file/`exec`/`eval`/mở socket trực tiếp, tên test phải khớp quy ước. Test
  không qua được kiểm tra này bị loại, không bao giờ chạy. **Lớp này chỉ là bộ sàng lọc, không phải ranh giới
  bảo mật** (kiểm toán 2026-11-03 tìm được nhiều cách vượt allow-list; Python không tự nhốt được từ bên trong).
  Ranh giới thật là container ở bước 3.
3. **Thực thi**: hai chế độ —
  - `inprocess` (mặc định): `secai_harness.py` của chính target dựng app qua Flask test client, không mạng,
    không mount thư mục máy host (code được copy vào container), container không có đường ra internet,
    user không phải root, bỏ mọi capability, `no-new-privileges`, giới hạn RAM/CPU/số process.
  - `http`: target được build thành image riêng, chạy trên mạng Docker `--internal` (không gateway, không
    route internet, không publish port ra host); test gửi HTTP thật qua một client Python bị giới hạn cứng
    số request (`--max-requests`) và ghi log từng request. Container chạy test không phải root (`--user 65534`);
    log và kết quả ghi ra `SECAI_OUT_DIR` (mặc định `/tmp`), dữ liệu vào đọc từ `SECAI_TESTS_DIR`. Client chỉ nhận
    đường dẫn (không URL tuyệt đối, không theo redirect). Ở chế độ này một kết luận cần có log request thật: bài test
    không gửi request nào không thể ra `vulnerable`. Manifest của target có thể dùng Dockerfile riêng của app
    (`dockerfile`, `build_context`, `build_args`), với danh sách quyền cho phép cố định (không có `NET_ADMIN`, `NET_RAW`,
    `SYS_PTRACE`).
  - `--sandbox none`: chạy trực tiếp trên máy mã do AI viết. **Bị từ chối** trừ khi có `--allow-host-exec` (hoặc
    `SECAI_ALLOW_HOST_EXEC=1`) và môi trường tối thiểu; chỉ dùng cho target và model đáng tin. Đây là nhánh duy
    nhất từng bị chính tầng an toàn của Claude Code chặn trong quá trình phát triển dự án này.
4. **Đo độ hợp lệ**: cùng một bộ test được chạy lại trên bản đã vá (`--fixed`); test hợp lệ = fail trên bản
  gốc **và** pass trên bản vá (`SecurityTestResult.valid`).
5. **Gắn kết quả ngược về finding** (`finding_outcomes`): mỗi finding của module 4 nhận một nhãn — `reproduced`
  (có test fail trên target, và nếu có bản vá thì pass trên đó), `test_unreliable` (fail cả trên bản vá: test đáng
  ngờ chứ không phải code), `not_reproduced` (test chạy và pass: finding hoặc test sai, cần xem trước khi bỏ),
  `test_error`, `not_testable`, `no_test`. Đây là vòng "xác nhận trong sandbox rồi mới tin" của Codex Security,
  dựng trên hạ tầng sẵn có của module 5.
6. **Chế độ agent** (`--agent`): agent đọc code, thử endpoint thật trong sandbox (chế độ `http`) để biết dạng
  response, rồi viết bộ test; secai kiểm AST và chạy trong Docker như cũ; test lỗi / bị từ chối / pass trên lỗi
  đã báo được trả lại agent **sửa, tối đa 2 vòng**. Test vẫn đi qua đúng `validate_test` và đúng container.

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
  phải chủ động tìm lý do phản bác chính finding của mình trước khi báo cáo. Severity được hiệu chỉnh theo
  bằng chứng đã chứng minh được, không theo kịch bản tưởng tượng.

**Chế độ agent** (`--agent`): thay ba bước cố định bằng một vòng lặp agent tự chọn request kế tiếp dựa trên response
trước (qua công cụ `http_request`, mục 3.1.1); báo cáo cuối vẫn là `ScanReport`, mỗi finding phải trích id request
(`R01…`) có thật hoặc bị loại. Bất biến "AI không viết hay chạy code ở bước này" vẫn đúng: agent chỉ chọn dữ liệu của
request tiếp theo. **Chỉ ở chế độ agent** agent còn có công cụ thứ ba `run_oracle` (mục 3.1.1, `secai/oracles.py`):
với các lớp lỗi có cách xác nhận tất định (IDOR, SQLi boolean, CSRF thiếu, JWT khoá yếu…), `scan_gate` buộc agent
gọi oracle đúng loại thay vì tự phán từ việc so sánh hai response bằng mắt — đường PLAN/RUN/JUDGE một lượt (3 bước
ở trên) chưa dùng oracle, chỉ dựa vào JUDGE đọc response thật.

**`--rounds` (mặc định 3, tối đa 8)**: vòng lặp đào sâu thật — mỗi vòng sau chỉ nhắm vào entry point còn khả
nghi, dùng định danh/tham số khác để xác nhận thêm quy mô (`scale`), tự dừng sớm khi không còn gì để thử dù
`--rounds` cho phép nhiều hơn. **Scenario mini-DSL** (`_scenario_runner.py`): khi một request không đủ (cần
giá trị từ response trước, hoặc một chuỗi lặp có giới hạn) — 4 thao tác cố định `send`/`extract`/`assert`/
`repeat` (`MAX_STEPS=16`, `MAX_REPEAT=15`), diễn giải bởi một trình thông dịch Python xác định của chính
secai, không có nhánh `eval`/`exec` nào. Đã chứng minh được **vulnerability chain xuyên nhiều route** (rò rỉ
ID qua IDOR ở route A, dùng ngay ở route B để thực hiện hành động có đặc quyền) bằng Docker thật.

## 3.8. Thư viện skill trong module 5b (`secai/skill_lib.py`)

Thay vì chạy Strix như một tool tách rời (đã gỡ module 5c `secai strix`: một tiến trình ngoài vừa có LLM key riêng
vừa cần publish cổng ra host, làm yếu cách ly), secai **học trực tiếp** từ playbook của agent tấn công khác: không
chỉ Strix, mà **ba nguồn**, đều đọc theo cùng cách chung, giữ trong `policies/` (chỉ phần văn bản giấy phép nằm ở
`third_party/`):

- `third_party/strix/skills/vulnerabilities/*.md` — thư viện gốc của usestrix/strix, 29 skill theo loại lỗi
  (Apache-2.0, chép nguyên văn).
- `policies/claude_red_skills/*/*/SKILL.md` — thư viện của SnailSploit/Claude-Red (MIT), chép nguyên văn ở commit
  `fd81441`, 79 file ở hai định dạng thượng nguồn khác nhau (frontmatter Claude-Skills chuẩn, và định dạng cũ hơn
  `# SKILL:`/`## Metadata` không có frontmatter) — thư viện lớn hơn Strix nhiều lần.
- `policies/secai_skills/vulnerabilities/*.md` — 2 skill secai tự viết (không vay mượn), bù cho hai kỹ thuật
  không nguồn nào ở trên có (`waf-bypass`, `parameter-pollution`).

Bốn cách nội dung tới được model (không phải một), rút ra từ việc đo thật thấy mô hình nhỏ được cấp công cụ
`get_skill` nhưng gọi đúng 1 lần không tên rồi không đọc skill nào nữa — "có thể gọi" không có nghĩa là "sẽ gọi":

1. **Tự chèn theo loại lỗi đang test** (`policies/scan_categories.yaml` gán skill cho từng loại; chỉ nhóm
   `vulnerabilities` của Strix và 2 skill của secai có đúng tiêu đề mục *Testing Methodology/Key Vulnerabilities*
   (planner) và *Validation/False Positives* (judge) nên chỉ hai nguồn này tự chèn được theo cách này - skill của
   Claude-Red không bao giờ chèn theo đường này).
2. **Tự chèn theo tín hiệu phát hiện được** (`preload_notes`, dựa trên stack/framework của target, loại sink
   `sinks.py` tìm thấy, và luôn thêm skill lạm dụng API cho `agent_scan`): phủ được cả skill không có tiêu đề mục
   chuẩn (phần lớn skill của Claude-Red) bằng cách lấy một đoạn đầu file làm nội dung dự phòng.
3. **Luôn có mặt, không ép dùng** (`skill_index`): một chỉ mục một-dòng-một-skill của TOÀN BỘ danh mục (156 tên,
   gộp theo nguồn) đưa thẳng vào task khi `skills=True` — model không cần tốn một lượt gọi chỉ để biết có gì.
4. **Đọc theo tên khi cần** (tool `get_skill`/`get_playbook`, chỉ tốn token khi gọi): đường DUY NHẤT tới ~50 skill
   của Claude-Red không có tín hiệu tự động nào trong sandbox chỉ-HTTP (wireless, Active Directory, mobile,
   IoT/phần cứng, phát triển exploit nhị phân, fuzzing, C2, social engineering) — không có tín hiệu thật nào cho
   "target HTTP này cần đánh giá wireless", nên các skill đó chỉ tới được qua lời gọi `get_skill(name)` chủ động.

Mọi finding vẫn phải dẫn tới request id thật và qua cùng kỷ luật `ScanReport`; không có năng lực thực thi mới. Văn
bản skill chỉ là tài liệu nền cho model, không phải chỉ thị vượt khỏi ranh giới secai: Strix và Claude-Red đều viết
cho một agent tấn công trực tiếp hệ thống thật, nên mỗi skill kèm một dòng khung (`FRAMING`) nói rõ đây chỉ dùng để
chọn/đánh giá probe HTTP vô hại, có ghi đè cả câu "Instructions for Claude: ..." mà một số file cũ của Claude-Red
tự chèn.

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

Giao diện (tab Run) có điều khiển cho các tùy chọn của từng module; chỉ điều khiển đã đổi mới được gửi đi nên API
thấy "mặc định" là *vắng mặt*: design `guides`; threats `catalog`; review `verify`, `hunt`, `exclusions`,
`candidate_rules`, `no_secrets`, `incremental` (dùng ledger của lần review gần nhất); pr `tiered`; mọi module
`agent` và `max_steps`. `service.validate_options` kiểm giá trị ngay ở biên API (422 nếu sai) và một test khóa rằng
**mọi tùy chọn giao diện có thể gửi đều được service đọc**, để hai bên không lệch nhau âm thầm.
*Giao diện chưa được kiểm trong trình duyệt thật*: chỉ kiểm cú pháp JS, server khởi động và phục vụ đúng file.

## 3.10. Tổng kết ranh giới an toàn xuyên suốt

| Lớp | Cơ chế |
|---|---|
| Đầu vào cho LLM | Mọi artifact bọc `<artifact>`, `UNTRUSTED_NOTE` ở mọi system prompt |
| Đầu ra từ LLM | Luôn ép qua Pydantic schema, không parser tay, retry có giới hạn khi sai schema |
| Code AI sinh (module 5a) | Bắt buộc qua `validate_test` (AST allow-list) trước khi chạy, luôn trong Docker trừ khi tự ý `--sandbox none` (có cảnh báo) |
| Probe/Scenario (module 5b) | Luôn là dữ liệu (method/path/header/body, 4 thao tác cố định), secai tự thực thi — AI không viết/chạy code ở bước này |
| Mạng | Mạng Docker `--internal` cho mọi chế độ HTTP thật (5a `http`, 5b) — không route internet |
| Giới hạn | Số request/probe/vòng/bước luôn là hằng số hữu hạn ghi trong source, có test khóa giá trị |
| Chế độ agent | Công cụ là danh sách cho phép; file tool nhốt trong thư mục dự án; `http_request` chỉ nhận path và đi qua `docker exec` vào đúng container target; trần bước/token/thời gian; chỉ còn `submit_result` khi chạm trần |
| Kết luận của model | Dòng trích dẫn phải có thật (`verify_evidence`); `confirmed` cần trace khớp file thật (`trace_check`); "đã xét" cần lượt đọc thật (`ledger`); id/đường dẫn bịa bị loại |
| Dữ liệu bên thứ ba | Chỉ chép từ dự án có giấy phép cho phép, nguyên bản trong `third_party/` kèm LICENSE; ghi công ở `THIRD_PARTY_NOTICES.md`; copyleft và giấy phép không phải mã nguồn mở không chép |
| Bí mật | Mọi secret phát hiện được luôn bị che trong báo cáo; key API chỉ ở bộ nhớ, không bao giờ trả về |

## 3.11. Tự rà soát: secai quét chính mã nguồn của nó

Một công cụ bảo mật phải chịu được chính phép thử của nó. Chạy `secai review secai --no-llm` (Bandit + luật Semgrep cục bộ, không LLM,
không tốn API) trên thư mục `secai/` cho **39 phát hiện** (3 cao, 5 trung bình, 31 thấp). Phân loại từng nhóm:

| Phát hiện | Kết luận | Xử lý |
|---|---|---|
| `B613 trojansource` ×2 (mức cao) — `ledger.py`, `trace_check.py` | **Lỗi thật.** Mình viết các regex bằng chuỗi `\uXXXX`, nhưng file lưu thành **14 ký tự điều khiển hai chiều/vô hình thật** (có U+202E, ký tự đảo chiều của kiểu tấn công Trojan Source). Regex vẫn chạy đúng, nhưng văn bản người đọc thấy khác văn bản được chạy | Thay bằng chuỗi escape; quét toàn repo không còn ký tự nào; test `test_no_bidirectional_or_invisible_characters_in_source_files` chặn tái phát |
| `B608` / `sql-string-formatting` — `store.update_run` | Tên cột được ghép vào câu SQL bằng f-string. Hiện chỉ gọi nội bộ với tên cố định, nên chưa khai thác được, nhưng dễ vỡ | Danh sách cột cho phép (`RUN_COLUMNS`), tên lạ gây `ValueError`; test dùng khóa là một đoạn SQL |
| `B314` parse XML — `parse_junit` | File JUnit do mã **AI viết** sinh ra trong sandbox nên không đáng tin hoàn toàn. `ElementTree` không giải entity ngoài, nhưng vẫn có thể bị "bom" entity | Giới hạn 5 MB và từ chối mọi DTD trước khi parse (`MAX_JUNIT_BYTES`) |
| `B108` `/tmp` ×3 — `security_test.py`, `http_target.py` | Sai báo: đường dẫn nằm *bên trong* container dùng một lần | Không đổi, ghi chú ở đây |
| `B608` — `requirements.py` | Sai báo: chữ "select" trong prompt, không phải SQL | Không đổi (thử gắn `# nosec` thì nó rơi vào trong chuỗi và làm hỏng prompt, nên đã hoàn tác) |
| `B404/B603/B607` ×30 | Chấp nhận: gọi `git`, `docker`, `semgrep`, `bandit` bằng **danh sách tham số, không qua shell**; đường dẫn tên lệnh do công cụ quyết định, không do đầu vào | Không đổi |

Một cổng hồi quy (`test_bandit_reports_nothing_of_high_severity_in_secai_itself`) giữ cho Bandit không báo lỗi mức cao nào trên `secai/`.
Điều tự rà soát **không** thay thế: web app không xác thực (chủ đích chạy cục bộ), quyền truy cập Docker của người chạy, và việc chạy
trên mã không tin cậy; ba điều này được xử lý bằng thiết kế ở mục 3.9 và 3.10 chứ không phải bằng sửa lỗi.

---

*Tài liệu phục vụ chương 3 báo cáo đồ án. Số liệu thực nghiệm chi tiết: xem README.md "Kết quả hiện có" và
chương 4 (thực nghiệm). Lý do các quyết định thiết kế, đối chiếu công trình liên quan: xem related_work.md.*
