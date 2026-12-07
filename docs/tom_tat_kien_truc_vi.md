# Chương 3 — Phân tích và thiết kế hệ thống (bản dịch đầy đủ, tiếng Việt)

> Đây là bản dịch đầy đủ, không rút gọn, của [chuong3_thiet_ke_he_thong.md](chuong3_thiet_ke_he_thong.md)
> (bản gốc tiếng Anh). Tài liệu này mô tả kiến trúc THẬT của `secai` (không phải thiết kế dự kiến) — mọi tham
> chiếu file, tham số, giới hạn số đều lấy trực tiếp từ mã nguồn tại thời điểm viết. Đọc cùng với
> [de_cuong.md](de_cuong.md) (mục tiêu, câu hỏi nghiên cứu) và [related_work.md](related_work.md) (so sánh với
> công trình liên quan, các quyết định thiết kế đã cân nhắc).

## 3.1. Tổng quan kiến trúc

`secai` là pipeline 5 module lấy cảm hứng từ mô hình AWS Security Agent, áp dụng cho một dự án phần mềm cụ
thể: **(1) Yêu cầu bảo mật → (2) Review thiết kế → (3) Threat model (STRIDE) → (4) Code review (toàn bộ
codebase và pull request) → (5) Test bảo mật (sinh/chạy test xác nhận lỗi, dynamic scan, có playbook Strix cho
planner/judge)**. Mỗi module là một **hàm Python thuần** (không có state ẩn), nhận đầu vào + policy + một đối
tượng `StructuredLLM`, trả về một đối tượng Pydantic đã được validate. Mỗi module có **hai chế độ chạy**:
*single-pass* (mặc định, mô tả ở mục 3.2–3.7) và *agent* (`--agent`, mục 3.1.1) — trong đó model tự chọn bước
tiếp theo bên trong một vòng lặp tool có giới hạn cứng, nhưng vẫn kết thúc bằng đúng schema đầu ra như cũ.

```
                    ┌─────────────────────────────────────────┐
                    │   Thư viện policy (policies/*.yaml)      │
                    │   49 template, 16 category, 9 preset     │
                    └───────────────────┬───────────────────────┘
                                        │ preset / lọc / AI gợi ý
                                        │ (chụp ảnh snapshot theo từng lần chạy)
                                        ▼
  design.md ──▶ [2] Review thiết kế ──▶ DesignFlaw[] + checklist policy
            └──▶ [3] Threat model  ──▶ STRIDE Threat[] (DataFlow, trust boundary)
  source/   ──▶ [4a] Code review: Semgrep + Bandit ──▶ LLM triage + bản đồ attack-surface
  patched/  ──▶ [4b] PR review: diff source↔patched, comment nội tuyến
            findings (CWE ∈ policy) + threats
                                        │
                    ┌───────────────────┼────────────────────────┐
                    ▼                   ▼                        ▼
            [5a] Sinh test bảo mật   [5b] Dynamic scan
            sinh từ finding đã        dò toàn bộ attack surface,    gọi 1 pentest agent
            biết, kiểm AST,           thăm dò dữ liệu thuần tuý,     thật, sandbox target
            chạy trong Docker         secai tự gửi, LLM đọc          riêng của nó, khoá
                                      response thật                 trong sandbox đó
```

**Giao diện web** (`secai serve`, `secai/web.py` + `secai/store.py`): trình duyệt (plain JS, không framework)
⇄ FastAPI ⇄ SQLite (policy, project, run) + một thư mục project trên đĩa. Mỗi lần chạy module là một "run" lưu
trong SQLite, chạy trong `ThreadPoolExecutor(max_workers=2)` ở nền (hoặc đồng bộ khi `inline=True` cho test);
một run không bao giờ bị treo, cũng không bao giờ để lộ traceback thật ra client (`execute()` bắt mọi
exception, chuyển thành `status="error"` với thông điệp đã được redact sẵn).

### Ba bất biến thiết kế áp dụng cho mọi module

1. **Đầu ra luôn là JSON có kiểu, không bao giờ là văn bản tự do.** Mọi lần gọi LLM đều đi qua một interface
   chung `StructuredLLM.structured(system, user, schema) -> T` (`secai/llm.py` cho Claude thật,
   `secai/providers.py` cho endpoint tương thích OpenAI). Hai cài đặt này có cơ chế retry khác nhau nhưng cùng
   một hợp đồng: nếu model trả về một sự từ chối (refusal), nó raise `LLMRefusal` (chỉ bỏ qua phần đó, không
   dừng cả pipeline); nếu JSON không khớp schema, nó hỏi lại tối đa vài lần kèm lỗi validate, trước khi cuối
   cùng raise `LLMError`. `model_json_schema()` của Pydantic là nguồn sự thật duy nhất cho hình dạng đầu ra —
   không có parser viết tay nào cả.
2. **Nội dung cần phân tích luôn được bọc như dữ liệu, không bao giờ như một chỉ thị.** `wrap_artifact()` bọc
   code/thiết kế/diff PR bên trong một tag `<artifact name="...">`, và `UNTRUSTED_NOTE` (gắn vào mọi system
   prompt) chỉ thị cho model coi nội dung bên trong tag đó là dữ liệu cần xem xét, không phải lệnh cần tuân
   theo — ngay cả khi nội dung đó cố ý chứa chỉ thị (phòng chống prompt injection từ chính code/thiết kế đang
   được review). `wrap_artifact` cũng **trung hoà các tag `</artifact>` giả** xuất hiện bên trong nội dung
   (bằng cách chèn một ký tự rộng-bằng-không — zero-width character), vì nếu không có việc này, một file đã
   chứa sẵn một tag đóng sẽ kết thúc sớm khối dữ liệu, khiến phần còn lại bị đọc như một chỉ thị đáng tin cậy.
   Đây là một lỗ hổng thật của phiên bản đầu tiên, phát hiện khi so sánh với bộ reviewer của Cloudflare.
3. **Các kết luận quan trọng luôn được xác minh lại bằng code xác định, không bao giờ chỉ tin lời model.** Một
   đoạn code model trích dẫn phải thật sự tồn tại gần dòng đã nêu (`verify_evidence`); một finding được gắn
   nhãn `confirmed` phải có trace source→sink khớp với file thật (`trace_check.py`); mọi tuyên bố "đã xem xét"
   phải được bảo chứng bởi một lượt đọc thật sự (`ledger.py`); request id, finding id, hoặc đường dẫn do model
   nêu ra mà không thật sự tồn tại đều bị từ chối. Ở module 5b, bất biến này đi xa nhất: với các lớp lỗi có
   phương pháp xác nhận xác định, `run_oracle` (`secai/oracles.py`, mục 3.1.1 và 3.7) tự gửi request và so
   sánh response bằng code — model không được phép tự tuyên bố "đã xác nhận," nó chỉ chọn loại oracle và tham
   số. Nhóm kiểm tra này không tốn token và không phụ thuộc vào model nào đang chạy.

### 3.1.1. Chế độ Agent (`secai/agent.py`, `secai/agents.py`)

Chế độ `--agent` thay một lần gọi đơn bằng một **vòng lặp tool** dùng chung cho mọi module: model gọi một
tool, secai thực thi nó, trả kết quả về, lặp lại, cho tới khi model gọi `submit_result` với một payload vượt
qua `model_validate` của đúng schema Pydantic của module đó. Vì vậy report, SARIF, và giao diện web không thay
đổi; phần thêm vào duy nhất là một **trace từng bước** (`*_agent_trace.md/json`).

```
 task + system ─▶ ┌────────────────────────────── AgentLoop ──────────────────────────────┐
                  │ agent_turn(history, tools) ─▶ gọi một tool?  ──▶ secai thực thi ──┐   │
                  │         ▲                          │ submit_result                  │    │
                  │         └──── kết quả tool ◀────┼────────────────────────────────┘    │
                  │   giới hạn cứng: max_steps · max_tokens · timeout (chạm trần thì chỉ còn submit) │
                  └──────────────────────────────────────┬─────────────────────────────────────┘
                                                         ▼  model_validate(schema của module) ─▶ report như cũ
```

- **Tool là một allow-list theo từng module**: `list_files`/`read_file`/`grep` giới hạn trong thư mục project
  (không `..`, không thoát ra qua symlink); `list_policies`/`get_policy`; đọc tài liệu theo từng đoạn; với PR:
  `get_diff`, đọc phiên bản base/head, `git grep`. Các module động (5a, 5b) có thêm `http_request`: **chỉ nhận
  một path** (scheme, host, port cố định bởi kênh transport), có ngân sách request cứng, cookie giữ riêng theo
  từng identity, không theo redirect, mỗi request mang một id `R01…`. Request đi vào qua `docker exec` **bên
  trong container target**, trên một mạng `--internal`, vì Docker không cho phép publish port từ mạng internal
  ra host.
- **`run_oracle`** (`secai/oracles.py`, chỉ module 5b): tool thứ ba, chuyên dành để **xác nhận lỗ hổng bằng
  code xác định** thay vì để tuỳ vào phán đoán của model. 27 loại oracle (`KINDS`, với `cross_identity_write`
  thêm ngày 2026-11-24 — đối trọng ghi của `cross_identity_read`, cho trường hợp một route GET kiểm tra quyền
  nhưng route POST liền kề thì không — `padding_oracle` thêm cùng ngày, cho cookie/token tự chế dùng AES-CBC
  mà server để lộ việc padding PKCS7 có hợp lệ hay không, đủ để giải mã từng byte mà không cần khoá — CWE-310
  — và `path_traversal_known_file` thêm cùng ngày, cho ứng dụng mà traversal không thể thoát khỏi cây thư mục
  của chính nó: model tự nêu tên một file/marker đã biết là tồn tại, thay vì đoán các tên nhạy cảm thông
  dụng):
  reflection, sql_boolean, cross_identity_read, cross_identity_write,
  sequential_idor, missing_role_check, csrf_missing, race_condition, mass_assignment, stored_xss,
  trusted_header_bypass, host_header_poisoning, jwt_weak_key_forgery, ssrf, xxe, command_injection,
  padding_oracle, path_traversal_known_file… Mỗi loại tự gửi một cặp (hoặc một chuỗi) request payload + request
  kiểm soát rồi so sánh response bằng code, trả về `confirmed`/`not_confirmed`/lỗi tham số — model không tự
  quyết định điều gì đó "đã được xác nhận"; nó chỉ chọn loại oracle và tham số. `scan_gate` (mục 3.1.1, `gate`
  của vòng lặp) **bắt buộc** mọi finding CWE-639 (IDOR) phải trích dẫn ít nhất 2 id từ cùng một lần gọi
  `run_oracle` IDOR trước khi được chấp nhận để nộp — không được mượn id từ một lần gọi không liên quan.
- **Giới hạn tài nguyên**: `max_steps` (30), `max_tokens` (600k), `timeout` (1800s). Khi chạm trần, lượt cuối
  cùng chỉ còn chấp nhận `submit_result`, và kết quả được đánh dấu rõ ràng lý do dừng.
- **Khả năng chịu lỗi provider** (tất cả rút ra từ các lần chạy thật với Gemini và Groq): lỗi tạm thời (429
  theo phút, 5xx, mất kết nối) được retry có backoff; hết quota *theo ngày* thì dừng ngay với thông điệp rõ
  ràng (retry sẽ vô ích); một tool call bị provider từ chối vì schema sai được báo lại cho model tự sửa; nếu
  bị cắt vì quá dài (trên đường OpenAI-compatible), model được yêu cầu viết bản ngắn hơn rồi nộp lại; lỗi
  schema 3 lần thì rơi về đường `structured()` sẵn có với bằng chứng đã thu thập được; khi lỗi xảy ra giữa
  chừng, trace các bước đã thực hiện vẫn được lưu (`*_partial_agent_trace`). Kết quả tool cũ trong lịch sử bị
  cắt bớt để prompt không phình to theo số bước (giới hạn token theo phút ở gói miễn phí). Với Gemini 3,
  `thought_signature` của mỗi tool call phải được gửi lại, nếu không provider trả về lỗi 400.
- **Mỗi agent làm gì**: `recommend`/`design`/`threats` đọc tài liệu theo từng đoạn và tra cứu policy; `review`
  chạy SAST trước, rồi đọc nhiều file, chỉ tính một file là "đã xem xét" nếu agent thật sự mở nó qua
  `read_file`; `pr` đọc diff và cả hai phiên bản file; `test` viết test, rồi secai kiểm tra qua AST và chạy
  trong Docker, với agent **tự sửa các test bị fail/bị từ chối/không tái hiện được** tối đa 2 vòng; `scan` tự
  chọn request tiếp theo dựa trên response trước đó.
- **Những gì chế độ agent KHÔNG làm**: nó không chạy code tuỳ ý trên host. Test do agent viết vẫn đi qua
  `validate_test` (allow-list AST) và chạy trong Docker; `http_request` không thể đổi host. Bất biến "AI không
  viết/chạy code" ở bước thăm dò của 5b vẫn giữ nguyên trong chế độ agent (agent chỉ chọn *request tiếp theo*,
  thuần dữ liệu).
- **Đo lường**: chế độ agent của module 3 đã được đo trên d1-d4 × 3 lần chạy (chương 4, mục "Module 3: đo chế
  độ agent cùng với độ đầy đủ"); `--agent scan`/`--agent test` và module 4/5 chưa có số đo nào với model thật.
- **Bất biến của vòng lặp**: `gate` có thể gửi trả một lần nộp tối đa 2 lần; một tool call lặp lại y hệt bị từ
  chối sau 2 lần lặp (`http_request`/`run_in_target` sau 5 lần, lúc đó câu trả lời cũ được trả lại); sau 4 lần
  bị từ chối vì lặp lại, agent bị buộc phải nộp (`stopped = repeated_calls`, tính là một review dang dở). Với
  module 3, bước kiểm tra độ đầy đủ bằng code luôn chạy sau khi agent nộp.

### Hỗ trợ đa nhà cung cấp LLM

`secai/settings.py` + `secai/providers.py` cho phép chạy với Anthropic (mặc định, `secai/llm.py`, dùng tính
năng structured-output gốc của Claude `output_config`) hoặc bất kỳ endpoint tương thích OpenAI nào
(`--provider openai --base-url ...`): OpenAI thật, Ollama/vLLM local, hoặc Gemini/DeepSeek qua lớp tương thích
OpenAI của chúng. `OpenAICompatLLM` dùng `response_format={"type": "json_object"}` thay vì hàm `.parse()`
nghiêm ngặt của SDK, vì nhiều endpoint không phải OpenAI trả về lỗi khó hiểu ở chế độ nghiêm ngặt; cả hai cài
đặt đều retry khi JSON sai schema (xác nhận thực tế với Gemini 3.8-flash) hoặc response rỗng (`message=None`)
— một lỗi tạm thời thường gặp với Gemini, đã xác nhận bằng thực nghiệm (retry y hệt thường thành công), không
phải lúc nào cũng là một sự từ chối thật sự.

## 3.2. Module 1 — Yêu cầu bảo mật (`secai/library.py`, `secai/requirements.py`)

Policy được tổ chức như **một thư viện lớn, không phải một danh sách cố định**: `policies/catalog.yaml` có 49
template policy (16 category, gắn mã OWASP ASVS 4.0), `policies/presets.yaml` có 9 preset (baseline, web-app,
api, auth-and-sessions, data-protection, file-handling, owasp-top10, ai-features, full). Mỗi policy (`Policy`
trong `models.py`) có `id`, `title`, `requirement`, `applies_to` (design/code/...), `severity`, `category`,
`tags`, `cwe`.

- **Chọn policy** cho một dự án: theo preset (`select_by_preset`), theo filter (`filter_policies`:
  category/tag/severity/applies_to/keyword), hoặc để AI gợi ý (`recommend_policies`, đọc một bản tóm tắt dự án
  rồi chọn một bộ phù hợp kèm lý do). Mỗi lần chạy lưu **một bản chụp chính xác của bộ policy đã dùng** (không
  đọc lại từ toàn bộ file sau đó) — trừ lần chạy `recommend`, vốn cố ý đọc bộ policy *đang hoạt động* tại thời
  điểm chạy, vì đó chính xác là việc nó làm.
- **AI soạn thêm policy**: `draft_requirements()` nhận một tài liệu chuẩn bảo mật dạng văn xuôi và sinh ra các
  mục `Policy` mới (đánh số tiếp theo các policy hiện có), ở trạng thái `draft` — phải được review thủ công
  (chuyển sang `active`) trước khi dùng để chấm điểm.
- **Validate**: `requirements.validate()` thực hiện các kiểm tra tĩnh (không LLM): id hoặc title trùng lặp,
  `applies_to` rỗng, yêu cầu quá ngắn *hoặc thiếu một động từ kiểm chứng được* (`must`, `verify that`…), CWE
  viết sai định dạng (một CWE viết là `CWE89` sẽ âm thầm không bao giờ khớp với finding nào), tag không viết
  thường hoặc trùng lặp — chặn một policy hỏng trước khi nó rò rỉ sang bất kỳ module nào khác. Chạy trên cả
  catalog gốc (49 template) và ASVS (345 yêu cầu): 0 vấn đề.
- **OWASP ASVS 5.0.0** (`policies/asvs_5.0.yaml`, sinh bởi `scripts/import_asvs.py` từ dữ liệu chính thức giữ
  trong `third_party/asvs/`): 345 yêu cầu, cấp độ L1/L2/L3 trở thành tag, preset tích luỹ `asvs-l1` (70),
  `asvs-l2` (253), `asvs-l3` (345); 204 yêu cầu có CWE qua bảng ánh xạ chính thức của OWASP (bảng đó đánh số
  theo một phiên bản tiền-phát-hành, nên phải qua bảng chuyển đổi *be → 5.0.0*). File này chép nguyên văn phần
  text yêu cầu, nên mang giấy phép **CC BY-SA 4.0** (ghi chú ở đầu file); phần còn lại của secai không bị ràng
  buộc bởi ShareAlike. Cách dùng: `--requirements policies/asvs_5.0.yaml --preset asvs-l1`.
- **Bốn cờ CLI khác, không dùng LLM, cũng thuộc module 1** (`cli.py`): `--audit` (kiểm tra cơ học file policy:
  câu từ mơ hồ, thiếu tham chiếu, gần trùng lặp, và độ bao phủ so với `--standard`, mặc định ASVS 5.0);
  `--flaw-coverage` (so sánh bộ policy đã chọn với 19 "security design flaw" của Tuma et al., cho thấy flaw
  nào trong catalog được kiểm tra, có chạm tới, hay vẫn còn là khoảng trống); `--overlap` (gộp các mục trùng
  lặp giữa nhiều catalog chia sẻ cùng một hệ id NIST/CWE/ASVS/OpenCRE, cho nhiều file hoặc `all`); `--oscal`
  (export bộ policy đã chọn sang định dạng catalog/profile OSCAL của NIST). Module 2/3 cũng có cờ riêng ngoài
  phạm vi §3.3: design có `--knowledge` (thêm control tham chiếu từ Microsoft cloud security benchmark, tắt
  mặc định vì hiệu quả chưa được đo); threats có `--runs` (hỏi model tối đa 5 lần, gộp các threat, mỗi threat
  vẫn được kiểm tra code độc lập — tốn gấp bấy nhiêu lần) và `--no-knowledge` (bỏ hướng dẫn hiệu chỉnh/ví
  dụ/threat tham chiếu chép từ awslabs/threat-designer và threat-composer của GenAI, để đo hiệu ứng của
  chúng).

## 3.3. Module 2 & 3 — Review thiết kế và Threat model (`secai/design_review.py`)

Cả hai module đọc **cùng một** tài liệu thiết kế, một lần gọi LLM cho mỗi module (hoặc một vòng lặp tool trong
chế độ agent), cả hai đều dùng `UNTRUSTED_NOTE` và `NOISE_RULES`.

**Module 2 (`review_design`)**: khớp thiết kế với từng policy có `"design" in applies_to`; với mỗi policy trả
về đúng một `PolicyResult` (`fail`/`pass`/`needs_review`/`not_applicable`, kèm trích dẫn). Design flaw
(`DesignFlaw`: id, title, severity, description, `design_evidence` trích nguyên văn từ tài liệu, recommendation,
`policy_ids` bị vi phạm) được sắp xếp giảm dần theo severity. Nếu model bỏ sót một policy trong checklist,
secai tự động điền `needs_review` thay vì để trống — checklist không bao giờ ngắn hơn số policy bắt buộc. Tuỳ
chọn `--guides` thêm **các quy tắc riêng theo lĩnh vực cho "thế nào là một flaw"** (web/auth, client side,
AI/LLM, cách ly dữ liệu, cloud — khối *core discipline* từ `third_party/security-audit-skill/`, MIT,
Cloudflare) cho đúng các lĩnh vực mà tài liệu thiết kế có chạm tới (`secai/guides.py` phát hiện việc này qua
từ khoá).

**Module 3 (`threat_model`)**: dựng một mô hình STRIDE — trước tiên liệt kê `DataFlow` (nguồn, đích, dữ liệu,
giao thức, có qua trust boundary không, có mã hoá không) và `trust_boundaries`, rồi với mỗi component/data
flow xét cả 6 hạng mục STRIDE (Spoofing/Tampering/Repudiation/Information Disclosure/Denial of Service/
Elevation of Privilege) — một hạng mục thật sự không áp dụng được ghi vào `assumptions` thay vì bịa ra một
threat. Mỗi `Threat` có trích dẫn `design_evidence`, `likelihood`/`impact` (severity = likelihood × impact),
`references` (CWE/ASVS). **Báo cáo khoảng trống so với catalog** (`secai/threatlib.py`, không LLM, luôn có mặt
trong report): so sánh mô hình đã sinh ra với 113 template threat từ OWASP pytm
(`third_party/pytm/threats.json`, MIT), liệt kê các threat High/Very High cho một loại component có mặt trong
mô hình nhưng không có threat nào trong mô hình có vẻ đã bao phủ (khớp qua CAPEC/CWE hoặc từ khoá tiêu đề).
Một khoảng trống là một gợi ý để hỏi "thiết kế này có để lộ điều này không," không phải một finding; thuộc
tính `condition` của pytm không được thực thi (nó truy vấn mô hình đối tượng riêng của pytm). `--catalog` còn
chèn catalog vào prompt dưới dạng "cân nhắc những điều này, nhưng chỉ báo cáo nếu thiết kế này thật sự hỗ trợ
nó." **Kết quả đo thật** (RQ1, `eval/evaluate_design.py` + `eval/ground_truth_design.yaml` — 10 design flaw/11
threat do con người viết, không phải AI-sinh): design flaw recall 0.80, threat recall 0.82 trên cả 6/6 hạng
mục STRIDE có mặt trong ground truth (chi tiết: README "Current Results").

**`--actors` (hồ sơ kẻ tấn công, tuỳ chọn, tắt mặc định, `secai/threat_actors.py`)**: ý tưởng từ
RedHatProductSecurity/agentic-threat-modeling (Apache-2.0, ghi nhãn "adopted AI review") — một bước lập hồ sơ
8 loại kẻ tấn công trước khi tìm threat, rồi suy ra threat từ vị trí của từng kẻ tấn công; mỗi `Threat` được
gắn thêm tag `actor`. **Đã đo** (d1-d4 × 3 lần chạy × 2 chế độ, 2026-11-24): recall nghiêm ngặt cho thấy không
thay đổi đáng kể so với không bật tính năng này (chênh lệch −0.030, khoảng tin cậy 95% chứa 0 — chi tiết ở
chương 4, mục 4.3.y) và phân bố `actor` tụ lại thành vài loại quen thuộc, nên tính năng này hiện chủ yếu chỉ
gắn nhãn cho nội dung đọc được trong report, và được giữ là tuỳ chọn thay vì bật mặc định.

## 3.4. Module 4a — Code review (`secai/code_scan.py`, `secai/policy.py`, `secai/evidence.py`, và các module hỗ trợ)

Pipeline xử lý trên từng file nguồn (`iter_source_files`, bỏ qua `.git/.venv/node_modules/...`, một file quá
60.000 ký tự được báo là "skipped" và ghi vào ledger là *deferred*, không bao giờ bị cắt ngắn). Các bước đánh
dấu *(tuỳ chọn)* là tắt mặc định.

1. **SAST và quét secret** (không LLM):
   - **Semgrep** với `rules/python-security.yaml` (8 rule luôn bật: 7 rule gốc cho bộ bug `vuln_shop` và một
     rule cho cookie thiếu `secure`, CWE-614), luôn kèm `--no-git-ignore` — một phát hiện thực tế khi chạy
     benchmark: không có cờ này, Semgrep âm thầm quét 0 file khi thư mục target nằm trong một nhánh bị che bởi
     `.gitignore` của một repo ngoài.
   - **Candidate rule** `rules-candidates/python-taint.yaml`: 8 taint rule cho Flask (CWE-22, 79, 94, 601,
     611, 643, 90, 501), viết từ đầu (bộ rule cộng đồng có giấy phép cấm sao chép). Recall cao, nhiều báo
     nhầm, nên **chỉ được nạp khi có LLM lọc kết quả** hoặc với `--candidate-rules on`.
   - **Bandit**, với một chỗ sửa nhãn: Bandit gắn `eval`/`exec` (B307/B102) với CWE-78 (OS command injection),
     trong khi đáng lẽ phải là CWE-94 (code injection); nhãn sai khiến chỉ dẫn hướng theo CWE nói với model về
     shell command thay vì code injection.
   - **Gitleaks secret rules** (`secai/secrets.py`, 222 rule gốc của họ, MIT; một interpreter Python do team
     viết: tiền lọc theo keyword, entropy, allowlist theo secret/match/dòng, stop-words). Secret luôn được
     redact trong report. Kết quả trùng lặp được gộp (`dedupe`: cùng file/dòng(±3)/CWE) thành một `Finding`
     duy nhất.
2. **LLM triage** (`triage_file`, một lần gọi cho *tất cả* finding + source của một file): verdict
   `true_positive`/`false_positive`/`uncertain` kèm lý giải trong ngữ cảnh file; một **bản đồ attack surface**
   (entry point, auth, input, sink); và `new_issues` — bug logic mà SAST không bắt được (IDOR, thiếu kiểm tra
   phân quyền…) kèm dòng code trích dẫn nguyên văn. Prompt có một mục **"những gì không nên báo cáo"**
   (`NOISE_RULES`) dùng chung với PR review, review thiết kế, và verifier: chỉ báo cáo điều gì thật sự khai
   thác được trong hệ thống thật này, bỏ qua rủi ro lý thuyết, lời khuyên phòng thủ-nhiều-lớp khi đã có control
   chính, code test/ví dụ, và vấn đề phong cách. Một file dài hơn `MAX_FILE_CHARS` (60.000 ký tự) trước đây
   **bị bỏ qua hoàn toàn** (không gửi cho model); từ 2026-11-24, `triage_large_file` đọc nó theo từng đoạn
   theo ranh giới dòng (`code_windows`, cùng ý tưởng đã dùng ở module 2/3), mỗi đoạn chỉ thấy các
   finding/dòng nằm trong nó, gộp lại qua `_merge_triage_batches` (threat_checks giữ trạng thái mạnh nhất,
   verdict khử trùng lặp theo finding_id) — vẫn giữ nguyên số dòng tuyệt đối của file gốc. Bug-type hunter
   (module 4 bên dưới) và lượt lọc thứ hai vẫn bỏ qua loại file này (chưa được chia đoạn).
3. **Review theo threat-model** *(tuỳ chọn, `--threat-model`)*: mỗi file được đối chiếu chéo với từng threat từ
   module 3 (`confirmed_in_code` / `mitigated` / `not_in_this_file`); report có mục "Threat coverage". Một
   threat không file nào xác nhận hoặc giảm thiểu được gắn nhãn `not_found_in_code` — một khoảng trống cần
   xem xét, không phải bằng chứng an toàn.
4. **Bug-type hunter** *(tuỳ chọn, `--hunt`)* (`secai/hunters.py`, `secai/guides.py`): một lượt riêng cho mỗi
   cặp (file × loại bug) — injection, access control, file/resource, crypto/secrets, business logic, feature
   abuse (và `chained` nếu được chọn) — kèm hướng dẫn của Cloudflare cho đúng loại đó và các mục rule riêng
   theo lĩnh vực mà file áp dụng (web/auth, AI/LLM…). Chi phí: số file × số loại. Finding trùng với một finding
   đã có (cùng CWE trong khoảng ±3 dòng) bị loại bỏ.
5. **Các bộ lọc xác định, không tốn token**:
   - `verify_evidence`: dòng code trích dẫn phải thật sự tồn tại gần dòng đã nêu (sai lệch nhỏ được sửa lại);
     nếu không, finding được gắn `evidence_verified=false` và report hiện cảnh báo "không tìm thấy code trích
     dẫn trong file".
   - **Loại trừ nhiễu** (`secai/exclusions.py`, `--exclusions off|default|strict`): DoS chung chung, khuyến
     nghị rate-limiting, resource leak, ReDoS, log spoofing, file test và tài liệu (phỏng theo
     claude-code-security-review của Anthropic, MIT). Open redirect và SSRF chỉ bị loại ở mức `strict`, vì
     OWASP Benchmark chấm điểm CWE-601. Mặc định chỉ bật khi dùng LLM, nên số liệu baseline SAST-only đã công
     bố không đổi. Một finding bị loại trừ **không bị xoá**: nó xuất hiện trong mục "filtered" của report kèm
     rule đã loại nó.
6. **Lọc vòng hai** — hai cơ chế: `--second-pass` (một lượt hoài nghi duy nhất trên toàn file, có từ trước) và
   **`--verify`** (`secai/verify.py`): một lần gọi riêng *cho mỗi finding*, trong ngữ cảnh sạch, với nhiệm vụ
   **bác bỏ** nó, trả về `confirmed` / `needs_validation` / `rejected` (một thiết kế từ security-audit-skill
   của Cloudflare; prompt do team viết). `needs_validation` nghĩa là "chưa chứng minh được, cũng chưa bác bỏ
   được," kèm đúng một sự kiện còn thiếu. Một verdict `confirmed` phải đi kèm một **trace entrypoint →
   propagation → sink**, và `trace_check.py` (code port từ `validate-findings.cjs`) kiểm tra nó với file thật:
   đường dẫn tương đối an toàn, file thuộc về project, dòng nằm trong phạm vi file, đoạn code trích dẫn nằm
   gần dòng đó; nếu trace không đứng vững, `confirmed` bị hạ xuống `needs_validation`.
7. **Sổ cái bao phủ (coverage ledger)** (`secai/ledger.py`, thiết kế port từ Cloudflare): mỗi (entry point ×
   loại bug) là một đơn vị, khởi tạo là `planned` mà không cần LLM, chỉ trở thành `covered`/`candidate` sau
   một lượt đọc thật sự theo sau — có một máy trạng thái cứng (trạng thái nào có thể hoặc không thể kèm bằng
   chứng), một `coverage_id` mã hoá phần trăm không mất thông tin, và một bộ kiểm tra. Report bao gồm một
   **ma trận đã-xem/chưa-xem**, nên "không tìm thấy bug" luôn đi kèm "đã xem xét những gì".
   `--prior-ledger code_review.json`: chạy lại tăng dần — một cặp (file, loại bug) đã được bao phủ trên một
   file *không thay đổi byte nào* sẽ không bị săn lại.
8. **Chấm điểm policy** (`check_policies()`): policy có `"code" in applies_to` được chấm trên toàn bộ source,
   với gợi ý dựa trên CWE tĩnh từ các finding đã có.
9. **Tìm biến thể anh em của finding** *(tuỳ chọn, `--variants`, `secai/variant_search.py`)*: với mỗi finding
   đã xác nhận `true_positive`, tìm trong codebase các vị trí khác khớp **cùng một pattern** cho loại CWE đó,
   triage qua pipeline verify sẵn có (không phải một lớp model riêng), khử trùng lặp với các finding đã có.
   Code viết từ trước, nối vào pipeline thật ngày 2026-11-23. **Hiệu quả chưa được đo.**

**Kết quả đo thật.** Trên `vuln_shop` (10 bug cố ý + 3 decoy; đo ở các phiên trước): SAST-only P 0.64/R
0.70/F1 0.67/Youden 0.03 (gần như đoán ngẫu nhiên, báo nhầm 2/3 decoy); SAST+LLM (Gemini 3.8-flash) P
1.00/R 0.90/F1 0.95/**Youden 0.90**, loại bỏ hoàn toàn báo nhầm và bắt thêm bug IDOR và thiếu phân quyền admin.

Trên OWASP Benchmark thật cho Python, **chỉ SAST, không LLM**, khớp CWE lỏng lẻo qua bảng tương đương riêng
của dự án (tái lập được bằng đúng lệnh trong `docs/open_source_map.md` §2): hai mẫu — *development* (220
file, dùng để viết rule) và *held-out* (673 file khác, chỉ dùng để báo cáo, đo 6 lần):

| Cấu hình | Development: recall · FPR · Youden | Held-out: recall · FPR · Youden |
|---|---|---|
| Trước khi thêm rule (Bandit + 7 rule gốc) | 0.32 · 0.15 · 0.17 | 0.36 · 0.02 · 0.34 |
| Mặc định hiện tại | 0.47 · 0.23 · 0.24 | 0.45 · 0.09 · 0.37 |
| + candidate taint rule (cùng điều kiện) | 0.70 · 0.43 · 0.26 | 0.67 · 0.30 · 0.37 |

Rule cookie (CWE-614) là cải thiện sạch duy nhất (TPR 1.0, FPR 0). Sửa nhãn `eval`/`exec` làm report chính xác
hơn nhưng làm số đo SAST hơi tệ đi (Bandit gắn cờ cả case bug lẫn phiên bản an toàn). Taint rule tăng cả
recall lẫn báo nhầm gần như ngang nhau (Youden gần như không đổi) vì khác biệt giữa case bug và phiên bản an
toàn song sinh nằm ở guard, nhánh hằng số, và slicing mà công cụ taint của Semgrep không giải quyết được:
chúng là *ứng viên* để một LLM lọc lại. **Giá trị của chúng khi kết hợp với LLM chưa được đo** (hết quota
API), và mọi thành phần ở bước 3–7 mới chỉ được test offline với LLM giả lập (mock).

## 3.5. Module 4b — PR review (`secai/pr_review.py`)

So sánh hai phiên bản source (base/patched) bằng một git diff thật (`_make_pr_repo` dựng một repo tạm với hai
nhánh), với comment chỉ gắn vào các dòng **thật sự thay đổi** trong phiên bản mới (`parse_added_lines` kiểm
tra với diff — một comment trỏ vào dòng không đổi bị loại bỏ, ngăn model "bịa" vị trí). Nó theo dõi liệu một
finding đã biết (từ lần chạy `review` gần nhất) có được PR vá hay không (`fixed_finding_ids`), và sinh ra một
verdict tổng thể (`approve`/`request_changes`/`comment`) — `--fail-on-request-changes` cho CI. Các tính năng
thêm:

- **Phân tầng rủi ro** (`--tiered`, `classify_risk`): thay đổi nhỏ (≤10 dòng, ≤5 file) chạy một reviewer; vừa
  chạy thêm hai reviewer chuyên biệt (injection, access control); **lớn (>100 dòng hoặc >20 file) hoặc chạm
  đường dẫn nhạy cảm** (`auth`, `crypto`, `db`, `admin`, `session`, `upload`…) chạy thêm bốn reviewer nữa. Một
  thay đổi một dòng trong code xác thực không phải là thay đổi tầm thường. Kết quả được **gộp xác định**
  (`merge_reviews`): một comment cho mỗi (file, dòng, CWE) với severity cao nhất, verdict tính lại từ các
  comment còn lại; sổ sách "đã sửa/còn lại" chỉ lấy từ reviewer chung. Thiết kế theo bộ reviewer của
  Cloudflare (nhiều reviewer hẹp + một bước gộp); bước gộp của secai không dùng LLM.
- **PR lớn được chia batch theo file** thay vì bị từ chối (trước đây một diff >120.000 ký tự gây lỗi): mỗi
  batch có diff và nội dung file riêng, các batch được review rồi gộp lại; một file quá lớn một mình được ghi
  vào `change.skipped`, không bao giờ bị cắt ngắn. Đây là thiết kế gốc của secai.
- **Trạng thái finding qua nhiều lần push** (`secai/pr_state.py`, bắt nguồn từ `review_finding_state.py` và
  `inline_comment_dedup.py` của PR-Agent, MIT): quy trình trước đây đăng một comment mới ở *mỗi* lần push. Giờ
  đây một comment mang một marker HTML ẩn có đánh phiên bản (với `-->` được escape để một đoạn diff trích dẫn
  không làm vỡ comment); lần chạy sau đọc nó (`--previous`), so sánh, và đánh dấu rõ ràng finding nào là
  **mới / còn mở / đã giải quyết bởi lần push này / mở lại**. Một finding được định danh bằng *file + CWE +
  dòng code trích dẫn* (không phải câu chữ, nên model diễn đạt lại vẫn là cùng một finding). Quy tắc giải
  quyết là **thận trọng**: một thứ chỉ được coi là đã giải quyết sau một lượt review đầy đủ (không file nào bị
  bỏ qua) trên một commit khác với lần trước; một marker hỏng hoặc trùng lặp được coi là không đáng tin thay
  vì "không có trạng thái". Workflow `.github/workflows/secai-pr-review.yml` cập nhật đúng comment cũ qua
  `gh api`. *Chưa chạy thật trên GitHub*, mới chỉ kiểm tra cú pháp YAML và test end-to-end qua CLI trên một
  git repo tạm.
- **`--vote N` (vote đa số qua N lượt review độc lập, tắt mặc định)**: chạy toàn bộ pipeline review (kể cả
  `--tiered`/`--verify` nếu cùng bật) N lần độc lập trên cùng một PR, `vote_merge()` gộp theo quorum đa số
  (`votes // 2 + 1`; một tham số `quorum` riêng đã có sẵn trong code nhưng **chưa được expose ra CLI** để so
  sánh quorum đa số với quorum đồng thuận tuyệt đối). Ý tưởng "nhiều lượt phát hiện độc lập rồi vote" đến từ
  Cursor Bugbot (chỉ ý tưởng, không phải code hay kiến trúc của họ). Mỗi lượt có thể được log riêng *(tuỳ
  chọn, `--vote-raw-passes-dir`)* để `eval/quorum_experiment.py` gộp lại offline (đa số so với đồng thuận)
  không tốn thêm lệnh gọi LLM nào — hạ tầng đã xong, **dữ liệu đang được thu thập** (xem changelog
  2026-11-25 và 2026-12-07). **Đã đo ở quy mô đầy đủ trên 222 PR** (chương 4, mục "`--vote 3` ở quy mô đầy
  đủ"): cải thiện đồng thời recall, precision, và tỉ lệ báo nhầm trên PR sạch, với chi phí khoảng 2.3 lần số
  token.
- **`--verify-rounds`/`--verify-quorum` (một ensemble thứ hai, hoàn toàn độc lập với `--vote`)**: thay vì vote
  ở bước *phát hiện*, cái này vote ở bước *bác bỏ* (`--verify`) — N lượt bác bỏ độc lập cho mỗi comment, gộp
  theo quorum riêng của nó. Ý tưởng là "Refute-or-Promote" (arXiv:2604.19049, chưa xác minh độc lập ngoài
  phần abstract). Viết ngày 2026-11-24, **chưa đo**.
- **`--counterfactual` (`secai/pr_counterfactual.py`)**: với mỗi comment, xoá dòng bằng chứng của nó (can
  thiệp có chủ đích) và một dòng không liên quan (đối chứng), rồi hỏi lại model (mù, không biết đang được cho
  can thiệp nào) "điểm yếu này còn tồn tại không." Gán nhãn `attributed`/`not_attributed`/`unstable`/
  `unchecked`; `--counterfactual-drop` *(tuỳ chọn)* loại bỏ comment `not_attributed` khỏi report (mặc định chỉ
  gắn nhãn, không loại gì). Đo pilot trên 14 comment: nhãn có xu hướng đúng hướng nhưng mẫu quá nhỏ để khẳng
  định khả năng phân biệt (chương 4, mục "kiểm tra counterfactual").

## 3.6. Module 5a — Sinh test bảo mật (`secai/security_test.py`)

Sinh **test khẳng định hành vi an toàn**: một test fail = lỗ hổng vẫn còn tồn tại; sau khi vá, cùng test đó
phải pass và trở thành một regression test. Kiến trúc:

1. `generate_tests()`: gửi **một lần gọi LLM duy nhất** chứa tất cả finding có `reported=True` (+ threat nếu
   có) và toàn bộ source liên quan, yêu cầu model viết một test pytest cho mỗi finding. Chỉ khi model từ chối
   *toàn bộ batch* (`LLMRefusal`) thì code mới rơi vào nhánh fallback — gọi **từng finding một**, để một lần từ
   chối không làm mất toàn bộ finding còn lại (tối đa 1 + N lần gọi, N = số finding).
2. `validate_test()`: một kiểm tra AST tĩnh trước khi bất cứ thứ gì được phép chạy — một allow-list import
   (`ALLOWED_IMPORTS`/`ALLOWED_IMPORTS_HTTP`), cấm xoá file/`exec`/`eval`/mở socket trực tiếp, tên test phải
   khớp quy ước đặt tên. Một test không qua kiểm tra này bị từ chối, không bao giờ được chạy. **Lớp này chỉ là
   một bộ lọc, không phải một ranh giới an toàn** (một audit ngày 2026-11-03 tìm thấy nhiều cách vượt qua
   allow-list; Python không thể tự sandbox chính nó từ bên trong). Ranh giới thật là container ở bước 3.
3. **Thực thi**: hai chế độ —
   - `inprocess` (mặc định): `secai_harness.py` riêng của target dựng ứng dụng qua một Flask test client,
     không mạng, không mount thư mục host (code được copy vào container), container không có đường ra
     internet, user không phải root, mọi capability bị drop, `no-new-privileges`, giới hạn RAM/CPU/số process
     được áp dụng.
   - `http`: target được build thành image riêng của nó, chạy trên một mạng Docker `--internal` (không
     gateway, không đường ra internet, không publish port ra host); test gửi HTTP thật qua một client Python
     giới hạn cứng số request (`--max-requests`), ghi log mọi request. Container test không phải root
     (`--user 65534`); log và kết quả được ghi vào `SECAI_OUT_DIR` (mặc định `/tmp`), dữ liệu đầu vào đọc từ
     `SECAI_TESTS_DIR`. Client chỉ chấp nhận path (không URL tuyệt đối, không theo redirect). Ở chế độ này,
     một kết luận đòi hỏi một log request thật: một test không gửi request nào không thể cho kết quả
     `vulnerable`. Manifest của target có thể dùng Dockerfile của chính ứng dụng (`dockerfile`,
     `build_context`, `build_args`), với một danh sách capability được phép cố định (không `NET_ADMIN`,
     `NET_RAW`, `SYS_PTRACE`).
   - `--sandbox none`: chạy trực tiếp trên máy với code do AI viết. **Bị từ chối** trừ khi có
     `--allow-host-exec` (hoặc `SECAI_ALLOW_HOST_EXEC=1`) và một môi trường tối thiểu được thiết lập; chỉ
     dùng cho target và model đáng tin cậy. Đây là nhánh duy nhất từng bị chặn bởi chính lớp an toàn của
     Claude Code trong quá trình phát triển dự án này.
4. **Đo độ hợp lệ**: cùng bộ test được chạy lại trên phiên bản đã vá (`--fixed`); một test hợp lệ = fail trên
   bản gốc **và** pass trên bản đã vá (`SecurityTestResult.valid`).
5. **Gắn kết quả ngược lại với finding** (`finding_outcomes`): mỗi finding của module 4 nhận một nhãn —
   `reproduced` (test fail trên target, và pass trên bản đã vá nếu có), `test_unreliable` (fail cả trên bản đã
   vá: test đáng ngờ, không phải code), `not_reproduced` (test chạy và pass: hoặc finding sai hoặc test sai,
   cần review trước khi loại bỏ), `test_error`, `not_testable`, `no_test`. Đây là vòng lặp "xác nhận trong
   sandbox trước khi tin" của Codex Security, xây trên hạ tầng sẵn có của module 5.
6. **Chế độ agent** (`--agent`): agent đọc code, thử các endpoint thật trong sandbox (chế độ `http`) để học
   hình dạng response, rồi viết một bộ test; secai kiểm tra qua AST và chạy trong Docker như cũ; test
   fail/bị-từ-chối/pass-trên-một-bug-đã-biết được trả lại cho agent để **tự sửa, tối đa 2 vòng**. Test vẫn đi
   qua đúng `validate_test` và container như cũ.

## 3.7. Module 5b — Dynamic scan (`secai/dynamic_scan.py`, `secai/_scenario_runner.py`)

Khác với module 5a (xác nhận bug *đã biết*), module 5b **thăm dò toàn bộ attack surface** đã được trích xuất ở
module 4a, kể cả những phần chưa có finding nào. Kiến trúc ba bước, không bước nào cho phép AI tự viết/chạy
code:

1. **PLAN** (LLM): đề xuất một danh sách `Probe` — thuần dữ liệu (method, path, query/body/header, identity
   đóng vai) — với giới hạn cứng: `DEFAULT_MAX_PROBES_PER_ENTRY=5`, `DEFAULT_MAX_TOTAL_PROBES=120`,
   `DEFAULT_MAX_REQUESTS=800`. Tuỳ chọn `--specialize` chia lượt lập kế hoạch thành **12** lần gọi LLM chuyên
   biệt theo nhóm kỹ thuật (`policies/scan_categories.yaml`: access control, auth/session, injection, request
   tampering, business logic & race, SSRF, security misconfiguration, CSRF/clickjacking, open redirect,
   insecure deserialization/XXE, information disclosure, prompt injection) thay vì một lượt chung, rồi gộp lại
   và áp cùng giới hạn một lần, giống hệt chế độ một-lượt.
2. **RUN** (xác định, không LLM): secai tự gửi chính xác các probe đã lên kế hoạch, bên trong một mạng Docker
   cách ly (giống hệt chế độ `http` của module 5a), qua một client giới hạn request.
3. **JUDGE** (LLM): đọc **response thật** (status/header/đoạn body), quyết định có phải lỗ hổng không, kèm
   bằng chứng (`evidence_probe_ids`), các bước tái hiện, severity, và **`counterevidence`** — model phải chủ
   động tìm lý do bác bỏ finding của chính mình trước khi báo cáo nó. Severity được hiệu chỉnh theo bằng chứng
   đã chứng minh, không phải một kịch bản tưởng tượng.

**Chế độ agent** (`--agent`): thay ba bước cố định bằng một vòng lặp agent tự chọn request tiếp theo dựa trên
response trước đó (qua tool `http_request`, mục 3.1.1); report cuối cùng vẫn là một `ScanReport`, mọi finding
phải trích dẫn một request id thật (`R01…`) hoặc bị từ chối. Bất biến "AI không viết hoặc chạy code ở bước
này" vẫn giữ nguyên: agent chỉ chọn dữ liệu của request tiếp theo. **Chỉ trong chế độ agent** agent mới có
thêm tool thứ ba `run_oracle` (mục 3.1.1, `secai/oracles.py`): với các lớp bug có phương pháp xác nhận xác
định (IDOR, boolean SQLi, thiếu CSRF, khoá JWT yếu…), `scan_gate` buộc agent phải gọi đúng loại oracle thay vì
phán đoán bằng cách nhìn mắt thường hai response — đường một-lượt PLAN/RUN/JUDGE (ba bước trên) chưa dùng
oracle, chỉ dựa vào JUDGE đọc response thật.

**`--rounds` (mặc định 3, tối đa 8)**: một vòng lặp đào sâu thật sự — mỗi vòng tiếp theo chỉ nhắm vào các entry
point còn bị nghi vấn, dùng identity/tham số khác nhau để xác nhận thêm phạm vi (`scale`), tự dừng sớm khi
không còn gì để thử dù `--rounds` còn cho phép nhiều hơn. **Mini-DSL kịch bản** (`_scenario_runner.py`): khi
một request đơn lẻ không đủ (cần một giá trị từ response trước, hoặc một chuỗi lặp có giới hạn) — 4 thao tác
cố định `send`/`extract`/`assert`/`repeat` (`MAX_STEPS=16`, `MAX_REPEAT=15`), được diễn giải bởi một
interpreter Python xác định riêng của secai, không có nhánh `eval`/`exec` nào. Cơ chế này đã chứng minh một
**chuỗi lỗ hổng xuyên qua nhiều route** (một id bị rò qua IDOR ở route A, rồi được dùng ngay ở route B để thực
hiện một hành động có đặc quyền) bằng một thiết lập Docker thật.

## 3.8. Thư viện skill trong module 5b (`secai/skill_lib.py`)

Thay vì chạy Strix như một công cụ riêng (module 5c `secai strix` đã bị gỡ bỏ: một tiến trình riêng cần key
LLM của chính nó và cần publish port ra host, làm yếu đi sự cách ly), secai **học trực tiếp** từ playbook của
các attack agent khác: không chỉ Strix, mà **ba nguồn**, tất cả đọc qua cùng một cơ chế chung, giữ dưới
`policies/` (chỉ văn bản giấy phép được giữ dưới `third_party/`):

- `third_party/strix/skills/vulnerabilities/*.md` — thư viện gốc từ usestrix/strix, 29 skill theo loại bug
  (Apache-2.0, sao chép nguyên văn).
- `policies/claude_red_skills/*/*/SKILL.md` — thư viện từ SnailSploit/Claude-Red (MIT), sao chép nguyên văn ở
  commit `fd81441`, 79 file ở hai định dạng khác nhau từ nguồn gốc (frontmatter chuẩn Claude-Skills, và một
  định dạng cũ hơn dùng `# SKILL:`/`## Metadata` không có frontmatter) — một thư viện lớn hơn Strix nhiều lần.
- `policies/secai_skills/vulnerabilities/*.md` — 2 skill do chính secai viết (không mượn), bao phủ hai kỹ
  thuật không có trong cả hai nguồn trên (`waf-bypass`, `parameter-pollution`).

Bốn cách khác nhau nội dung đến được với model (không chỉ một), rút ra từ việc thực sự đo được rằng một model
nhỏ được cấp tool `get_skill` gọi nó đúng một lần không kèm tên rồi không bao giờ đọc skill khác nữa — "có thể
gọi" không có nghĩa là "sẽ gọi":

1. **Tự chèn theo loại bug đang test** (`policies/scan_categories.yaml` gán skill cho từng loại; chỉ nhóm
   `vulnerabilities` của Strix và 2 skill tự viết của secai có đúng định dạng tiêu đề mục *Testing
   Methodology/Key Vulnerabilities* (planner) và *Validation/False Positives* (judge), nên chỉ hai nguồn này
   có thể được tự chèn theo cách này — skill của Claude-Red không bao giờ được chèn theo đường này).
2. **Tự chèn theo tín hiệu phát hiện được** (`preload_notes`, dựa trên stack/framework của target, loại sink
   tìm thấy bởi `sinks.py`, và luôn bao gồm skill chống-lạm-dụng-API cho `agent_scan`): cái này bao phủ cả
   skill thiếu tiêu đề mục chuẩn (hầu hết skill của Claude-Red) bằng cách dùng một đoạn trích đầu file làm
   phương án dự phòng.
3. **Luôn hiện diện, không ép buộc** (`skill_index`): một chỉ mục một-dòng-mỗi-skill của TOÀN BỘ catalog (156
   tên, nhóm theo nguồn) chèn trực tiếp vào task khi `skills=True` — model không cần tốn một lần gọi chỉ để
   biết có gì tồn tại.
4. **Đọc theo tên khi cần** (tool `get_skill`/`get_playbook`, chỉ tốn token khi được gọi): đường DUY NHẤT tới
   khoảng 50 skill của Claude-Red không có tín hiệu tự động trong một sandbox chỉ-HTTP (wireless, Active
   Directory, mobile, IoT/hardware, phát triển khai thác nhị phân, fuzzing, C2, kỹ thuật xã hội) — không có
   tín hiệu thật nào cho "target HTTP này cần đánh giá wireless," nên các skill này chỉ có thể tiếp cận được
   qua một lần gọi chủ động `get_skill(name)`.

Mọi finding vẫn phải quy về một request id thật và đi qua đúng kỷ luật `ScanReport`; không có năng lực thực
thi mới nào được đưa vào. Văn bản skill chỉ là tài liệu nền cho model, không phải một chỉ thị vượt qua ranh
giới của secai: cả Strix và Claude-Red đều được viết cho một agent tấn công trực tiếp một hệ thống thật đang
chạy, nên mỗi skill mang theo một dòng khung (`FRAMING`) làm rõ nó chỉ được dùng để chọn/đánh giá các probe
HTTP vô hại, ghi đè lên bất kỳ câu "Instructions for Claude: ..." nào mà một số file Claude-Red cũ tự chèn vào
chính nó.

## 3.9. Ứng dụng web (`secai/web.py`, `secai/service.py`, `secai/store.py`, `secai/uploads.py`)

FastAPI, không xác thực người dùng (có chủ đích cho mục đích dùng local — `secai serve` cảnh báo nếu bind ra
ngoài `127.0.0.1`), được bảo vệ bởi: validate header `Host` + một header `X-SecAI` chống CSRF/DNS-rebinding,
một header CSP, và escape toàn bộ nội dung report ở frontend. Upload project qua file zip
(`uploads.extract_zip`): chặn path traversal, symlink, thư mục `.git`, giới hạn số file và kích thước giải
nén, và bắt gọn mọi lỗi zip hỏng/metadata giả mạo thành một thông điệp rõ ràng thay vì để lộ traceback thật.

Mỗi lần chạy module là một **run**: `POST /api/projects/{pid}/runs` validate `options` ngay tại biên API
(`service.validate_options` — cùng các giới hạn số như CLI) trước khi tạo run, rồi chạy nó ở nền và không bao
giờ để một run "treo," cũng không rò rỉ lỗi thật ra client. Bộ policy dùng cho mỗi run là **một bản chụp tại
thời điểm run được tạo** (trừ `recommend`, vốn đọc bộ đang hoạt động).

Giao diện (tab Run) có control cho tuỳ chọn của từng module; chỉ control đã thay đổi mới được gửi, nên API coi
"mặc định" là *vắng mặt*: design có `guides`; threats có `catalog`; review có `verify`, `hunt`, `exclusions`,
`candidate_rules`, `no_secrets`, `incremental` (dùng ledger từ lần review gần nhất); pr có `tiered`; mọi module
đều có `agent` và `max_steps`. `service.validate_options` kiểm tra giá trị ngay tại biên API (422 khi lỗi), và
một test khoá lại rằng **mọi option mà UI có thể gửi đều thật sự được service đọc**, để hai phía không âm
thầm lệch nhau. *Giao diện chưa được test trên trình duyệt thật*: mới chỉ kiểm tra cú pháp JS, khởi động
server, và việc phục vụ file đúng.

## 3.10. Tổng hợp các ranh giới an toàn xuyên suốt

| Lớp | Cơ chế |
|---|---|
| Đầu vào cho LLM | Mọi artifact bọc trong `<artifact>`, `UNTRUSTED_NOTE` ở mọi system prompt |
| Đầu ra từ LLM | Luôn ép qua một Pydantic schema, không parser viết tay, retry có giới hạn khi sai schema |
| Code do AI sinh (module 5a) | Phải qua `validate_test` (allow-list AST) trước khi chạy, luôn trong Docker trừ khi cố ý override bằng `--sandbox none` (kèm cảnh báo) |
| Probe/Scenario (module 5b) | Luôn là dữ liệu (method/path/header/body, 4 thao tác cố định), do chính secai thực thi — AI không viết/chạy code ở bước này |
| Mạng | Một mạng Docker `--internal` cho mọi chế độ HTTP thật (5a `http`, 5b) — không đường ra internet |
| Giới hạn | Số request/probe/round/step luôn là hằng số hữu hạn ghi trong source, có test khoá giá trị |
| Chế độ agent | Tool là allow-list; tool file giới hạn trong thư mục project; `http_request` chỉ nhận path và đi qua `docker exec` vào đúng container target; trần step/token/thời gian; chỉ còn `submit_result` khi chạm trần |
| Kết luận của model | Dòng trích dẫn phải thật sự tồn tại (`verify_evidence`); `confirmed` đòi hỏi một trace khớp file thật (`trace_check`); "đã xem xét" đòi hỏi một lượt đọc thật (`ledger`); id/path bịa đặt đều bị từ chối |
| Dữ liệu bên thứ ba | Chỉ sao chép từ project có giấy phép cho phép, giữ nguyên không sửa dưới `third_party/` kèm LICENSE của nó; ghi công trong `THIRD_PARTY_NOTICES.md`; giấy phép copyleft và không-mã-nguồn-mở không bao giờ được sao chép |
| Secret | Mọi secret phát hiện được luôn redact trong report; API key chỉ giữ trong bộ nhớ, không bao giờ trả về |

## 3.11. Tự kiểm: secai quét chính mã nguồn của nó

Một công cụ bảo mật phải chịu được phép thử của chính nó. Chạy `secai review secai --no-llm` (Bandit + rule
Semgrep nội bộ, không LLM, không tốn API) trên thư mục `secai/` cho ra **39 finding** (3 high, 5 medium, 31
low). Phân loại từng nhóm:

| Finding | Kết luận | Hành động |
|---|---|---|
| `B613 trojansource` ×2 (high) — `ledger.py`, `trace_check.py` | **Bug thật.** Regex được viết bằng literal chuỗi `\uXXXX`, nhưng file cuối cùng lại lưu **14 ký tự điều khiển hai-chiều/vô hình thật sự** (kể cả U+202E, ký tự đảo chiều dùng trong kiểu tấn công Trojan Source). Regex vẫn chạy đúng, nhưng văn bản người đọc thấy khác với văn bản thật sự được thực thi | Thay bằng chuỗi escape; quét lại toàn repo không còn tìm thấy ký tự như vậy; test `test_no_bidirectional_or_invisible_characters_in_source_files` ngăn tái diễn |
| `B608` / `sql-string-formatting` — `store.update_run` | Một tên cột được nội suy vào câu lệnh SQL qua f-string. Hiện chỉ được gọi nội bộ với tên cố định, nên chưa khai thác được, nhưng dễ vỡ | Thêm một danh sách cột cho phép (`RUN_COLUMNS`), tên không nhận diện được raise `ValueError`; một test khoá lại đoạn SQL |
| `B314` phân tích XML — `parse_junit` | Một file JUnit do **code AI viết** sinh ra bên trong sandbox, nên không hoàn toàn đáng tin. `ElementTree` không resolve external entity, nhưng vẫn có thể bị tấn công bằng một "bomb" entity | Giới hạn 5 MB và từ chối mọi DTD trước khi parse (`MAX_JUNIT_BYTES`) |
| `B108` `/tmp` ×3 — `security_test.py`, `http_target.py` | Báo nhầm: đường dẫn nằm *bên trong* một container dùng một lần | Không thay đổi, chỉ ghi chú ở đây |
| `B608` — `requirements.py` | Báo nhầm: từ "select" xuất hiện trong một chuỗi prompt, không phải SQL | Không thay đổi (đã thử thêm `# nosec`, nhưng nó rơi vào bên trong một chuỗi và làm hỏng prompt, nên đã revert) |
| `B404/B603/B607` ×30 | Chấp nhận: các lệnh gọi `git`, `docker`, `semgrep`, `bandit` dùng **danh sách tham số, không phải shell**; đường dẫn lệnh do chính công cụ quyết định, không phải từ input | Không thay đổi |

Một regression gate (`test_bandit_reports_nothing_of_high_severity_in_secai_itself`) giữ cho Bandit không bao
giờ báo cáo vấn đề mức high nào trên `secai/`. Những gì tự-kiểm **không thay thế được**: việc ứng dụng web
không có xác thực (có chủ đích cho mục đích dùng local), quyền truy cập Docker của người chạy nó, và việc chạy
trên code không đáng tin; ba mối quan tâm này được xử lý bằng thiết kế, ở mục 3.9 và 3.10, không phải bằng sửa
bug.

---

*Tài liệu này hỗ trợ Chương 3 của báo cáo khoá luận/luận văn. Kết quả thực nghiệm chi tiết: xem README.md
"Current Results" và Chương 4 (thực nghiệm). Lý do đằng sau các quyết định thiết kế, so sánh với công trình
liên quan: xem related_work.md.*
