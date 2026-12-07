# secai — AI Security Agent

Agent hỗ trợ bảo mật xuyên suốt vòng đời phát triển, theo mô hình của AWS Security Agent
(requirements → design review → threat model → code review → xác nhận lỗ hổng), dùng Claude.

| # | Module | Lệnh | AI làm gì |
|---|---|---|---|
| 1 | **Security requirements** | `secai requirements [--draft chuan.md]` | Kiểm tra bộ chính sách của tổ chức; nhờ AI soạn chính sách từ văn bản chuẩn bảo mật |
| 2 | **Design review** | `secai design design.md` | Tìm lỗi thiết kế trước khi viết code, đối chiếu từng chính sách. Đầu vào: một tệp hoặc thư mục (tối đa 5 tệp .md/.txt/.docx/sơ đồ Mermaid-PlantUML, giới hạn như AWS); tài liệu dài chỉ gửi các đoạn liên quan (BM25) cho từng policy, còn bước tìm lỗi thiết kế đọc tài liệu theo từng phần ≤60 000 ký tự rồi gộp; trích dẫn vẫn kiểm trên toàn văn. Mặc định `secai design` dùng preset `design-review` (48 policy có tiêu chí). Nội dung ẩn (chú thích HTML, phần tử ẩn bằng CSS, chữ ẩn của Word, ký tự vô hình) bị bỏ trước khi model đọc và được ghi vào phần tóm tắt; mỗi lỗi thiết kế có bằng chứng được kiểm trong tài liệu (lỗi trích sai bị đánh dấu ⚠) |
| 3 | **Threat model** | `secai threats design.md` | Mô hình hóa mối đe dọa theo STRIDE; `--complete`: thêm một lượt cho thành phần/luồng chưa có threat và cho từng ô STRIDE áp dụng mà còn trống (bảng Microsoft SDL 2006; tối đa 40 ô; model thêm threat hoặc ghi lý do theo từng hạng mục); thiết kế dài hơn 60 000 ký tự được mô hình hóa theo từng phần rồi gộp (thành phần, luồng, threat trùng chỉ giữ một) (thêm threat hoặc nêu lý do không áp dụng, phần còn lại được liệt kê, không giấu) — **chưa đo giá trị** |
| 4 | **Code review** | `secai review src/` · `secai pr repo --base main --head fix` | Đọc code (SAST + LLM), hoặc review riêng một PR/diff, comment theo dòng, theo dõi lỗi đã được vá |
| 5a | **Confirmation tests** | `secai test src/ --fixed fixed_src/ [--mode http]` | Sinh test khai thác từng lỗi *đã biết* (từ module 4); **chế độ `inprocess`** (mặc định) dùng Flask test client qua `secai_harness.py`; **chế độ `http`** khởi động app trong container riêng, mạng Docker `--internal` (không có đường ra internet), rồi test gửi HTTP thật qua client có giới hạn số request và ghi log (cần `secai_target.yaml`); chạy lại trên bản vá để kiểm tra test hợp lệ |
| 5b | **Dynamic scan** | `secai scan src/ --agent` (khuyến nghị) · `secai scan src/ --review code_review.json` (baseline) | **Đường chính là `--agent`** (agent tự dò attack surface, tự đào sâu, tự xác nhận — xem "Agent mode" dưới; chạy được cả khi không có `--review`); chế độ không `--agent` là **baseline xác định, dễ đo**, giữ lại để so sánh chứ không phải để thay thế. Cả hai cùng mục tiêu: dò và **báo cáo lỗ hổng trên toàn bộ attack surface**, không chỉ lỗi đã biết: AI lập danh sách probe (dữ liệu HTTP thuần, không phải code) có giới hạn số lượng cứng (mặc định 120 probe tổng/5 mỗi entry point/800 request — nâng lên đáng kể so với bản đầu để đào sâu gần bằng một agent pentest chuyên biệt, nhưng vẫn là số hữu hạn, không phải không giới hạn); secai tự gửi các request đó trong mạng Docker cô lập; AI đọc response thật rồi phán đoán lỗ hổng, kèm bằng chứng, cách tái hiện, cách khắc phục. **`--rounds 3`** (mặc định, tối đa `8`): một vòng lặp đào sâu thật sự — mỗi vòng sau vòng 1 **chỉ nhắm vào entry point đã khả nghi** (không mở rộng sang entry point đã sạch), trong phần ngân sách request/probe còn lại, và tự dừng sớm ngay khi không còn gì để thử dù `--rounds` cho phép nhiều hơn — đây là đòn bẩy chính để tăng độ sâu phát hiện mà vẫn giữ giới hạn cứng. Ngoài probe một bước, có thêm **Scenario nhiều bước** (`send`/`extract`/`assert`/`repeat`, tối đa 16 bước hiệu lực/lặp 15 lần) cho trường hợp một request không đủ — ví dụ cần giá trị từ response trước (ID vừa tạo, token CSRF) để dùng ở request sau, hay cần một chuỗi lặp có giới hạn (dò brute-force). Vẫn chỉ là dữ liệu: AI không viết code, `secai/_scenario_runner.py` là trình thông dịch cố định của chính secai, diễn giải 4 thao tác này và tự gửi request. Tùy chọn **`--specialize`** (tắt mặc định) chia lượt lập kế hoạch probe đầu tiên thành **12** lượt gọi LLM chuyên biệt theo nhóm lỗ hổng/kỹ thuật — access control, auth/session, injection, **request tampering** (mass assignment/parameter pollution/JWT alg=none), **business logic & race condition** (tái dùng coupon, bỏ qua bước, race qua `repeat`), **SSRF** (chỉ trong mạng sandbox cô lập), **security misconfiguration** (header bảo mật thiếu, debug banner, config lộ), **CSRF/clickjacking**, **open redirect**, **insecure deserialization/XXE**, **information disclosure**, prompt injection — thay vì một lượt tổng quát, rồi gộp lại và áp đúng một lần giới hạn (`policies/scan_categories.yaml`, thêm/sửa nhóm không cần đụng code) — vẫn chỉ là nhiều lượt gọi LLM với prompt hẹp hơn chứa kiến thức kỹ thuật pentest (OWASP Testing Guide), không có agent tự quyết định bước kế tiếp hay thực thi gì mới. Báo cáo còn có **coverage ledger**: với mỗi (entry point, loại rủi ro) thực sự đã xét, AI phải ghi rõ outcome (`no_issue_found`/`ruled_out`/`not_applicable`/`needs_follow_up`) kèm bằng chứng — nêu rõ *đã kiểm tra gì, loại trừ bằng cơ chế nào*, không chỉ liệt kê "an toàn" chung chung. Đây là phát hiện và báo cáo, không phải khai thác (xem phần "Phạm vi" dưới) |

Test ở module 5a khẳng định *hành vi an toàn*: **test fail = lỗ hổng tồn tại**; sau khi vá test pass và
trở thành regression test. Module 5b là một pipeline khác: không sinh code, chỉ sinh và gửi dữ liệu HTTP,
rồi diễn giải kết quả thật thành báo cáo. Chính sách ở module 1 là đầu vào chung cho module 2 và 4.

### Đo chất lượng PR review (RQ2): `eval/pr_cases.py`, `run_pr_eval.py`, `evaluate_pr.py`

Bộ chấm cho module 4b: một PR có đáp án chuẩn, reviewer nào cũng chạy qua được, chấm tất định không cần LLM. Thiết kế học từ
ReviewBench (MIT; ported, xem THIRD_PARTY_NOTICES.md) và bài của GitHub về chỉ số *grounded*.

```bash
python eval/pr_cases.py --write                                   # (tái) sinh ground_truth_pr.yaml: 2 PR của vuln_shop
python eval/run_pr_eval.py --reviewer sast --benchmark --out reports/pr_sast        # baseline KHÔNG cần LLM (222 PR, ~25 phút)
python eval/run_pr_eval.py --reviewer llm --benchmark --sample 40 --out reports/pr_llm \
    --global-args "--provider openai --base-url ... --model ..." --pr-args "--tiered"   # secai pr thật, mỗi ca một lần
python eval/evaluate_pr.py reports/pr_llm --benchmark --baseline reports/pr_sast/evaluation_pr.json   # chấm + cổng hồi quy
```

Các ca: **`vuln-shop-introduces`** (base = bản đã vá, head = `vuln_shop`: PR đưa 10 lỗi vào, mỗi lỗi nằm đúng trên dòng PR
thay đổi — tính từ diff thật), **`vuln-shop-fixes`** (ngược lại: reviewer được báo 10 finding đã biết và phải nói PR đã vá
chúng, đồng thời không báo lỗi mới), và **220 PR của OWASP Benchmark** (mỗi file là một PR "thêm file": bản có lỗi cần bị bắt,
bản an toàn tương ứng là **PR sạch**, mọi comment trên đó chắc chắn sai). Code Benchmark (GPL) không được chép: PR được dựng lúc chạy từ `targets/`.

Cách tính: so khớp *cùng file + dòng trong dung sai 3 + CWE tương đương*, ghép một-một nên comment thứ hai về cùng lỗi là
trùng và tính là sai; lần chạy bị lỗi hoặc bị từ chối **không** bị tính là "reviewer không thấy gì"; chỉ số có mẫu số 0 là `n/a`;
khoảng tin cậy Wilson. Một comment không khớp đáp án *chưa chắc sai* (đáp án có thể thiếu), nên *precision* là *grounded* (không
khớp = sai) đặt cạnh hai loại chắc chắn sai: trúng dòng decoy an toàn và comment trên PR sạch. Thêm các chỉ số riêng của secai:
comment có nằm trên dòng PR đổi không, đoạn code trích dẫn có thật không, finding đã vá có được nhận ra không, verdict có chấp nhận được không.
Tự kiểm tra bộ chấm: reviewer "hoàn hảo" (bịa ra đúng đáp án) phải đạt P=R=1 và reviewer im lặng phải có recall 0 (đều có test).

**Đã đo, full 222 PR, 2026-11-17/18 (`--tiered --verify --exclusions default`, Gemini `gemini-3.5-flash-lite`):**

| | SAST không LLM (222/222 ca) | SAST + LLM (219/222 ca - 3 ca lỗi schema vĩnh viễn, xem `docs/changelog.md`) |
|---|---|---|
| Lỗi cần bắt tìm được | 68/127, **recall 0,54** (0,45-0,62) | 72/126, **recall 0,57** (0,48-0,65) |
| Precision *grounded* | 0,53 (0,45-0,62) | 0,49 (0,41-0,57) |
| PR sạch bị báo | **0,21** (0,15-0,30), 24/112 | **0,32** (0,24-0,41), 35/110 |
| Verdict chấp nhận được | 0,75 (0,69-0,80) | 0,74 (0,68-0,79) |
| Finding đã vá được nhận ra | recall 0,83 (15/18), precision 1,00 | recall 1,00 (18/18), precision 1,00 |
| Chi phí | - | 4 988 753 token vào, 272 120 ra, ~25s/ca |

**Đọc đúng:** ở quy mô lớn hơn hẳn mẫu 40 ca đo hôm 2026-11-14 (trong đó `--verify` từng đưa báo nhầm xuống 0,06-0,18),
con số đầy đủ này cho báo nhầm **cao hơn hẳn** (0,32 so với 0,21 của SAST đơn thuần) - đúng bài học phương pháp dự án
đã tự rút ra nhiều lần: mẫu nhỏ hơn dễ lạc quan hơn thực tế. `--verify` vẫn giữ được phần tăng recall thật (0,54→0,57)
nhưng không giữ được mức báo nhầm thấp mẫu 40 ca từng gợi ý, và precision *grounded* còn **thấp hơn** SAST đơn thuần
(0,49 so với 0,53) - ở quy mô này LLM thêm được vài lỗi thật nhưng đổi lại nhiều báo nhầm hơn, không phải một chiều thắng rõ.

Giới hạn cần đọc cùng số liệu: (1) 220 PR Benchmark là *mẫu phát triển* mà luật SAST (luật cookie CWE-614) được viết khi đã nhìn thấy, nên số của baseline
SAST có phần lạc quan; reviewer LLM thì không được chỉnh theo mẫu này. (2) Mỗi PR Benchmark chỉ có **một file**, nên không đo được
cách reviewer xử lý PR nhiều file hay lớn; hai PR `vuln_shop` là nơi duy nhất đo nhận diện finding đã vá và verdict trên thay đổi nhiều dòng,
nên phần đó chỉ dựa trên **hai PR**. (3) Không có giám khảo LLM: một comment hợp lệ ngoài đáp án vẫn bị tính là không khớp.

### Chất lượng review (module 1–4): các cải tiến và nguồn

Vòng nghiên cứu thứ ba (Cloudflare, OpenAI Codex Security, Anthropic — xem [docs/related_work.md](docs/related_work.md) §11)
đưa vào các thành phần sau. Phần lấy nguyên từ dự án khác nằm trong [`third_party/`](third_party/) kèm giấy phép, ghi công
ở [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Mọi mục đều có test offline (LLM giả lập); nhiều mục đã đo thêm
trên model thật từ đó tới nay — số liệu cụ thể từng lần đo nằm ở [docs/changelog.md](docs/changelog.md).

| Module | Tính năng | Cờ | Nguồn |
|---|---|---|---|
| 1 | 345 yêu cầu **OWASP ASVS 5.0.0** (CWE đi qua bảng ánh xạ chính thức), preset theo mức `asvs-l1/l2/l3`; bộ kiểm tra catalog chặt hơn (trùng id/tiêu đề, câu không kiểm được, CWE sai dạng, tag) | `--requirements policies/asvs_5.0.yaml --preset asvs-l1` | OWASP ASVS (CC BY-SA 4.0) |
| 2 | Luật "cái gì được tính là lỗi" theo miền (web/auth, client, AI/LLM, cô lập dữ liệu, cloud) cho đúng phần thiết kế nhắc tới | `design --guides` | Cloudflare security-audit-skill (MIT) |
| 1 | Độ phủ **19 lỗi thiết kế bảo mật** (Tuma và cs., arXiv 1906.01961): lỗi nào có chính sách kiểm trực tiếp, lỗi nào chỉ chạm tới, lỗi nào chưa có (ánh xạ do nhóm tự lập, chưa người duyệt); xuất **OSCAL** (catalog + profile theo preset; đã kiểm với schema NIST 1.1.2, 0 lỗi, và compliance-trestle nhập được cả hai tệp) | `--preset design-review requirements --flaw-coverage` / `requirements --oscal` | `policies/design_flaws.yaml` |
| 3 | **Báo cáo khoảng trống catalog**: threat mức cao trong 113 mẫu pytm mà mô hình sinh ra chưa phủ (xác định, không LLM); tùy chọn đưa danh mục vào prompt | `threats --catalog` (báo cáo luôn có) | OWASP pytm (MIT) |
| 3 | **Kiểm tra độ đầy đủ và hợp lệ bằng code** (không LLM, không nhãn): bảng STRIDE theo loại phần tử (Microsoft SDL 2006: luồng dữ liệu và kho dữ liệu T/I/D, tiến trình đủ sáu, thực thể ngoài S/R) báo ô nào chưa có threat; 5 luật cấu trúc viết lại theo ý Threagile (luồng không mã hóa, truy cập thẳng kho dữ liệu qua ranh giới, DoS và thiếu xác thực từ nguồn không tin cậy, kho chứa dữ liệu nhạy cảm); id CWE/CAPEC/MITRE ATLAS/ASVS 5.0 trong `references` được tra trong danh sách chính thức (id bịa ra bị đánh dấu); bằng chứng của mỗi threat phải là câu nguyên văn trong thiết kế (⚠ nếu không tìm thấy); nội dung ẩn bị bỏ trước khi model đọc | `threats` (luôn có; mục "Checks by code" trong báo cáo) | Microsoft SDL 2006 (bảng sự thật, trích dẫn); Threagile (MIT, ý tưởng và id luật); MITRE CWE/CAPEC (điều khoản MITRE) và ATLAS (Apache-2.0): bảng id |
| 3 | **Xuất Threat Dragon**: mô hình đe dọa ghi thêm thành `threat_model.tdmodel.json` (thành phần, luồng dữ liệu, threat gắn đúng thành phần; kiểm tra với schema v2 chính thức của Threat Dragon, không LLM) | `threats` (luôn có) | OWASP Threat Dragon (Apache-2.0) |
| 4b | **Second look cho review PR**: một lượt gọi riêng cho từng comment thử bác bỏ nó (trace nguồn→đích phải khớp mã thật), loại nhiễu đã biết; không phán được thì "chưa kiểm chứng", không đủ để chặn PR. Đo 37 PR (Gemini flash-lite, 1 lần): báo nhầm trên PR sạch 0,65 → 0,41, recall giữ 0,76; chưa đủ để khẳng định | `pr --verify --exclusions` | claude-code-security-review (MIT), PR-Agent (MIT) |
| 5b | **Playbook Strix cho dò quét động**: với mỗi loại lỗi, planner nhận *cách kiểm thử* và judge nhận *thế nào là bằng chứng đủ* + *cần loại trừ gì* (29 skill của Strix, đọc nguyên văn làm tham khảo; probe vẫn chỉ là dữ liệu, trần request/sandbox không đổi). Thêm ~700 token mỗi lượt lập kế hoạch, ~1.500 token cho judge. **Chưa đo giá trị** (cần API key). Với `--agent`: công cụ `get_playbook(category)`, chỉ tốn token khi agent gọi | `scan --skills` (+ `--specialize`, `--agent`), ô chọn trên web | usestrix/strix (Apache-2.0) |
| 4a | **222 luật secret của Gitleaks** (keywords, entropy, allowlist), secret luôn được che | mặc định bật, `--no-secrets` | Gitleaks (MIT) |
| 4a | **Thợ săn theo loại lỗi** (injection, access control, file, crypto, business logic, feature abuse, chained), mỗi loại một lượt/file | `review --hunt [classes]` | Cloudflare (MIT) |
| 4a | **Verifier đối nghịch**: mỗi finding một lượt riêng cố bác bỏ → `confirmed` / `needs_validation` / `rejected` | `review --verify` | Cloudflare (thiết kế) |
| 4a | **Loại trừ nhiễu xác định** (DoS, rate limit, leak, ReDoS, log spoofing, file test/doc; `strict` thêm open redirect, SSRF) | `--exclusions off\|default\|strict` | Anthropic claude-code-security-review (MIT, viết lại) |
| 4a | **Luật SAST mới cho CWE bắt 0%**: luật cookie `secure` (CWE-614, TPR 1,0 / FPR 0 trên OWASP Benchmark, luôn bật), 8 luật taint Flask (CWE-22/79/94/601/611/643/90/501) ở `rules-candidates/`: recall ~0,45 → ~0,7 nhưng báo nhầm tăng tương ứng, nên chỉ bật khi có LLM lọc hoặc `--candidate-rules on`; nhãn Bandit `eval`/`exec` sửa từ CWE-78 thành CWE-94. Số đo đầy đủ ở [docs/open_source_map.md](docs/open_source_map.md) §2c | `--candidate-rules on\|off` | tự viết (các nguồn luật có giấy phép không cho chép) |
| 4a | **Coverage ledger**: mỗi (entry point × loại lỗi) là một đơn vị, gieo sẵn `planned` không cần LLM, chỉ đóng thành `covered`/`candidate` khi có lượt đọc thật; báo cáo hiện **ma trận đã xét / chưa xét**; chạy lại tăng dần bỏ qua phần đã phủ trên file không đổi | tự động; `review --prior-ledger code_review.json` | Cloudflare (MIT, chuyển mã) |
| 4a | **Threat-driven review**: mỗi threat của module 3 được đối chiếu với code, báo cáo "Threat coverage" | `review --threat-model threat_model.json` | OpenAI Codex Security (ý tưởng) |
| 4b | **Phân tầng rủi ro** + reviewer chuyên biệt; PR lớn được **chia lô theo file** thay vì bị từ chối | `pr --tiered` | Cloudflare (phân tầng + reviewer chuyên biệt); chia lô theo file là thiết kế riêng |
| 4b | **Trạng thái finding qua các lần push**: comment PR được cập nhật tại chỗ, báo mới / còn mở / đã giải quyết (dấu vân tay = file + CWE + dòng code trích) | `pr --previous review.md`; workflow tự dùng | PR-Agent (MIT, dẫn xuất) |
| 4b | **Vote đa số qua N lượt review độc lập**: giữ comment chỉ khi đa số lượt đồng ý (cùng file/CWE, lệch dòng ≤3); `--verify`/`--exclusions` chỉ chạy một lần trên phần còn sống sót, không chạy N lần. Hướng trực tiếp giải quyết việc báo nhầm RQ2 tệ hơn SAST ở quy mô đầy đủ (xem mục trên). Đo cùng mẫu 40 PR, cùng seed, baseline so với `--vote 3` (xem `docs/changelog.md`): precision *grounded* 0,47→0,59, PR sạch bị báo nhầm 0,58→0,32, recall không giảm mà còn nhích lên 0,49→0,53, chi phí token ~3,2 lần - **tín hiệu nhất quán hơn pilot 15-ca, nhưng khoảng tin cậy vẫn chồng lấn một phần**, cần đo ở quy mô 222 ca (toàn bộ benchmark) để kết luận chắc chắn | `pr --vote N` | Cursor Bugbot (ý tưởng từ blog kỹ thuật, không phải mã nguồn) |
| 4a | **`confirmed` phải có trace nguồn→sink hợp lệ**: verifier khai `confirmed` mà trace sai đường dẫn / dòng / code trích thì bị hạ xuống `needs_validation` | tự động trong `--verify` | Cloudflare `validate-findings.cjs` (MIT, chuyển mã) |
| 5→4 | Kết quả module 5 gắn ngược vào từng finding (đã tái hiện / không tái hiện / test không đáng tin) | tự động trong `test` | Codex Security (ý tưởng) |

Prompt của mọi reviewer có chung bộ quy tắc "đừng báo cái gì" (`NOISE_RULES`), và `wrap_artifact` vô hiệu hóa thẻ
`</artifact>` giả trong nội dung được review.

### Agent mode (`--agent`)

Mọi module (trừ `requirements --draft`) có thêm chế độ agent: `secai --agent design design.md`,
`secai --agent review src/`, `secai --agent test src/ --mode http`, `secai scan src/ --agent` (không cần `--review`)
(web app: ô "Agent mode" trên mỗi thẻ module). Mô hình tự quyết định bước kế tiếp qua vòng lặp công cụ
([secai/agent.py](secai/agent.py)) thay vì một lượt gọi duy nhất, rồi kết thúc bằng `submit_result` với
đúng schema Pydantic của module — báo cáo, SARIF, giao diện web giữ nguyên, kèm thêm `*_agent_trace.md/json`
ghi từng bước agent đã làm.

**Với module 5 (`scan`), `--agent` là đường được khuyến nghị** — đây là chế độ mạnh nhất: agent **tự dò
attack surface** (chạy được **không cần `--review`/module 4**), tự đào sâu theo response thật, tự cầm tool
(`http_request`, `run_scanner`, `run_in_target` với `--shell`) và tự xác nhận bằng request thật. Chế độ mặc
định (không `--agent`) được giữ lại làm **baseline xác định, lặp lại được** — để đo "agent bắt thêm được bao
nhiêu so với pipeline chỉ-dữ-liệu", không phải một lựa chọn kém hơn bị bỏ đi. Nói ngắn: *agent để tìm sâu,
LLM-mode để đo*.

| Module | Agent làm gì ([secai/agents.py](secai/agents.py)) |
|---|---|
| recommend / design / threats | đọc tài liệu theo từng đoạn, tra chính sách (`list_policies`/`get_policy`), tìm kiếm trong tài liệu |
| review | chạy SAST trước, rồi tự `list_files`/`read_file`/`grep`, lần theo dữ liệu qua nhiều file, triage từng finding và tìm lỗi SAST bỏ sót; bằng chứng vẫn được kiểm tra xác định (`verify_evidence`) |
| pr | `get_diff`, đọc file ở bản base/head, `git grep`; comment vẫn phải trúng dòng thay đổi |
| test | viết test (có thể thử endpoint thật trong sandbox để biết dạng response), secai kiểm AST + chạy trong container, rồi agent **sửa test lỗi/bị từ chối/không tái hiện** tối đa 2 vòng |
| scan | tự chọn request kế tiếp dựa trên response trước (`http_request`), đào sâu entry point khả nghi, nối giá trị giữa các request; mỗi request có id `R01…`, finding trích id không có thật sẽ bị loại. Mặc định còn có **`run_scanner`** (agent tự gọi nuclei/nikto/sqlmap/wapiti nhắm target trong hộp để mở rộng độ phủ, rồi **phải xác nhận lại bằng `http_request`** mới được tính — finding chỉ dựa vào output tool thô sẽ bị loại như một id bịa). Thêm **`--shell`** (tắt mặc định): tool `run_in_target` chạy lệnh shell tùy ý **bên trong container target** để soi app từ bên trong. Tất cả đều khóa trong đúng cái hộp cô lập đó |

Ràng buộc cứng giữ nguyên dù mô hình tự lái: công cụ là whitelist; file tool bị giới hạn trong thư mục dự án;
`http_request` chỉ nhận **path** (không thể đổi host), chạy bằng `docker exec` bên trong container target trên
mạng `--internal`, có ngân sách request cứng (`--max-requests`) và log đầy đủ; vòng lặp bị chặn bởi
`--max-steps` (mặc định 30), `--max-agent-tokens` (600k) và `--agent-timeout` (1800s) — khi chạm trần, agent chỉ
còn được gọi `submit_result`; kết quả công cụ luôn bọc trong `<artifact>` (chống prompt injection). Agent không
chạy code tự do trên máy chủ: test do agent viết vẫn đi qua danh sách import cho phép (AST) và sandbox Docker.

**`scan --agent --shell`** (tắt mặc định) là đòn bẩy "dùng mọi tool" mà vẫn giữ ranh giới: `run_in_target`
cho agent chạy **lệnh shell bất kỳ**, nhưng qua `docker exec` **vào đúng container target** — cái container đã
ở mạng `--internal` (không internet, không publish cổng ra host), `--cap-drop ALL`, `--read-only` (chỉ `/tmp`
ghi được), `no-new-privileges`. Vì thế lệnh có thể soi/khai thác target *từ bên trong* nhưng **không chạm được
máy chạy secai, không ra internet, không sang container khác**; có ngân sách lệnh cứng (mặc định 40) và timeout
mỗi lệnh. Đây là chỗ secai *cố ý không* nối một tool exec chạy trên host: ranh giới duy nhất còn giữ là "code
do AI lái không chạy trên máy người dùng", và `--shell` không phá nó — chỉ mở rộng quyền *bên trong* sandbox.

### Phạm vi của module 5 (quan trọng)

Module 5 lấy cảm hứng từ hạng mục "penetration testing" của AWS Security Agent/Continuum, nhưng **cố ý thu hẹp
hơn nhiều**, vì đây là đồ án về công cụ phòng thủ:
- **Có làm:** dò quét toàn bộ attack surface đã biết (không chỉ lỗi đã gắn cờ), báo cáo có bằng chứng thật,
  giới hạn số request cứng, ghi log đầy đủ, chạy trong mạng Docker không có đường ra internet, chỉ nhắm vào
  ứng dụng của chính người dùng.
- **Không làm:** không nhắm vào URL/hệ thống của người khác — mọi thứ chỉ chạy trên target mà **chính secai
  dựng và chạy trong hộp `--internal`** (không internet, không publish cổng ra host), không bao giờ nhận một
  URL ngoài. Trong lõi dò quét mặc định (module 5b, không `--agent`), AI cũng không chạy code tự sinh: nó chỉ
  đề xuất *dữ liệu* request, secai tự gửi, AI đọc kết quả thật để kết luận.
- **Bộ công cụ DAST ngoài (mặc định bật):** mỗi lần `secai scan` còn **tự động chạy toàn bộ** nuclei, nikto,
  sqlmap, wapiti nhắm vào đúng target trong hộp đó, gộp kết quả vào cùng báo cáo
  ([secai/external_scanners.py](secai/external_scanners.py), [docker/scanner.Dockerfile](docker/scanner.Dockerfile));
  tắt bằng `--no-external-tools`. Vì target là bản **dùng-một-lần, cô lập**, kể cả tool có hành vi mạnh tay
  (sqlmap dump, nuclei template xâm nhập) cũng chỉ tác động trong hộp rồi bị huỷ. Đây là mở rộng có chủ đích so
  với bản đầu (vốn *không* gọi tool ngoài); lằn ranh duy nhất vẫn giữ: chỉ nhắm target do secai dựng, không
  nhận URL ngoài. Giấy phép các tool (nhiều cái GPL): xem [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Chi tiết lý do và đối chiếu với AWS Security Agent/Continuum, Strix và các dự án tương tự:
  [docs/related_work.md](docs/related_work.md).
- **Agent mode (`--agent`)**: tắt mặc định. Với `scan`/`test`, agent tự chọn request kế tiếp và tự sửa test — nghĩa là các cam kết "AI chỉ đề xuất dữ liệu" ở trên chỉ còn đúng cho chế độ mặc định; chế độ agent thay bằng các ràng buộc cứng ở mục "Agent mode" (whitelist công cụ, chỉ path, sandbox `--internal`, ngân sách request/step/token). **`scan --agent --shell`** còn cho agent chạy lệnh shell tùy ý *bên trong* container target — mạnh hơn nữa nhưng vẫn khóa trong đúng sandbox đó (không chạm host, không internet); vẫn **không** có tool exec nào chạy trên máy người dùng.
- `JUDGE_SYSTEM`/`ScanFinding.counterevidence` của module 5b (kỷ luật phản-chứng-cứ trước khi báo cáo finding,
  hiệu chỉnh mức độ nghiêm trọng theo bằng chứng đã chứng minh được) là ý tưởng mượn từ việc đọc kỹ discipline
  phán đoán của Strix (`skills/analysis/*.md`), viết lại bằng lời riêng — không phải năng lực thực thi mới.
- **Chuỗi tấn công một bước (ý tưởng từ ARTEX, chỉ ý tưởng, không chép code):** trước đây mỗi `run_oracle` xác
  nhận một điểm rồi dừng — ví dụ `jwt_weak_key_forgery` chỉ trả về verdict, token giả mạo bị bỏ đi ngay sau khi
  dùng. Giờ một oracle tạo ra thứ tái dùng được (token giả mạo, khóa đã bẻ) trả về trong `OracleResult.artifact`;
  agent có thể tự gửi đúng artifact đó tới MỘT entry point khác, có giá trị cao hơn, **vẫn trong cùng target
  sandbox đang chạy, vẫn qua `http_request` bình thường** — không mở thêm quyền, không ra ngoài hộp `--internal`,
  không phải vòng lặp planner/todolist đa mục tiêu như ARTEX. Finding tạo ra ghi `chained_from` trỏ về request
  id của oracle đã xác nhận; `scan_gate` từ chối nếu `chained_from` không trỏ đúng một request của oracle đã
  `confirmed` — không cho agent tự bịa chuỗi. Đây là bước đầu, hẹp, hướng tới việc cho thấy tác động thật nối
  tiếp của một lỗ hổng thay vì chỉ báo từng điểm rời rạc; **chưa đo** (xem [docs/changelog.md](docs/changelog.md)).
  Ý tưởng lấy từ exploration graph của ARTEX (BaaRai/ARTEX, AGPL-3.0, chỉ đọc README/docs/một phần code để hiểu
  kiến trúc, không chép dòng code nào): một fact một worker tạo ra vẫn neo lại, dùng được ở bước sau, thay vì
  khoá chết trong đúng lần kiểm tra tìm ra nó. `mass_assignment`/`cross_identity_write` cũng tạo `artifact` theo
  cách khác JWT — không mint gì mới, identity đã bị nâng quyền dùng tiếp miễn phí qua cookie đã có.
  **Dual graph thật** ([secai/exploration_graph.py](secai/exploration_graph.py)): đồ thị tài sản (route + identity
  seed) và đồ thị khám phá (`intent`/`fact`/`finding`, nối `chained_from` thành `derived_from`) dựng **bằng code
  sau khi scan xong**, từ dữ liệu đã qua `scan_gate`/`keep_cited` — không phải agent tự khai báo node như ARTEX.
  Render Mermaid trong báo cáo (`report.scan_markdown`, mục "Exploration graph"), kèm danh sách asset chưa được
  anchor lần nào. **`padding_oracle` giải mã/giả mạo đầy đủ (Vaudenay 2002, opt-in):** `full_decrypt`/
  `forge_plaintext` dùng lại đúng tín hiệu valid/invalid đã xác nhận để giải mã mọi block của cookie thật, hoặc
  giả mạo một ciphertext mới giải mã ra đúng văn bản tự chọn — không cần khoá. Có `max_oracle_requests` riêng
  (mặc định 4096, trần 20000), tiêu từ ngân sách request của scan, hết giữa chừng thì trả hậu tố thật đã giải mã
  được (không đoán phần thiếu) hoặc không trả gì (giả mạo không thể đúng một phần). **Retester cho module 5b**
  ([secai/retester.py](secai/retester.py), `secai scan --agent --fixed FIXED_DIR`): sau scan, gửi lại đúng
  chuỗi request mỗi finding đã trích dẫn (không chỉ request cuối) vào một hộp cô lập HOÀN TOÀN MỚI của bản đã
  vá, kiểm `evidence_quote` còn xuất hiện không → `still_reproducible`/`fixed`; finding chỉ được oracle xác
  nhận mà không có quote thì `cannot_confirm` kèm lý do, không đoán. **Planner/worker tách vai + todolist bền**
  (`secai scan --agent --planner`, opt-in — đường `--agent` một vòng lặp liên tục vẫn mặc định và vẫn là đường
  khuyến nghị): một **planner** (không có tool, chỉ đọc attack-surface map + fact/finding/coverage đã có +
  todolist) quyết định intent nào thử tiếp theo mỗi round; mỗi intent được một **worker** (vòng lặp tool riêng,
  cùng `run_oracle`/`http_request`) thực thi độc lập. Todolist (`report.todolist`) do code giữ, không phải
  planner tự khai lại. Dùng chung đúng cơ chế `Budget`/`BudgetExhausted` đã có cho `secai all --agent`; một
  worker bị kẹt không còn làm sập cả scan (bắt `LLMError`, dừng dispatch, giữ kết quả các worker trước). **Đã
  đo bằng model thật 2026-12-06/07, K=3 lần/cấu hình, 4 lỗi thật tìm và SỬA** (chi tiết ở
  `docs/changelog.md`/`docs/tong_ket_ket_qua.md`): planner không tự dò route khi `attack_surface` rỗng; hai
  worker độc lập có thể tự đặt cùng id `"D01"` cho hai finding khác nhau (nay đổi id khi trùng); planner (mô
  hình nhỏ) lặp lại cùng một (entry_point, risk_area) 3-5 lần dù prompt đã cấm — nay code chặn cứng, ghi
  `skipped_duplicate_intent`; một worker có oracle xác nhận thật nhưng viết finding trích nhầm bằng chứng — nay
  code tự đọc lại trace của đúng worker đó và bổ sung đúng bằng chứng. Đo lại sau khi sửa: chặn lặp hoạt động
  đúng (8-10 intent lặp/lần bị chặn thật, giữ ~6-7 risk_area khác nhau được thử ổn định mỗi lần so với 4-8 dao
  động trước đó) nhưng số lỗi xác nhận cuối cùng không tăng rõ (tuần tự ~1,0/18 cả trước/sau; concurrency 1,67
  → 1,33/18, trong nhiễu N=3) — nút thắt còn lại là chất lượng thực thi từng giả thuyết của model nhỏ, không
  phải lãng phí ngân sách (đã đóng) - **đính chính cùng ngày:** đọc code sau đó tìm ra trần token so sai đại
  lượng (worker mới dừng ở bước 0 khi quỹ đã dùng khoảng một nửa) và regex header chặn nhầm URL, cả hai đã sửa,
  nên kết luận này chưa đứng vững cho tới khi đo lại. Những gì cố tình KHÔNG lấy từ ARTEX, và vì sao: xem
  [docs/related_work.md](docs/related_work.md) §25.
  **Lần đầu port code thật, không chỉ ý tưởng** (2026-11-29, sau khi secai chuyển sang AGPL-3.0 — xem mục
  "Giấy phép" cuối README): [secai/argv_rules.py](secai/argv_rules.py) ← `intercept/argv.go` của ARTEX — suy ra
  "argv-prefix" (chương trình + subcommand) của một lệnh Bash đơn giản, từ chối list/pipeline/subshell/chạy
  nền/redirect/gán biến tiền tố/wrapper/mọi expansion, để `ls -la` khớp luật `["ls"]` nhưng `ls; rm -rf /` thì
  không. Viết lại bằng bộ quét ký tự tay (Python không có parser AST Bash như ARTEX dùng), kiểm bằng chính 92
  ca test của ARTEX dịch sang Python — pass hết. Nối vào `--shell-allow` cho `--shell`: một lớp giới hạn độc
  lập thứ hai bên trong sandbox, chỉ THU HẸP, không bao giờ mở rộng quyền. **`secai scan-diff OLD.json
  NEW.json`** (lệnh CLI mới, không cần LLM): so hai lần scan khác nhau theo thời gian bằng fingerprint xác định
  ([secai/finding_fingerprint.py](secai/finding_fingerprint.py), ý tưởng từ `agent/finding_fingerprint.go` của
  ARTEX, điều chỉnh để dùng trường có cấu trúc sẵn của `ScanFinding` thay vì regex trích từ văn bản tự do) —
  nhận ra "finding mới"/"còn tồn tại"/"đã vá" dù id khác nhau hoàn toàn giữa hai lần chạy. **`--shell-max-risk
  {low,medium,high}`**: chấm điểm rủi ro xác định cho lệnh Bash sắp chạy
  ([secai/risk_score.py](secai/risk_score.py) ← `intercept/risk.go` của ARTEX, 38 test gốc pass hết) — tín hiệu
  độc lập thứ hai cạnh `--shell-allow` (allow-list xét hình dạng, risk score xét nội dung: phá huỷ, đổi quyền,
  đọc secret, exfiltrate, reverse shell, scanner, ghi file); luôn báo điểm lại cho model dù không set ngưỡng.
  **`DiscoveryArtifact`** (`secai/models.py` + `secai/dynamic_scan.py`'s `keep_discovery_coverage_honest`) ←
  `agent/discovery_gate.go` của ARTEX — đóng một lỗ hổng CHƯA TỪNG CÓ CÁCH CHẶN: agent tự khám phá (không
  `--review`) kết luận "đã dò hết route" sau vài path đoán mò 404, không gì bắt được lời kết luận đó trước
  giờ. Giờ cần 5 bằng chứng (wordlist thật ≥50 mục, nested path, tham số, ma trận method, docs/JS tĩnh) mới
  được giữ `no_issue_found`/`ruled_out`, thiếu thì tự demote về `needs_follow_up`. Xem
  [docs/related_work.md](docs/related_work.md) §26. **Sổ ghi năng lực khai thác**
  ([secai/capability_ledger.py](secai/capability_ledger.py)) ← `agent/capability.go` của ARTEX — planner gắn
  `consumes`/`gains` (nhãn verb:object) lên mỗi intent, có thể `closed_capabilities` (bắt buộc lý do) khi một
  hướng đã chứng minh là ngõ cụt; khác ARTEX ở chỗ một năng lực chỉ thành `held, verified=True` khi CHÍNH CODE
  thấy tầng oracle đã CONFIRMED finding chứng minh cho nó, không bao giờ theo lời tự nhận của model (cùng kỷ
  luật với `scan_gate`/`keep_cited` ở mọi nơi khác trong dự án). `--capability-strict` (mặc định tắt, shadow
  mode) bỏ qua hẳn một intent còn tiêu thụ năng lực đã đóng, thay vì chỉ cảnh báo rồi vẫn chạy. Xem
  [docs/related_work.md](docs/related_work.md) §27. **`intercept/argv_compound.go`** (1156 dòng, ứng viên cuối
  cùng của đợt port này) — KHÔNG port bộ máy AST-walking của nó (phục vụ mô hình "cho phép mặc định" của
  ARTEX; `--shell-allow` của secai ngược lại, mặc định chặn, nên không cần), nhưng đọc nó phát hiện
  [secai/argv_rules.py](secai/argv_rules.py)'s `_WRAPPERS` (5 tên cũ: `command`/`builtin`/`env`/`exec`/`eval`)
  thiếu cả loạt chương trình cùng loại ("chạy argv của chính nó như lệnh khác") — hậu quả thật:
  `--shell-allow '["bash"]'` từng cho qua TOÀN BỘ `bash -c "rm -rf /; ..."` vì chỉ nhìn tới `["bash"]`. Vá bằng
  cách mở rộng `_WRAPPERS` thêm 24 tên (mọi shell `-c`, `sudo`/`doas`, `timeout`/`nice`/`flock`/`xargs`/...) từ
  danh sách của ARTEX, cộng một guard riêng cho `find -exec`/`-execdir`/`-ok`/`-okdir` (giống ARTEX's
  `findExecMatches` tách `find` ra xử lý riêng). Xem [docs/related_work.md](docs/related_work.md) §28.
  **Khảo sát toàn bộ 113K dòng còn lại của ARTEX** (27/29 package chưa từng đụng tới, sau khi được hỏi thẳng
  "đã copy toàn bộ kiến trúc chưa" — câu trả lời thật là chưa, chỉ <1%): ~95% xác nhận KHÔNG áp dụng được, lý
  do kiến trúc rõ ràng (server HTTP đa-tenant, Judge chờ người duyệt, MITM proxy, kênh báo vận hành viên —
  secai luôn một lần scan, một target, không giám sát). 5 ý tưởng nhỏ thật sự đáng lấy, idea-only: planner
  không lặp lại risk area đã có finding (prompt, từ `coverage_ledger`'s outcome "reported"); `run_scanner`
  tool giờ bọc `wrap_artifact` như mọi tool khác (từ `bbot_ingest.go`); dedup finding trùng trong CÙNG một
  lần scan qua `finding_fingerprint.py` đã có sẵn (từ `addFinding`); một worker kẹt không còn sập cả phần
  scan còn lại, chỉ `BudgetExhausted` mới dừng hẳn (từ `terminalreason.go`); và **`secai/llm_pool.py`** ←
  `llmpool` package — failover giữa nhiều LLM profile/key khi một cái hết quota/bị từ chối (circuit breaker
  mềm/cứng, cooldown 1/5/30 phút), giải quyết đúng vấn đề đã gặp thật (hết quota giữa chừng, không có gì để
  chuyển sang) — opt-in qua `--llm-fallback`/`SECAI_LLM_FALLBACK`, không set thì không đổi gì. Riêng, người
  dùng còn yêu cầu thêm **hỗ trợ MCP** (NĂNG LỰC MỚI, không phải vá lỗ hổng — mọi tool khác bị giới hạn trong
  MỘT container sandbox, một MCP server thì do người vận hành cấu hình và gọi qua mạng mở):
  **`secai/mcp_client.py`** ← `mcphttp` package — port giao thức dây (JSON-RPC 2.0/HTTP, `initialize`,
  `tools/list`, `tools/call`), KHÔNG port SSE cũ, bảo vệ DNS-tại-dial (dùng lại `check_base_url` đã có cho
  `--base-url` thay vì bịa chuẩn chặt hơn riêng cho MCP), hay tầng hỏi người dùng (cờ `--mcp-servers` nêu tên
  server trước chính là sự đồng ý) — opt-in qua `--mcp-servers`/`SECAI_MCP_SERVERS`. Và **PoE phân cấp**
  (`ScanFinding.poe_level` 0-4 + `poe_rationale`/`poe_note`) ← ARTEX's PoE scale — giữ Ý NGHĨA thang điểm,
  KHÔNG port quy trình xác minh server-side của ARTEX; dùng lại trục "có thật hay không" secai đã có
  (`status: exploited|hypothesis`, do code đặt) làm điều kiện: `keep_poe_honest()` giới hạn poe_level tối đa
  2 trừ khi `status == "exploited"`, bất kể model khai gì — cùng kỷ luật "code quyết định" như `f.oracle` đã
  có từ trước. Xem [docs/related_work.md](docs/related_work.md) §29.

  **Sau đó, hướng tới mục tiêu thật "tìm ra nhiều lỗ hổng hơn"** (làm rõ qua lại với người dùng: kiến trúc
  server/db của ARTEX không phải lý do nó tìm được nhiều lỗ hổng): **worker chạy song song**
  (`--worker-concurrency N` ← `server/engine.go`'s động cơ nhiều worker goroutine — mặc định N=1 không đổi
  gì; cần thêm khoá cho `Budget`/`LLM.usage`/`CircuitBreaker` lần đầu vì secai chưa từng đa luồng trước đây);
  **ngân sách mặc định lớn hơn cho `--planner`** (200 bước/3600s thay vì 30/1800s — planner chia sẻ ngân sách
  đó cho cả chính nó lẫn mọi worker, mặc định cũ quá chật); và **so sánh kỹ thuật xác nhận của ARTEX** với
  `secai/oracles.py` — kết luận: ARTEX không có cơ chế nào TỰ GỬI payload+control rồi TỰ SO SÁNH như secai,
  mọi "xác nhận" của nó chỉ dựa vào agent tự khai + một câu trích khớp nguyên văn — secai đã chặt chẽ hơn ở
  đúng chỗ khó nhất (lỗ hổng dạng so sánh), không port thêm gì. Xem [docs/related_work.md](docs/related_work.md) §30.

```
secai/
  web.py, store.py, service.py, uploads.py, static/   web app (FastAPI + giao diện thuần), SQLite, chạy module nền
  library.py        thư viện chính sách: catalog, preset, bộ lọc
  requirements.py   module 1 (soạn / sinh / đề xuất chính sách)   policy.py   chấm chính sách trên code
  design_review.py  module 2 + 3          pr_review.py   module 4b (diff, comment theo dòng)
  code_scan.py      module 4a             security_test.py   module 5 (sinh test, kiểm tra AST, sandbox)
  llm.py            gọi Claude API (structured output, fallback, chống prompt injection)
  report.py, cli.py
policies/catalog.yaml       60 mẫu chính sách (16 category, tag OWASP) · policies/presets.yaml: 9 preset
.github/workflows/secai-pr-review.yml   review mọi PR bằng GitHub Actions
rules/ · docker/            luật Semgrep cục bộ · image sandbox
samples/vuln_shop/          app Flask có 10 lỗi gài sẵn — CHỈ để kiểm thử (+ secai_harness.py)
samples/vuln_shop_fixed/    cùng app đã vá hết lỗi
samples/design/             tài liệu thiết kế mẫu có điểm yếu
eval/                       ground truth, test tham chiếu do người viết, script đánh giá
tests/                      ~1000 test (LLM giả lập, không tốn API)
docs/de_cuong.md            đề cương báo cáo + kế hoạch
```

## Web app

```bash
.venv/bin/python -m secai serve            # http://127.0.0.1:8000  (dữ liệu trong ./data)
```

Luồng dùng: **1 Policies → 2 Inputs → 3 Run modules → 4 Results**.
Tab **Settings** chọn nhà cung cấp LLM (xem dưới).

1. **Policies** — thư viện 60 mẫu. Khi kiểm thử mới *chọn*: bằng preset (web-app, api, auth-and-sessions,
   data-protection, file-handling, owasp-top10, ai-features, **design-review**, full), tick tay theo bộ lọc
   (category / severity / code-design / tag / tìm kiếm), hoặc **AI recommend** (AI đọc thiết kế + code của
   dự án rồi chọn mẫu phù hợp, kèm lý do). **Cách chọn chính là preset** (một gói requirement, giống cách AWS Security Agent bật
   gói); *recommend* là tính năng phụ, **chưa đo độ chính xác** (chưa có đáp án chuẩn của người). Preset `design-review` = mọi
   policy áp dụng cho thiết kế (đều có tiêu chí đạt/không đạt): `secai design d.md --preset design-review`. Có thể **Generate with AI** để sinh thêm hàng chục mẫu từ một chủ đề
   hoặc đoạn chuẩn bảo mật: mẫu AI sinh là *draft*, phải duyệt (Approve) mới chọn được. Lưu lựa chọn thành *policy set*.
2. **Inputs** — tài liệu thiết kế (file hoặc dán), zip mã nguồn, zip bản vá/PR (tùy chọn).
3. **Run modules** — recommend, design review, threat model, code review, PR review, security tests.
   Chạy nền, mỗi lần chạy lưu **snapshot chính sách đã chọn** nên kết quả không đổi khi thư viện thay đổi.
4. **Results** — báo cáo hiển thị trực tiếp, tải về MD / JSON / SARIF.

### Nhà cung cấp LLM và API key

Hỗ trợ **Anthropic (Claude)** và **OpenAI-compatible** (OpenAI, Ollama, vLLM...), dùng SDK chính thức của từng bên
(không dùng thư viện gom nhiều nhà cung cấp, vì đó là mục tiêu tấn công chuỗi cung ứng lớn hơn).

- Trên web: tab **Settings** (provider, model, base URL, effort, API key, nút Test connection). CLI: `--provider`,
  `--model`, `--base-url`; ví dụ Ollama: `--provider openai --model llama3.1 --base-url http://localhost:11434/v1`.
- Key lấy từ biến môi trường (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) hoặc nhập ở Settings. Key nhập ở Settings
  **chỉ ở bộ nhớ server**, chỉ ghi, không bao giờ trả lại trình duyệt, không ghi đĩa; tắt app là quên.
- Đổi provider/endpoint thì key bị hủy trừ khi nhập key mới cùng lúc; key môi trường không bao giờ gửi tới endpoint
  tùy chỉnh (chặn request giả mạo chuyển hướng key sang máy chủ khác). Base URL: http chỉ cho localhost/mạng riêng,
  chặn dải link-local/metadata. Lỗi hiển thị cho người dùng đều được lọc key.
- **Gemini:** dùng endpoint tương thích OpenAI của Google, nên chọn provider *OpenAI-compatible*, base URL
  `https://generativelanguage.googleapis.com/v1beta/openai` (có nút sẵn), model là mã model Gemini trong
  [danh sách model của Google](https://ai.google.dev/gemini-api/docs/models), và dán Gemini API key vào Settings
  (trên web, key biến môi trường không được gửi tới endpoint tùy chỉnh). CLI:
  `OPENAI_API_KEY=<gemini key> python -m secai --provider openai --model <id> --base-url https://generativelanguage.googleapis.com/v1beta/openai review src/`.
  Tài liệu Google ghi hỗ trợ này còn ở mức beta; nút **Test connection** thử một schema lồng nhau giống schema thật để phát hiện sớm.
- Mỗi lần chạy lưu provider + model (không lưu key) để so sánh mô hình bằng `eval/evaluate.py`.

### Đánh giá trên dữ liệu bên ngoài

Ngoài `vuln_shop`, có chế độ chấm theo file với **OWASP Benchmark for Python** (1230 test, mỗi lỗi có bản an toàn tương ứng).
Code Benchmark là GPL-3.0 nên **không** nằm trong repo: `scripts/fetch_targets.sh` tải về ở commit đã ghim.
Baseline SAST trên mẫu 109 lỗi + 111 file an toàn: recall ≈ 0.32, báo nhầm ≈ 0.15 (Youden ≈ 0.17). Chi tiết, lệnh tái hiện và
bản đồ dự án mã nguồn mở theo module: [docs/open_source_map.md](docs/open_source_map.md).

### Giảm báo nhầm và kiểm chứng kết quả AI

Rút ra từ các dự án tương tự (xem [docs/related_work.md](docs/related_work.md); không sao chép code):
- **Kiểm tra bằng chứng xác định:** với lỗi do AI tự tìm và comment PR, AI phải trích nguyên văn dòng code; công cụ kiểm tra
  dòng đó có thật trong file, tự sửa số dòng lệch, và đánh dấu "quoted code not found" nếu AI bịa. Không tốn token.
- **Lượt lọc thứ hai** (`--second-pass` hoặc ô chọn trên web): một lần gọi riêng, tư duy hoài nghi, trả về giữ/bỏ + độ tin cậy
  + lý do. Phán quyết lượt đầu được giữ nguyên nên so sánh được có/không có lượt lọc.
- **Gợi ý theo CWE** ([policies/cwe_hints.yaml](policies/cwe_hints.yaml)) được chèn vào prompt cho đúng các CWE có mặt.
- **Threat model có cấu trúc:** luồng dữ liệu, ranh giới tin cậy, điểm rủi ro 1–9, sơ đồ DFD (Mermaid, sinh bằng code từ dữ liệu
  có cấu trúc) và ma trận bao phủ STRIDE chỉ ra thành phần chưa có threat nào.
- **Đánh giá:** thêm FPR trên mẫu code an toàn, chỉ số Youden (recall − FPR, cách chấm của OWASP Benchmark), bảng từng lỗi theo từng
  chế độ, độ chính xác neo dòng, và trung bình ± độ lệch chuẩn khi đưa nhiều lần chạy:
  `python eval/evaluate.py reports/run1/code_review.json reports/run2/code_review.json`.

Kiểm thử theo chính sách: module Security tests chỉ sinh test cho những finding của code review có CWE
thuộc các chính sách đã chọn.

Bảo mật của chính web app: chỉ nghe `127.0.0.1` và **không có đăng nhập** (không mở ra mạng); từ chối Host lạ
và mọi request ghi thiếu header `X-SecAI` (chống DNS rebinding / CSRF từ trang khác); upload zip bị chặn
path traversal, symlink, zip bomb, `.git`; giao diện escape toàn bộ nội dung báo cáo trước khi hiển thị;
security tests luôn chạy trong Docker, web không cho tắt sandbox.

## Cài đặt

Cần **Python 3.11 trở lên** (codebase dùng cú pháp generic kiểu `list[str]`/`X | Y` mà Pydantic 2.x phải
evaluate lúc chạy — trên Python 3.8/3.9 việc này lỗi ngay ở `import secai.models` với thông báo khó hiểu
`TypeError: 'type' object is not subscriptable`, không liên quan gì tới code; kiểm tra `python3 --version`
trước khi tạo venv nếu `python3` mặc định trên máy là bản cũ, ví dụ do pyenv).

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...      # console.anthropic.com
```
Image Docker cho module 5 tự build ở lần chạy `test` đầu tiên.

## Chạy

```bash
S=".venv/bin/python -m secai"
$S requirements                                    # module 1: kiểm tra bộ chính sách (preset baseline)
$S --preset full requirements                      #   hoặc chọn preset khác (xem policies/presets.yaml)
$S --preset design-review requirements --flaw-coverage   #   preset đã chọn kiểm được bao nhiêu trong 19 lỗi thiết kế
$S --preset design-review requirements --oscal           #   xuất OSCAL catalog + profile
$S requirements --draft docs/chuan_bao_mat.md      # soạn chính sách từ văn bản -> reports/drafted_requirements.yaml
$S design  samples/design/shop_design.md           # module 2
$S threats samples/design/shop_design.md           # module 3
$S review  samples/vuln_shop                       # module 4a
$S pr /duong/dan/repo --base main --head fix-branch --known reports/code_review.json   # module 4b
$S test    samples/vuln_shop --threat-model reports/threat_model.json \
           --fixed samples/vuln_shop_fixed         # module 5
$S all     samples/vuln_shop --design samples/design/shop_design.md --fixed samples/vuln_shop_fixed

$S --out reports/baseline review samples/vuln_shop --no-llm      # baseline chỉ SAST
.venv/bin/python eval/evaluate.py reports/code_review.json --tests reports/security_tests.json
.venv/bin/python -m pytest -q
```

Tùy chọn chung: `--model` (mặc định `claude-opus-5-5`), `--effort low|medium|high|xhigh|max`,
`--requirements <file.yaml>`, `--preset <id>`. Module 4b có `--fail-on-request-changes` cho CI.

Để kiểm thử ứng dụng khác ở module 5:
- **Chế độ `inprocess`** (mặc định): đặt `secai_harness.py` vào thư mục ứng dụng (chuỗi `DESCRIPTION` và hàm
  `setup(tmp_path) -> (client, env)`); xem [samples/vuln_shop/secai_harness.py](samples/vuln_shop/secai_harness.py).
- **Chế độ `http`** (`--mode http`, có trên cả CLI và web): đặt `secai_target.yaml` vào thư mục ứng dụng
  (`start`, `port`, `health_path`, `description`, `seed`) và một `requirements.txt`; app được build thành image
  riêng và khởi động trong container trên mạng Docker `--internal` (không có đường ra internet), test gửi HTTP
  thật tới app qua client bị giới hạn số request (`--max-requests`, mặc định 200) và ghi log toàn bộ request vào
  báo cáo. Xem [samples/vuln_shop/secai_target.yaml](samples/vuln_shop/secai_target.yaml) và
  [secai_target_start.py](samples/vuln_shop/secai_target_start.py) (seed DB rồi chạy app). Test vẫn chỉ sinh từ
  lỗi mà module 4 đã tìm ra — đây là xác nhận lỗi đã biết qua HTTP thật, không phải agent tự dò tấn công mới.

## Kết quả hiện có

| Thực nghiệm | Kết quả |
|---|---|
| SAST only (Semgrep + Bandit) | TP 7, FP 4, FN 3 — P 0.64, R 0.70, F1 0.67; báo nhầm 2/3 mẫu code an toàn nên **Youden = 0.03** (gần mức đoán mò); bỏ sót IDOR, admin không phân quyền, brute-force |
| **SAST only, OWASP Benchmark for Python thật** (`scripts/fetch_targets.sh` + `eval/make_benchmark_truth.py`, mẫu 220 file/14 CWE, không cần API key) | TP 28, FP 17, FN 81 trên 109 test có lỗi + 111 test an toàn — P 0.62, R 0.26, F1 0.36, DecoyFPR 0.15, **Youden 0.10**; khi chạy thật phát hiện và vá luôn 1 bug: semgrep mặc định chỉ quét file được git track và tôn trọng `.gitignore` của repo bao ngoài — bất kỳ target nào nằm trong thư mục bị `.gitignore` (kể cả `data/` mặc định của web app!) từng bị semgrep âm thầm bỏ qua hoàn toàn, không cảnh báo (đã vá bằng `--no-git-ignore`, xem commit "Fix semgrep silently scanning zero files..."). Recall thấp hơn hẳn `vuln_shop` vì Benchmark trải trên 14 CWE đa dạng còn bộ rule cục bộ (`rules/python-security.yaml`) chỉ có 7 rule — đúng điểm yếu "chỉ test trên app của chính nhóm" đã ghi ở mục 4 của `related_work.md`, giờ có baseline ngoài để so sánh |
| **SAST + LLM (module 4), chạy thật trên cùng OWASP Benchmark 220 file, Gemini 3.5-flash-lite (2026-11-16)** | So trên đúng 1 bộ dữ liệu ngoài, cùng ngày, cùng rule set (luật ứng viên tự bật khi có LLM): **SAST only** recall 0.75, DecoyFPR 0.45, **Youden 0.30** → **SAST + LLM** recall **0.94** (102/109, 7 case sót), precision 0.66, F1 0.78, DecoyFPR 0.47, **Youden 0.47** — gần gấp rưỡi Youden của SAST đơn thuần trên dữ liệu LLM chưa từng thấy. DecoyFPR không giảm (LLM giữ lại nhiều báo động SAST đưa ra trên CWE-78/89/94 mà cú pháp không phân biệt được sạch/bẩn); 47/47 LLM-only issue trích đúng dòng có thật trong file. Lệnh: `secai review targets/benchmark_sample --resume` với `OPENAI_API_KEY`/`--provider openai --model gemini-3.5-flash-lite --base-url .../v1beta/openai`, chấm bằng `eval/evaluate.py ... --truth eval/ground_truth_benchmarkpython.yaml` |
| **SAST + AI (module 4), chạy thật với Gemini 3.8-flash** | TP 9, FP 0, FN 1 — **P 1.00, R 0.90, F1 0.95, Youden 0.90**; bắt thêm IDOR và admin-không-phân-quyền mà SAST bỏ sót, khử sạch 4 false positive + toàn bộ decoy; chỉ sót V10 brute-force (lỗi *thiếu cơ chế*, không có dòng code để chỉ — thuộc phần module 5b bắt) |
| Test tham chiếu (người viết, chế độ inprocess) | 7/7 lỗ hổng xác nhận trên `vuln_shop`; 8/8 pass trên `vuln_shop_fixed` |
| Test tham chiếu, **chế độ http** (HTTP thật, container cô lập, chạy thật bằng Docker) | 2/2 lỗ hổng (SQLi, IDOR) xác nhận trên `vuln_shop`; cả 2 pass trên `vuln_shop_fixed`; mẫu an toàn không bị báo nhầm |
| **Dynamic scan (module 5b), chạy thật bằng Docker, `rounds=2`** | dò 3 entry point (orders, admin delete, products) trên `vuln_shop`: phát hiện đúng IDOR và thiếu phân quyền admin từ response thật, vòng 2 xác nhận thêm qua định danh khác nên cả hai finding có **`scale`** (ví dụ "2/2 lần thử thành công"); không báo nhầm trên `/products` (an toàn); chạy lại trên `vuln_shop_fixed` không còn phát hiện nào |
| **Dynamic scan — `rounds=3`, vòng lặp đào sâu thật tự dừng sớm** | vòng 2 vẫn còn gì để thử nên tiếp tục đào, vòng 3 LLM trả về rỗng nên dừng ngay — không gửi thêm request thật nào ở vòng 3 dù `--rounds 3` cho phép |
| **Dynamic scan — thiếu chống brute-force (CWE-307)** | 6 lần đăng nhập sai liên tiếp trên `/login`: `vuln_shop` không khóa lần nào (401×6, bị gắn finding); `vuln_shop_fixed` khóa đúng ở lần thứ 6 (429), được xếp vào "an toàn" |
| **Scenario engine (mini-DSL), chạy thật bằng Docker** | IDOR chứng minh bằng send→extract→assert nhiều bước trên endpoint thật `/orders/<id>` của `vuln_shop` (trích owner id từ JSON response thật, so sánh với ID người đăng nhập) — việc Probe một bước không làm được; `vuln_shop_fixed` không còn phát hiện (ownership check trả 404); finding viện dẫn id bước không có thật bị loại đúng như cơ chế chống bịa bằng chứng của probe |
| **Vulnerability chain xuyên route, chạy thật bằng Docker** | một scenario dùng `user_id` của bob rò rỉ qua IDOR ở `/orders/2` để xóa tài khoản bob qua `/admin/users/2/delete` (ẩn danh) — PoC impact đầy đủ qua 2 route thật, không chỉ chứng minh từng lỗ hổng riêng lẻ; thất bại trên `vuln_shop_fixed` vì bước rò rỉ đã bị chặn |
| Web app (329 test, chạy thật trên server) | tạo project → upload zip → code review nền → 15 finding + SARIF; thiếu API key báo lỗi rõ ràng |
| Đa provider, chạy thật với Gemini (không chỉ Claude) | module 4 chạy end-to-end với Gemini 3.8-flash qua endpoint OpenAI-compatible; đã sửa `providers.py` dùng `json_object` + validate Pydantic + retry nên chạy ổn với Gemini/DeepSeek/OpenAI, không riêng Claude |
| **RQ1 (design review + threat model), chạy thật với Gemini 3.8-flash** | Ground truth do người viết (không qua AI) cho `samples/design/shop_design.md`: 10 design flaw + 11 STRIDE threat phủ đủ 6 hạng mục STRIDE — [eval/ground_truth_design.yaml](eval/ground_truth_design.yaml), chấm bằng [eval/evaluate_design.py](eval/evaluate_design.py). Kết quả: **design flaw recall 0.80 (8/10)**, bỏ sót "admin panel không tách mạng" và "không mã hoá dữ liệu lúc nghỉ"; **STRIDE threat recall 0.82 (9/11)**, bỏ sót spoofing và tampering trên link Shop API → Payment service (cả 2 hạng mục chỉ bị bỏ sót đúng ở link đó). Đọc tay các mục model báo mà script không khớp từ khóa: phần lớn là phát hiện thật nhưng diễn đạt khác ground truth (ví dụ tách "admin panel lộ công khai" thành một threat Elevation of Privilege riêng, hay "giả mạo role claim" thành một design flaw riêng) — không phải báo nhầm; một trường hợp lộ ra từ khóa của chính ground truth quá hẹp (đã sửa, xem comment trong file) |
| **RQ3 (security test generation, module 5a), chạy thật với Gemini 3.5-flash-lite, Docker (2026-11-19)** | `secai review samples/vuln_shop` (module 4a, 20 issue) rồi `secai test samples/vuln_shop --review ... --fixed samples/vuln_shop_fixed` (sandbox Docker mặc định): **8 test sinh ra, 4 hợp lệ** (fail trên bản gốc, pass trên bản đã vá) — IDOR xóa user, auth bypass qua header `X-Forwarded-For` giả, mass assignment tự thăng quyền admin, stored XSS trong review sản phẩm; 1 test đúng nhưng không bắt được lỗi (an toàn cả hai bản), 2 test lỗi code (quên import, module bị chặn bởi tầng AST), 1 bị từ chối vì code không an toàn. **Xác nhận bằng runtime thêm 2/18 lỗ hổng ground-truth** (V14 admin dashboard tin header client, V16 mass assignment) so với 0/18 của riêng module 4a tĩnh — đúng việc module 5 được kỳ vọng làm: xác nhận bằng chạy thật, không chỉ đọc mã |

## An toàn

- Module 5 chỉ chạy trên ứng dụng của chính người dùng, chạy thật bằng Docker: test do AI sinh luôn bị kiểm tra AST
  (allow-list import, cấm xóa file/exec) trước khi chạy, và test chỉ sinh từ lỗi module 4 đã tìm ra, không phải agent
  tự do dò tìm kỹ thuật tấn công mới.
  - Chế độ `inprocess`: không mạng, không mount thư mục máy (code copy vào container), user không phải root, giới hạn RAM/CPU/process.
  - Lớp kiểm tra AST chỉ là **lớp sàng lọc, không phải ranh giới bảo mật**; ranh giới thật là container (không `docker.sock`, mạng nội bộ, bỏ hết capability, giới hạn tài nguyên). `--sandbox none` chạy code AI viết trực tiếp trên máy và phải có `--allow-host-exec`.
  - Chế độ `http`: app chạy trong container riêng trên mạng Docker `--internal` (không có đường ra internet, không
    publish port ra máy host); container chạy test (không phải root) chỉ reach được đúng container đó. Toàn bộ traffic đi qua một
    client Python bị giới hạn cứng số request (`--max-requests`) và ghi log từng request (method, URL, status,
    thời gian) vào báo cáo; import `requests`/`socket`/`urllib.request` trong code AI sinh bị cấm nên không thể
    lách qua client để tự mở kết nối khác.
- `samples/vuln_shop` cố ý chứa lỗ hổng — không triển khai.
- Code, tài liệu, mô tả PR là dữ liệu không tin cậy: bọc trong `<artifact>`, prompt cấm làm theo chỉ dẫn bên trong.
- **Khi mô hình từ chối** (bộ phân loại an toàn): API tự chạy lại trên mô hình dự phòng; nếu vẫn bị từ chối thì chỉ
  phần bị ảnh hưởng bị bỏ qua và ghi vào báo cáo (file không được phân tích ở code review, finding không sinh được test
  ở security tests), phần còn lại vẫn chạy tiếp. Mọi lời gọi đều kèm bối cảnh trung thực: công cụ phòng thủ, test chỉ chạy
  trên ứng dụng của chính người dùng trong sandbox không mạng, payload vô hại.
- Web app: xem mục Web app ở trên.
- Mã nguồn được gửi tới Claude API — chỉ quét mã bạn có quyền chia sẻ.


## Lịch sử phát triển và số liệu chi tiết

README này chỉ còn cách dùng và ghi chú hiện hành. Toàn bộ lịch sử chi tiết theo ngày — từng lần đo, từng lỗi
tìm được và cách sửa, từng quyết định thiết kế — nằm ở:

- [docs/changelog.md](docs/changelog.md) — nhật ký đầy đủ (bản README cũ trước 2026-11-17).
- [docs/chuong4_ket_qua_thuc_nghiem.md](docs/chuong4_ket_qua_thuc_nghiem.md) — chương kết quả thực nghiệm của báo cáo.
- [docs/tong_ket_ket_qua.md](docs/tong_ket_ket_qua.md) — tổng hợp theo module.
- [docs/related_work.md](docs/related_work.md) — đối chiếu công trình liên quan, nguồn của từng quyết định thiết kế.
- [docs/de_cuong.md](docs/de_cuong.md) — đề cương, câu hỏi nghiên cứu, kế hoạch.

## Giấy phép

Copyright (C) 2026 DuyPhuc-hust. Mã nguồn secai (thư mục `secai/`, `eval/`, và các phần tự viết khác trong repo
này) phát hành dưới **GNU Affero General Public License v3.0 (AGPL-3.0-or-later)** — xem [LICENSE](LICENSE).
Lý do chọn AGPL-3.0 (2026-11-29): để được phép đưa logic/thuật toán cụ thể từ các dự án tham khảo cùng AGPL-3.0
(ARTEX — xem [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)) vào thẳng secai, thay vì chỉ viết lại ý tưởng.
Trước ngày này repo chưa có giấy phép chính thức nào (toàn quyền tác giả theo mặc định).

Các thành phần bên thứ ba vendored trong `third_party/` giữ nguyên giấy phép gốc của chúng (MIT, Apache-2.0,
BSD...); xem [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) để biết chi tiết từng nguồn.
