# Bản đồ dự án mã nguồn mở theo module

Kết quả vòng nghiên cứu thứ hai: với mỗi module, dự án mở nào đáng tham khảo, giấy phép ra sao, và lấy gì. Giấy phép
đều được **đọc từ file LICENSE của bản clone** (trừ chỗ ghi "chưa xác minh"). Code clone chỉ được đọc, không chạy.
Nguyên tắc: tự viết lại, chỉ ghi công ý tưởng; chỉ chép code/dữ liệu khi giấy phép cho phép và có ghi công.

## 1. Theo module

| Module | Dự án | Giấy phép | Kết luận | Lấy gì |
|---|---|---|---|---|
| 1. Requirements | OWASP ASVS 5.0 | CC BY-SA 4.0 | dữ liệu + ghi công | 345 yêu cầu (L1 70 · L2 183 · L3 92), thêm trường `level`. **Không có cột CWE** ở bản 5.0; CWE phải đi qua ASVS 4.0.3 và file chuyển đổi 4.0.3→5.0. Phần chép nguyên văn phải tách riêng file |
| | OSPS Baseline (OpenSSF) | Apache-2.0 | dữ liệu + ghi công | **Đã xong** (không còn draft): `policies/ossf_osps_baseline.yaml` (67 yêu cầu, preset cộng dồn `osps-l1/l2/l3`, tham chiếu chéo SSDF/OpenCRE/CSF/SLSA/CRA); 4 yêu cầu SA dùng trong `secai/design_completeness.py` |
| | NIST OSCAL content | phạm vi công cộng | dữ liệu | SSDF dạng máy đọc; mô hình catalog → profile → resolved catalog tương ứng preset của secai |
| | Compliance Trestle · OpenSSF Scorecard | Apache-2.0 | ý tưởng | Bộ kiểm tra catalog (id trùng, tham chiếu treo); ma trận truy vết COVERED/PARTIAL/GAP |
| | Semgrep rules registry | Semgrep Rules License v1.0 (**không phải OSI**: dùng nội bộ, cấm phân phối lại) | không đóng gói | Chỉ gọi lúc chạy; người dùng tự tải |
| 2. Design review | OWASP Threat Model Library | MIT | ý tưởng/dữ liệu | **Đã xong**: schema trích xuất có cấu trúc (actors/data stores/flows/assumptions) đã có thật trong `secai/models.py` (`Component`, `DataFlow`, `trust_boundaries`, `assumptions`), không còn chỉ là ý tưởng |
| | OWASP CheatSheetSeries | CC BY-SA 4.0 | chỉ liên kết | Ánh xạ "nhóm lỗi → cheat sheet URL"; không chép văn bản |
| | ACSE-Eval (code MIT, **dữ liệu giấy phép mâu thuẫn**: CC BY-SA vs CC BY-NC-SA) | | ý tưởng | Cách chấm threat sinh ra so với danh sách chuẩn; không đóng gói dữ liệu |
| 3. Threat model | Threagile | MIT | ý tưởng | Quy tắc rủi ro có sẵn STRIDE + CWE |
| | OWASP pytm | MIT | dữ liệu + ghi công | 114 mẫu threat (điều kiện, mức độ, tham chiếu CAPEC/CWE) làm danh mục kiểm tra độ đầy đủ |
| | Red Hat agentic-threat-modeling | Apache-2.0 | ý tưởng (**adopted AI review**) | Lập hồ sơ kẻ tấn công (8 loại) trước khi liệt kê threat: `secai threats --actors`, tự viết lại, không chép; đo 2026-11-24: chưa có lợi ích có ý nghĩa |
| | TM-Bench, STRIDE GPT | không có repo/dữ liệu công khai (TM-Bench); MIT (STRIDE GPT) | chỉ đọc | TM-Bench: đáp án là threat model do LLM sinh, chấm bằng LLM-judge; không dùng |
| | OWASP Threat Dragon | Apache-2.0 | định dạng đích | JSON v2 để xuất kết quả mở được trong công cụ thật; bảng loại thành phần → nhóm STRIDE |
| | Open Threat Model (OTM) | CC BY-SA 4.0 | chỉ tham chiếu | Không chép spec/ví dụ vào repo MIT |
| 4. Code / PR review | Gitleaks | MIT | dữ liệu + ghi công | ~130 luật phát hiện secret (regex + entropy) để port sang Python |
| | PR-Agent (Qodo) | MIT | ý tưởng/code | Đăng review theo dòng, dự phòng khi neo dòng sai, chống trùng comment, nén diff |
| | Opengrep | LGPL-2.1 | công cụ ngoài | Gọi như tiến trình ngoài, đọc luật Semgrep, xuất SARIF |
| | IRIS, claude-code-security-review | MIT | đã áp dụng ý tưởng | Xem related_work.md |
| | vulnhuntr, Kodus | AGPL-3.0 | chỉ ý tưởng | Không dùng code/prompt |
| | CIVER (arXiv:2610.36010), Attributable Security Review / MalPR-Bench (arXiv:2608.25730) | bài báo; không đọc/không dùng mã nguồn | adopted AI review (chỉ ý tưởng) | Kiểm tra can thiệp: xoá dòng bị dẫn chứng, hỏi lại; lỗi thật phải biến mất ở can thiệp đích và vẫn còn ở can thiệp đối chứng (`secai/pr_counterfactual.py`, `secai pr --counterfactual`). Viết lại từ đầu, không tái hiện kết quả của hai bài |
| | Adaptive Code Revision Attacks (arXiv:2610.05399) | bài báo | adopted AI review (chỉ ý tưởng) | Kẻ tấn công đổi thứ reviewer đọc, không đổi hành vi của code: các phép viết lại giữ nguyên chương trình (kiểm bằng AST) trong `eval/pr_rewrites.py`, `eval/pr_robustness.py`. Không dùng AFCRA/AFCRA-Bench; chỉ đo tính bền trước phép viết lại cố định, không có kẻ tấn công thích ứng theo phản hồi |
| | A.S.E 2.0 / CASE-Bench (arXiv:2611.06294) | bài báo | không dùng | Đo code do LLM *sinh ra* (145 tác vụ Docker từ CVE), không phải reviewer; không tìm thấy liên kết bộ dữ liệu trong bài. Xem docs/changelog.md |
| 5. Security tests | Schemathesis | MIT | thư viện/ý tưởng | Test theo đặc tả OpenAPI (không cần harness viết tay); mẫu kiểm tra BOLA/IDOR |
| | RESTler | MIT | ý tưởng | Danh mục "checker" bảo mật REST (truy cập chéo, rò rỉ, use-after-free) làm mẫu test |
| | nsjail | Apache-2.0 | ý tưởng | Danh sách giới hạn tài nguyên và seccomp để siết sandbox |
| | BaaRai/ARTEX | AGPL-3.0 (secai tự chuyển AGPL-3.0-or-later từ 2026-11-29 — xem LICENSE — để port được code thật) | idea only trước 2026-11-29; **code thật từ 2026-11-29** | Dual-graph/anchor → `OracleResult.artifact` + `ScanFinding.chained_from` + `secai/exploration_graph.py` (idea only, 2026-11-28); `secai/argv_rules.py` ← `intercept/argv.go` (code thật, 92/92 test ARTEX pass); `secai/finding_fingerprint.py` ← `agent/finding_fingerprint.go` (thuật toán giữ, regex trích văn bản bỏ vì đã có trường cấu trúc) → `secai scan-diff`; `secai/risk_score.py` ← `intercept/risk.go` (chỉ nhánh Bash, 38 test ARTEX pass) → `--shell-max-risk`; `DiscoveryArtifact` ← `agent/discovery_gate.go` (đóng lỗ hổng thật: agent tự khám phá kết luận "đã dò hết route" quá sớm); `secai/capability_ledger.py` ← `agent/capability.go` (sổ ghi năng lực khai thác cho planner/worker - `held`/`closed`, chỉ ghi "held, verified" sau khi oracle CONFIRMED, không bao giờ theo lời tự nhận của model; `--capability-strict`); `_WRAPPERS` trong `secai/argv_rules.py` mở rộng thêm 24 tên từ `intercept/argv_compound.go`'s `wrapperSpecs`/`isShellWrapper` (không port bộ máy AST-walking - secai fail-closed, không cần) + guard riêng cho `find -exec` family, đóng lỗ hổng thật (`--shell-allow '["bash"]'` từng cho qua mọi payload); khảo sát TOÀN BỘ 27 package còn lại
(113K dòng, ~95% xác nhận không áp dụng được - server/db đa-tenant, Judge người duyệt, MITM proxy, kênh vận
hành viên) tìm thêm 5 ý tưởng nhỏ idea-only: PLANNER_SYSTEM dạy không lặp risk area đã có finding (từ
`coverage_ledger`'s outcome "reported"), `run_scanner` tool bọc `wrap_artifact` giống mọi tool khác (từ
`bbot_ingest.go`), dedup finding trùng trong CÙNG một lần scan qua `finding_fingerprint.py` (từ `addFinding`),
một worker kẹt không còn sập cả phần scan còn lại (từ `terminalreason.go`), và `secai/llm_pool.py` ← `llmpool`
package (failover nhiều LLM profile/key khi một cái hết quota - `--llm-fallback`/`SECAI_LLM_FALLBACK`); riêng
`secai/mcp_client.py` ← `mcphttp` package (NĂNG LỰC MỚI, không phải vá lỗ hổng - hỗ trợ tool MCP từ xa,
`--mcp-servers`/`SECAI_MCP_SERVERS`); `ScanFinding.poe_level` 0-4 ← ARTEX's PoE scale (giữ ý nghĩa thang điểm,
không port quy trình xác minh server-side - `keep_poe_honest()` dùng lại trục `status` secai đã có làm điều
kiện); `agent_scan_planned`'s `max_concurrent_workers`/`--worker-concurrency` ← `server/engine.go`'s N-worker
engine (worker chạy luồng song song trong một round, cần thêm khoá cho Budget/LLM.usage/CircuitBreaker);
`--max-steps`/`--agent-timeout` mặc định riêng lớn hơn cho `--planner`; so sánh `oracles.py` với kỹ thuật xác
nhận của ARTEX - secai đã chặt chẽ hơn, không port thêm; xem docs/related_work.md §24-30 |
| Đánh giá | OWASP Benchmark for Python | **GPL-3.0** | dữ liệu chấm điểm, không đóng gói | 1230 test (452 lỗi + 778 bản an toàn), 14 CWE, có đáp án CSV |
| | vulpy | MIT | đích đánh giá | Cặp `bad/` và `good/` cho sẵn mẫu an toàn; cần gán nhãn tay (~20 lỗi) |
| | OWASP Juice Shop | MIT | đích mở rộng JS | 22 dòng có chú thích lỗi + 116 challenge; cần ánh xạ CWE tay |
| | CASTLE | (C, ngoài phạm vi) | chỉ trích dẫn | |

Loại khỏi phạm vi: công cụ tấn công tự động, benchmark tái hiện CVE bằng agent (CyberGym, SEC-bench, CVE-Bench), template exploit của Nuclei.

## 2. Đã làm (đánh giá trên dữ liệu bên ngoài)
- `scripts/fetch_targets.sh`: tải đích đánh giá ở **commit đã ghim** vào `targets/` (git-ignored, không commit code GPL).
- `eval/make_benchmark_truth.py`: lấy mẫu phân tầng, có seed (mặc định 8 lỗi + 8 bản an toàn mỗi CWE) → `eval/ground_truth_benchmarkpython.yaml`
  chỉ chứa sự kiện (tên file, CWE, nhãn), không có code.
- `eval/evaluate.py`: chế độ chấm theo file kiểu OWASP Benchmark; khoảng tin cậy Wilson 95%; bảng theo từng CWE;
  `--strict-cwe` để tắt danh sách CWE tương đương (do tác giả tự chọn, xem `cwe_equivalents`).

**Baseline SAST (chưa có AI)** trên mẫu 109 lỗi + 111 file an toàn (Benchmark for Python commit `f129148`, seed 42):

| Cấu hình | Recall (95% CI) | FPR file an toàn (95% CI) | Youden |
|---|---|---|---|
| Bandit + 7 luật Semgrep cục bộ, CWE chính xác | 0.25 (0.18–0.34) | 0.15 (0.10–0.23) | 0.09 |
| Bandit + 7 luật Semgrep cục bộ, CWE tương đương | 0.32 (0.24–0.41) | 0.15 (0.10–0.23) | 0.17 |
| Bandit + Semgrep `p/python`, CWE tương đương (Semgrep 1.177.0) | 0.33 (0.25–0.42) | 0.17 (0.11–0.25) | 0.16 |

Nhận xét (một lần chạy, một mẫu): bộ luật lớn gần như không cải thiện. SAST báo nhầm **100%** file an toàn ở CWE-78 và CWE-89
(không phân biệt được bản an toàn) và bắt **0%** ở CWE-22, 79, 94, 601, 611, 643, 614, 501, 90. Hai nhóm này là chỗ module AI
(lọc false positive; tìm thêm lỗi) cần chứng minh giá trị. Đáp án Benchmark do dự án gán, chưa được tự kiểm tra từng ca.

Tái hiện:
```bash
scripts/fetch_targets.sh benchmarkpython
python eval/make_benchmark_truth.py --per-cwe 8 --copy-to targets/benchmark_sample
python -m secai --out reports/bench review targets/benchmark_sample --no-llm [--semgrep-config p/python]
python eval/evaluate.py reports/bench/code_review.json --truth eval/ground_truth_benchmarkpython.yaml
```

## 2b. Đã đưa vào (vòng ba, 2026-10-26)
Chi tiết giấy phép và commit: [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
- **Gitleaks** (MIT): `third_party/gitleaks/gitleaks.toml` — **222 luật** (không phải ~130 như ước tính ở bảng trên) + trình thông dịch Python
  [`secai/secrets.py`](../secai/secrets.py).
- **pytm** (MIT): `third_party/pytm/threats.json` — 113 mẫu (không phải 114: một mục `DEPRECATED`), dùng cho báo cáo khoảng trống
  [`secai/threatlib.py`](../secai/threatlib.py).
- **OWASP ASVS 5.0.0** (CC BY-SA 4.0): [`policies/asvs_5.0.yaml`](../policies/asvs_5.0.yaml) (345 yêu cầu, 204 có CWE qua bảng ánh xạ chính thức
  *be → 5.0.0*), sinh bằng [`scripts/import_asvs.py`](../scripts/import_asvs.py); các mục 3 (bộ kiểm tra catalog), 4 (nhập ASVS) và 6 (luật Gitleaks) của lộ trình dưới đây đã làm.
- **Cloudflare security-audit-skill** (MIT) và **claude-code-security-review** (MIT): xem THIRD_PARTY_NOTICES.md.
- **ReviewBench** (KyleSau, MIT) và bài của GitHub về chỉ số grounded/augmented (RQ2): lấy bộ so khớp tất định, ghép một-một, quy tắc "lỗi không phải
  không thấy gì", Wilson, cổng hồi quy → `eval/pr_scoring.py` (ported); dữ liệu và cách dựng PR là của secai. Không lấy giám khảo LLM (chưa hiệu chỉnh với nhãn người).
- **OpenSSF CVE Benchmark** (MIT; **adopted, AI review**): bộ đánh giá PR review thứ hai, độc lập với OWASP Benchmark, gồm CVE JS/TS thật. Repo của họ chỉ có metadata (commit trước/sau vá, file và dòng lỗi, CWE) nên không chép gì: clone metadata và tải đúng hai commit của từng dự án vào `targets/` (không commit) lúc chạy; chỉ facts (id, commit, danh sách file, dòng kỳ vọng tính từ diff thật) nằm trong `eval/ground_truth_ossf.yaml`. Mỗi CVE thành hai PR: PR đưa lỗi vào (base = bản vá, head = bản lỗi) và chính PR vá (PR sạch). → `eval/ossf_cases.py`.
- Đã đọc nhưng không lấy gì: `claudecode/evals/` của claude-code-security-review — chỉ là trình chạy audit trên PR GitHub thật (ghi thành công,
  thời gian, số finding), **không có đáp án chuẩn nên không chấm precision/recall**; mô tả trước đó của mình về nó là sai.
- Chưa làm: xuất Threat Dragon JSON (mục 5), mẫu test RESTler / Schemathesis (7), đích vulpy / Juice Shop (8), lấy ngữ cảnh theo vòng (9).

## 2c. Luật SAST cho các CWE bắt 0% (vòng bốn, 2026-10-26)
Giấy phép các nguồn luật Python đã đọc từ file LICENSE (chi tiết ở THIRD_PARTY_NOTICES.md): semgrep-rules (Semgrep Rules License, không
phải mã nguồn mở), trailofbits (AGPL-3.0), opengrep-rules (Commons Clause) — **không chép được**; dlint (BSD) trùng Bandit. Nên luật mới là
**tự viết**: [`rules-candidates/python-taint.yaml`](../rules-candidates/python-taint.yaml) (8 luật taint cho Flask: CWE-22, 79, 94, 601, 611, 643, 90,
501) và luật cookie CWE-614 trong `rules/python-security.yaml`.

Đo bằng cách tái hiện đúng lệnh ở mục 2, **chỉ SAST, không LLM**, trên hai mẫu: *phát triển* (220 file, seed 42, mẫu cũ) và *giữ riêng*
(673 file, seed 7, đã loại mọi file trùng mẫu phát triển; không có CWE-611 và gần như không có CWE-89/78, nên hai loại này chỉ kiểm được trên mẫu
phát triển). Luật được viết và chỉnh chỉ dựa trên mẫu phát triển; mẫu giữ riêng được đo **6 lần** (baseline, bản luật đầu, bản cuối có/không luật ứng viên, rồi
hai lần sau khi sửa nhãn Bandit để các hàng của bảng cùng điều kiện) — đó là số báo cáo, không dùng để chỉnh luật.

| Cấu hình | Phát triển: recall · FPR · Youden | Giữ riêng: recall · FPR · Youden |
|---|---|---|
| Trước đây (Bandit + 7 luật cục bộ) | 0,32 · 0,15 · 0,17 | 0,36 · 0,02 · 0,34 |
| Mặc định hiện tại (+ luật cookie CWE-614, + sửa nhãn Bandit eval/exec) | 0,47 · 0,23 · 0,24 | 0,45 · 0,09 · 0,37 |
| Cùng cấu hình nhưng **chưa** sửa nhãn Bandit | 0,39 · 0,15 · 0,24 | 0,41 · 0,02 · 0,39 |
| + luật ứng viên taint (`--candidate-rules on`; tự bật khi có LLM), cùng nhãn Bandit đã sửa | 0,70 · 0,43 · 0,26 | 0,67 · 0,30 · 0,37 |

Đọc kết quả thật thà:
- Luật cookie (CWE-614) là cải thiện sạch duy nhất: TPR 1,00, FPR 0 trên cả hai mẫu.
- Sửa nhãn Bandit (`eval`/`exec` từ CWE-78 sang CWE-94) làm báo cáo **đúng hơn** (gợi ý CWE cho model đúng loại lỗi) nhưng **làm số đo xấu đi
  một chút**: Bandit cờ cả 8/8 ca lỗi lẫn 8/8 bản an toàn, nay được tính đúng CWE-94 nên FPR của nhóm này là 1,00. Mình giữ nhãn đúng.
- Luật taint đẩy recall từ ~0,45 lên ~0,7 nhưng FPR tăng gần bằng (0,09 lên 0,30 trên mẫu giữ riêng), **Youden gần như không đổi**: ở các nhóm 22, 79, 94, 601, 643 TPR ≈ FPR, tức luật chưa
  phân biệt ca lỗi với bản an toàn song sinh (khác biệt nằm ở guard, nhánh hằng, phép cắt lát — Semgrep taint không giải được; cắt lát là giới hạn của engine,
  đã thử khai báo bộ truyền taint mà không có tác dụng). Vì vậy chúng là *ứng viên* cho LLM lọc, **chưa đo được giá trị khi có LLM**.

## 3. Lộ trình cải thiện đề xuất (xếp theo giá trị / công sức)
1. **Siết sandbox** (S): `--cap-drop ALL`, `no-new-privileges`, hệ thống tệp chỉ đọc + tmpfs, tùy chọn gVisor. Hiện mới có `--network none`, giới hạn RAM/CPU/process, user `nobody`.
2. **Chạy AI trên mẫu Benchmark** (khi có API key): SAST → + AI → + lượt lọc → + kiểm tra bằng chứng, ≥ 3 lần mỗi cấu hình. Đây là số liệu chính của chương thực nghiệm.
3. **Bộ kiểm tra catalog** (M): id trùng, CWE/ASVS không tồn tại, thiếu "must"; chạy trên cả mẫu AI sinh.
4. **Nhập ASVS 5.0** vào file dữ liệu riêng có ghi công, thêm `level` và bộ lọc theo mức (M).
5. **Xuất threat model sang Threat Dragon JSON** + kiểm tra đầy đủ bằng bảng STRIDE theo loại thành phần (M).
6. **Port luật Gitleaks** sang Python để phát hiện secret (S); đăng review PR qua GitHub API có dự phòng neo dòng (M).
7. **Mẫu test từ RESTler**, đo độ hợp lệ test chặt hơn (chạy lặp phát hiện flaky, bản đột biến) (M); test theo OpenAPI bằng Schemathesis (M).
8. **Đích thứ hai**: gán nhãn vulpy `bad/good` (~20 lỗi, 2–3 giờ); Juice Shop nếu mở rộng sang JS.
9. ~~Lấy ngữ cảnh theo vòng cho file > 60k ký tự (L).~~ Module 2/3 đã có từ lâu; **module 4 làm 2026-11-24**
   (`code_windows`/`triage_large_file`, xem docs/changelog.md) — thợ săn theo loại lỗi và lượt lọc thứ hai vẫn
   chưa chia phần, chỉ lượt triage chính.
