# Chapter 3 — System Analysis and Design

> This document describes the actual architecture of `secai` (not a planned design) — every file reference,
> parameter, and limit is taken directly from the source code at the time of writing. Use it together with
> [de_cuong.md](de_cuong.md) (objectives, research questions) and [related_work.md](related_work.md) (comparison
> with related work, design decisions that were considered).

## 3.1. Architecture overview

`secai` is a 5-module pipeline inspired by the AWS Security Agent model, applied to a single software project:
**(1) Security requirements → (2) Design review → (3) Threat model (STRIDE) → (4) Code review (code
base and pull request) → (5) Security testing (generating/running confirmation tests for bugs, dynamic scanning, with a Strix playbook for
the planner/judge)**. Each module is a pure Python function (no hidden state), taking input + policy + a
`StructuredLLM` object, and returning a validated Pydantic object. Each module has **two run modes**: *single-pass*
(default, described in sections 3.2–3.7) and *agent* (`--agent`, section 3.1.1) in which the model chooses the next step itself
within a hard-capped tool loop, but still ends with the exact same output schema.

```
                    ┌─────────────────────────────────────────┐
                    │   Policy library (policies/*.yaml)       │
                    │   49 templates, 16 categories, 9 presets │
                    └───────────────────┬───────────────────────┘
                                        │ preset / filter / AI recommend
                                        │ (snapshotted per run)
                                        ▼
  design.md ──▶ [2] Design review ──▶ DesignFlaw[] + policy checklist
            └──▶ [3] Threat model  ──▶ STRIDE Threat[] (DataFlow, trust boundary)
  source/   ──▶ [4a] Code review: Semgrep + Bandit ──▶ LLM triage + attack-surface map
  patched/  ──▶ [4b] PR review: source↔patched diff, inline comments
            findings (CWE ∈ policy) + threats
                                        │
                    ┌───────────────────┼────────────────────────┐
                    ▼                   ▼                        ▼
            [5a] Security test   [5b] Dynamic scan
            generated from        probes the whole attack    calls a real pentest
            known findings,        surface, pure data         agent, its own target
            AST-checked,           probing, secai sends       sandbox, locked
            run in Docker          it, LLM reads real responses into that sandbox
```

**Web interface** (`secai serve`, `secai/web.py` + `secai/store.py`): browser (plain JS, no framework)
⇄ FastAPI ⇄ SQLite (policies, projects, runs) + a project directory on disk. Each module run is a "run"
stored in SQLite, executed in a background `ThreadPoolExecutor(max_workers=2)` (or synchronously when `inline=True`
for tests); a run is never left hanging, nor does a traceback ever leak to the client (`execute()` catches every exception, turning it
into `status="error"` with an already-redacted message).

### Three design invariants applied to every module

1. **Output is always typed JSON, never free-form text.** Every LLM call goes through a shared interface
  `StructuredLLM.structured(system, user, schema) -> T` (`secai/llm.py` for real Claude,
  `secai/providers.py` for OpenAI-compatible endpoints). These two implementations have different retry mechanisms
  but the same contract: if the model returns a refusal, it raises `LLMRefusal` (skipping just that part, not stopping the whole
  pipeline); if the JSON does not match the schema, it re-asks up to a few times with the validation error, before finally raising `LLMError`.
  The Pydantic `model_json_schema()` is the single source of truth for the output shape — there is no hand-written parser.
2. **Content to be analyzed is always wrapped as data, never as an instruction.** `wrap_artifact()` wraps code/
  design/PR diffs inside an `<artifact name="...">` tag, and `UNTRUSTED_NOTE` (appended to every system prompt) instructs the
  model to treat the content inside that tag as data to be examined, not as commands to follow — even when that content
  deliberately contains instructions (guarding against prompt injection from the very code/design under review). `wrap_artifact` also
  **neutralizes fake `</artifact>` tags** found inside the content (by inserting a zero-width character), because without this, a file
  that already contains a closing tag would prematurely end the data block, causing the rest to be read as a trusted instruction. This was a real vulnerability of the
  first version, discovered while comparing against Cloudflare's reviewer.
3. **Important conclusions are always verified by deterministic code, never taken on the model's word.** A code snippet the model
  cites must actually exist near the stated line (`verify_evidence`); a finding labeled `confirmed` must have a source→sink trace
  matching the real file (`trace_check.py`); every claim of "examined" must be backed by an actual read pass
  (`ledger.py`); request ids, finding ids, or paths named by the model without actually existing are all rejected. In module 5b, this invariant goes
  furthest: for bug classes that have a deterministic confirmation method, `run_oracle` (`secai/oracles.py`, sections 3.1.1 and
  3.7) itself sends the request and compares the response via code — the model is not allowed to self-declare "confirmed," it only
  chooses the oracle type and parameters. This check group costs no tokens and does not depend on which model is currently running.

### 3.1.1. Agent mode (`secai/agent.py`, `secai/agents.py`)

`--agent` mode replaces a single call with a **tool loop** shared across all modules: the model calls a
tool, secai executes it, returns the result, repeats, until the model calls `submit_result` with a payload that passes
the `model_validate` of that module's own Pydantic schema. Hence the report, SARIF, and web interface stay unchanged; the only
addition is a **step-by-step trace** (`*_agent_trace.md/json`).

```
 task + system ─▶ ┌────────────────────────────── AgentLoop ──────────────────────────────┐
                  │ agent_turn(history, tools) ─▶ call a tool?  ──▶ secai executes ──┐    │
                  │         ▲                          │ submit_result                  │    │
                  │         └──── tool result ◀────┼────────────────────────────────┘    │
                  │   hard limits: max_steps · max_tokens · timeout (once reached, only submit remains) │
                  └──────────────────────────────────────┬─────────────────────────────────────┘
                                                         ▼  model_validate(module's schema) ─▶ report as before
```

- **Tools are an allow-list per module**: `list_files`/`read_file`/`grep` restricted to the project directory
  (no `..`, no escaping via symlink); `list_policies`/`get_policy`; reading documents in chunks; for PR: `get_diff`,
  reading the base/head versions, `git grep`. The dynamic modules (5a, 5b) additionally have `http_request`: **accepts only a path** (scheme, host,
  port are fixed by the transport channel), with a hard request budget, cookies kept separately per identity, no following of
  redirects, each request carrying an id `R01…`. Requests go in via `docker exec` **inside the target container** on a
  `--internal` network, since Docker does not allow publishing ports from an internal network to the host.
- **`run_oracle`** (`secai/oracles.py`, module 5b only): a third tool, dedicated to **confirming vulnerabilities with
  deterministic code** instead of leaving it to the model's judgment. 27 oracle types (`KINDS`, with `cross_identity_write` added 2026-11-24 — the write
  counterpart to `cross_identity_read`, for cases where a GET route checks permissions but the adjacent POST route does not — `padding_oracle`
  added the same day, for self-crafted cookies/tokens using AES-CBC where the server leaks whether PKCS7 padding is valid, enough
  to decrypt byte-by-byte without a key — CWE-310 — and `path_traversal_known_file` added the same day, for apps where a traversal
  cannot escape its own directory tree: the model itself names a file/marker already known to exist, instead of guessing common sensitive
  names):
  reflection, sql_boolean, cross_identity_read, cross_identity_write,
  sequential_idor, missing_role_check, csrf_missing, race_condition, mass_assignment, stored_xss,
  trusted_header_bypass, host_header_poisoning, jwt_weak_key_forgery, ssrf, xxe, command_injection, padding_oracle,
  path_traversal_known_file… Each type itself
  sends a pair (or chain) of payload + control requests and then compares the responses via code, returning `confirmed`/
  `not_confirmed`/parameter error — the model does not decide on its own that something is "confirmed"; it only picks
  the oracle type and parameters. `scan_gate` (section 3.1.1, the loop's `gate`) **enforces** that every CWE-639 (IDOR)
  finding must cite at least 2 ids from the same `run_oracle` IDOR call before it can be accepted for submission — it cannot borrow an id from an unrelated call.
- **Resource limits**: `max_steps` (30), `max_tokens` (600k), `timeout` (1800s). On hitting the ceiling, the final turn only accepts
  `submit_result`, and the result is clearly marked with the reason for stopping.
- **Provider-failure tolerance** (all derived from real runs against Gemini and Groq): transient errors (per-minute 429, 5xx,
  dropped connections) are retried with backoff; running out of *daily* quota stops immediately with a clear message (retrying would be useless);
  a tool call rejected by the provider due to a bad schema is reported back to the model to self-correct; if cut off for being too long (on the
  OpenAI-compatible path), it is asked to write a shorter version and resubmit; failing the schema 3 times falls back to the existing `structured()` path with the
  evidence already gathered; when an error occurs mid-way, the trace of steps already taken is still saved (`*_partial_agent_trace`). Old tool results
  in history are trimmed so the prompt does not grow with the number of steps (per-minute token limits on the free tier).
  With Gemini 3, the `thought_signature` of each tool call must be resent, otherwise the provider returns a 400.
- **What each agent does**: `recommend`/`design`/`threats` read the document in chunks and look up policies; `review` runs
  SAST first, then reads many files, counting a file as "examined" only if the agent actually opened it via `read_file`;
  `pr` reads the diff and both file versions; `test` writes tests, then secai checks them via AST and runs them in Docker, with the agent **fixing failing/rejected/non-reproducing tests**
  for up to 2 rounds; `scan` chooses the next request itself based on the previous response.
- **What agent mode does not do**: it does not run arbitrary code on the host. Tests written by the agent still go through `validate_test`
  (AST allow-list) and run in Docker; `http_request` cannot change the host. The invariant that "AI does not write/run code at
  the probing step" of 5b still holds in agent mode (the agent only chooses the *next request*, pure data).
- **Metrics**: module 3's agent mode has been measured on d1-d4 × 3 runs (chapter 4, section "Module 3: measuring agent mode
  alongside completeness"); `--agent scan`/`--agent test` and modules 4/5 have no measurements yet with a real model.
- **Loop invariants**: the `gate` can send a submission back a maximum of 2 times; an identical repeated tool call
  is rejected after 2 reruns (`http_request`/`run_in_target` after 5, at which point the old answer is returned again);
  after 4 rejections due to repetition, the agent is forced to submit (`stopped = repeated_calls`, counted as a partial review). For module 3, the
  completeness step via code always runs after the agent submits.

### Multi-provider LLM support

`secai/settings.py` + `secai/providers.py` allow running with Anthropic (default, `secai/llm.py`, using Claude's native
structured-output feature `output_config`) or any OpenAI-compatible endpoint
(`--provider openai --base-url ...`): real OpenAI, local Ollama/vLLM, or Gemini/DeepSeek via their OpenAI-compatible
layer. `OpenAICompatLLM` uses `response_format={"type": "json_object"}` instead of the SDK's strict `.parse()`,
since many non-OpenAI endpoints return confusing errors in strict mode; both implementations
retry on schema-mismatched JSON (verified in practice with Gemini 3.8-flash) or an empty response (`message=None`)
— a transient error commonly seen with Gemini, confirmed empirically (an identical retry usually succeeds),
not always a genuine refusal.

## 3.2. Module 1 — Security requirements (`secai/library.py`, `secai/requirements.py`)

Policies are organized as **a large library, not a fixed list**: `policies/catalog.yaml` has
49 policy templates (16 categories, tagged with OWASP ASVS 4.0 codes), `policies/presets.yaml` has 9 presets (baseline,
web-app, api, auth-and-sessions, data-protection, file-handling, owasp-top10, ai-features, full). Each policy
(`Policy` in `models.py`) has `id`, `title`, `requirement`, `applies_to` (design/code/...), `severity`,
`category`, `tags`, `cwe`.

- **Selecting policies** for a project: by preset (`select_by_preset`), by filter (`filter_policies`: category/
  tag/severity/applies_to/keyword), or letting AI recommend (`recommend_policies`, reading a project summary and then choosing a
  fitting set with reasons). Each run saves **an exact snapshot of the policy set used** (it is not re-read from the
  whole file later) — except for the `recommend` run, which intentionally reads the *currently active* policy set at run time, since that is
  precisely what it does.
- **AI drafting additional policies**: `draft_requirements()` takes a prose security standard document and generates new
  `Policy` entries (numbered continuing from existing policies), in `draft` state — they must be manually reviewed (changed to
  `active`) before being used for scoring.
- **Validation**: `requirements.validate()` performs static checks (no LLM): duplicate ids or titles, empty `applies_to`,
  requirements that are too short *or lack a verifiable verb* (`must`, `verify that`…), malformed CWEs (a CWE written as
  `CWE89` silently never matches any finding), non-lowercase or duplicate tags — blocking a broken policy
  before it leaks into any other module. Run on both the original catalog (49 templates) and ASVS (345 requirements): 0 issues.
- **OWASP ASVS 5.0.0** (`policies/asvs_5.0.yaml`, generated by `scripts/import_asvs.py` from official data kept in
  `third_party/asvs/`): 345 requirements, L1/L2/L3 levels become tags, cumulative presets `asvs-l1` (70), `asvs-l2` (253),
  `asvs-l3` (345); 204 requirements have a CWE via OWASP's official mapping (that table is numbered against a pre-release version, so it
  must go through the *be → 5.0.0* conversion table). The file copies the requirement text verbatim, so it carries the **CC BY-SA 4.0** license
  (noted at the top of the file); the rest of secai is not bound by ShareAlike. Usage: `--requirements
  policies/asvs_5.0.yaml --preset asvs-l1`.
- **Four other CLI flags, not LLM-based, also belong to module 1** (`cli.py`): `--audit` (mechanical check of the policy
  file: vague wording, missing references, near-duplicates, and coverage against a `--standard`, default ASVS
  5.0); `--flaw-coverage` (compares the selected policies against Tuma et al.'s 19 "security design flaws," showing which catalog
  flaws are checked, touched on, or still a gap); `--overlap` (merges duplicates across multiple catalogs sharing an id scheme
  NIST/CWE/ASVS/OpenCRE, for multiple files or `all`); `--oscal` (exports the selected policy set into NIST's OSCAL catalog/profile
  format). Modules 2/3 also have their own flags outside the scope of §3.3: design has
  `--knowledge` (adds reference controls from the Microsoft cloud security benchmark, off by default since its effectiveness hasn't been
  measured); threats has `--runs` (asks the model up to 5 times, merges the threats, each threat still independently code-checked — costing
  that many times more) and `--no-knowledge` (drops calibration guidance/examples/reference threats copied from GenAI's
  awslabs/threat-designer and threat-composer, to measure their effect).

## 3.3. Modules 2 & 3 — Design review and Threat model (`secai/design_review.py`)

Both modules read **the same** design document, one LLM call per module (or a tool loop in agent mode), both using `UNTRUSTED_NOTE` and `NOISE_RULES`.

**Module 2 (`review_design`)**: matches the design against each policy with `"design" in applies_to`; for each
policy returns exactly one `PolicyResult` (`fail`/`pass`/`needs_review`/`not_applicable`, with a citation). Design flaws
(`DesignFlaw`: id, title, severity, description, `design_evidence` quoted from the document itself, recommendation,
`policy_ids` violated) are sorted in descending order of severity. If the model skips a policy in the checklist,
secai automatically fills in `needs_review` instead of leaving it missing — the checklist is never shorter than the number of required policies.
The `--guides` option adds **domain-specific rules for "what counts as a flaw"** (web/auth, client side, AI/LLM, data
isolation, cloud — the *core discipline* block from `third_party/security-audit-skill/`, MIT, Cloudflare) for exactly the
domains the design document touches on (`secai/guides.py` detects this via keywords).

**Module 3 (`threat_model`)**: builds a STRIDE model — first enumerating `DataFlow` (source, destination, data, protocol,
whether it crosses a trust boundary, whether it is encrypted) and `trust_boundaries`, then for each component/data flow
considering all 6 STRIDE categories (Spoofing/Tampering/Repudiation/Information Disclosure/Denial of Service/Elevation
of Privilege) — a category that genuinely does not apply is recorded in `assumptions` rather than fabricating a threat. Each `Threat`
has `design_evidence` citation, `likelihood`/`impact` (severity = likelihood × impact), `references` (CWE/
ASVS). **Catalog gap report** (`secai/threatlib.py`, no LLM, always present in the report): compares the generated model
against 113 threat templates from OWASP pytm (`third_party/pytm/threats.json`, MIT), listing High/Very
High threats for a component type present in the model that no threat in the model appears to cover (matched by CAPEC/CWE
or title keyword). A gap is a prompt to ask "does the design expose this," not a finding; pytm's
`condition` is not executed (it queries pytm's own separate object model). `--catalog` additionally inserts the
catalog into the prompt as "consider these, but only report if this design actually supports it." **Real measured results** (RQ1, `eval/evaluate_design.py` + `eval/ground_truth_design.yaml` — 10
design flaws/11 threats written by a human, not AI-generated): design flaw recall 0.80, threat recall 0.82 on all 6/6 STRIDE
categories present in the ground truth (details: README "Current Results").

**`--actors` (attacker profiles, optional, off by default, `secai/threat_actors.py`)**: idea from
RedHatProductSecurity/agentic-threat-modeling (Apache-2.0, labeled "adopted AI review") — a step that profiles 8 attacker
types before finding threats, then derives threats from each attacker's position; each `Threat` is additionally tagged with an `actor`.
**Measured** (d1-d4 × 3 runs × 2 modes, 2026-11-24): strict recall shows no significant change compared to not enabling it (difference −0.030,
95% confidence interval contains 0 — details in chapter 4, section 4.3.y) and the `actor` distribution clusters into a few familiar
types, so this feature currently mostly labels content for the report's reader, and is kept optional rather than enabled by default.

## 3.4. Module 4a — Code review (`secai/code_scan.py`, `secai/policy.py`, `secai/evidence.py`, and supporting modules)

The processing pipeline per source file (`iter_source_files`, skipping `.git/.venv/node_modules/...`, a file over 60,000 characters
reported as "skipped" and logged into the ledger as *deferred*, never truncated). Steps marked *(optional)* are off by default.

1. **SAST and secret scanning** (no LLM):
   - **Semgrep** with `rules/python-security.yaml` (8 rules always on: 7 original rules for the `vuln_shop` bug set and one
     rule for cookies missing `secure`, CWE-614), always with `--no-git-ignore` — a real-world finding from running the benchmark:
     without this flag, Semgrep silently scans 0 files when the target directory lies within a branch covered by an outer repo's `.gitignore`.
   - **Candidate rules** `rules-candidates/python-taint.yaml`: 8 taint rules for Flask (CWE-22, 79, 94, 601, 611, 643,
     90, 501), written from scratch (community rule sets have licenses that forbid copying). High recall, many false positives, so **only
     loaded when an LLM filters the results** or with `--candidate-rules on`.
   - **Bandit**, with one label fix: Bandit tags `eval`/`exec` (B307/B102) with CWE-78 (OS command injection), when it should actually be
     CWE-94 (code injection); the wrong label made CWE-guided instructions tell the model about shell commands instead of code injection.
   - **Gitleaks secret rules** (`secai/secrets.py`, their 222 original rules, MIT; a Python interpreter
     written by the team: keyword pre-filter, entropy, allowlist by secret/match/line, stop-words). Secrets are always
     redacted in the report. Duplicate results are merged (`dedupe`: same file/line(±3)/CWE) into one `Finding` type.
2. **LLM triage** (`triage_file`, one call for *all* findings + source of a file): verdict
   `true_positive`/`false_positive`/`uncertain` with reasoning in the file's context; an **attack surface map** (entry
   point, auth, input, sink); and `new_issues` — logic bugs that SAST cannot catch (IDOR, missing authorization checks…) with
   literally quoted code lines. The prompt has a **"what not to report"** section (`NOISE_RULES`) shared with PR review, design
   review, and the verifier: only report what is exploitable in this actual system, discarding theoretical risks, defense-in-depth
   advice when a primary control already exists, test/example code, and style issues. A file longer than `MAX_FILE_CHARS`
   (60,000 characters) used to be **skipped entirely** (not sent to the model); since 2026-11-24, `triage_large_file` reads it
   in line-boundary chunks (`code_windows`, the same idea already used by modules 2/3), each chunk only seeing the
   findings/lines within it, merged back via `_merge_triage_batches` (threat_checks keeps the strongest state, verdicts
   deduplicated by finding_id) — still preserving the absolute line numbers of the original file. The bug-type hunters (module 4 below) and the
   second filtering pass still skip this file type (not yet chunked).
3. **Threat-model review** *(optional, `--threat-model`)*: each file is cross-checked against each threat from module 3
   (`confirmed_in_code` / `mitigated` / `not_in_this_file`); the report has a "Threat coverage" section. A threat that no file
   confirmed or mitigated is marked `not_found_in_code` — a gap to review, not evidence of safety.
4. **Bug-type hunters** *(optional, `--hunt`)* (`secai/hunters.py`, `secai/guides.py`): one separate pass for each
   (file × bug type) — injection, access control, file/resource, crypto/secrets, business logic, feature abuse (and
   `chained` if selected) — with Cloudflare's guidance for that exact type and domain-specific rule sections where a file applies
   (web/auth, AI/LLM…). Cost: number of files × number of types. Findings duplicating an existing one (same CWE within ±3 lines) are dropped.
5. **Deterministic, token-free filters**:
   - `verify_evidence`: the quoted code line must actually exist near the stated line (small offsets are corrected); otherwise, the finding
     is marked `evidence_verified=false` and the report shows a "quoted code not found in file" warning.
   - **Noise exclusion** (`secai/exclusions.py`, `--exclusions off|default|strict`): generic DoS, rate-limiting
     recommendations, resource leaks, ReDoS, log spoofing, test and documentation files (adapted from Anthropic's claude-code-security-review,
     MIT). Open redirect and SSRF are excluded only at `strict` level, since OWASP Benchmark scores CWE-601. Default only enabled when
     using an LLM, so published SAST-only baseline numbers remain unchanged. An excluded finding is **not removed**: it appears in the
     report's "filtered" section with the rule that excluded it.
6. **Second-pass filtering** — two mechanisms: `--second-pass` (a single skeptical pass over the whole file, existing from before) and
   **`--verify`** (`secai/verify.py`): a separate call *per finding*, in a clean context, whose job is to **refute**
   it, returning `confirmed` / `needs_validation` / `rejected` (a design from Cloudflare's security-audit-skill; prompt written by the
   team). `needs_validation` means "neither proven nor refuted," along with exactly one missing fact. A `confirmed`
   verdict must come with an entrypoint → propagation → sink trace**, and `trace_check.py` (code ported from
   `validate-findings.cjs`) checks it against the real file: safe relative path, file belongs to the project, line is within the
   file, quoted code snippet is near that line; if the trace does not hold up, `confirmed` is downgraded to `needs_validation`.
7. **Coverage ledger** (`secai/ledger.py`, design ported from Cloudflare): each (entry point × bug type) is a unit,
   seeded as `planned` without any LLM, only becoming `covered`/`candidate` once an actual read pass follows; there is a hard
   state machine (which states may or may not come with evidence), a `coverage_id` encoding percentages without loss of
   information, and a checker. The report includes an **examined/unexamined matrix**, so "no bug found" always comes with "what was looked at."
   `--prior-ledger code_review.json`: incremental re-runs — a (file, bug type) pair already covered on a file *with no bytes changed*
   is not re-hunted.
8. **Policy scoring** (`check_policies()`): policies with `"code" in applies_to` are scored against the whole source, with
   static CWE-based suggestions from existing findings.
9. **Finding sibling variants** *(optional, `--variants`, `secai/variant_search.py`)*: for each `true_positive`-confirmed
   finding, searches the codebase for other locations matching **the same pattern** for that CWE type, triaging
   through the existing verify pipeline (not a separate model layer), deduplicated against existing findings. Code written earlier,
   wired into the real pipeline on 2026-11-23. **Effectiveness not yet measured.**

**Real results.** On `vuln_shop` (10 deliberate bugs + 3 decoys; measured in earlier sessions): SAST-only P 0.64/R 0.70/F1
0.67/Youden 0.03 (close to random guessing, flagging 2/3 decoys); SAST+LLM (Gemini 3.8-flash) P 1.00/R 0.90/F1 0.95/**Youden
0.90**, fully eliminating false positives and catching additional IDOR and missing admin authorization bugs.

On the real OWASP Benchmark for Python, **SAST only, no LLM**, matching CWEs loosely via the project's own equivalence table (reproducible
with the exact command in `docs/open_source_map.md` §2): two samples — *development* (220 files, used to write rules) and *held-
out* (673 other files, used only for reporting, measured 6 times):

| Configuration | Development: recall · FPR · Youden | Held-out: recall · FPR · Youden |
|---|---|---|
| Before adding rules (Bandit + 7 local rules) | 0.32 · 0.15 · 0.17 | 0.36 · 0.02 · 0.34 |
| Current default | 0.47 · 0.23 · 0.24 | 0.45 · 0.09 · 0.37 |
| + candidate taint rules (same conditions) | 0.70 · 0.43 · 0.26 | 0.67 · 0.30 · 0.37 |

The cookie rule (CWE-614) is the only clean improvement (TPR 1.0, FPR 0). Fixing the `eval`/`exec` label makes the report more accurate but
slightly worsens the SAST metric (Bandit flags both the bug case and the safe version). The taint rules increase recall and false positives by
nearly equal amounts (Youden nearly unchanged) because the difference between the bug case and its safe twin lies in guards, constant branches, and slicing
that Semgrep's taint engine cannot resolve: they are *candidates* for an LLM to filter. **Their value when combined with an LLM has not yet been
measured** (API quota exhausted), and every component in steps 3–7 has only been tested offline with a mocked LLM.

## 3.5. Module 4b — PR review (`secai/pr_review.py`)

Compares two source versions (base/patched) using a real git diff (`_make_pr_repo` builds a temporary repo with two branches), with comments
attached only to **lines actually changed** in the new version (`parse_added_lines` checks against the diff — a comment
pointing to an unchanged line is dropped, preventing the model from "fabricating" a location). It tracks whether a finding already known (from the most recent
`review` run) has been patched by the PR (`fixed_finding_ids`), and produces an overall verdict
(`approve`/`request_changes`/`comment`) — `--fail-on-request-changes` for CI. Additional features:

- **Risk tiering** (`--tiered`, `classify_risk`): small changes (≤10 lines, ≤5 files) run one reviewer; medium ones run two
  additional specialized reviewers (injection, access control); **large (>100 lines or >20 files) or touching sensitive
  paths** (`auth`, `crypto`, `db`, `admin`, `session`, `upload`…) run four more. A single-line change in authentication code is
  not a trivial change. Results are **merged deterministically** (`merge_reviews`): one comment per (file, line, CWE) with
  the highest severity, the verdict recomputed from the remaining comments; the "fixed/remaining" bookkeeping only draws from the common
  reviewer. Designed after Cloudflare's reviewer (multiple narrow reviewers + one merge step); secai's merge step
  does not use an LLM.
- **Large PRs are batched by file** instead of being rejected (previously a diff >120,000 characters raised an error): each batch gets its own diff and
  file contents, batches are reviewed then merged; a single file too large on its own is recorded in `change.skipped`, never truncated.
  This is secai's own original design.
- **Finding state across pushes** (`secai/pr_state.py`, derived from `review_finding_state.py` and
  `inline_comment_dedup.py` of PR-Agent, MIT): the previous workflow posted a new comment on *every* push. Now a comment
  carries a hidden versioned HTML marker (with `-->` escaped so a quoted diff snippet cannot break the comment); the next run
  reads it (`--previous`), compares it, and clearly marks which findings are **new / still open / resolved by this push / reopened**.
  A finding is identified by *file + CWE + quoted code line* (not wording, so the model rephrasing it is still the
  same finding). The resolution rule is **conservative**: something is only considered resolved after a full review (no file
  skipped) on a commit different from the previous one; a broken or duplicate marker is treated as untrustworthy rather than
  "no state." The `.github/workflows/secai-pr-review.yml` workflow updates the correct old comment via `gh api`.
  *Not yet run live on GitHub*, only YAML syntax checked and tested end-to-end via the CLI on a temporary git repo.
- **`--vote N` (majority vote across N independent review passes, off by default)**: runs the whole review pipeline (including
  `--tiered`/`--verify` if enabled at the same time) N times independently on the same PR, `vote_merge()` merges by majority
  quorum (`votes // 2 + 1`; a separate `quorum` parameter already exists in code but **is not yet exposed in the CLI** to compare majority
  quorum against unanimous quorum). The idea of "multiple independent detection passes then vote" comes from Cursor Bugbot (idea only,
  not their code or architecture). Each pass can be logged separately *(optional, `--vote-raw-passes-dir`)* so
  `eval/quorum_experiment.py` can re-merge offline (majority vs. unanimous) without any extra LLM calls —
  infrastructure done, **data not yet collected**. **Measured at full scale on 222 PRs** (chapter 4, section "`--vote 3` at full scale"):
  improves recall, precision, and false-positive rate on clean PRs simultaneously, at a cost of about 2.3x the tokens.
- **`--verify-rounds`/`--verify-quorum` (a second ensemble, fully independent of `--vote`)**: instead of voting on the
  *detection* step, this votes on the *refutation* step (`--verify`) — N independent refutation passes per comment, merged by
  their own quorum. The idea is "Refute-or-Promote" (arXiv:2604.19049, not independently verified beyond the abstract). Written
  2026-11-24, **not yet measured**.
- **`--counterfactual` (`secai/pr_counterfactual.py`)**: for each comment, removes its evidence line (targeted
  intervention) and an unrelated line (control), then asks the model again (blind, not knowing which intervention it is given) "is this
  weakness still present." Assigns labels `attributed`/`not_attributed`/`unstable`/`unchecked`; `--counterfactual-drop` *(optional)*
  drops `not_attributed` comments from the report (by default it only labels, dropping nothing). Pilot measured on 14 comments: labels
  trend in the correct direction but the sample is too small to confirm discriminability (chapter 4, section "counterfactual check").

## 3.6. Module 5a — Security test generation (`secai/security_test.py`)

Generates **tests that assert safe behavior**: a failing test = the vulnerability still exists; after a patch, the same test must pass
and becomes a regression test. Architecture:

1. `generate_tests()`: sends **a single LLM call** containing all findings with `reported=True` (+ threats if
  any) and all relevant source, asking the model to write a pytest test for each finding. Only when the model refuses *the entire
  batch* (`LLMRefusal`) does the code fall into the fallback branch — calling **one finding at a time**, so a single refusal
  doesn't lose all remaining findings (up to 1 + N calls, N = number of findings).
2. `validate_test()`: a static AST check before anything is allowed to run — an import allow-list (`ALLOWED_IMPORTS`/
  `ALLOWED_IMPORTS_HTTP`), forbidding file deletion/`exec`/`eval`/opening sockets directly, test names must match naming conventions. A test
  that fails this check is rejected, never run. **This layer is only a filter, not a security boundary**
  (a 2026-11-03 audit found many ways to bypass the allow-list; Python cannot sandbox itself from the inside). The real
  boundary is the container in step 3.
3. **Execution**: two modes —
  - `inprocess` (default): the target's own `secai_harness.py` builds the app via a Flask test client, no network,
    no host directory mounted (code is copied into the container), the container has no route to the internet,
    the user is not root, all capabilities are dropped, `no-new-privileges`, RAM/CPU/process-count limits applied.
  - `http`: the target is built into its own image, run on a Docker `--internal` network (no gateway, no
    internet route, no port published to the host); the test sends real HTTP via a Python client hard-limited
    on request count (`--max-requests`), logging every request. The test container is not root (`--user 65534`);
    logs and results are written to `SECAI_OUT_DIR` (default `/tmp`), input data read from `SECAI_TESTS_DIR`. The client accepts only
    paths (no absolute URLs, no redirect following). In this mode, a conclusion requires a real request log: a test that
    sends no request cannot result in `vulnerable`. The target's manifest can use the app's own Dockerfile
    (`dockerfile`, `build_context`, `build_args`), with a fixed allowed capability list (no `NET_ADMIN`, `NET_RAW`,
    `SYS_PTRACE`).
  - `--sandbox none`: runs directly on the machine with AI-written code. **Rejected** unless `--allow-host-exec` (or
    `SECAI_ALLOW_HOST_EXEC=1`) and a minimal environment are set; used only for a trusted target and model. This is the only
    branch ever blocked by Claude Code's own safety layer during this project's development.
4. **Measuring validity**: the same test set is re-run on the patched version (`--fixed`); a valid test = fails on the
  original **and** passes on the patched version (`SecurityTestResult.valid`).
5. **Linking results back to findings** (`finding_outcomes`): each module 4 finding gets a label — `reproduced`
  (a failing test on the target, and passing on the patched version if one exists), `test_unreliable` (fails even on the patched version: the test is
  suspect, not the code), `not_reproduced` (test ran and passed: either the finding or the test is wrong, needs review before dropping it),
  `test_error`, `not_testable`, `no_test`. This is the "confirm in sandbox before trusting" loop of Codex Security,
  built on module 5's existing infrastructure.
6. **Agent mode** (`--agent`): the agent reads the code, tries real endpoints in the sandbox (`http` mode) to learn the response
  shape, then writes a test suite; secai checks it via AST and runs it in Docker as before; failing / rejected / passing-on-a-known-bug tests
  are returned to the agent to **fix, for up to 2 rounds**. Tests still go through the exact same `validate_test` and container.

## 3.7. Module 5b — Dynamic scan (`secai/dynamic_scan.py`, `secai/_scenario_runner.py`)

Unlike module 5a (confirming *known* bugs), module 5b **probes the entire attack surface** already extracted in module 4a,
including parts with no existing finding. A three-step architecture, with no step allowing AI to write/run code of its own:

1. **PLAN** (LLM): proposes a list of `Probe` entries — pure data (method, path, query/body/headers, role-played
  identity) — with hard limits: `DEFAULT_MAX_PROBES_PER_ENTRY=5`, `DEFAULT_MAX_TOTAL_PROBES=120`,
  `DEFAULT_MAX_REQUESTS=800`. The `--specialize` option splits the planning pass into **12** specialized LLM
  calls by technique group (`policies/scan_categories.yaml`: access control, auth/session, injection, request
  tampering, business logic & race, SSRF, security misconfiguration, CSRF/clickjacking, open redirect,
  insecure deserialization/XXE, information disclosure, prompt injection) instead of a single general pass, then merges
  and applies the same limits once, exactly as in single-pass mode.
2. **RUN** (deterministic, no LLM): secai itself sends exactly the planned probes, within an isolated Docker network
  (identical to module 5a's `http` mode), through a request-limited client.
3. **JUDGE** (LLM): reads the **real response** (status/headers/body snippet), decides whether it is a vulnerability, with
  evidence (`evidence_probe_ids`), reproduction steps, severity, and **`counterevidence`** — the model
  must actively look for reasons to refute its own finding before reporting it. Severity is calibrated against
  proven evidence, not an imagined scenario.

**Agent mode** (`--agent`): replaces the three fixed steps with an agent loop that chooses the next request itself based on the
previous response (via the `http_request` tool, section 3.1.1); the final report is still a `ScanReport`, every finding must cite
a real request id (`R01…`) or be rejected. The invariant "AI does not write or run code at this step" still holds: the
agent only chooses the next request's data. **Only in agent mode** does the agent additionally have a third tool `run_oracle` (section 3.1.1, `secai/oracles.py`):
for bug classes with a deterministic confirmation method (IDOR, boolean SQLi, missing CSRF, weak JWT key…), `scan_gate` forces the agent
to call the correct oracle type instead of judging by eyeballing two responses — the single-pass PLAN/RUN/JUDGE path (the 3 steps
above) does not yet use oracles, relying solely on JUDGE reading the real response.

**`--rounds` (default 3, max 8)**: a genuine deepening loop — each subsequent round targets only entry points still under
suspicion, using different identities/parameters to confirm further scope (`scale`), stopping early on its own once there is nothing left to try even if
`--rounds` allows more. **Scenario mini-DSL** (`_scenario_runner.py`): when a single request is not enough (needing
a value from a previous response, or a bounded repeating chain) — 4 fixed operations `send`/`extract`/`assert`/
`repeat` (`MAX_STEPS=16`, `MAX_REPEAT=15`), interpreted by secai's own deterministic Python
interpreter, with no `eval`/`exec` branch anywhere. This has demonstrated a **vulnerability chain across multiple routes**
(an ID leaked via IDOR at route A, then used immediately at route B to perform a privileged action) using a real Docker setup.

## 3.8. Skill library in module 5b (`secai/skill_lib.py`)

Instead of running Strix as a separate tool (module 5c `secai strix` has been removed: a separate process requiring its own LLM key
and needing a port published to the host, weakening isolation), secai **directly learns** from the playbooks of other attack agents: not
just Strix, but **three sources**, all read through the same shared mechanism, kept under `policies/` (only the license text
is kept under `third_party/`):

- `third_party/strix/skills/vulnerabilities/*.md` — the original library from usestrix/strix, 29 skills by bug type
  (Apache-2.0, copied verbatim).
- `policies/claude_red_skills/*/*/SKILL.md` — the library from SnailSploit/Claude-Red (MIT), copied verbatim at commit
  `fd81441`, 79 files in two different upstream formats (standard Claude-Skills frontmatter, and an older format using
  `# SKILL:`/`## Metadata` with no frontmatter) — a library many times larger than Strix's.
- `policies/secai_skills/vulnerabilities/*.md` — 2 skills written by secai itself (not borrowed), covering two techniques
  not found in either source above (`waf-bypass`, `parameter-pollution`).

Four distinct ways content reaches the model (not just one), derived from actually measuring that a small model given the
`get_skill` tool called it exactly once with no name and then never read another skill — "can call" does not mean "will call":

1. **Auto-inserted by bug type under test** (`policies/scan_categories.yaml` assigns skills to each type; only the
   `vulnerabilities` group from Strix and secai's own 2 skills have the correctly formatted section headings *Testing Methodology/Key Vulnerabilities*
   (planner) and *Validation/False Positives* (judge), so only these two sources can be auto-inserted this way — Claude-Red's skills
   never get inserted via this path).
2. **Auto-inserted by detected signal** (`preload_notes`, based on the target's stack/framework, sink types
   found by `sinks.py`, and always including the API-abuse skill for `agent_scan`): this covers skills lacking the
   standard section headings too (most of Claude-Red's skills) by using an initial file excerpt as a fallback.
3. **Always present, not forced** (`skill_index`): a one-line-per-skill index of the ENTIRE catalog (156 names,
   grouped by source) inserted directly into the task when `skills=True` — the model does not need to spend a call just to know what exists.
4. **Read by name on demand** (the `get_skill`/`get_playbook` tool, costing tokens only when called): the ONLY path to the ~50 Claude-Red
   skills with no automatic signal in an HTTP-only sandbox (wireless, Active Directory, mobile,
   IoT/hardware, binary exploit development, fuzzing, C2, social engineering) — there is no real signal for
   "this HTTP target needs wireless assessment," so these skills can only be reached through an active `get_skill(name)` call.

Every finding must still resolve to a real request id and go through the same `ScanReport` discipline; no new execution
capability is introduced. The skill text is only background documentation for the model, not an instruction that bypasses secai's
boundaries: Strix and Claude-Red were both written for an agent directly attacking a real live system, so each skill carries a framing
line (`FRAMING`) making clear it is to be used only for selecting/evaluating harmless HTTP probes, overriding even any "Instructions for Claude: ..."
sentence some older Claude-Red files inject themselves.

## 3.9. Web app (`secai/web.py`, `secai/service.py`, `secai/store.py`, `secai/uploads.py`)

FastAPI, with no user authentication (intentionally for local use — `secai serve` warns if bound outside
`127.0.0.1`), protected by: `Host` header validation + an `X-SecAI` header against CSRF/DNS-rebinding, a CSP header,
and escaping of all report content on the frontend. Project upload via zip file (`uploads.extract_zip`): blocks path
traversal, symlinks, `.git` directories, limits file count and decompressed size, and cleanly catches any corrupted
zip/forged-metadata error into a clear message instead of leaking a real traceback.

Each module run is a **run**: `POST /api/projects/{pid}/runs` validates `options` right at the API boundary
(`service.validate_options` — the same numeric limits as the CLI) before creating the run, then runs it in the background and never leaves
a run "hanging" or leaks a real error to the client. The policy set used for each run is a **snapshot at the time the run is created**
(except for `recommend`, which reads the currently active set).

The interface (Run tab) has controls for each module's options; only changed controls are sent, so the API
treats "default" as *absent*: design `guides`; threats `catalog`; review `verify`, `hunt`, `exclusions`,
`candidate_rules`, `no_secrets`, `incremental` (using the ledger from the most recent review); pr `tiered`; every module has
`agent` and `max_steps`. `service.validate_options` checks values right at the API boundary (422 on error), and a test locks in
that **every option the UI can send is actually read by the service**, so the two sides cannot silently drift apart.
*Tested in a real browser* (headless Chromium via Playwright, 2026-12-07, see changelog): golden path verified
end to end — create project, upload design doc + source zip, run Code review with `no_llm` (no API key
needed), view the completed run's report (findings table, cited code, filtered false positives, MD/JSON/SARIF
export), browse the Policies tab — zero console errors, no bug found. Not yet covered: a real LLM-backed run,
agent mode, dynamic scan/security tests (need `secai_target.yaml`), and small-screen layouts.

## 3.10. Summary of safety boundaries throughout

| Layer | Mechanism |
|---|---|
| Input to the LLM | Every artifact wrapped in `<artifact>`, `UNTRUSTED_NOTE` in every system prompt |
| Output from the LLM | Always forced through a Pydantic schema, no hand-written parser, bounded retry on schema mismatch |
| AI-generated code (module 5a) | Must pass `validate_test` (AST allow-list) before running, always inside Docker unless explicitly overridden with `--sandbox none` (with a warning) |
| Probe/Scenario (module 5b) | Always data (method/path/header/body, 4 fixed operations), executed by secai itself — AI does not write/run code at this step |
| Network | A Docker `--internal` network for every real-HTTP mode (5a `http`, 5b) — no internet route |
| Limits | Request/probe/round/step counts are always finite constants recorded in source, with tests locking the values |
| Agent mode | Tools are an allow-list; the file tool is confined to the project directory; `http_request` accepts only a path and goes through `docker exec` into exactly the target container; step/token/time ceilings; only `submit_result` remains once a ceiling is hit |
| Model conclusions | Cited lines must actually exist (`verify_evidence`); `confirmed` requires a trace matching the real file (`trace_check`); "examined" requires an actual read pass (`ledger`); fabricated ids/paths are rejected |
| Third-party data | Only copied from projects with a license that permits it, kept unmodified under `third_party/` with its LICENSE; credited in `THIRD_PARTY_NOTICES.md`; copyleft and non-open-source licenses are never copied |
| Secrets | Any detected secret is always redacted in the report; API keys stay only in memory, never returned |

## 3.11. Self-audit: secai scans its own source code

A security tool must withstand its own test. Running `secai review secai --no-llm` (Bandit + local Semgrep rules, no LLM,
no API cost) on the `secai/` directory produces **39 findings** (3 high, 5 medium, 31 low). Classifying each group:

| Finding | Conclusion | Action |
|---|---|---|
| `B613 trojansource` ×2 (high) — `ledger.py`, `trace_check.py` | **Real bug.** Regexes were written using `\uXXXX` string literals, but the file ended up storing **14 actual bidirectional/invisible control characters** (including U+202E, the reversal character used in the Trojan Source attack style). The regex still ran correctly, but the text a human reader sees differs from the text actually executed | Replaced with escape strings; a full-repo scan now finds no such character; test `test_no_bidirectional_or_invisible_characters_in_source_files` prevents recurrence |
| `B608` / `sql-string-formatting` — `store.update_run` | A column name is interpolated into a SQL statement via an f-string. Currently only called internally with fixed names, so not yet exploitable, but fragile | Added an allowed column list (`RUN_COLUMNS`), an unrecognized name raises `ValueError`; a test locks in a SQL snippet |
| `B314` XML parsing — `parse_junit` | A JUnit file generated by **AI-written code** inside the sandbox, so not fully trustworthy. `ElementTree` does not resolve external entities, but could still be hit with an entity "bomb" | Limited to 5 MB and rejects any DTD before parsing (`MAX_JUNIT_BYTES`) |
| `B108` `/tmp` ×3 — `security_test.py`, `http_target.py` | False positive: the path is *inside* a single-use container | Unchanged, noted here |
| `B608` — `requirements.py` | False positive: the word "select" appears in a prompt string, not SQL | Unchanged (tried adding `# nosec`, but it landed inside a string and broke the prompt, so it was reverted) |
| `B404/B603/B607` ×30 | Accepted: calls to `git`, `docker`, `semgrep`, `bandit` using an **argument list, not a shell**; the command path is decided by the tool itself, not by input | Unchanged |

A regression gate (`test_bandit_reports_nothing_of_high_severity_in_secai_itself`) keeps Bandit from reporting any high-severity issue on `secai/`.
What the self-audit does **not** replace: the web app's lack of authentication (intentional for local use), the Docker access rights of
whoever runs it, and running on untrusted code; these three concerns are handled by design, in sections 3.9 and 3.10, not by bug fixes.

---

*This document supports Chapter 3 of the capstone project report. Detailed experimental results: see README.md "Current Results" and
Chapter 4 (experiments). Rationale behind design decisions, comparison with related work: see related_work.md.*
