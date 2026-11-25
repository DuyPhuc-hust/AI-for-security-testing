# secai — AI Security Agent

An agent that supports security across the whole development lifecycle, following the AWS Security Agent model
(requirements → design review → threat model → code review → vulnerability confirmation), using Claude.

| # | Module | Command | What the AI does |
|---|---|---|---|
| 1 | **Security requirements** | `secai requirements [--draft chuan.md]` | Checks the organization's policy set; asks the AI to draft policies from a security standard document |
| 2 | **Design review** | `secai design design.md` | Finds design flaws before code is written, checked against each policy. Input: a file or directory (up to 5 .md/.txt/.docx files/Mermaid-PlantUML diagrams, same limit as AWS); long documents only send the relevant passages (BM25) for each policy, while the design-flaw-finding step reads the document in chunks of ≤60,000 characters and then merges them; citations are still checked against the full text. By default `secai design` uses the `design-review` preset (48 policies with criteria). Hidden content (HTML comments, CSS-hidden elements, Word hidden text, invisible characters) is stripped before the model reads it and is recorded in the summary; every design flaw has evidence checked against the document (a mis-quoted citation is flagged ⚠) |
| 3 | **Threat model** | `secai threats design.md` | Models threats using STRIDE; `--complete`: adds a pass for components/flows without a threat yet and for every applicable-but-empty STRIDE cell (Microsoft SDL 2006 table; up to 40 cells; the model either adds a threat or records a reason per category); designs longer than 60,000 characters are modeled chunk by chunk and then merged (duplicate components/flows/threats are kept once) (add a threat or state why it's not applicable, the remainder is listed, nothing hidden) — **value not yet measured** |
| 4 | **Code review** | `secai review src/` · `secai pr repo --base main --head fix` | Reads code (SAST + LLM), or reviews a specific PR/diff, comments line by line, tracks already-patched issues |
| 5a | **Confirmation tests** | `secai test src/ --fixed fixed_src/ [--mode http]` | Generates exploit tests for each *already-known* issue (from module 4); **`inprocess` mode** (default) uses the Flask test client via `secai_harness.py`; **`http` mode** boots the app in a separate container, on a Docker `--internal` network (no route to the internet), then tests send real HTTP through a client with a request-count limit and logging (requires `secai_target.yaml`); re-runs against the patched version to check the test is valid |
| 5b | **Dynamic scan** | `secai scan src/ --agent` (recommended) · `secai scan src/ --review code_review.json` (baseline) | **The main path is `--agent`** (the agent probes the attack surface itself, digs deeper itself, confirms itself — see "Agent mode" below; it also runs without `--review`); the non-`--agent` mode is a **deterministic, easy-to-measure baseline**, kept for comparison rather than as a replacement. Both share the same goal: finding and **reporting vulnerabilities across the whole attack surface**, not just known bugs: the AI builds a list of probes (plain HTTP data, not code) with a hard numeric cap (default 120 probes total/5 per entry point/800 requests — substantially raised from the first version to dig nearly as deep as a dedicated pentest agent, but still a finite number, not unbounded); secai itself sends those requests inside an isolated Docker network; the AI reads the real responses and then judges vulnerabilities, with evidence, reproduction steps, and a fix. **`--rounds 3`** (default, max `8`): a genuine deepening loop — each round after round 1 **only targets entry points already flagged as suspicious** (it doesn't expand to entry points that came back clean), within the remaining request/probe budget, and stops early on its own as soon as there is nothing left to try even if `--rounds` allows more — this is the main lever for increasing detection depth while keeping a hard cap. Beyond single-step probes, there is also a **multi-step Scenario** (`send`/`extract`/`assert`/`repeat`, up to 16 effective steps/15 repeats) for cases where one request isn't enough — e.g. needing a value from a previous response (a just-created ID, a CSRF token) for use in a later request, or needing a bounded repeated sequence (brute-force probing). Still just data: the AI does not write code, `secai/_scenario_runner.py` is secai's own fixed interpreter, which interprets these 4 operations and sends the requests itself. The optional **`--specialize`** (off by default) splits the first probe-planning pass into **12** specialized LLM calls by vulnerability/technique group — access control, auth/session, injection, **request tampering** (mass assignment/parameter pollution/JWT alg=none), **business logic & race conditions** (coupon reuse, step skipping, races via `repeat`), **SSRF** (only within the isolated sandbox network), **security misconfiguration** (missing security headers, debug banners, exposed config), **CSRF/clickjacking**, **open redirect**, **insecure deserialization/XXE**, **information disclosure**, prompt injection — instead of one generic pass, then merges the results and applies the limit exactly once (`policies/scan_categories.yaml`, groups can be added/edited without touching code) — still just more LLM calls with narrower prompts containing pentest technique knowledge (OWASP Testing Guide), no agent deciding the next step or executing anything new on its own. The report also has a **coverage ledger**: for every (entry point, risk type) that was actually examined, the AI must record the outcome explicitly (`no_issue_found`/`ruled_out`/`not_applicable`/`needs_follow_up`) with evidence — stating clearly *what was checked and by what mechanism it was ruled out*, not just a generic "safe" label. This is detection and reporting, not exploitation (see the "Scope" section below) |

Tests in module 5a assert *safe behavior*: **test fails = vulnerability exists**; after a fix the test passes and
becomes a regression test. Module 5b is a different pipeline: it generates no code, only generates and sends HTTP
data, then interprets the real results into a report. The policy set from module 1 is a shared input for modules 2 and 4.

### Measuring PR review quality (RQ2): `eval/pr_cases.py`, `run_pr_eval.py`, `evaluate_pr.py`

A scoring set for module 4b: a PR with a known-correct answer, runnable by any reviewer, scored deterministically with no LLM needed. The design draws from
ReviewBench (MIT; ported, see THIRD_PARTY_NOTICES.md) and GitHub's article on *grounded* metrics.

```bash
python eval/pr_cases.py --write                                   # (re)generate ground_truth_pr.yaml: 2 PRs from vuln_shop
python eval/run_pr_eval.py --reviewer sast --benchmark --out reports/pr_sast        # baseline that needs NO LLM (222 PRs, ~25 min)
python eval/run_pr_eval.py --reviewer llm --benchmark --sample 40 --out reports/pr_llm \
    --global-args "--provider openai --base-url ... --model ..." --pr-args "--tiered"   # real secai pr, one run per case
python eval/evaluate_pr.py reports/pr_llm --benchmark --baseline reports/pr_sast/evaluation_pr.json   # scoring + regression gate
```

Cases: **`vuln-shop-introduces`** (base = already-patched version, head = `vuln_shop`: a PR introducing 10 bugs, each
exactly on the PR's changed lines — computed from the real diff), **`vuln-shop-fixes`** (the reverse: the reviewer is told about
10 known findings and must state that the PR fixed them, while not reporting new bugs), and **220 PRs from OWASP Benchmark**
(each file is a "file-add" PR: the vulnerable version must be caught, the corresponding safe version is a **clean PR**,
so any comment on it is definitely wrong). Benchmark code (GPL) is never copied: PRs are built at run time from `targets/`.

Scoring method: match by *same file + line within a tolerance of 3 + equivalent CWE*, one-to-one matching so a second comment
about the same bug is a duplicate and counts as wrong; a run that errors or is rejected is **not** counted as "reviewer found
nothing"; a metric with denominator 0 is `n/a`; confidence intervals use the Wilson method. A comment that doesn't match the
answer key isn't necessarily wrong (the answer key may be incomplete), so *precision* is *grounded* (no match = wrong), placed
alongside two definitely-wrong categories: hitting a safe decoy line and commenting on a clean PR. Additional secai-specific
metrics: whether the comment lands on a changed PR line, whether the cited code snippet is real, whether an already-patched
finding is recognized, whether the verdict is acceptable.
Self-check of the scoring set: a "perfect" reviewer (fabricating the exact answer) must achieve P=R=1 and a silent reviewer
must have recall 0 (both have tests).

**Measured, full 222 PRs, 2026-11-17/18 (`--tiered --verify --exclusions default`, Gemini `gemini-3.5-flash-lite`):**

| | SAST without LLM (222/222 cases) | SAST + LLM (219/222 cases - 3 cases permanently fail schema, see `docs/changelog.md`) |
|---|---|---|
| Bugs to catch found | 68/127, **recall 0.54** (0.45-0.62) | 72/126, **recall 0.57** (0.48-0.65) |
| *Grounded* precision | 0.53 (0.45-0.62) | 0.49 (0.41-0.57) |
| Clean PRs flagged | **0.21** (0.15-0.30), 24/112 | **0.32** (0.24-0.41), 35/110 |
| Acceptable verdict | 0.75 (0.69-0.80) | 0.74 (0.68-0.79) |
| Patched finding recognized | recall 0.83 (15/18), precision 1.00 | recall 1.00 (18/18), precision 1.00 |
| Cost | - | 4,988,753 tokens in, 272,120 out, ~25s/case |

**Correct reading:** at a scale far larger than the 40-case sample measured on 2026-11-14 (where `--verify` once brought
false-positive rate down to 0.06-0.18), this full-scale number shows a **noticeably higher** false-positive rate (0.32 vs.
0.21 for SAST alone) - exactly the methodological lesson this project has learned repeatedly: smaller samples tend to look
more optimistic than reality. `--verify` still preserves a real recall gain (0.54→0.57) but does not preserve the low
false-positive rate the 40-case sample once suggested, and *grounded* precision is actually **lower** than SAST alone
(0.49 vs. 0.53) - at this scale the LLM catches a few more real bugs but trades off more false positives, not a clear-cut win.

Limitations to read alongside these numbers: (1) The 220 Benchmark PRs are a *development sample* that the SAST rules
(the CWE-614 cookie rule) were written while already having seen, so the baseline SAST numbers are somewhat optimistic;
the LLM reviewer was not tuned on this sample. (2) Each Benchmark PR has only **one file**, so it doesn't measure how a
reviewer handles multi-file or large PRs; the two `vuln_shop` PRs are the only place that measures recognizing patched
findings and verdicts on multi-line changes, so that part rests on just **two PRs**. (3) There is no LLM judge: a valid
comment outside the answer key is still counted as not matching.

### Review quality (modules 1-4): improvements and sources

The third round of research (Cloudflare, OpenAI Codex Security, Anthropic — see [docs/related_work.md](docs/related_work.md) §11)
brought in the following components. Parts taken directly from other projects are in [`third_party/`](third_party/) with
license and attribution in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Every item has an offline test (simulated LLM);
many items have also been measured further on real models since then — the specific numbers from each measurement are in
[docs/changelog.md](docs/changelog.md).

| Module | Feature | Flag | Source |
|---|---|---|---|
| 1 | 345 **OWASP ASVS 5.0.0** requirements (CWEs mapped through the official mapping table), presets by level `asvs-l1/l2/l3`; stricter catalog checker (duplicate id/title, unverifiable statements, malformed CWE, tags) | `--requirements policies/asvs_5.0.yaml --preset asvs-l1` | OWASP ASVS (CC BY-SA 4.0) |
| 2 | Rules for "what counts as a bug" by domain (web/auth, client, AI/LLM, data isolation, cloud) matched to the relevant part of the design being discussed | `design --guides` | Cloudflare security-audit-skill (MIT) |
| 1 | Coverage of **19 security design flaws** (Tuma et al., arXiv 1906.01961): which flaws have a policy directly checking them, which are only touched on, which have none yet (mapping self-assembled by the team, not yet human-reviewed); exports **OSCAL** (catalog + profile per preset; validated against NIST schema 1.1.2, 0 errors, and compliance-trestle can import both files) | `--preset design-review requirements --flaw-coverage` / `requirements --oscal` | `policies/design_flaws.yaml` |
| 3 | **Catalog gap report**: high-level threats across 113 pytm samples that the model-generated output doesn't yet cover (deterministic, no LLM); option to feed the catalog into the prompt | `threats --catalog` (report is always included) | OWASP pytm (MIT) |
| 3 | **Deterministic, label-free completeness and validity checks** (no LLM): STRIDE table by element type (Microsoft SDL 2006: data flows and data stores get T/I/D, processes get all six, external entities get S/R) reporting which cells have no threat; 5 structural rules rewritten from Threagile's ideas (unencrypted flow, direct access to a data store across a trust boundary, DoS and missing authentication from untrusted sources, data stores holding sensitive data); CWE/CAPEC/MITRE ATLAS/ASVS 5.0 ids in `references` are looked up against the official lists (made-up ids are flagged); every threat's evidence must be a verbatim sentence in the design (⚠ if not found); hidden content is stripped before the model reads it | `threats` (always on; the "Checks by code" section in the report) | Microsoft SDL 2006 (ground-truth table, cited); Threagile (MIT, ideas and rule ids); MITRE CWE/CAPEC (MITRE terms) and ATLAS (Apache-2.0): id tables |
| 3 | **Threat Dragon export**: the threat model is additionally written out as `threat_model.tdmodel.json` (components, data flows, threats attached to the right component; validated against the official Threat Dragon v2 schema, no LLM) | `threats` (always on) | OWASP Threat Dragon (Apache-2.0) |
| 4b | **Second look for PR review**: a separate pass per comment tries to refute it (source→sink trace must match the real code), filtering out known noise; when it can't judge, it's marked "unverified", not enough to block a PR. Measured on 37 PRs (Gemini flash-lite, 1 run): false positives on clean PRs 0.65 → 0.41, recall holds at 0.76; not yet conclusive | `pr --verify --exclusions` | claude-code-security-review (MIT), PR-Agent (MIT) |
| 5b | **Strix playbook for dynamic scanning**: for each bug class, the planner receives *how to test for it* and the judge receives *what counts as sufficient evidence* + *what must be ruled out* (29 Strix skills, read verbatim as reference material; probes remain just data, the raw request/sandbox mechanics unchanged). Adds ~700 tokens per planning pass, ~1,500 tokens for the judge. **Value not yet measured** (needs an API key). With `--agent`: a `get_playbook(category)` tool, only costing tokens when the agent calls it | `scan --skills` (+ `--specialize`, `--agent`), checkbox on the web UI | usestrix/strix (Apache-2.0) |
| 4a | **222 Gitleaks secret rules** (keywords, entropy, allowlist), secrets are always masked | on by default, `--no-secrets` | Gitleaks (MIT) |
| 4a | **Bug-class hunters** (injection, access control, file, crypto, business logic, feature abuse, chained), one pass per class per file | `review --hunt [classes]` | Cloudflare (MIT) |
| 4a | **Adversarial verifier**: one separate pass per finding trying to refute it → `confirmed` / `needs_validation` / `rejected` | `review --verify` | Cloudflare (design) |
| 4a | **Deterministic noise exclusion** (DoS, rate limiting, leaks, ReDoS, log spoofing, test/doc files; `strict` adds open redirect, SSRF) | `--exclusions off\|default\|strict` | Anthropic claude-code-security-review (MIT, rewritten) |
| 4a | **New SAST rules for CWEs with 0% recall**: a cookie `secure` rule (CWE-614, TPR 1.0 / FPR 0 on OWASP Benchmark, always on), 8 Flask taint rules (CWE-22/79/94/601/611/643/90/501) in `rules-candidates/`: recall ~0.45 → ~0.7 but false positives rise correspondingly, so only enabled with an LLM filter or `--candidate-rules on`; Bandit's `eval`/`exec` label changed from CWE-78 to CWE-94. Full numbers at [docs/open_source_map.md](docs/open_source_map.md) §2c | `--candidate-rules on\|off` | written in-house (source rules' licenses don't permit copying) |
| 4a | **Coverage ledger**: each (entry point × bug type) is a unit, pre-seeded as `planned` without needing an LLM, only closed to `covered`/`candidate` once an actual read pass occurs; the report shows a **reviewed/not-reviewed matrix**; incremental re-runs skip parts already covered on unchanged files | automatic; `review --prior-ledger code_review.json` | Cloudflare (MIT, ported) |
| 4a | **Threat-driven review**: each threat from module 3 is cross-checked against the code, reported as "Threat coverage" | `review --threat-model threat_model.json` | OpenAI Codex Security (idea) |
| 4b | **Risk tiering** + specialized reviewers; large PRs are **batched by file** instead of being rejected | `pr --tiered` | Cloudflare (tiering + specialized reviewers); file-batching is an in-house design |
| 4b | **Finding status across pushes**: PR comments are updated in place, reported as new / still open / resolved (fingerprint = file + CWE + cited code line) | `pr --previous review.md`; workflow uses it automatically | PR-Agent (MIT, derived) |
| 4b | **Majority vote across N independent review passes**: a comment is kept only if a majority of passes agree (same file/CWE, line offset ≤3); `--verify`/`--exclusions` run once on the surviving set, not N times. Directly targets the full-scale RQ2 finding that false positives are worse than SAST (see above). Measured on the same 40-PR sample, same seed, baseline vs. `--vote 3` (see `docs/changelog.md`): *grounded* precision 0.47→0.59, false positives on clean PRs 0.58→0.32, recall doesn't drop and actually ticks up 0.49→0.53, token cost ~3.2x - **a more consistent signal than the 15-case pilot, but confidence intervals still partially overlap**, needing the full 222-case scale to conclude with confidence | `pr --vote N` | Cursor Bugbot (idea from a technical blog post, not source code) |
| 4a | **`confirmed` must have a valid source→sink trace**: if the verifier claims `confirmed` but the trace has the wrong path / line / cited code, it's downgraded to `needs_validation` | automatic within `--verify` | Cloudflare `validate-findings.cjs` (MIT, ported) |
| 5→4 | Module 5 results are attached back to each finding (reproduced / not reproduced / test not trustworthy) | automatic in `test` | Codex Security (idea) |

Every reviewer's prompt shares a common ruleset for "what not to report" (`NOISE_RULES`), and `wrap_artifact` disables
fake `</artifact>` tags inside content under review.

### Agent mode (`--agent`)

Every module (except `requirements --draft`) has an additional agent mode: `secai --agent design design.md`,
`secai --agent review src/`, `secai --agent test src/ --mode http`, `secai scan src/ --agent` (no `--review` needed)
(web app: an "Agent mode" checkbox on each module's card). The model decides the next step itself through a tool loop
([secai/agent.py](secai/agent.py)) instead of a single call, then finishes by calling `submit_result` with
the module's exact Pydantic schema — report, SARIF, and web UI stay the same, with an added `*_agent_trace.md/json`
recording each step the agent took.

**For module 5 (`scan`), `--agent` is the recommended path** — this is the strongest mode: the agent **probes the
attack surface itself** (works **without `--review`/module 4**), digs deeper based on real responses, drives its
own tools (`http_request`, `run_scanner`, `run_in_target` with `--shell`) and confirms with real requests itself.
The default mode (without `--agent`) is kept as a **deterministic, reproducible baseline** — for measuring "how much
extra the agent catches compared to the data-only pipeline", not as an inferior choice being discarded. In short:
*agent to dig deep, LLM-mode to measure*.

| Module | What the agent does ([secai/agents.py](secai/agents.py)) |
|---|---|
| recommend / design / threats | reads the document chunk by chunk, looks up policies (`list_policies`/`get_policy`), searches within the document |
| review | runs SAST first, then itself does `list_files`/`read_file`/`grep`, traces data across multiple files, triages each finding and looks for bugs SAST missed; evidence is still checked deterministically (`verify_evidence`) |
| pr | `get_diff`, reads files at the base/head commit, `git grep`; comments must still land on a changed line |
| test | writes tests (can try real endpoints in the sandbox to learn the response shape), secai checks via AST + runs in a container, then the agent **fixes failing/rejected/non-reproducing tests** for up to 2 rounds |
| scan | chooses the next request itself based on the previous response (`http_request`), digs deeper into suspicious entry points, chains values between requests; each request has an id `R01…`, a finding citing a nonexistent id is discarded. By default there is also **`run_scanner`** (the agent itself calls nuclei/nikto/sqlmap/wapiti against the target in the box to extend coverage, then **must re-confirm using `http_request`** for it to count — a finding based only on raw tool output is discarded like a fabricated id). Plus **`--shell`** (off by default): the `run_in_target` tool runs arbitrary shell commands **inside the target container** to inspect the app from within. All of it is locked inside that same isolated box |

Hard constraints remain regardless of the model's own driving: tools are whitelisted; file tools are restricted to
the project directory; `http_request` only accepts a **path** (can't change the host), runs via `docker exec` inside
the target container on the `--internal` network, has a hard request budget (`--max-requests`) and full logging; the
loop is bounded by `--max-steps` (default 30), `--max-agent-tokens` (600k) and `--agent-timeout` (1800s) — once the
cap is hit, the agent can only call `submit_result`; tool results are always wrapped in `<artifact>` (prompt-injection
defense). The agent doesn't run arbitrary code on the host: tests written by the agent still go through the allowed
import list (AST) and the Docker sandbox.

**`scan --agent --shell`** (off by default) is the "use every tool" lever that still keeps a boundary: `run_in_target`
lets the agent run **any shell command**, but via `docker exec` **into exactly the target container** — a container
already on the `--internal` network (no internet, no port published to the host), `--cap-drop ALL`, `--read-only`
(only `/tmp` is writable), `no-new-privileges`. So the commands can inspect/exploit the target *from the inside* but
**cannot touch the machine running secai, cannot reach the internet, cannot cross into another container**; there is
a hard command budget (default 40) and a per-command timeout. This is a spot where secai *deliberately does not* wire
up a host-running exec tool: the one boundary still kept is "AI-driven code does not run on the user's machine", and
`--shell` doesn't break it — it only expands permissions *inside* the sandbox.

### Scope of module 5 (important)

Module 5 takes inspiration from the "penetration testing" category of AWS Security Agent/Continuum, but is
**deliberately narrower**, since this is a defensive-tooling thesis project:
- **Does:** scans the whole known attack surface (not only flagged bugs), reports with real evidence,
  hard request caps, full logging, runs in a Docker network with no internet route, only targets the
  user's own application.
- **Does not:** does not target other people's URLs/systems — everything only runs against a target that
  **secai itself builds and runs inside an `--internal` box** (no internet, no port published to the host),
  it never accepts an external URL. In the default scan core (module 5b, no `--agent`), the AI also doesn't run
  self-generated code: it only proposes request *data*, secai sends it, the AI reads the real result to draw conclusions.
- **External DAST toolset (on by default):** every `secai scan` run also **automatically runs** the full
  nuclei, nikto, sqlmap, and wapiti suite against the same target in that box, merging results into the same report
  ([secai/external_scanners.py](secai/external_scanners.py), [docker/scanner.Dockerfile](docker/scanner.Dockerfile));
  turned off with `--no-external-tools`. Because the target is a **single-use, isolated** instance, even tools with
  aggressive behavior (sqlmap dump, intrusive nuclei templates) only act inside the box before it's destroyed. This
  is a deliberate expansion compared to the first version (which did *not* call external tools); the same boundary
  still holds: only targets built by secai, never an external URL. Tool licenses (several GPL): see
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Detailed reasoning and comparison with AWS Security Agent/Continuum, Strix, and similar projects:
  [docs/related_work.md](docs/related_work.md).
- **Agent mode (`--agent`)**: off by default. With `scan`/`test`, the agent chooses the next request itself and fixes tests itself — meaning the "AI only proposes data" commitments above only hold for the default mode; agent mode replaces them with the hard constraints in the "Agent mode" section (tool whitelist, path-only, `--internal` sandbox, request/step/token budgets). **`scan --agent --shell`** additionally lets the agent run arbitrary shell commands *inside* the target container — more powerful still but locked in that same sandbox (no host access, no internet); there is still **no** exec tool running on the user's machine.
- `JUDGE_SYSTEM`/`ScanFinding.counterevidence` in module 5b (the counter-evidence discipline before reporting a
  finding, calibrating severity against what has actually been proven) is an idea borrowed from a close reading of
  Strix's judgment discipline (`skills/analysis/*.md`), rewritten in our own words — not a new execution capability.

```
secai/
  web.py, store.py, service.py, uploads.py, static/   web app (FastAPI + plain-HTML UI), SQLite, runs modules in the background
  library.py        policy library: catalog, presets, filters
  requirements.py   module 1 (compose / generate / suggest policies)   policy.py   scores policies against code
  design_review.py  modules 2 + 3          pr_review.py   module 4b (diff, line-by-line comments)
  code_scan.py      module 4a             security_test.py   module 5 (test generation, AST check, sandbox)
  llm.py            calls the Claude API (structured output, fallback, prompt-injection defense)
  report.py, cli.py
policies/catalog.yaml       60 policy templates (16 categories, OWASP tags) · policies/presets.yaml: 9 presets
.github/workflows/secai-pr-review.yml   reviews every PR via GitHub Actions
rules/ · docker/            local Semgrep rules · sandbox image
samples/vuln_shop/          a Flask app with 10 deliberately planted bugs — testing ONLY (+ secai_harness.py)
samples/vuln_shop_fixed/    the same app with all bugs patched
samples/design/             sample design document with weaknesses
eval/                       ground truth, human-written reference tests, evaluation scripts
tests/                      ~1000 tests (simulated LLM, no API cost)
docs/de_cuong.md            thesis outline + plan
```

## Web app

```bash
.venv/bin/python -m secai serve            # http://127.0.0.1:8000  (data in ./data)
```

Usage flow: **1 Policies → 2 Inputs → 3 Run modules → 4 Results**.
The **Settings** tab selects the LLM provider (see below).

1. **Policies** — a library of 60 templates. When starting a new test, *select* either by preset (web-app, api, auth-and-sessions,
   data-protection, file-handling, owasp-top10, ai-features, **design-review**, full), by manually ticking filters
   (category / severity / code-design / tag / search), or via **AI recommend** (the AI reads the project's design + code
   then picks suitable templates, with reasons). **The main way to select is by preset** (a requirement bundle, similar
   to how AWS Security Agent enables bundles); *recommend* is a secondary feature, **accuracy not yet measured** (no
   human-verified ground truth yet). Preset `design-review` = every policy applicable to a design (all with pass/fail
   criteria): `secai design d.md --preset design-review`. You can also **Generate with AI** to generate dozens more
   templates from a topic or a security standard excerpt: AI-generated templates are *drafts* and must be approved
   before they can be selected. Save a selection as a *policy set*.
2. **Inputs** — the design document (file or pasted text), source code zip, patch/PR zip (optional).
3. **Run modules** — recommend, design review, threat model, code review, PR review, security tests.
   Runs in the background, each run saves a **snapshot of the selected policies** so results don't change if the
   library changes later.
4. **Results** — the report is shown directly, downloadable as MD / JSON / SARIF.

### LLM providers and API keys

Supports **Anthropic (Claude)** and **OpenAI-compatible** providers (OpenAI, Ollama, vLLM...), using each provider's
official SDK (no multi-provider aggregator library is used, since that would be a larger supply-chain attack target).

- On the web UI: the **Settings** tab (provider, model, base URL, effort, API key, a Test connection button). CLI:
  `--provider`, `--model`, `--base-url`; e.g. Ollama: `--provider openai --model llama3.1 --base-url http://localhost:11434/v1`.
- Keys come from environment variables (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) or are entered in Settings. A key entered
  in Settings is **held only in server memory**, write-only, never returned to the browser, never written to disk;
  stopping the app forgets it.
- Switching provider/endpoint invalidates the key unless a new key is entered at the same time; environment-variable
  keys are never sent to a custom endpoint (blocking a forged request from redirecting the key to another server).
  Base URL: http is allowed only for localhost/private networks, link-local/metadata ranges are blocked. Errors shown
  to the user are all filtered for keys.
- **Gemini:** uses Google's OpenAI-compatible endpoint, so select the *OpenAI-compatible* provider, base URL
  `https://generativelanguage.googleapis.com/v1beta/openai` (a ready-made button exists), model is a Gemini model id
  from [Google's model list](https://ai.google.dev/gemini-api/docs/models), and paste the Gemini API key into
  Settings (on the web UI, environment-variable keys are not sent to a custom endpoint). CLI:
  `OPENAI_API_KEY=<gemini key> python -m secai --provider openai --model <id> --base-url https://generativelanguage.googleapis.com/v1beta/openai review src/`.
  Google's documentation notes this support is still beta; the **Test connection** button tries a nested schema similar
  to the real one to catch problems early.
- Each run saves the provider + model (not the key) so models can be compared with `eval/evaluate.py`.

### Evaluation on external data

Besides `vuln_shop`, there is a file-level scoring mode using **OWASP Benchmark for Python** (1230 tests, each bug paired
with a corresponding safe version). The Benchmark code is GPL-3.0 so it is **not** in the repo:
`scripts/fetch_targets.sh` downloads it at a pinned commit.
SAST-only baseline on a 109-bug + 111-safe-file sample: recall ≈ 0.32, false-positive rate ≈ 0.15 (Youden ≈ 0.17). Details,
reproduction commands, and a map of open-source projects used per module: [docs/open_source_map.md](docs/open_source_map.md).

### Reducing false positives and verifying AI results

Drawn from similar projects (see [docs/related_work.md](docs/related_work.md); no code copied):
- **Deterministic evidence check:** for bugs found by the AI and PR comments, the AI must quote the code line verbatim;
  a tool checks the line is actually in the file, auto-corrects line-number drift, and flags "quoted code not found" if
  the AI fabricated it. Costs no tokens.
- **Second filter pass** (`--second-pass` or a checkbox on the web UI): a separate call, skeptical reasoning, returns
  keep/drop + confidence + reason. The first pass's verdict is kept unchanged so results with/without the filter pass
  can be compared.
- **CWE-based hints** ([policies/cwe_hints.yaml](policies/cwe_hints.yaml)) are inserted into the prompt for exactly the
  CWEs present.
- **Structured threat model:** data flows, trust boundaries, risk scores 1-9, a DFD diagram (Mermaid, generated by code
  from structured data), and a STRIDE coverage matrix pointing out components with no threat at all.
- **Evaluation:** adds FPR on safe code samples, the Youden index (recall − FPR, OWASP Benchmark's scoring method), a
  per-bug table by mode, line-anchor accuracy, and mean ± standard deviation across multiple runs:
  `python eval/evaluate.py reports/run1/code_review.json reports/run2/code_review.json`.

Policy-driven testing: the Security tests module only generates tests for code-review findings whose CWE belongs to
the selected policies.

Security of the web app itself: listens only on `127.0.0.1` and **has no login** (not exposed to the network); rejects
unknown Host headers and any write request missing the `X-SecAI` header (defense against DNS rebinding / CSRF from
another page); zip uploads are blocked against path traversal, symlinks, zip bombs, `.git`; the UI escapes all report
content before display; security tests always run in Docker, the web UI can't disable the sandbox.

## Installation

Requires **Python 3.11 or newer** (the codebase uses generic syntax like `list[str]`/`X | Y` which Pydantic 2.x must
evaluate at runtime — on Python 3.8/3.9 this fails immediately at `import secai.models` with the confusing message
`TypeError: 'type' object is not subscriptable`, unrelated to the actual code; check `python3 --version` before creating
the venv if the machine's default `python3` is an older version, e.g. via pyenv).

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...      # console.anthropic.com
```
The Docker image for module 5 is built automatically on the first `test` run.

## Running

```bash
S=".venv/bin/python -m secai"
$S requirements                                    # module 1: check the policy set (baseline preset)
$S --preset full requirements                      #   or choose another preset (see policies/presets.yaml)
$S --preset design-review requirements --flaw-coverage   #   how many of the 19 design flaws the selected preset covers
$S --preset design-review requirements --oscal           #   export OSCAL catalog + profile
$S requirements --draft docs/chuan_bao_mat.md      # draft policies from a text document -> reports/drafted_requirements.yaml
$S design  samples/design/shop_design.md           # module 2
$S threats samples/design/shop_design.md           # module 3
$S review  samples/vuln_shop                       # module 4a
$S pr /path/to/repo --base main --head fix-branch --known reports/code_review.json   # module 4b
$S test    samples/vuln_shop --threat-model reports/threat_model.json \
           --fixed samples/vuln_shop_fixed         # module 5
$S all     samples/vuln_shop --design samples/design/shop_design.md --fixed samples/vuln_shop_fixed

$S --out reports/baseline review samples/vuln_shop --no-llm      # SAST-only baseline
.venv/bin/python eval/evaluate.py reports/code_review.json --tests reports/security_tests.json
.venv/bin/python -m pytest -q
```

General options: `--model` (default `claude-opus-5-5`), `--effort low|medium|high|xhigh|max`,
`--requirements <file.yaml>`, `--preset <id>`. Module 4b has `--fail-on-request-changes` for CI.

To test a different application in module 5:
- **`inprocess` mode** (default): put `secai_harness.py` in the application's directory (a `DESCRIPTION` string and a
  `setup(tmp_path) -> (client, env)` function); see [samples/vuln_shop/secai_harness.py](samples/vuln_shop/secai_harness.py).
- **`http` mode** (`--mode http`, available on both CLI and web): put `secai_target.yaml` in the application's directory
  (`start`, `port`, `health_path`, `description`, `seed`) and a `requirements.txt`; the app is built into its own
  image and started in a container on a Docker `--internal` network (no route to the internet), tests send real HTTP
  to the app through a client limited by request count (`--max-requests`, default 200) and log every request into the
  report. See [samples/vuln_shop/secai_target.yaml](samples/vuln_shop/secai_target.yaml) and
  [secai_target_start.py](samples/vuln_shop/secai_target_start.py) (seeds the DB then runs the app). Tests are still only
  generated from bugs module 4 already found - this is confirming known bugs over real HTTP, not an agent probing for
  new attack techniques on its own.

## Current results

| Experiment | Result |
|---|---|
| SAST only (Semgrep + Bandit) | TP 7, FP 4, FN 3 — P 0.64, R 0.70, F1 0.67; false positives on 2/3 safe-code samples so **Youden = 0.03** (close to a random guess); missed IDOR, admin without access control, brute-force |
| **SAST only, real OWASP Benchmark for Python** (`scripts/fetch_targets.sh` + `eval/make_benchmark_truth.py`, sample of 220 files/14 CWEs, no API key needed) | TP 28, FP 17, FN 81 on 109 buggy tests + 111 safe tests — P 0.62, R 0.26, F1 0.36, DecoyFPR 0.15, **Youden 0.10**; running this live also found and fixed a bug on the spot: semgrep by default only scans git-tracked files and respects the outer repo's `.gitignore` — any target sitting in a gitignored directory (including the web app's default `data/`!) was being silently skipped entirely by semgrep, with no warning (fixed with `--no-git-ignore`, see commit "Fix semgrep silently scanning zero files..."). Recall is much lower than `vuln_shop` because Benchmark spans 14 diverse CWEs while the local rule set (`rules/python-security.yaml`) only has 7 rules - exactly the "only tested on the team's own app" weakness noted in section 4 of `related_work.md`, now with an external baseline for comparison |
| **SAST + LLM (module 4), real run on the same 220-file OWASP Benchmark, Gemini 3.5-flash-lite (2026-11-16)** | Compared on exactly one external dataset, same day, same rule set (candidate rules auto-enable when LLM is present): **SAST only** recall 0.75, DecoyFPR 0.45, **Youden 0.30** → **SAST + LLM** recall **0.94** (102/109, 7 missed), precision 0.66, F1 0.78, DecoyFPR 0.47, **Youden 0.47** — nearly 1.5x the Youden of SAST alone on data the LLM has never seen before. DecoyFPR doesn't improve (the LLM keeps many SAST alerts on CWE-78/89/94 where syntax alone can't distinguish clean from dirty); 47/47 LLM-only issues cite a real, correct line in the file. Command: `secai review targets/benchmark_sample --resume` with `OPENAI_API_KEY`/`--provider openai --model gemini-3.5-flash-lite --base-url .../v1beta/openai`, scored with `eval/evaluate.py ... --truth eval/ground_truth_benchmarkpython.yaml` |
| **SAST + AI (module 4), real run with Gemini 3.8-flash** | TP 9, FP 0, FN 1 — **P 1.00, R 0.90, F1 0.95, Youden 0.90**; caught an additional IDOR and an unauthorized-admin issue that SAST missed, eliminated all 4 false positives + every decoy; only missed V10 brute-force (a *missing mechanism* bug, with no code line to point to — the kind module 5b catches) |
| Reference tests (human-written, inprocess mode) | 7/7 vulnerabilities confirmed on `vuln_shop`; 8/8 pass on `vuln_shop_fixed` |
| Reference tests, **http mode** (real HTTP, isolated container, real Docker run) | 2/2 vulnerabilities (SQLi, IDOR) confirmed on `vuln_shop`; both pass on `vuln_shop_fixed`; no false positives on safe samples |
| **Dynamic scan (module 5b), real Docker run, `rounds=2`** | scanned 3 entry points (orders, admin delete, products) on `vuln_shop`: correctly detected IDOR and missing admin access control from real responses, round 2 confirmed further through a different identifier so both findings have a **`scale`** (e.g. "2/2 attempts succeeded"); no false positive on `/products` (safe); re-run on `vuln_shop_fixed` found nothing |
| **Dynamic scan — `rounds=3`, genuine deepening loop stops early on its own** | round 2 still had something left to try so it kept digging, round 3's LLM returned empty so it stopped immediately — no additional real requests were sent in round 3 even though `--rounds 3` allowed more |
| **Dynamic scan — missing brute-force protection (CWE-307)** | 6 consecutive wrong logins on `/login`: `vuln_shop` doesn't lock out even once (401×6, flagged as a finding); `vuln_shop_fixed` locks out correctly on the 6th attempt (429), classified as "safe" |
| **Scenario engine (mini-DSL), real Docker run** | IDOR proven via a send→extract→assert multi-step scenario on a real endpoint `/orders/<id>` of `vuln_shop` (extracting the owner id from the real JSON response, comparing it to the logged-in user's ID) — something a single-step probe can't do; `vuln_shop_fixed` has no finding (the ownership check returns 404); a finding citing a nonexistent step id is correctly discarded, same as the probe's anti-fabrication mechanism |
| **Cross-route vulnerability chain, real Docker run** | a scenario uses bob's `user_id`, leaked via IDOR at `/orders/2`, to delete bob's account via `/admin/users/2/delete` (unauthenticated) — a full impact PoC across 2 real routes, not just each vulnerability proven separately; fails on `vuln_shop_fixed` because the leak step is blocked |
| Web app (329 tests, run live on the server) | create project → upload zip → background code review → 15 findings + SARIF; a missing API key gives a clear error |
| Multi-provider, real run with Gemini (not just Claude) | module 4 runs end-to-end with Gemini 3.8-flash via an OpenAI-compatible endpoint; `providers.py` was fixed to use `json_object` + Pydantic validation + retry so it runs reliably with Gemini/DeepSeek/OpenAI, not just Claude |
| **RQ1 (design review + threat model), real run with Gemini 3.8-flash** | Human-written ground truth (not AI-assisted) for `samples/design/shop_design.md`: 10 design flaws + 11 STRIDE threats covering all 6 STRIDE categories — [eval/ground_truth_design.yaml](eval/ground_truth_design.yaml), scored with [eval/evaluate_design.py](eval/evaluate_design.py). Result: **design flaw recall 0.80 (8/10)**, missed "admin panel not network-isolated" and "data not encrypted at rest"; **STRIDE threat recall 0.82 (9/11)**, missed spoofing and tampering on the Shop API → Payment service link (both categories missed only on that one link). Manually reading the model's items that the script didn't keyword-match: most are real findings phrased differently from ground truth (e.g. splitting "admin panel publicly exposed" into a separate Elevation of Privilege threat, or "role claim spoofing" into a separate design flaw) — not false positives; one case exposed that the ground truth's own keyword was too narrow (fixed, see the comment in the file) |
| **RQ3 (security test generation, module 5a), real run with Gemini 3.5-flash-lite, Docker (2026-11-19)** | `secai review samples/vuln_shop` (module 4a, 20 issues) then `secai test samples/vuln_shop --review ... --fixed samples/vuln_shop_fixed` (default Docker sandbox): **8 tests generated, 4 valid** (fail on the original version, pass on the patched version) — IDOR deleting a user, auth bypass via a forged `X-Forwarded-For` header, mass assignment self-promoting to admin, stored XSS in product reviews; 1 test was correct but didn't catch a bug (safe on both versions), 2 tests had code errors (missing import, module blocked by the AST layer), 1 was rejected because the code was unsafe. **Confirmed by runtime an additional 2/18 ground-truth vulnerabilities** (V14 admin dashboard trusting a client header, V16 mass assignment) versus 0/18 from static module 4a alone — exactly what module 5 is expected to do: confirm by actually running, not just reading code |

## Safety

- Module 5 only runs against the user's own application, with real Docker execution: AI-generated tests are always
  checked via AST (import allow-list, forbidding file deletion/exec) before running, and tests are only generated
  from bugs module 4 already found, not an agent freely probing for new attack techniques.
  - `inprocess` mode: no network, no mounting of host directories (code is copied into the container), non-root user, RAM/CPU/process limits.
  - The AST check layer is only a **screening layer, not a security boundary**; the real boundary is the container (no `docker.sock`, internal network, all capabilities dropped, resource limits). `--sandbox none` runs AI-written code directly on the host and requires `--allow-host-exec`.
  - `http` mode: the app runs in a separate container on a Docker `--internal` network (no route to the internet, no
    port published to the host machine); the container running the tests (non-root) can only reach that one container.
    All traffic goes through a Python client with a hard request-count limit (`--max-requests`) that logs every request
    (method, URL, status, timing) into the report; `requests`/`socket`/`urllib.request` imports in AI-generated code
    are forbidden so it can't bypass the client to open its own connections.
- `samples/vuln_shop` deliberately contains vulnerabilities — do not deploy it.
- Code, documents, and PR descriptions are untrusted data: wrapped in `<artifact>`, the prompt forbids following instructions found inside them.
- **When the model refuses** (a safety classifier): the API automatically retries on a fallback model; if still refused,
  only the affected part is skipped and recorded in the report (the file isn't analyzed in code review, the finding
  doesn't get a generated test in security tests), the rest continues running. Every call includes honest context:
  this is a defensive tool, tests only run against the user's own application in a network-isolated sandbox, payloads are harmless.
- Web app: see the Web app section above.
- Source code is sent to the Claude API — only scan code you have the right to share.


## Development history and detailed data

This README now only covers usage and current notes. The full day-by-day history — every measurement, every bug
found and how it was fixed, every design decision — lives at:

- [docs/changelog.md](docs/changelog.md) — the full log (the old README before 2026-11-17).
- [docs/chuong4_ket_qua_thuc_nghiem.md](docs/chuong4_ket_qua_thuc_nghiem.md) — the experimental results chapter of the thesis.
- [docs/tong_ket_ket_qua.md](docs/tong_ket_ket_qua.md) — results summarized by module.
- [docs/related_work.md](docs/related_work.md) — related-work comparison, source of each design decision.
- [docs/de_cuong.md](docs/de_cuong.md) — outline, research questions, plan.
