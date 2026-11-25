# Project 3 Proposal — Applying AI to Software Security Testing

**Proposed title:** Building an LLM-assisted software security testing pipeline:
security requirements, design review, threat modeling, source code/PR review, and vulnerability confirmation via testing.

**Relation to the graduation thesis:** Project 3 builds the foundation (tooling, dataset, evaluation method)
on a sample application. The graduation thesis extends this to a real-world/multi-language project, integrates CI/CD,
and evaluates on a larger benchmark.

## 1. Problem statement
- Threat modeling at design time is mostly done manually, depends on experts, or is skipped altogether.
- Traditional SAST (Semgrep, Bandit) is rule-based: many false positives, no context understanding,
  and it misses logic flaws (missing authorization, IDOR, business logic).
- Static warnings don't prove a vulnerability is exploitable; writing security tests by hand is labor-intensive.
- Research questions:
  - **RQ0 (Requirements):** Can AI-generated/suggested policies be verified and are they suited to the project (compared against an expert's manually chosen set: precision/recall of policy selection)?
  - **RQ1 (Design review + threat model):** How many design flaws and threats does the LLM find compared to a human-authored ground-truth list?
  - **RQ-M (Model):** How do results vary across providers/models (Claude, other models, local models via Ollama) in terms of precision/recall, refusal rate, and cost?
  - **RQ2 (Code review):** Does LLM-based code reading reduce SAST false positives and find additional bugs SAST misses? Does PR review correctly recognize bugs that have already been patched?
  - **RQ3 (Security testing):** How many vulnerabilities do LLM-generated tests confirm when actually run,
    and how many tests are valid (fail on the vulnerable build, pass on the patched build)?
  - **RQ4 (Deterministic verification):** Do non-LLM verification mechanisms — evidence checking, an adversarial verifier with a
    source→sink trace, noise filtering, supplementary SAST rules — reduce false positives, and at what recall cost?
  - **RQ5 (Agent mode):** Does letting the model choose its own next step (instead of a single pass) yield better results,
    at what token cost and number of steps, while still preserving safety constraints?

## 2. Objectives and scope
- Build a **web application** called `secai` modeled on the AWS Security Agent, comprising 5 modules: **1. Security requirements → 2. Design review → 3. Threat model (STRIDE) → 4. Code review (codebase and pull request) → 5. Findings (generate and run tests to confirm vulnerabilities)**.
- Policies are managed via a **template library → selection at test time** model: 49 built-in templates (OWASP ASVS 4.0, 16 categories), with the AI generating more in bulk (drafted, reviewed before use), selectable via preset / filter / AI suggestion per project; each run saves a snapshot of the selection. The selected policy is an input to modules 2, 4, and determines which findings get tests generated in module 5.
- Each module has two modes: **single-pass** (default) and **agent** (`--agent`: a tool loop with hard limits on steps,
  tokens, and time; tools are an allow-list; output is still coerced through the same schema). **For module 5 (dynamic scanning),
  agent is the primary mode** (it autonomously probes the attack surface, digs deeper, drives scanning tools itself, and self-confirms); single-pass mode is
  kept as a **deterministic, measurable baseline** for comparison, not replaced.
- Learning from permissively licensed open-source projects (Cloudflare security-audit-skill, Anthropic
  claude-code-security-review, PR-Agent, Gitleaks, OWASP pytm, and ASVS) — some parts copied verbatim, some ported, some
  only borrowed as ideas, recorded in `THIRD_PARTY_NOTICES.md` and `docs/related_work.md` §11; copyleft or
  non-open-source-licensed projects are not copied.
- Scope: a Python/Flask web application; bugs classified by CWE.
- Dynamic testing only runs against the sample application inside a Docker sandbox, never against a real system.

## 3. Theoretical foundation (Chapter 2)
1. Security testing: SAST, DAST, security regression testing; OWASP Top 10, CWE, OWASP ASVS.
2. Threat modeling: STRIDE, DFD, trust boundary, attack surface; risk = likelihood × impact.
3. LLMs: transformer, prompt engineering, structured output, limitations (hallucination, context window).
4. Risks of using LLMs: prompt injection (OWASP Top 10 for LLM), executing AI-generated code, data leakage.
5. Related work: LLMs for vulnerability detection, LLM triage of SAST alerts, LLM-generated tests.

## 4. System design (Chapter 3)
**Architecture:** browser (plain-JS UI) ⇄ FastAPI ⇄ SQLite (policies, project, results) + project folder;
modules run in the background, generated tests run in Docker.
```
 Policy library (49 templates + AI-generated additions, draft → review)
        │  preset / filter / AI recommend  →  selected per project (snapshot on every run)
        ▼
 design.md ─▶ [2] Design review ─▶ design flaws + checklist against the selected policy
           └▶ [3] Threat model  ─▶ STRIDE threats
 source.zip ▶ [4a] Code review: Semgrep+Bandit ─▶ LLM triage, attack surface
 patched.zip ▶ [4b] PR review: diff source↔patched, line-level comments, tracking of fixed bugs
        findings (CWE ∈ selected policy) + threats ─▶ [5] LLM-generated tests ─▶ AST check ─▶ Docker (no network)
                                                      └▶ re-run against the patched build ─▶ test validity
```
- Every LLM response is constrained by a JSON schema (Pydantic) → it is always parseable.
- Prompt injection defense: content under analysis (code, design, PR description) is wrapped in `<artifact>` tags, and the prompt treats it as data;
  fake closing tags inside the content are neutralized.
- The model's conclusions are always checked by deterministic code: quoted lines must actually exist, `confirmed` must have a trace matching a
  real file, "reviewed" requires an actual read pass (coverage ledger), and fabricated ids are discarded.
- PR review: risk tiering, large PRs split into batches, and finding status tracked across pushes (new / still open / resolved).
- PR review: comments are anchored to changed lines (checked against the diff); AI-fabricated bug ids are discarded.
- Safety when running AI-generated code: AST checking, a container with no network/no mounts, non-root user, resource limits;
  only run against the sample application with a harness.
- Tests assert safe behavior → a failure means the vulnerability exists; after patching, the test becomes a regression test.

## 5. Experiments and evaluation (Chapter 4)
- **Data:** `vuln_shop` (10 seeded vulnerabilities + 3 decoys) and `vuln_shop_fixed` (patched version);
  a sample design document with built-in weaknesses. Extension: **OWASP Benchmark for Python, actually run** (SAST only, 220
  files/14 CWEs — see README "Current results"; the infrastructure `scripts/fetch_targets.sh` + `eval/make_benchmark_truth.py`
  has been ready from the start but was only just run). Two new PR-review datasets added (2026-11-23/24): the **OpenSSF CVE Benchmark**
  (121 real CVE pairs from JS/TS projects, 242 PRs built from patched/unpatched commits — 31/40 cases already measured, see
  [chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md) §4.4) and the **Java track** (OWASP BenchmarkJava,
  176 cases, infrastructure done but not yet run because targets have not been fetched).
- **RQ1 — actually run with Gemini 3.8-flash:** threat recall under STRIDE compared against a human-authored ground-truth list (10 design
  flaws + 11 threats) — [eval/ground_truth_design.yaml](../eval/ground_truth_design.yaml),
  [eval/evaluate_design.py](../eval/evaluate_design.py). Results: design flaw recall 0.80 (8/10), threat
  recall 0.82 (9/11) — details and manually reviewed cases in README "Current results".
- **RQ2 — fully measured on both sides, the complete set of 222 PRs (2026-11-17/18):** Precision / Recall / F1, number of decoys falsely flagged — comparing SAST
  only against SAST + LLM, via a dedicated tool (`eval/pr_cases.py`, `run_pr_eval.py`, `evaluate_pr.py`; 222 PRs with ground truth). SAST
  without LLM (222/222 cases): recall 0.54 (0.45-0.62), grounded precision 0.53, clean PRs falsely flagged 0.21, acceptable verdict rate 0.75.
  SAST + LLM, Gemini `gemini-3.5-flash-lite` (219/222 cases; 3 cases were genuine model schema errors, not quota exhaustion): recall
  0.57 (0.48-0.65), grounded precision **0.49** (lower than SAST without LLM), clean PRs falsely flagged **0.32** (markedly higher than SAST
  without LLM's 0.21), acceptable verdict rate 0.74. Details and measurement history on earlier, smaller samples: README "Current results" and
  [docs/chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md) §4.4.3.
- **RQ3 — first measured (2026-11-19, `vuln_shop`, Gemini 3.5-flash-lite, real Docker):** module 4a (review) → module 5a
  (test generation): 8 tests generated, **4/8 valid** (fail on the original build, pass on the patched build: IDOR user deletion, auth bypass via a spoofed
  `X-Forwarded-For` header, mass-assignment privilege self-escalation, stored XSS); 1 failed to catch the bug, 2 had code errors, 1 was
  blocked as unsafe. This confirmed an additional **2/18** ground-truth vulnerabilities via runtime testing, versus 0/18 for module 4a alone.
  Details: [docs/chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md) §4.5. Not yet compared against the human-authored
  reference test suite (`eval/reference_tests.py`), nor repeated to determine variance.
- **Ablation (from related work, see related_work.md):** SAST only → + LLM → + evidence checking → + a second filtering pass; Youden's index and FPR on safe samples; each configuration run ≥ 3 times, reporting mean ± standard deviation.
- **Cost:** tokens, time; comparison across `effort` levels (low / medium / high).
- **RQ4 — partially measured (SAST layer only, no LLM)** on OWASP Benchmark for Python, two samples (development 220 files, held-out
  673 files): the added default CWE-614 cookie rule achieves TPR 1.0/FPR 0; 8 taint rules raise recall (~0.45 to ~0.7)
  but false positives rise nearly as much (Youden's index barely changes), so this is set as a *candidate for LLM filtering*; correcting Bandit's CWE labels for
  `eval`/`exec` makes reporting more accurate but slightly worsens the metrics. Details and how to reproduce:
  `docs/open_source_map.md` §2c. **Candidate rules with LLM added — measured (2026-11-16, same 220-file sample, same day):** SAST
  only Youden's index 0.30 → SAST + LLM Youden's index 0.47 (recall 0.94, decoy FPR unchanged because the LLM retains alerts on CWEs where
  syntax cannot distinguish clean from tainted). **Not yet measured**: the individual value of the verifier, noise filtering, hunter, and ledger with
  LLM in isolation from each other (candidate-rules measurement lumps the other components together) — requires more API quota.
- **RQ5 — not yet measured.** `--agent review` was actually run once on `vuln_shop` (4 steps, ~22k tokens, found 3 logic bugs with
  evidence verified against the correct line); `--agent scan` has run up to 21 steps but has never once managed to submit a complete report before exhausting
  the free tier's API quota. Fixes derived from these incomplete runs (retry, quota exhaustion, bad schema, bloated history) have tests.
  **Milestone scoring framework** (`eval/milestone_scoring.py`, 2026-11-23): 4 milestones entry_point_probed → hypothesis_tested
  → weakness_confirmed → reported_with_evidence for 14/18 `vuln_shop` bugs with a confirmable oracle, layered on top of (not replacing)
  the old binary scoring to better reflect cases where the agent confirms a vulnerability but runs out of steps before
  it can be written into the report. So far only checked against synthetic fixtures, **not yet run on a real agent trace**.
- **Current results:**
  - SAST only: P = 0.64, R = 0.70, F1 = 0.67, Youden's index = 0.03 (2/3 safe samples falsely flagged); missed IDOR, missing authorization, brute-force.
  - Human-authored reference test suite: 7/7 vulnerabilities confirmed on the vulnerable build, 8/8 pass on the patched build
    → the harness and sandbox work correctly, ready to measure AI-generated tests.
- **RQ2 false-positive problem — the majority-vote direction already tried and measured at full scale (research cycle 2026-11-18 → 2026-11-23, see
  `related_work.md` §21-22):** SAST+LLM having worse false positives than plain SAST, when measured on the full 222 PRs, is a known problem of LLM-based
  review in general, not specific to secai (SWR-Bench, arXiv:2509.01494). The most promising direction at the time — **multiple independent detection
  passes followed by majority voting** (Cursor Bugbot reports this as their most effective improvement for exactly this problem, different
  from secai's earlier mechanism: one detection pass plus one separate counter-argument pass per comment, `--verify`) — has now been
  implemented as `--vote N` and measured on the **full 222 PRs** (`--vote 3 --tiered --verify`, 199/222 cases, 2026-11-23):
  recall 0.63 (0.54-0.71) versus 0.57 (0.48-0.65) without voting; grounded precision 0.56 (0.47-0.64) versus 0.49; clean PRs
  falsely flagged 0.23 (0.16-0.32) versus 0.32 — all three metrics improve together at full scale, at the cost of roughly 2.3x the
  token cost (11.6 million in / 539 thousand out, ~55s/case). `vote_merge()`/`review_pr_voted()` already have a `quorum` parameter separate
  from `votes` (a 02/2026 paper, arXiv:2602.18492, whose main experiment is on text-to-SQL rather than security code review,
  argues that unanimous consensus is more reasonable than majority when the cost of a false accept is higher than a false reject — exactly
  the RQ2 situation), but **a custom `quorum` is still not exposed on the CLI**; the per-pass logging infrastructure
  (`--vote-raw-passes-dir` + `eval/quorum_experiment.py`, re-merging majority/unanimous offline without extra
  LLM calls) is done but **data has not yet been collected to compare the two quorum resolution methods**. Details:
  [chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md) §4.4.3.
- **A second ensemble, independent of `--vote` (2026-11-24):** `--verify-rounds`/`--verify-quorum` vote on the
  *counter-argument* step (`--verify`) rather than the detection step — the "Refute-or-Promote" idea (arXiv:2604.19049, not yet verified
  independently beyond its abstract). Written, with unit tests, **not yet measured with a real model**.

## 6. 8-week plan

| Week | Work | Deliverable |
|---|---|---|
| 1 | Finalize the topic with the advisor; read background material (STRIDE, ASVS, LLM for security) | Approved proposal |
| 2 | Run the 3 stages with an API key, fix bugs | First working run (framework already in place ✅) |
| 3 | Compile a ground-truth threat list for the design; add 1–2 sample apps + patched versions | Evaluation dataset |
| 4 | Run RQ1 + RQ2 experiments, tune prompts | Design + code review results table |
| 5 | Run RQ3 experiments, compare against human-authored tests; measure cost by effort | Security testing results table |
| 6 | Finish the web UI (controls for the new options already added, not yet checked in a real browser), trial the PR review workflow on GitHub (the workflow has been rewritten for in-place updates but not yet actually run); prepare the demo | Web app + demo script |
| 7 | Write chapters 1–4 of the report | Draft report |
| 8 | Finalize the report, slides, record a backup demo video | Submission |

## 7. Proposed report structure
1. Introduction: rationale for the topic, objectives, scope, methodology
2. Theoretical foundation
3. System analysis and design
4. Implementation and experiments
5. Conclusion and future work (→ graduation thesis)

References · Appendices: prompts, checklists, ground truth, generated tests
