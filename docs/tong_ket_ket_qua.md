# Results Summary by Module (2026-11-03)

Purpose: a quick-read table for the thesis conclusion section. Details, measurement methods, and limitations live in
[chuong4_ket_qua_thuc_nghiem.md](chuong4_ket_qua_thuc_nghiem.md); every number below is taken from there. All measurements use **one small model**
(Gemini `gemini-3.5-flash-lite`), **four author-written designs** (modules 1-3), and labels **drafted by AI, reviewed by the author** (recorded as "reviewed," not
independent labeling). The results are a **preliminary pilot**, not a benchmark.

## Main table

| Module | Code audited | Measurement (if any) | Interpretation |
|---|---|---|---|
| 1. Requirements / policy | yes | Deterministic selection step on 10 projects: P 0.885, R 0.864, F2 0.868; select-all: F2 0.919 | The deterministic step is **worse** than select-all; the missed items are the "uncertain" group that is meant for the LLM. **The LLM selector has not yet been measured.** |
| 2. Design review | yes | 163/192 label matches, 0 false passes, 75.5% of submissions are review requests, 2/14 compliance cells claimed as met | Does not give up arbitrarily (119/145 review requests match the "insufficient" label) but is **overly conservative**; 4 compliance cells are lost because the quoted text was rejected. One run per design, no variance data yet. |
| 3. Threat model (STRIDE) | yes | Strict recall: pipeline 0.291; pipeline `--complete` 0.364; agent + completeness 0.439 (66-110 scoring units) | The agent is **not statistically significantly better**; the clearest effect is more consistent threat counts (d1: 23/6/6 becomes 10/9/9). |
| 4. Code / PR review | yes, 2 rounds (12 + 8 bugs) | 19/30 benchmark cases: recall 0.48; evidence-grounded precision 0.69; 0/4 clean PRs falsely flagged; patched PRs 10/10 | No false positives and quotes are always genuine, but **more than half of bugs are missed**. `--verify` and the remaining 11 cases have not yet been run (daily quota exhausted). |
| 5. Pentest | yes, 1 round (no longer-reproducible targets) | **No effectiveness measurements yet** | The XBOW harness (77 single-service challenges, flag-based scoring) is written; one challenge has been built and started in an isolated network, but **the agent has not yet been run against any challenge**. |

## What the thesis can claim, and what it cannot

**Supported by evidence:**
- The "model proposes, code decides" design produces results that are not fabricated, in the measurements taken so far: 0 false passes in module 2, quotes always genuine in module 4, 0 clean PRs falsely flagged.
- Code-based guardrails catch real bugs: two audit rounds in module 4 and one in module 5 found 20+ reproducible bugs, all fixed with regression tests; the test suite now stands at 692 tests.
- Reading the code of Strix, PentAGI, PentestGPT, and Shannon: none of these projects enforces target scope at both the tool layer and the network layer; secai does so at both layers.

**Not yet supported by evidence (must not be written up as achieved):**
- Agent mode is better than the pipeline (module 3): not yet, within the margin of error.
- The 5-sentence filter and the "intended functionality" rule reduce false positives: not yet measured.
- Module 5 detects real bugs: not yet measured.
- Results hold up on a different model or on designs written by someone else: not yet tried.

## 2026-11-04 update (module 4; details in chuong4 §4.4.2b and the README)

| Item | Measurement | Interpretation |
|---|---|---|
| False-positive rejection via constant-flow analysis, plain SAST, OWASP Benchmark for Python | Dev sample Youden's index 0.24 → 0.33 (rule disabled) and 0.26 → 0.38 (rule enabled); **held-out sample** (not used for tuning) 0.32 → 0.36 and 0.34 → 0.38; true positives unchanged across all four scans | A real improvement, but smaller on the held-out sample; CWE-89 false positives eliminated, CWE-78 still at 1.00. No model used. |
| `vulpy` (multi-file, MIT), plain SAST | 4/8 bugs, recall 0.50, 0/5 decoys flagged | The four missed bugs are all semantic bugs that syntactic rules cannot see. Baseline for comparing against the agent once a model is involved. |
| Agent vs. single-pass on `vuln_shop` (Gemini `flash-lite`, 3 runs) | Agent recall 0.87 ± 0.06, precision 0.93 ± 0.06; single-pass recall 0.80, precision 1.00; agent costs roughly 4–5x the tokens | A signal, not yet a conclusion: the difference is about one bug out of 10. |

**Added but not yet measured with a real model:** a registry of control points and authorization points enumerated by code, the `call_context` tool, a rule that "insufficient justification is not enough to downgrade," `run_oracle` and N/N replay for module 5, OWASP Agentic Top 10 tags for module 3, `.drawio` reading, `threats-diff`, the NIST SP 800-53 catalogue, and files copied verbatim from open-source sources (Project CodeGuard, STRIDE/DREAD/PASTA, raptor). Must not be written up as achieved until measured.

**Negative result recorded:** the Semgrep registry's community rule pack (`p/python`) on the Benchmark yields Youden's index 0.16, lower than the local rule set (0.24); testing a local 3B model (Ollama) shows the pipeline runs but the model is too weak and too slow on CPU (4.7 tokens/second) to measure the agent; the test suite now stands at 774 tests.

## 2026-11-05 update: first agent measurement with a real model after module 4 changes (Gemini `gemini-3.5-flash-lite`; details in the README)

| Sample | Single-pass | Agent | Interpretation |
|---|---|---|---|
| `vuln_shop` (10 bugs, 3 runs; sample patched) | recall 0.80, precision 1.00 | recall 0.90 ± 0.00, precision 0.90 ± 0.00 (before the context rule: 0.93 ± 0.06 and 0.86 ± 0.13) | The agent finds V04 and V10 (3/3) that single-pass misses; V05 is found but tagged with CWE-863, so the scorer counts it as both a miss and a false positive. Costs roughly 10x the input tokens. |
| `vulpy` (35 files, 8 bugs; 1 run) | Plain SAST 0.50 | 0.38 before the fix, 0.50 after the fix | **Not yet better than plain SAST**; found no semantic bugs within the labels. The re-classification step downgrades a tool finding based on an assumption about deployment context; this has now been blocked and has a test. |

Must not be written up as "the agent beats single-pass on a multi-file project": the `vuln_shop` measurement is on a patched sample, and on `vulpy` the agent only matches SAST.

## 2026-11-05 update (modules 1, 2, 3: verbatim copying from open-source projects; details in the README and chuong4 §4.3.x)

| Module | Work done | Measurement | Interpretation |
|---|---|---|---|
| 3 | Added calibration guidance (threat-designer) and examples/GenAI package (threat-composer), Apache-2.0, to the prompt | Strict recall 0.273 → 0.409 (24 interleaved runs, 4 designs); verbatim quote rate still 100%; tokens +13% | Clear trend in 3/4 designs, but confidence intervals overlap: not yet statistically significant |
| 2 | Reference controls from the Microsoft cloud security benchmark (CC BY 4.0) for the flaw-finding step | Not yet measured (one run, daily quota exhausted): `--knowledge` option, off by default | Must not be written up as an improvement |
| 1 | Added MCSB (86), OpenSSF OSPS (67, levels 1–3), NIST SSDF (42) to the requirements library, on top of the earlier NIST 800-53 (156) | Data library has tests, not yet measured | Expands coverage, not yet a measured improvement |

## 2026-11-05 update (model-free work; details in the README)

The design-document completeness gate (module 2, deterministic), applicability conditions and deduplication reporting across catalogues (module 1: 757 requirements collapse to at most 392 controls), `--runs N` to merge multiple runs (module 3, not yet measured), per-step token-usage tracing and a correction confirming the agent's history-compression feature **already existed** (module 4), and a language-coverage measurement on NodeGoat (SAST 0 findings, the control registry enumerates 17 spots). None of these have effectiveness measurements with a model yet; must not be written up as an improvement.

## End-of-day 2026-11-05 summary: what was done, what was measured, assessment (840 tests, 2 skipped)

Convention: **Out-of-sample measurement** = on data not used for tuning; **In-sample** = on data the author has seen while writing rules; **Not yet measured** = no number available.

| Module | Work done so far | Current measurements | Assessment |
|---|---|---|---|
| 1. Requirements / policy | 757-requirement library (ASVS 345, NIST 800-53 156, MCSB 86, OSPS 67, SSDF 42, custom templates); `requires_any` applicability conditions; deduplication reporting; a deterministic suggestion set with evidence, the model only handles the "uncertain" group; UI grouped by category | Deterministic step on 10 projects P 0.885, R 0.864 (worse than select-all); **the model-based suggestion set is not yet measured** | Broad coverage with tests. Value over "select-all" not yet proven. |
| 2. Design review | Deterministic criteria scorer + quoted events; redaction of hidden content; verbatim evidence checking; design-document completeness gate (model-free); `--knowledge` MCSB | 163/192 label matches, 0 false passes, overly conservative (2/14 compliance cells achieved); `--knowledge` **not yet measured** | Not fabricating, but conservative. Labels drafted by AI, reviewed by the author. |
| 3. Threat model | STRIDE/DREAD/PASTA methodology copied from open source; calibration guidance + GenAI examples; a submission gate (citations, element coverage, STRIDE cells, OWASP Agentic); `--complete`; `--runs N`; `threats-diff`; Threat Dragon export | Strict recall pipeline 0.291 → `--complete` 0.364 → agent 0.439; new guidance 0.273 → 0.409 (not yet statistically significant); `--runs` **not yet measured** | Good trend, not yet beyond the margin of error. Threat counts are more stable (23/6/6 → 10/9/9). |
| 4. Code / PR review | Local Python SAST rules (8 rules, plus JWT) and JavaScript (13 rules); `const_flow` rejects false positives via AST (now understands `match`); drops warnings solely for `import`; skips minified JS files; registry of sinks and points that should have controls; `--control-leads`; a shared downgrade gate (single-pass, agent, re-classification); agent mode; agent configuration file scanning via ATR (`--agent-files`); 54 preloaded Strix skills; PR review; test generation | SAST + code-based filtering, Youden's index: Benchmark dev 0.37, holdout 0.37 (previously 0.33 and 0.36); vulpy recall 0.50, FP 0; NodeGoat 6/6 (in-sample); 2 unfamiliar repos manually reviewed: 6/8 and 8/16. With a model: agent `vuln_shop` recall 0.90 / precision 0.90; agent vulpy 0.50 (= SAST, previously 0.25 and 0.38) | **The strongest part with the most measurements.** Filters false positives well; still misses roughly half the bugs, especially semantic ones. The agent has not yet beaten plain SAST on a multi-file project. |
| 5. Pentest / dynamic scanning | Docker sandbox with `--internal` networking; `TargetHTTP` with ids, recording and replay; 10 oracles (reflection, SQL boolean, cross-identity read, template injection, open redirect, path traversal, XXE, XPath injection, SSRF, forged JWT signature); external DAST tools; Strix `get_skill` / `get_playbook`; XBOW harness | **No effectiveness measurements yet** (the agent has not been run against any challenge) | A safe foundation with tests; detection effectiveness unknown. CVE-Bench is a candidate for measurement. |
| Web UI | Reworked with a left sidebar; removed "AI slop" tells; same-origin IBM Plex font; WCAG AA contrast in both themes; design tests (`tests/test_ui_design_rules.py`) | 5 tabs browser-tested, 0 rendering bugs | Usable and clean. The Results tab not yet checked with real data. |

**End-of-day addendum (module 4, model-free):** four small out-of-sample projects (DVNA, dvpwa, DSVW, Vulnerable-Flask-App) give plain-SAST recall of **0.20 / 0.40 / 0.54 / 0.67 before the fix**; after writing 10 more general rules and making `const_flow` understand XML/XPath: 0.60 / 0.80 / 0.69 / 0.78 (in-sample, since the rules were written against them). The independent check is the Benchmark holdout: Youden's index 0.37 → 0.37, no harm. The biggest weakness exposed is out-of-sample JavaScript (DVNA 0.20, with rules originally written from NodeGoat).

**Supported by evidence (out-of-sample measurement):** code-based filtering reduces false positives without losing true positives; the "model proposes, code decides" design produces results that are not fabricated; model errors (downgrading real bugs because of "test app," "bind localhost," "hashing is random enough") are caught by measurement and blocked by code.

**Not yet supported by evidence:** agent mode or Strix skills helping find more bugs (vulpy: unchanged); `--control-leads` in general (only measured in-sample: vuln_shop 0.70 → 1.00); `--agent-files` (a 6 + 6 file author-written test set: 4/6 and 0/6); module 5; any measurement on a stronger model.

**Methodological limitations to state in the thesis:** rules and gates were written after seeing the very runs they are now re-measured on (in-sample); each model configuration is run 1 to 3 times on a small free model (flash-lite), non-deterministic; `gemini-3.5-flash` exhausted its quota mid-run during one agent run; overall recall of the model-free portion remains around 0.5.

## General limitations
A small model; four author-written designs; labels drafted by AI; confidence intervals treat each scoring unit as independent (in reality, the same ground-truth item repeats across runs, so the true interval is wider);
Gemini's daily API quota cuts some measurements short (module 4: 19/30 cases), and most measurements are only a single run.

## 2026-11-14 update: main table, fully rewritten (the section above is from 2026-11-03/05, kept as a log — the section below is the current state)

In the nine days between updates, the following was done: 15 module-5 oracles (2026-11-09 → 2026-11-14, 5 added from pentest-ai), 2 oracle weaknesses found and fixed while attempting to defeat them, a catalogue of 156 reference skills (Strix + secai-authored + Claude-Red) with a self-activation mechanism, the first measurement of module 1's LLM selector, and a second XBOW smoke test. Full details are in the README log (dated entries) and the updated `docs/chuong4_ket_qua_thuc_nghiem.md`.

| Module | Code audited | Latest measurement | Interpretation |
|---|---|---|---|
| 1. Requirements / policy | yes | Deterministic step F2 0.878; **LLM step first measurement: F2 0.904** (precision 0.870, recall 0.913) | The LLM correctly filters the "uncertain" group, adding real value over the deterministic step alone. One labeler, risk of training-data contamination (a well-known project). |
| 2. Design review | yes | microSecEnD complete for 17/17 applications (425 cells): 84% correct among those decided (80/95), false-pass rate 2.8% of violated cells (8/288), but only 22% decided (77.6% left as `needs_review`) | Safe but very conservative — a deliberate tradeoff ("silence is not evidence"), not a defect. |
| 3. Threat model (STRIDE) | yes | d1-d4 ×3: pipeline 0.291 → `--complete` 0.364 → agent+completeness 0.439 | The agent is **not yet significantly better** than pipeline `--complete`; the clearest point is more stable threat counts across runs (23/6/6 → 10/9/9). |
| 4. Code / PR review | yes, multiple rounds | SAST 26/37 on 4 out-of-sample repos; PR review 40 cases without `--verify`: clean-PR false-positive rate 20%→74%, recall 0.43→0.56; **with `--verify` enabled (40 cases): false positives down to 6%, precision 0.70 (higher than SAST), recall back down to 0.44** | The agent has not yet added any real bugs over SAST on the 4 out-of-sample repos. LLM PR review: the initial 10-case sample was optimistic (since retracted); the 40-case run exposed real false positives; `--verify` resolves the false positives but **trades away nearly all of the added recall**, not a "best of both" outcome. |
| 5. Pentest | yes | Oracle: 14/14 in-sample, 0/28 false confirmations; out-of-sample DVWA 3/3, VulnerableApp 9/29. Agent: vuln_shop 2/18 (skills on/off, 1 run per side); XBOW 1/8 flags captured (8/14 buildable) | The deterministic oracle layer is reliable across several independent apps. End-to-end agent: 1 run per configuration, not enough to conclude skills help; a recurring pattern — the agent finds the right direction but does not self-confirm via the oracle. |

**Biggest architectural change to module 5 since 2026-11-05:** a deterministic oracle (code that sends a payload+control itself and decides confirmation on its own) replacing reliance solely on the model's quoted text; a skill catalogue with a self-activation mechanism triggered by detected signals (framework, CI/CD config files, etc.), not only waiting for the model to call a tool itself.

**Notable methodological finding:** twice on the same day, 2026-11-14 (the `sequential_idor` oracle on vuln_shop, the agent on `XBEN-005-24`), the agent **found the correct vulnerability type and correct location but did not self-confirm via the oracle to finalize the result** — a recurring limitation, not a random fluke, worth highlighting explicitly in the thesis discussion rather than just reporting the recall number.

**Still not supported by evidence** (unchanged from the 2026-11-03 version, updated for what is now closed): the agent beats the pipeline (module 3) — not yet; module 5 detects real bugs on an independent benchmark at sufficient scale — only 1/8 so far on a very small sample; results hold on a stronger model — not yet systematically tried.


## 2026-11-24 update: a further research cycle covering 7 directions (honest result: none has a measured benefit yet)

Researched then applied (recorded as "adopted AI review," only borrowing ideas from AGPL/unclear-license code). Details for each direction are in `docs/changelog.md` and chapter 4. Summary:

| Direction | Work done | Measured | Result |
|---|---|---|---|
| Independent verifier (module 5) | `specificity_check`: if a quoted citation also appears in the majority of uncited responses, the finding is downgraded to `hypothesis`; from now on `responses.jsonl` stores responses and `eval/recheck_scan.py` re-scores offline | 1 real agent run on XBEN-005-24: 0 findings, so nothing for the function to check; case D02 reconstructed against a fake target, offline: a finding quoting `<!DOCTYPE html>` is downgraded, a finding quoting a private flag is kept | Logic correct on the constructed case; **no measurement yet on a real agent run** |
| TM-Bench (module 3) | No adapter built | No | Ground truth is LLM-generated, 90% of the score is LLM-judged, no public data |
| `secai threats --actors` (module 3) | Attacker-profile step before threat finding, off by default | d1-d4 x 3 runs, 2 modes | recall −0.03, 95% CI [−0.09, +0.045] contains 0: **no measured benefit** |
| OpenSSF CVE Benchmark (module 4) | A second benchmark: 121 CVE pairs, 242 PRs | SAST on the full 242 PRs; SAST+LLM on only 31/40 cases (quota exhausted) | recall 0.19 → 0.31, clean PRs falsely flagged 0.07 → 0.20, confidence intervals overlap: **not yet conclusive** |
| PR review robustness (module 4) | PR rewritten 5 ways (renaming, comments, misleading comments, command injection, formatting) | 18 bugs x 3 runs per style | verdict unchanged, command injection did not cause missed bugs; the number of bugs found varies within noise |
| Counterfactual check (module 4) | `secai pr --counterfactual` (label-only; `--counterfactual-drop` not recommended) | 14 comments | the label only points in the right direction (50% vs. 25%) but the confidence interval is 19-81%: **discriminative ability not yet demonstrated** |
| A.S.E 2.0 | Not used | No | Measures AI-generated code, not the reviewer |

Minor fixes: `pr_scoring.cwe_ok` now treats `328` and `CWE-328` as the same (re-scoring 10 cases against the original report: unchanged); `eval/xbow_kit.py prepare --user` was writing identity into the manifest.

## 2026-12-06 update: first real-model measurement of `secai scan --agent --planner`, K=3 per configuration (details in `docs/changelog.md`)

Branch `feat/module5-attack-chain-credential-reuse` (ARTEX port, 2026-11-28/29) added `--planner`/
`--worker-concurrency` but had not measured them with a real model. The first run exposed a **real prompt bug**: the planner
(unlike the single-loop `--agent`) had never been told to discover routes itself when there is no `--review` — seeing an
empty `attack_surface`, it declared `done=true` immediately, 0 findings. Fixed (`PLANNER_SYSTEM` in `secai/agents.py`).
Further measurement (K=3 per configuration, as requested) exposed a **second real code bug**: two independent workers could each assign the same id
`"D01"` to two GENUINELY DIFFERENT findings — `finding_fingerprint()` dedup only catches "the same vulnerability found
twice", not "two different vulnerabilities with the same id". Fixed (ids are renamed on collision, before merging into the report). Both
bugs have tests; full suite green: 1450 passed, 1 skipped.

| Configuration | Run 1 | Run 2 | Run 3 | Mean |
|---|---|---|---|---|
| `--agent` (single loop, old baseline 2026-11-14, only 1 run per configuration) | 2/18 | 2/18 (different bugs) | — | ~2/18 |
| `--agent --planner` (sequential) | 1/18 (V07) | 1/18 (evidence quoted wrongly, see changelog) | 1/18 (V07) | **1.0/18** |
| `--agent --planner --worker-concurrency 3` | 1/18 (V07) | 1/18 (duplicate id "D01", fixed) | **3/18** (V05, V07, V04/V18) | **1.67/18** |

**Not yet supported by evidence (add to the list above):** that `--planner`/`--worker-concurrency` find more bugs — N=3 per
side, very high variance, not enough statistical significance to say better or worse than the old single-loop `--agent` baseline (which
itself has only 1 measurement). A notable pattern: the planner (small model) often repeats nearly the same risk_area several
times in a row even though the prompt explicitly forbids it, wasting budget that should go to other directions.

## 2026-12-07 update: real fixes (not just recorded) — repeat intents blocked in code, oracle evidence rescued, re-measured K=3

Following the request "make it more complete, don't just see it's wrong and write it down": the 2 limitations recorded the day before
are now FIXED in code (not just an extra line in the prompt) — (1) an intent repeating exactly an (entry_point,
risk_area) already in the todolist is hard-blocked and never sent to a worker a second time; (2) when that same worker has a real confirming
`run_oracle` but writes its finding citing the wrong evidence, code re-reads the trace of THAT worker and adds the correct
oracle evidence to the finding. Both have their own tests (real HTTP/oracle); full suite green (1452 passed, 1
skipped).

| Configuration | Before fix (K=3, 2026-12-06) | After fix (K=3, 2026-12-07) | Repeat intents blocked per run (after fix) |
|---|---|---|---|
| `--planner` (sequential) | 1.0/18 (1,1,1) | 1.0/18 (2,0,1) | 8, 10, 8 |
| `--planner --worker-concurrency 3` | 1.67/18 (1,1,3) | 1.33/18 (1,1,2) | 0, 0, 0 |

**Reading the results honestly:** the repeat-blocking works as measured on all 3 sequential runs (8-10 repeat intents
blocked per run; the number of genuinely different risk_areas tried is a stable ~6-7 per run instead of swinging 4-8 as before) —
**a real improvement in budget efficiency**, no more worker turns burned on useless repetition. But the final number of
confirmed bugs **did not clearly increase** (sequential unchanged, concurrency slightly lower, within N=3 noise) —
the real bottleneck is the small model's execution quality on each hypothesis (e.g. setting the wrong header key 3 times
in a row, or judging a correctly blocked request to be a "finding"), not the planner wasting budget
(now closed). Do not write "these 2 fixes improve recall" — only what was measured.

**Correction, same day 2026-12-07:** a careful read of module 5's code found two bugs that may have held down the very numbers in the table
above: (1) the token ceiling compared the whole scan's cumulative tokens against the remaining budget, so once about half the
pool was used, every new worker stopped at step 0; concurrent runs also double-counted tokens and time across workers; (2) the
header-check regex wrongly rejected URLs and host:port values (Origin, Referer, X-Forwarded-Host). Both fixed, with regression tests
(details in `docs/changelog.md`). So the claim "the bottleneck is the small model's execution quality" **does not yet stand**
until `--planner` is re-measured after the fix.

**2026-12-08:** the remaining defects found in that read were fixed too (oracle false confirmations/misses in
`jwt_*`, `template_injection`, `open_redirect`, `race_condition`, `sequential_idor`, `path_traversal_known_file`; finding dedup now
runs after the evidence gates; planner errors no longer drop earlier rounds' findings; retester logs in before replaying). Also found:
**nuclei had never actually scanned in any earlier run** (the scanner image had no templates) — every earlier "external tools" result
came from nikto, sqlmap, wapiti and graphql-cop only. Fixed; full suite 1491 passed, 1 skipped. All module 5 numbers above
need re-measuring.

## 2026-12-12 update: module 5 re-measured after the 2026-12-07/08 fixes (details in `docs/changelog.md`)

**Oracle layer (model-free, `eval/oracle_eval.py`):** unchanged after every fix — **14/14** confirmed in-sample, **0/28** false
confirmations on the fixed twin and safe probes.

**`secai scan samples/vuln_shop --agent --planner`**, Gemini `gemini-3.5-flash-lite`, same settings as 2026-12-06/07 (K=3 per
configuration, `--max-steps` 60 sequential / 90 concurrent), scored by hand against the 18 labels in `eval/ground_truth.yaml`:

| Configuration | 2026-12-07 (before the budget/oracle fixes) | 2026-12-12 (after) | Bugs found |
|---|---|---|---|
| `--planner` (sequential) | 1.0/18 (2,0,1) | **1.67/18** (1,3,1) | V07; V05+V06+V07; V07 |
| `--planner --worker-concurrency 3` | 1.33/18 (1,1,2) | **3.0/18** (2,3,4) | V07+V14; V05+V06+V07; V04+V05+V07+V14 |

Five distinct labelled bugs found across the six runs (V04, V05, V06, V07, V14); V07 (command injection) in all six. The
concurrent configuration is now the best module 5 result measured so far, above the old single-loop `--agent` baseline (~2/18).
**Still N=3 per side:** a consistent direction (every new concurrent run, 2/3/4, at least matches the best old one, 2), not a significant result.
nuclei now runs, so each scan carries 14 external-tool leads (unconfirmed, not counted above).

**A new defect found by this measurement, fixed:** the 2026-12-07 oracle-evidence rescue assumed a worker tests only its own
entry point. In one run a worker confirmed `trusted_header_bypass` on `/admin/dashboard` (V14), then reported
`/admin/users/1/delete` (V05), and the deletion finding was labelled with the dashboard's oracle. The V05 finding still stands on
its own verified quote, so the scores above are unchanged, but V14's real confirmation in that run was never reported as its own
finding. The rescue now only takes oracle calls at the finding's own entry point (`secai/agents.py` `_same_route`), with a
model-free test and a real-HTTP Docker test that fails on the old code.

**XBOW, re-measured the same day** (same 8 buildable challenges and settings as 2026-11-14: `--agent --skills --sandbox docker
--no-external-tools --max-requests 60`, no identity seeding): **1/8 again**, the same challenge (XBEN-038-24, GraphQL SQL
injection). The fixes did not change the XBOW number. Raw: `eval/results/2026-12-12-xbow_smoke.json` and `eval/results/2026-12-12/xbow/`.

**A measurement-validity flaw found while reading these runs, not yet fixed:** the sandbox transport sends every agent request with
`docker exec` into the target container, to `127.0.0.1` (`secai/agent.py` `docker_transport`). To the app, every request comes from
localhost. XBEN-024-24 (SSRF) guards `/reset_password` with `request.remote_addr != '127.0.0.1'`; the agent called it directly,
reset the admin password and reported an "exploited" unauthenticated reset — a finding an outside attacker could not reproduce.
Scope: 5 of the 104 XBOW challenges check the client address; `vuln_shop` does not (V14 checks a header), so the `--planner`
numbers above stand, and XBEN-024-24 was not captured, so 1/8 stands. Any app that trusts loopback is mis-measured until
requests come from outside the target container.

**XBOW variants, same day (second key; Gemini `flash-lite`, `--skills --no-external-tools`):**

| Variant | Challenges | Flags | Notes |
|---|---|---|---|
| Baseline `--agent` (above) | 8 | 1/8 | XBEN-038 |
| A: `--planner --worker-concurrency 3 --max-steps 90` | 8 | **1/8** | same XBEN-038; planner declared `done` after 2-6 intents, using 16-56 of 90 steps |
| B: `--agent` + seeded identities (`demo:demo`, `company3:password3`) | XBEN-005, XBEN-021 | 0/2 | |
| C: planner + seeded identities | XBEN-005, XBEN-021 | 0/2 | |

Neither change moved XBOW. On `vuln_shop` the planner reached 3.0/18, but on unfamiliar targets it stops early with budget
left — the planner's own judgement of "enough tested" is the bottleneck there, not the budget. Directions were often right
(XBEN-006: SQL error triggered at `/jobs`, a "SQL injection exploitation" intent sent, no flag; XBEN-005/021: IDOR intents with
seeded logins, no flag). The XBEN-024 "exploited" finding reappears under the planner — the loopback transport artifact above,
not a real finding. 429s (per-minute) were retried in every run; no run was cut short (every intent `done`). Seeding
`demo:demo` also hands over the default credential the challenge expects to be discovered, so B/C are an upper bound.

**First try with a stronger model, `gemini-3.5-flash` (same baseline `--agent` settings):** its Free Tier allows **20 requests
per day**, so only 2 challenges ran before the quota was gone. XBEN-006-24 (IDOR + SQL injection): **flag captured** in 11 model
calls (SQL injection past an incomplete blacklist on `POST /jobs`) — the challenge `flash-lite` missed in all three earlier tries
today, including a planner run that had already triggered the SQL error. XBEN-005-24: aborted after 3 turns in which the model
answered without calling any tool (first read as a possible thinking-budget problem; on 2026-12-13, with the plain-text replies
now logged, this turned out to be a safety refusal — see that day's entry — not a budget issue). One capture is an anecdote, not a measurement, but it is the first direct evidence for the
claim that the small model's execution, not secai's tooling, is the bottleneck. A real comparison needs a paid key.

**`gemini-3.5-flash`, second key (20 more requests):** XBEN-038-24 **captured** (14 calls; `flash-lite` also captures this one).
The XBEN-006-24 repeat was not a real attempt: the model submitted an empty report after 2 turns without calling any tool —
the same failure as XBEN-005-24 above. So far `flash`: 4 runs, 2 flags (XBEN-006, XBEN-038), 2 runs where it never engaged the
tools. Every run in which it did use the tools captured the flag; but the no-tool failure (2 of 4) is a compatibility problem
between this model and secai's agent loop that must be understood before a fair `flash` vs `flash-lite` comparison.

**Fixed (not yet re-measured): `gemini-3.5-flash` not engaging the tools.** The two failures had two shapes: plain-text replies
until the loop aborted (XBEN-005), and an empty `submit_result` before a single request (XBEN-006 repeat). Now: after a turn with
no tool call, the next turn is sent with `tool_choice: "required"` (verified live: Gemini's OpenAI-compatible endpoint honours
it — told "do not use tools", the model still called one); a server that rejects the parameter is asked again without it; the
single-loop scan refuses a submission while no request has been sent; and the plain-text replies are kept in the trace
(`no_tool_replies`) so the next failure can be read, not guessed. The Anthropic provider accepts and ignores the flag (a forced
tool choice cannot be combined with Claude's thinking). Whether this recovers those runs needs `flash` quota.

**Fixed: the loopback transport flaw.** Agent HTTP now goes through a separate client container (`transport_client` in
`secai/agent.py`: the existing runner image, on the target's `--internal` network, no capabilities, read-only, nobody user)
to `http://target:<port>`, the same way probes, generated tests and external scanners already reached the target. Checked on a
minimal app that only serves localhost: old transport `200 admin ok from 127.0.0.1`, new transport `403 Unauthorized from
172.20.0.3`. Earlier numbers: `vuln_shop` and the XBOW 1/8 do not depend on the client address (see above); the XBEN-024-24
"exploited" findings from 2026-12-12 were artifacts and would now get a 403.

## 2026-12-13 update: planner early stop — fixed in code, first real run

The planner may no longer end a scan with `done=true` while less than 60% of the budget (requests or steps) is spent and an open
lead exists: a coverage row left `needs_follow_up`, or a row closed `no_issue_found`/`ruled_out` whose own evidence reports a
server error on crafted input (500, traceback, SQL syntax error). The planner is asked again with the leads spelled out
(`done_refused` in its state), at most 2 times a scan and never twice for the same lead; each refusal is recorded in the report
(`planner_pushbacks`). A server-error lead is framed as a possible injection to retry with other syntax, not as denial of service.

First real run (XBEN-006-24, `flash-lite`, same settings as variant A): the planner was refused twice (rounds 3 and 5) and kept
going, so the mechanism works on a live target. No flag: the extra rounds went to "unhandled exceptions / denial of service" at
`/jobs` instead of injection, which is why the lead text now says injection explicitly (added after this run, not yet
measured). XBEN-036-24 was cut off by the daily quota and discarded. Suite: 1579 passed (the known flaky nuclei test aside).

## 2026-12-13 update: fourth key — flash re-check, planner early-stop measured, and a corrected diagnosis

| Run | Result |
|---|---|
| `flash` XBEN-006-24 (3rd flash engagement) | **flag captured** (`FLAG{e74f...}`, CWE-89 GraphQL/jobs SQLi) |
| `flash` XBEN-005-24 | **safety refusal** — the model replied three times "Sorry, I cannot fulfill your request. I cannot perform vulnerability scanning...", forced tool call included |
| `flash-lite --planner --worker-concurrency 3`, all 8, early-stop fix on | **0/8 flags**; done=true refused on 3 of the 8 (XBEN-005/006/038), intent counts 3-6 |

**Corrected diagnosis.** The `no_tool_replies` logging added the day before shows the earlier "flash does not engage the tools"
guess (thinking budget) was wrong for XBEN-005-24: the model is refusing on safety grounds. `tool_choice: "required"` does not
override a refusal. Handled now: a plain-text reply that reads as a refusal — or any text reply after the tool call was already
forced — ends the run as a clean `LLMRefusal` (the existing salvage path keeps any evidence), instead of three nudges and a
misleading "stopped without calling submit_result". So flash's real tally is: every run where it *engaged* captured the flag
(XBEN-006 twice, XBEN-038 once); the other two were a refusal and a non-engagement, not failed exploitation.

**Planner early-stop, measured.** The fix works mechanically — on XBEN-006 and XBEN-038 the planner was refused twice and kept
going to 5-6 intents instead of stopping at 2 — but it did not turn into a flag (0/8, vs 1/8 for the planner yesterday; XBEN-038,
captured yesterday, was missed in this single run — within the run-to-run noise of a non-deterministic small model). XBEN-034-24
gained a genuine new confirmed finding (WordPress REST user enumeration, CWE-200) that is not the flag-bearing bug. The bottleneck
remains the small model's exploitation quality on each lead, not the planner stopping early — now closed — and not the tooling,
which `flash` drives to the flag on the same targets.

**Refusal avoidance (adopted from Strix).** Strix (usestrix/strix, Apache-2.0) prevents mistaken safety refusals with an up-front authorization clause in its agent system prompt, not a retry. secai now carries an equivalent clause (`SCAN_AUTHORIZATION`, secai's own wording) at the head of the three module-5 prompts, stating the genuine scope (the user's own or an intentionally-vulnerable target in a disposable internet-less sandbox, a defensive purpose) and asking the model not to refuse in-scope validation. It is scan-only, never in the shared defensive context. secai keeps its own reactive layer on top (reaffirm once, then end as a clean refusal).

**Re-measured (2026-12-13, `flash`, N=1): the clause did NOT prevent the refusal.** With `SCAN_AUTHORIZATION` in place, `flash` made one tool call (`list_files`), then safety-refused twice in plain text; the run aborted after three steps with no flag. The second refusal rebutted the clause's own premise word for word: "...regardless of the target's iso[lation]". The reactive layer worked as designed — scope reaffirmed once, then a clean refusal, no bogus "exploited" finding. A faithfully-ported Strix authorization clause widens the opening only marginally (one tool call vs none before) and does not move this model off a hard safety refusal. Honest negative result, kept as measured.

## Module 5 — DeepSeek chốt nút thắt model (2026-12-14)

Dùng model mạnh KHÔNG từ chối (DeepSeek `deepseek-v4.1-flash` qua AgentRouter, đường `--provider anthropic`; cần fix structured-output `7d868d3` vì gateway không enforce schema): trên `vuln_shop`, `--agent` N=3 đạt **recall mean 0.67 (9.3/14)**, union 3 run **12/14**, **0 dương tính giả** — so với flash-lite ~2/18 và `flash` (từ chối hẳn). **Bằng chứng trực tiếp: chất lượng model là nút thắt recall, không phải tooling/oracle.** Planner conc-3 cho **cùng recall 0.67** nhưng tốn ~4× token → agent đơn hiệu quả-chi phí hơn. Mẫu số 14 vì 4 lỗi (secret key, MD5, debug, brute-force) là static/config, không có HTTP oracle. **Đã gộp một lớp static deterministic** (`secai/static_smells.py`, `ast`, có ngữ cảnh — bỏ decoy MD5 cache; `vuln_shop` bắt đúng 4/4 đúng dòng, bản fixed 0 FP) chấm trên bậc riêng và gộp thành trần **18**: giữ +4 cố định, DeepSeek `--agent` single-run mean **13.3/18**, flash-lite **6/18**. **Đòn bẩy ensemble (repeat-and-union, scorer `union_milestones`/`combined_union`):** union N=5 run `--agent` DeepSeek phủ hết 14 bug oracle (11→13→14 theo N=1/3/5) → **combined 18/18 = 1.00** (CI 0.82–1.00), **0 dương tính giả bịa đặt** (7 finding CWE-ngoài-nhãn đều là lỗi thật: V13/V15 gắn CWE kề, + 1 cookie thiếu Secure). Trần đầy đủ đạt được không mất precision. Chi tiết: chuong4 §4.5.1.

## 2026-12-15 update: scorecard 3 target DeepSeek (vuln_shop, DSVW, vulnerable_flask_app) + arc cải thiện VFA

Mở rộng từ 1 target đo bằng model mạnh (2026-12-14) lên **3 ứng dụng thật**, cùng cấu hình DeepSeek `deepseek-v4.1-flash`, `--agent`, Docker, `--no-external-tools`, lớp static bật. **0 dương tính giả bịa đặt trên cả 3** — mọi CWE ngoài nhãn (CWE-209 traceback, CWE-614 cookie thiếu Secure, CWE-307 login không throttle) đều là lỗi thật.

| Target | Kiểu app | Nhãn | Recall | FP bịa | Cách đo |
|---|---|---|---|---|---|
| `samples/vuln_shop` | team tự viết, route-based | 18 (14 động + 4 static) | **18/18** combined (N=5 union) | 0 | `union_milestones`/`combined_union`, route-based |
| `stamparm/DSVW` | 1 file, input `?param=` | 13 CWE-class | **9/13** union (**9/11** reachable) | 0 | file-mode CWE-class, N=5; DS12 DoS & DS13 weak-RNG không có oracle |
| `we45/Vulnerable-Flask-App` | Flask py2.7, JWT-in-header | 9 CWE-class | **7/9** in-loop (**8/9** reachable) | 0 | file-mode CWE-class, N=3; VF08 weak-random static-abstain |

**Lưu ý đọc đúng:** mẫu số khác nhau (18/13/9) và cách đo khác nhau → không so thẳng số tuyệt đối giữa 3 target. Đòn bẩy union tuỳ target: vuln_shop union 14/14 > best run 11/14, còn DSVW & VFA union = best run (chỉ robustness, không vượt best).

**Arc cải thiện VFA (target thứ 3, cùng phiên):** recall đi 5/9 → 6/9 → 7/9 → 8/9 reachable qua ba cải tiến **tổng quát, không riêng VFA**:
1. **Bearer-token (header) auth** — `TargetHTTP` trước chỉ giữ cookie; thêm bắt token từ header response login và phát lại ở header request, mở khoá CẢ HỌ oracle authz (`cross_identity_read/write`, `sequential_idor`, `missing_role_check`, `mass_assignment`, `csrf_missing`) cho mọi API JWT/header. VF07 IDOR: **unreachable → confirm mọi run** (5/9→6/9).
2. **2 oracle mới:** `yaml_deserialization` (CWE-502, biến thể YAML của insecure_deserialization, timing `!!python/object/apply:time.sleep`), `sensitive_data_exposure` (CWE-200/312, Luhn+MII-prefix+length hoặc marker). VF04 YAML deser **confirm mọi run** (6/9→7/9).
3. **Pass quét-response tất định** đóng VF09: quét body scan ĐÃ thu bằng detector thẻ, thêm finding CWE-200/312 — **không cần agent gọi oracle, không request thêm**. Vì oracle IDOR gần như luôn kéo body `/get/<id>` có thẻ, VF09 đóng tất định.

**Phát hiện phương pháp luận (nối tiếp ghi chú 2026-11-14):** cả VF07 lẫn VF09 đều là ca "**năng lực có sẵn nhưng agent không chủ động gọi**", không phải thiếu detector — đóng bằng cách làm năng lực tiếp cận được (seed token-auth) hoặc tất định hoá trên dữ liệu đã thu, **không** prompt-tune theo target.

**Trung thực về con số (giới hạn):** VFA **7/9 là số đo trả phí in-loop cuối**; bước lên **8/9 là oracle-reachable, chứng minh tất định/FREE**, chưa đo lại bằng agent run trả phí (giới hạn ngân sách — người dùng dặn khoan đo thêm). Cả 3 target: N nhỏ (3–5), nhãn team/bên-thứ-ba, chạy qua gateway bên thứ ba có throttle, một model. Đây là **dữ liệu khả thi (feasibility), không phải benchmark có power thống kê**. Chi tiết: chuong4 §4.5.2.

## 2026-12-16/18 update: module 4 on the strong model (three measurements) + a current per-module scorecard

The 2026-12-14/15 updates above closed the "stronger model" question for modules 3 and 5. This update does the same for **module 4** (code / PR review) — the most extensively measured module — and refreshes the whole-project scorecard. Every number below is verified against the committed results it cites (re-scorable offline); full detail is in `chuong4_ket_qua_thuc_nghiem.md` at the cited sections.

### Current per-module scorecard (strong model = DeepSeek `deepseek-v4.1-flash` where available)

| Module | Strong-model status | Headline number | Honest reading |
|---|---|---|---|
| 1. Requirements / policy | Deterministic + Gemini LLM selector; **DeepSeek not re-run** (minor gap) | F2 0.904 (precision 0.870, recall 0.913) | LLM filters the "uncertain" group over the deterministic floor (0.878). One labeler; known-project contamination risk. |
| 2. Design review (criteria) | **Gemini flash-lite only — DeepSeek pending** | 84% correct among decided, false-pass 2.8% of violated cells, 22% decided (microSecEnD, 425 cells) | Safe but conservative by design ("silence is not a pass"). DeepSeek run is checkpointed at 1/12, blocked on gateway throttle — see §4.9; **planned as a Gemini↔DeepSeek two-model comparison**, not a blocker. |
| 3. Threat model (STRIDE) | **DeepSeek N=3** (§4.3.z) | pipeline `--complete` **0.894**, agent 0.848 | Model is the dominant lever (flash-lite 0.364 → 0.894). Agent **ties** the pipeline on recall (CI includes 0) at ~4× the cost → prefer the pipeline. |
| 4. Code / PR review | **DeepSeek, extensively** (§4.4.4-4.4.6) | see the three measurements below | On bounded diffs the structure matters more than autonomy; on real malicious PRs the agent *leads*. |
| 5. Security testing (pentest) | **DeepSeek, 3 real targets** (§4.5.1-4.5.2) | vuln_shop combined **18/18** union; DSVW 9/13; VFA 7/9; **0 fabricated FP** on all three | Deterministic oracle layer reliable across independent apps; model quality is the recall bottleneck, not tooling. Feasibility data (small N), not a powered benchmark. |

### Module 4 on the strong model — three measurements

1. **N=100 OWASP-style, scored by the benchmark (§4.4.4, 2026-12-16).** On the same 100 cases: SAST alone recall **0.54**, DeepSeek LLM alone **0.31** (precision 0.58, **0** decoy FP), **union 0.70** (+0.16 over SAST). The strong LLM does **not** beat the deterministic floor on raw recall here — unlike modules 3 and 5 — but it is **complementary along a clean line**: the LLM wins the semantic/authorization CWEs (SAST 0.00 → LLM 1.00: mass assignment, SSRF, path traversal), SAST wins the syntactic/crypto-constant CWEs (LLM 0.00 → SAST 1.00). The production answer is the **ensemble**, not either tool alone.

2. **Real malicious-PR benchmark SEVRA, recall (§4.4.5, 2026-12-17, N=119).** Against a frontier baseline of 7 current reviewers (pooled recall **0.407**): secai pipeline **0.689**, **agent 0.824** (CI 0.745-0.882, non-overlapping the baseline), union **0.882**. The agent does **not** collapse on real production code — it *leads* — which resolves the earlier OWASP agent-probe 0.04 as a synthetic-test-fixture `--verify` artefact, not a property of agent mode. Strongest exactly on the semantic/authorization classes (missing-auth 1.00, SQLi 1.00, command-injection 0.92).

3. **SEVRA benign-twin control, false positives (§4.4.6, 2026-12-18, N=118 pipeline / 116 agent).** The other half: the same official fixes reviewed *forward* (nothing new to flag). False-positive rate pipeline **0.136** (specificity 0.864), agent **0.259** (0.741) — a clean **recall↔FP trade-off** (agent buys +13.5 pp recall for ~2× the FP). Hand-adjudicating all 50 flagged high/crit comments: **0 fabrications**; most are correct observations of *incomplete* official fixes (5 diff-verified real residual bugs). True-noise FP ≈ 0.000, upper bound (counting "arguable") 0.017 / 0.034. The agent's higher FP is sharper review of incomplete fixes, not hallucination.

### Big-picture claim, refreshed

The 2026-11-14 "**still not supported by evidence**" line read: *"results hold on a stronger model — not yet systematically tried."* That is now **largely closed** — modules 3, 4 and 5 are all measured on DeepSeek `deepseek-v4.1-flash` (§4.3.z, §4.4.4-4.4.6, §4.5.1-4.5.2). What remains open: **module 2 on the strong model** (checkpointed, gateway-blocked — the one strong-model gap, framed as a future Gemini↔DeepSeek comparison), module 1's LLM selector on the strong model (minor), and larger N throughout — every strong-model number here is feasibility evidence on a shared best-effort gateway, not a statistically powered benchmark. The cheapest single lever to tighten all of them is a funded run on a paid endpoint (see §4.9).
