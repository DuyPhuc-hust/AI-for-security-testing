# Chapter 4 - Experimental results (draft skeleton)

Every number below comes from runs already present in the repo (README "Existing results", `docs/de_cuong.md`,
`docs/open_source_map.md` §2c); no number is estimated. Cells marked **NOT MEASURED** are places that still need to be
run with an API key and then filled in. Each item has a reproduction command so the reader can check it again.

## 4.1 Setup

- Model: Gemini 3.8-flash for the initial small runs, Gemini `gemini-3.5-flash-lite` for the full run over all 222 PRs
  (free tier, daily quota; the larger run previously had to wait for the quota across several days but has now been
  fully measured, see 4.4.3).
- Data: `targets/vuln_shop` (an application written by the team, ground truth written by the author); OWASP Benchmark for Python
  (development sample of 220 files, seed 42; held-out sample of 673 files, seed 7); 222 PRs with ground truth (`eval/pr_cases.py`). Extension
  2026-11-23/24: **OpenSSF CVE Benchmark** (121 real CVE pairs from JS/TS projects, 242 PRs built from patched/unpatched commits —
  §4.4, item "second PR-review evaluation set"); **Java track** (OWASP BenchmarkJava, 176 cases, infrastructure done but not yet
  run because the target has not been fetched).
- Metrics: precision, recall, F1; false-positive rate on safe code (DecoyFPR); Youden = recall − FPR (the scoring method of
  OWASP Benchmark); 95% Wilson confidence interval.
- General limitations to note: (1) the vuln_shop ground truth was written by the team itself; (2) small samples; (3) no
  repeated runs yet to measure the variance of the LLM.

## 4.2 RQ0 - Policy selection and policy-set quality

**Measured portion (mechanical, no LLM):** `secai requirements --audit` (`secai/policy_audit.py`). The wording heuristics are drawn from
requirement-quality literature (ISO 29148, requirement smells by Femmer et al.; the precision of this type of detector
is only around 59%, so this is a **warning to read, not a conclusion**).

| Check | 57 hand-written policies (`catalog.yaml`) | 345 ASVS 5.0 items (verbatim) |
|---|---|---|
| One obligation per requirement | 100% (before: 67%; 16 policies with 2 "must"s now have criteria that list each condition separately so the ID is not split) | 97% |
| No ambiguous words | 92% | 95% |
| States what is checked (number, algorithm, header, standard) | **44%** | 51% |
| ASVS reference records a version | 100% (before the fix: **4%**, 47/49 used the 4.0 numbering without recording it; now recorded as `ASVS 4.0.3 x.y.z`) | 100% |
| Has a CWE code | 100% | 59% |

Traceability against ASVS 5.0 level L1 (70 items): 50 items are covered via a shared CWE, an explicit reference, or `criteria_source`, **3 items have a CWE but no policy matches** (3.5.3 HTTP methods, 4.1.1 Content-Type, 6.2.6 password input field; left out of scope as UI/protocol details), and 17 items have no CWE so they cannot be cross-referenced by CWE (manual cross-referencing is needed). Coverage on the portion that can be cross-referenced: **94%** (before: 36/70, 69%; 8 new policies POL-51..58 closed 13 gaps, `criteria_source` counts as traceability). Warning: 44 policies have criteria (every policy has a design scope; 13 policies are code-only and do not need one because criteria are only used in design review), and none of these 44 has been reviewed yet (`criteria_reviewed: false`).

Limitation: cross-referencing by CWE is an approximation (one policy may cover only part of an item); the wording
warnings are heuristic; this only measures the quality of the policy **text**.

**Deterministic selection first, AI second (`secai/applicability.py`).** Each policy declares `requires_any` (project
characteristics, e.g. jwt, file_upload), `system_types`, and a level (`level`, inferred from severity when left blank: high/critical = 1,
medium = 2, low = 3; levels accumulate like ASVS). The detector scans **all** design documents and every code file
(a keyword dictionary, recording the excerpt as evidence). A policy whose characteristic is found is selected along with evidence;
a policy requiring a characteristic that is not found is "uncertain" and is only then referred to the AI (if there is nothing left to ask, the AI is not called).
On `vuln_shop`: 32 policies selected deterministically, 17 uncertain, and when the level is set to L1 there remain 16 selected + 10 uncertain. The detector
is a keyword dictionary so it can miss things or misfire (e.g. "token" appears in many places); the **precision of this
selection has NOT been measured** against ground truth.

**Testing the detector on 4 public projects** (pygoat, vulpy, httpie, damn-vulnerable-llm-agent; no ground truth yet,
evidence only): the first version selected 41-47 out of 49 policies deterministically, even for `httpie` (a command-line
tool), because of ambiguous keywords ("dump" matches `json.dump` so it matched "backup", "checkout" matches `git checkout` so it matched "payments", "html", "prompt", "order");
those words have been removed. After the fixes (removing ambiguous words; excluding third-party code, tests, docs; removing comments; features and system types must appear in at least 2 files; ignoring negated sentences; system types recognized by direct evidence — a framework import or route is enough for 1 file; excluding compressed files; the word "android" alone no longer means mobile app) on the remaining 57 policies: httpie 23, vulpy 38, pygoat 47, dvla 20, NodeGoat 33, DVWA 44, WebGoat 52, juice-shop 53, vapi 34, InsecureBankv2 23 (previously 18: the Flask backend had only 1 file `app.py` which was missed by the "≥2 files" rule, so the project was wrongly considered mobile-only and 14 server-side policies were unfairly excluded; it is now correctly recognized as mobile + web, and no policy is wrongly excluded); the breadth is still large (many training projects deliberately plant enough bugs that this could be correct; it is unknown without labels). Direction: a *preset* (a requirement bundle, like AWS Security Agent) is the primary selection method; automatic suggestion is an extension, **whose precision has not been evaluated** (tuning without a measurement would be guesswork). The ground-truth
toolkit: `eval/selection_kit.py` (10 projects of different types, a scoring sheet that does not show secai's output to avoid bias,
Cohen's kappa between two raters, precision/recall/F2 against the "select everything" and "deterministic step only" baselines).

**Pass/fail criteria for policies (following the requirement schema of AWS Security Agent).** Each policy may declare
`not_applicable_when` (a condition that the *document* must demonstrate; silence is never "not applicable") and
`compliance_criteria` ("compliant if the design demonstrates... / non-compliant if... / insufficient evidence if..."). Written for 10
policies from the verbatim requirement text and ASVS 5.0 items (`criteria_source`); the audit tool ensures all three clauses are present and **every
number/algorithm in the criteria is present in the source text** (blocking fabricated thresholds); all 10 passed the audit and still recorded
`criteria_reviewed: false` (not yet reviewed at that time; now reviewed, see the Criteria review item). Judging pass (`secai/criteria_judge.py`): one pass per policy, the model only answers
each condition (yes / no / not stated) with a verbatim citation, while the **conclusion is derived by code**: compliant only when every
compliant condition has a citation found in the document; non-compliant only when the violated condition has a citation; not applicable
only when the document demonstrates the condition; everything else is `needs_review`. A citation not present in the document is treated as "not stated".
Before/after measurement tool: `eval/criteria_eval.py` + 4 sample designs written by the team (`eval/design_samples/`, including cases of silence,
not applicable, and clear violation), 48 policies × 4 designs = 192 scored cells, false-pass rate, rate of being sent to `needs_review`,
exact McNemar test. At this sample size only differences of about 10-15 points can be detected; the designs were written by the team itself so this is a pilot.

**Measured values (2026-11-19, Gemini 3.5-flash-lite, `--repeat 1`, compared against `eval/labelling/criteria_labels_A.csv`):**

| Method | Agreement | False-pass | NA-FP | Sent to `needs_review` |
|---|---|---|---|---|
| `--baseline` (requirement sentence only, no criteria) | 0.625 | 0.0 | 0.0 | **1.0** (100%) |
| **With `compliance_criteria`** | **0.776** | 0.0 | 0.0 | 0.833 |

**McNemar (192 paired cells): baseline alone correct on 1 cell, criteria version alone correct on 30 cells, p = 0.0000** - a
statistically significant difference. Neither version produced a false "compliant" (false-pass = 0) in either configuration - matching the design
expectation (the conclusion is derived by code from citations, not judged by the model itself). The baseline sent 100% of cells to
`needs_review` because there was no specific criterion to match citations against - this is precisely why criteria were introduced: it is not
that the baseline model is weak, rather the baseline simply does not have enough information to confidently reach a conclusion. **Limitation:** `--repeat 1` (flip_rate -
run-to-run stability on the same input - cannot be measured); 4 designs written by the team itself; 1 small model.

**Update 2026-11-14 - LLM-based selector, first measurement** (`secai/requirements.py: recommend_policies`, run on
10 labeled OSS projects - `eval/labelling/selection_labels_A.csv`, 1 labeler, not seeing secai's output):

| Method | Precision | Recall | F2 |
|---|---|---|---|
| Deterministic step only | 0.874 | 0.878 | 0.878 |
| Deterministic + treat every "uncertain" item as selected | 0.694 | 1.000 | 0.919 |
| **Deterministic + LLM selects further among "uncertain" items** | **0.870** | **0.913** | **0.904** (95% CI 0.844-0.946) |

The LLM retains nearly all the recall of "select everything" (0.913 vs 1.0) while precision rises from 0.694 to 0.870 - the first
evidence that module 1's LLM layer adds real value. Weak point: category `architecture` recall 0.0 (small sample), `business-logic`
0.64. **Limitation:** 1 labeler (no second independent set of labels yet to compute Cohen's kappa as originally intended by the design);
1 run, small model; all 10 projects are well-known OSS - the risk of training-data contamination was already self-noted from the start in
`eval/selection_projects.yaml`. Reproduction: `python eval/run_llm_selector.py --out ... && python eval/selection_kit.py
score --a eval/labelling/selection_labels_A.csv --selection ...`. Raw results: `eval/results/2026-11-14-llm_selector*.json`.

**Still not measured:** the quality of AI-drafted policies (requires two independent raters); a second independent label set for the selector (currently only
1 person, kappa cannot be computed yet).

#### Review of modules 1–2 (2026-11-02): bugs found and fixed

An independent agent read module 1–2's code and reported 10 items; I independently re-ran items 1, 2, and 3 before fixing them, and all three reproduced. The most serious issue was ways a
policy could be **excluded or passed** without real evidence:

- **A sentence containing exactly the right wording was enough to exclude a policy.** Conditional sentences ("If we ever decide so, the system does not call any LLM"), plans, headings, table rows, questions,
  sentences about a different component ("The marketing site uses no database. The billing service uses PostgreSQL."), or sentences retracted immediately afterward all resulted in `not_applicable`. Now the quoted sentence
  must be a single affirmative statement, and the rest of the design must not contradict it (the feature scanner reads a negation as an absence). The `database` feature dictionary previously did not recognize
  "PostgreSQL"; this has been added.
- **A single easy condition was enough to `pass`.** The model itself listed conditions, so "uses an ORM" made POL-03 `pass` even though the criterion also required "input must never be concatenated into a query string". Now the code splits the
  conditions from the policy's own "Compliant if ..." line (at most 2 conditions per policy, 22 out of 48 policies have 2) and only `pass`es when every condition is covered by an answer with a citation.
- **The engine applied policy exclusion based on a single system-type prompt.** "A nightly scheduled job ... Customers sign in with a password" was classified as `cli`, excluding 17 policies, including POL-12 and POL-30; similarly
  for "mobile". Now if there is login, session, cookie, CORS, HTML, or JWT present, web/API policies are not excluded regardless of what the inferred system type is (a negating sentence like "no login" still does not count).
- Policies without criteria took the model's conclusion verbatim, with no citation and without going through `decide`: now they are always `needs_review` with an explicit explanation. Two vulnerabilities in the report (model-generated text turning into headings, links,
  images, or shifting table columns) and in `requirements --draft` (duplicate IDs, no check, a schema file not in UTF-8 causing a crash, an unfamiliar `category` becoming an invalid OSCAL id) were also fixed.
- Remaining hidden text: titles in link definitions, `alt`/`title`/`aria-label` attributes, white text on a white background, `height:0` with `overflow:hidden`, 1px font size, `d-none`/`hidden`/`invisible` classes.
  Merging long design sections previously lost a second flaw when two flaws shared the same heading; the scoring tool matched keywords as substrings ("git" inside "digital"); `criteria_eval.py` ignored silent cells labeled by only one rater. All fixed.

13 new tests. **Deliberately not fixed:** `quote_in` still accepts a sentence located inside a code block, because a configuration snippet in the design could be genuine evidence. **Not re-measured** with a real model: the new rules make the
system more conservative, so the `pass` and `not_applicable` counts may decrease and `needs_review` may increase compared to the agent runs above.

#### Measuring module 2 with the final scorer (2026-11-02, Gemini 3.5-flash-lite, agent mode, one run per design)

| Design | Matches label | False pass | Policy wrongly skipped | `needs_review` (cautious) | Calls |
|---|---|---|---|---|---|
| d1 | 43/48 | 0 | 0 | 5 | 53 |
| d2 | 38/48 | 0 | 0 | 10 | 80 |
| d3 | 42/48 | 0 | 0 | 4 (and 2 ambiguous cells: POL-01, POL-44) | 79 |
| d4 | 23/48 | 0 | 0 | 25 | 77 |
| **Total** | **146/192 (0.76)** | **0** | **0** | **44** | **289** |

On the same `d3`, Groq `gpt-oss-120b` (fixed pipeline, 49 calls) reached 40/48, also with 0 false passes and 0 wrong skips. **What is measured:** both most costly error types are zero across 192 cells. **What is not yet good:** 164/192 cells (85%) are `needs_review`, while the labels say that 123/192 (64%) genuinely lack sufficient evidence; the gap lies mostly in `d4` (25 "not applicable" policies not excluded, because a quoted sentence like "no users, no login and no network access" does not share words with each policy's topic) and in POL-03, 06 (labeled `compliant`, no longer `pass` because of the "cover every condition" rule). **Limitation:** one run per design so the run-to-run variance is not yet known; the labels were AI-drafted and accepted by the author; Groq was only run on one design.

#### Module 2 in agent-first mode: system facts and handling of rejected answers (2026-11-02, Gemini 3.5-flash-lite, agent mode, one run per design)

**Change** (following a round of research in `related_work.md` item 14): the agent records system facts with citations (`secai/design_facts.py`); code checks each fact (verbatim sentence, a single affirmative statement, has no negation, matches the correct topic, and nothing elsewhere in the design contradicts it) and then itself evaluates each policy's `requires_any` and `system_types` to decide which policies do not apply; an excluded policy consumes no model calls. In addition, a rejected answer is given a clear reason (with the nearest real sentence) and is given one retry, restricted to the same conclusion type already stated the first time.

| Design | Matches label (before → after) | False pass | Policy wrongly skipped | `needs_review` (before → after) | Calls (before → after) |
|---|---|---|---|---|---|
| d1 | 43 → 44/48 | 0 | 0 | 43 → 42 | 53 → 95 |
| d2 | 38 → 37/48 | 0 | 0 | 45 → 46 | 80 → 97 |
| d3 | 42 → 41/48 | 0 | 0 | 38 → 39 | 79 → 97 |
| d4 | 23 → 40/48 | 0 | **2** (POL-51, POL-53) | 38 → 17 | 77 → 60 |
| **Total** | **146 → 162/192 (0.76 → 0.84)** | **0** | **0 → 2** | **164 → 144 (85% → 75%)** | **289 → 349** |

**What is measured:** the entire improvement is in `d4`, the design describing a command-line tool (9 → 30 "not applicable" policies; the agent recorded four valid facts, including `is_command_line_tool`). In `d1`, `d2`, `d3` (user-facing applications) the facts excluded nothing and the match rate changed within ±1 cell, meaning the new mechanism **does nothing wrong where there is nothing to do**, as intended by the design. There was no false pass across all four designs. The cost: **+21% calls**, and two policies excluded that the labels say apply (POL-51 HTML output encoding, excluded via the "command-line tool" fact; POL-53 business-process ordering for the same user, excluded because the design states there are no users). Both have plausible evidence and I think the `insufficient` label is too strict, but according to the label the author accepted, these are two wrong exclusions, and the label was not changed to match the result.

**A bug found through real measurement.** An early version of the retry loop produced a false `pass` in `d4` (POL-08): an answer of "not applicable" was rejected, the model was asked again and switched to "compliant", citing the same sentence "no network access" to prove "all traffic uses TLS" (a vacuous truth). The retry loop is now only allowed to fix the same conclusion type already stated the first time; the next run no longer had a false pass. One detection does not prove every variant has been blocked. In addition, my original mapping table where "no database" implied "no data storage" and "no users" implied "no business rules" wrongly excluded 5 policies when simulated on `d4`; both mappings have been removed.

**Limitations, stated clearly:** (1) `d4`, the only design with an improvement, was run twice in full with the final code: 40/48 then 39/48, with the same four valid facts, the same two excluded policies (POL-51, POL-53), no false pass in either run (60 and 72 calls); a third repetition was stopped because the daily quota ran out, so there is no result for it. `d1`, `d2`, `d3` were only run once each, so their run-to-run variance is not yet known, and module 3 shows that variance can be large; (2) the improvement is only on one design, so it cannot be generalized to every kind of system; (3) the `ENABLED_BY` and `ABSENCE_WORDS` mapping tables were AI-drafted, not yet reviewed by the author; (4) the labels were AI-drafted and accepted by the author, so matching the labels is not an independent accuracy measure; (5) 75% of cells are still `needs_review`, so the problem is not yet solved: most of this lies in policies that need positive evidence the design does not state. A number that should be read alongside the labels: 121/192 cells (63%) are labeled `insufficient`, so a reasonable minimum for `needs_review` is around 63% rather than 0%; the system's remaining slack is only about 12 percentage points. Hence a `requires_facts` selector for each policy could only reduce this by at most that much, and it has not been built.

## 4.3 RQ1 - Design review and threat modeling

> The first table below (0.80 / 0.82) comes from an early scorer and is kept only for history; it is superseded by the measurements that follow — the 2026-11-02 run with the corrected scorer, and, at the end of this section, a strong-model remeasurement (DeepSeek, N=3) that is the current headline figure for RQ1.

| Metric | Result |
|---|---|
| Design flaw recall | 0.80 (8/10); missed "admin panel not network-segmented", "no encryption at rest" |
| STRIDE threat recall | 0.82 (9/11); missed Spoofing and Tampering on the Shop API → Payment service link |

Ground truth: `eval/ground_truth_design.yaml`; scoring: `eval/evaluate_design.py`. Items the model reported that the script did not match by
keyword were read manually: most are genuine findings, phrased differently from the ground truth. Discussion: both missed points lie on the same
link, suggesting a weakness in how the model handles outbound flows to external services. **Needs verification with more than one design.**

**The figures above need to be remeasured.** They were computed with `eval/evaluate_design.py` prior to 2026-11-02. That version read even verbatim quotes from the design
(so a threat quoting the exact sentence containing a keyword would count as a hit), did not require the correct STRIDE category, and let one reported item match multiple ground-truth items at once. A
Tampering threat about a CDN script containing the words "spoofed", "repudiation", "xss" was enough to be counted as hitting four ground-truth items, giving a recall of 0.36 from a single threat. The
fixed version only reads the title and description, requires the correct STRIDE category, counts each item only once, excludes items whose evidence is not in the design, and rejects ground-truth items
with no matching keyword. The true recall with the new tool may be lower than 0.82, and by how much is not yet known.

#### Measuring module 3 on four designs (2026-11-02, Gemini 3.5-flash-lite, 5 runs per design, final code)

Ground truth: `eval/ground_truth_threats/` (22 items for `d1`–`d4`, AI-drafted, accepted verbatim by the author). Scoring: `eval/evaluate_design.py`, aggregated with `eval/summarize_repeats.py` (20 runs, 2–3 calls per run).

| Metric | Result |
|---|---|
| Strict recall (correct STRIDE category matching ground truth), per repetition | 0.27, 0.23, 0.27, 0.27, 0.27 (mean 0.26) |
| Recall counting correct threats with a different STRIDE category | 0.55, 0.50, 0.45, 0.55, 0.36 (mean 0.48) |
| High-confidence items (design states the weakness outright, 8 items × 5 runs) | strict 0.40, **counting other categories 0.85** |
| Medium / low confidence items | 0.20 / 0.31 (counting other categories) |
| "Stated" / "omission" items (something the design does not say) | 0.61 / 0.25 (counting other categories) |
| Never found across 5 runs | 6/22: D1-T02, D1-T04, D1-T06, D1-T07, D2-T05, D4-T02 (mostly omission) |
| Threats per run | d1 3–6, d2 1–9, d3 7–10, d4 1–4; verbatim evidence in the design: no fabricated threats |

**Reading this result:** the model finds **most of the weaknesses the design states outright** (0.85 when STRIDE category is not required) but almost never infers **what is missing** (omission, 0.25). The gap between 0.40 (strict) and 0.85 (lenient) shows the main loss is disagreement over the *category* of STRIDE between the model and the ground truth (is BOLA classified as Elevation of Privilege or Information Disclosure, is a non-expiring token Spoofing or Elevation of Privilege), not missed threats; the categorization needs to be revisited by the author. Strict recall is stable across repetitions (0.23–0.27) but individual designs vary widely (e.g. d3: 3, 1, 4, 3, 3 out of 8), and one separate run on an intermediate build gave as many as 22 threats for `d2` compared with 1–9 across the repeated runs: **do not use the number from a single run**.

**A bug found through real measurement.** The first run showed that the completion step made the model "explain away" 94/106 (89%) STRIDE cells with reasons not present in the design, including reasons that contradicted the design (saying internal services "authenticate via an internal mechanism" while the design says they call each other over HTTP). Now every reason must be accompanied by a sentence from the design (matched word for word), refer to the correct element, state what the reason asserts, and not itself contain a sign of the weakness (HTTP, plaintext, MD5); `quote_in`'s 10%-word tolerance is not enough to exclude a cell. Result: across 20 runs, 121 reasons were accepted and 303 (71%) were rejected, leaving 2–6 elements per run in `unaddressed`. **Limitation:** one small model, 4 designs written by the author, 22 ground-truth items (the four highest-confidence items are all in `d3`), keyword matching by word stem so differently phrased findings are still missed, and the 0.80 and 0.82 figures at the start of 4.3 belong to a different design with different ground truth, so they are not directly comparable.

#### Review of module 3 (2026-11-02): bugs found and fixed

An independent agent read module 3's code and reported 14 items; I independently re-ran the main items (1, 2, 3, 4, 12) before fixing them, and all five reproduced.
The most notable issue was bugs that made a gap appear covered:

- **Substring matching:** "a threat whose name contains the element's name" so "Payment API Gateway" counted for "API", "Feedback form" counted for "DB" ("db" is contained in "feedback");
  a threat on the "User -> Web" flow counted for both endpoints. Now matching is only by full name (dropping the parenthetical part, splitting lists like "Web, API"), and a flow's threat only counts for that flow.
- **Element type guessed from keywords:** "login page" became a data store (contains "log"), "Payment service" became an external entity, so the per-element STRIDE table was wrong. Threat Dragon, pytm, and
  Threagile all let the modeler declare the type; now the model declares `element_type` and `is_log`, and regex is only a fallback that also uses the whole word. Log stores now also get Repudiation.
- **The model deleting its own gaps:** a line "No threat identified for ..." written by the model was accepted into `uncovered_elements`; now only the completion step (invoked by code) writes to `ruled_out`.
- **Merging long design sections** kept the first value, so a flow "encrypted" in the first part hid "unencrypted" in the second part, silencing the `unencrypted-communication` rule; now the weaker statement is kept and the discrepancy is recorded.
- Duplicate threat ids, `unaddressed` being empty when `--complete` is not run, structural rules falsely flagging "health check" (contains "health") or "discard" (contains "card") and staying silent about a password crossing a boundary when encryption is "unknown",
  a "non-public subnet" region being treated as untrusted.
- Threat Dragon export silently dropping a flow with an unusual endpoint, assigning a threat to the first component when the name is empty, duplicate ids; an empty design still reaching the model; a name containing a line break creating its own heading and link in the report.
- The scoring tool (mentioned above).

20 new tests: 10 in `tests/test_threat_checks.py` (name matching, element type, log store, cells excluded by code, merging, id and `unaddressed`, rules, prompt, markdown), 5 for Threat Dragon export, 4 for the scoring tool, 1 for empty designs and non-UTF-8 files. Performance with 5,000 components: 17.6 seconds (after the first fix, due to a nested loop) down to 1.7 seconds.
**Not yet fixed:** `quote_in` treats a sentence inside a document's code block as a design statement (low severity, noted). **Not yet re-measured** with a real model after these changes.

### 4.3.x Module 3: knowledge copied verbatim from threat-designer and threat-composer, A/B (2026-11-05, Gemini `gemini-3.5-flash-lite`)

**Purpose.** To measure whether including in the prompt (a) the calibration guidance of awslabs/threat-designer, (b) 12 example threat sentences, and (c) the GenAI threat pack (only when the design mentions a language model) of awslabs/threat-composer, both Apache-2.0 and copied verbatim, increases module 3's recall. This is background text only: every threat still requires a sentence copied verbatim from the design, checked by code.

**Setup.** Four designs `eval/design_samples/d1..d4` (22 ground-truth items), `secai threats --complete` (one pass plus the completion step), 3 runs per design per mode, alternating on and off (`--no-knowledge`), same model and same day; scored by `eval/evaluate_design.py` (strict recall: same STRIDE letter and enough keywords).

| Mode | Strict recall | Wilson 95% | Threats per run | Elements without a threat | Verbatim quotes | Tokens in / out per run |
|---|---|---|---|---|---|---|
| Off | 18/66 = 0.273 | 0.18–0.39 | 3.8 | 58 | 46/46 | 5.7k / 2.7k |
| On | 27/66 = 0.409 | 0.30–0.53 | 5.2 | 39 | 62/62 | 6.4k / 3.0k |

By design (number of ground-truth items found across 3 runs, on vs off): d1 (7 items) [1,3,2] vs [1,1,2]; d2 (5 items) [1,3,1] vs [0,0,1]; d3 (8 items) [4,4,5] vs [3,3,3]; d4 (2 items) [1,1,1] vs [2,1,1].

**Reading the result.** The improvement trends clearly in three of the four designs, token cost rises by about 13%, quotes remain 100% verbatim. The confidence intervals overlap and the runs are not independent (the same ground-truth items repeat), so this is not yet enough to call it statistically significant. d4 is slightly worse (one item in one run). A small measurement with a small model on four designs written by the author.

### 4.3.y `--actors` (attacker-profile step before finding threats) and TM-Bench, 2026-11-24

**`secai threats --actors`** (`secai/threat_actors.py`, idea from RedHatProductSecurity/agentic-threat-modeling,
Apache-2.0, labeled "adopted AI review"; off by default): a step that profiles 8 attacker types first, then finds threats from
the perspective of each attacker; each `Threat` is tagged with an additional `actor` field.

**Measurement** (Gemini `gemini-3.5-flash`, d1-d4 × 3 runs × 2 modes, alternating, one call per run, no `--complete`;
`eval/results/2026-11-24-actors_threats.json`, scored by `eval/compare_threat_runs.py`):

| Mode | Strict recall (22 ground-truth items) |
|---|---|
| Baseline | 0.530 (0.545 / 0.500 / 0.545) |
| With `--actors` | 0.500 (0.500 / 0.409 / 0.591) |

Difference **−0.030, 95% confidence interval [−0.091; +0.045] — contains 0: no measurable benefit** (if a real effect exists it is smaller
than what three runs can detect). The number of threats per run is comparable (27/25/30 vs 27/26/26). The `actor` distribution across
79 threats is concentrated in three categories: insider 41, opportunistic 17, crime 13, negligent 4, competitor 2, supply-chain 2,
apt/hacktivist 0 — the model clusters around a few familiar categories, so this step currently mostly **labels** findings for
report readers rather than broadening the threat-finding perspective. Kept as an optional feature, **not enabled by default and not described as a recall
improvement**. Limitation: one model, one day, 3 runs, ground truth from a single rater, keyword matching by word stem.

**TM-Bench (tmbench.com) — not usable.** Reading the About/Methodology page: no public repo or dataset exists. The
ground truth is a threat model *generated by an LLM* ("synthetic"), 90% of the score is judged by an LLM-judge (Claude Sonnet 4.6), only 10%
(valid JSON) is deterministic — not independent ground truth, so no adapter was written. Module 3 continues to be scored against
`eval/ground_truth_threats` (AI-drafted, accepted verbatim by the thesis author).

### 4.3.z Remeasured on a strong model (DeepSeek `deepseek-v4.1-flash`, N=3, 2026-12-15)

Every module-3 figure above was produced by a small model (Gemini flash / flash-lite). The long-standing
"not yet repeated on another model" limitation is now closed: the design-review module was re-run on a strong
model, DeepSeek `deepseek-v4.1-flash` (AgentRouter gateway, Anthropic SDK path), three repetitions per design
on all four designs, in both the default pipeline (`--complete`) and the agent mode, with the same four designs,
22 ground-truth items, and strict scorer (correct STRIDE letter plus keywords). Re-scoring is reproducible
offline from the committed runs (`eval/results/2026-12-15/m3_deepseek/{complete,agent}/`, scored with
`eval/evaluate_design.py`; the session's own comparison used `eval/compare_threat_runs.py` — both give the
table below).

| Strict recall (correct STRIDE category, 22 items) | run 1 | run 2 | run 3 | mean | threats/run | LLM calls/run |
|---|---|---|---|---|---|---|
| Pipeline `--complete` | 0.864 (19/22) | 0.909 (20/22) | 0.909 (20/22) | **0.894** | ~114 | ~2 |
| Agent + completeness | 0.818 (18/22) | 0.818 (18/22) | 0.909 (20/22) | **0.848** | ~150 | ~6-8 |

**The model is the dominant lever.** From the flash-lite baseline on the identical pipeline, scorer and ground
truth (pipeline `--complete` 0.364, agent 0.439), both conditions jump to ~0.85–0.89 — roughly doubling strict
recall — on the model swap alone, with no change to the prompt, scorer or ground truth. The strong model infers
the *missing* safeguards (the omission category that flash-lite almost never found), not just the weaknesses the
design states outright. The jump dwarfs every prompt/config change measured elsewhere in this section
(`--actors` −0.03 in §4.3.y, threat-knowledge A/B +0.14 in §4.3.x): swapping the model moved recall far more
than any feature did.

**The agent does not beat the pipeline here; they tie on recall.** The agent−pipeline difference is −0.045 with
a bootstrap 95% CI of [−0.091, 0.0] that **includes 0**: no recall advantage for the agent. The clear
difference is cost — the agent emits ~150 threats per run against the pipeline's ~114, for no recall gain, at
~6–8 LLM calls versus the pipeline's ~2 (roughly 4×). On this module the structured pipeline is the efficient
choice; autonomy buys nothing. (One methodological note carried from the detailed record: at N=2 both agent
runs happened to score an identical 18/22, giving a 2-point bootstrap whose CI spuriously *excluded* 0; the
third run corrected it — a live case of this section's own "do not use the number from a single run".)

The full run log, per-run bootstrap, the N=2→N=3 correction, and limitations are in the appendix entry *"The
'another model' limitation closed"* (2026-12-15) at the end of this chapter; one enabling fix is that DeepSeek's
legitimately verbose JSON (~28k output tokens for one `d1` pass) exceeded the Anthropic SDK's non-streaming
ceiling, so `LLM.structured()` gained `SECAI_STRUCTURED_MAX_TOKENS` and streams above the cap (these runs used
64000; the default 16000 path is unchanged). This is feasibility evidence on one capable model, not a controlled
ablation — the flash-lite baseline used an earlier build.

## 4.4 RQ2 - Code review and PR review

### 4.4.1 Code review on vuln_shop

| Configuration | TP | FP | FN | P | R | F1 | Youden |
|---|---|---|---|---|---|---|---|
| SAST only | 7 | 4 | 3 | 0.64 | 0.70 | 0.67 | 0.03 |
| SAST + LLM (Gemini 3.8-flash) | 9 | 0 | 1 | 1.00 | 0.90 | 0.95 | 0.90 |

The LLM eliminated 4 false positives, caught an additional IDOR and an unauthorized admin case; missed a brute-force issue (a
missing-mechanism bug, with no line of code to point to). **Note for the thesis:** the ground truth was written by the team itself so this figure tends to be optimistic.

### 4.4.2 OWASP Benchmark for Python (SAST, no LLM)

| Sample | Result |
|---|---|
| Development sample, 220 files (109 vulnerable + 111 safe) | TP 28, FP 17, FN 81; P 0.62, R 0.26, DecoyFPR 0.15, Youden 0.10 |
| SAST + LLM, same 220 files, Gemini 3.5-flash-lite (2026-11-16; candidate rules auto-enable when an LLM is present) | SAST only on this same rule set: recall 0.75, DecoyFPR 0.45, Youden 0.30 → **SAST + LLM**: recall **0.94** (102/109, 7 cases missed), precision 0.66, F1 0.78, DecoyFPR 0.47, **Youden 0.47** - nearly 1.5 times the Youden of SAST alone. DecoyFPR does not drop (the LLM keeps many SAST alerts on CWE-78/89/94 that syntax cannot tell apart as clean/tainted); 47/47 LLM-only issues cite an actual line that exists in the file |

Reproduction commands: `scripts/fetch_targets.sh`, `eval/make_benchmark_truth.py`, `eval/evaluate.py`; the SAST+LLM configuration uses
`secai review targets/benchmark_sample --resume` with `OPENAI_API_KEY` plus `--provider openai --model gemini-3.5-flash-lite
--base-url .../v1beta/openai`, scored with `eval/evaluate.py ... --truth eval/ground_truth_benchmarkpython.yaml`.

### 4.4.2b Rejecting false positives via constant-flow analysis, the held-out sample, and `vulpy` (2026-11-04, no model calls)

**Purpose.** To test whether a step *decided purely by code* (no model) can reduce SAST false positives without losing real bugs. The analyzer (`secai/const_flow.py`) reads the function containing the dangerous call with a small AST interpreter and only rejects a finding when it can prove every argument of the sink is independent of attacker input along every path; when uncertain, the finding is kept. Applies only to injection-type CWEs.

**Setup.** Two samples from OWASP Benchmark for Python: the *dev* sample (220 files, 109 vulnerable and 111 safe; the SAST rule set was tuned after looking at this sample) and the *held-out* sample (185 files, a different seed, no files in common with the dev sample, never used for tuning; `eval/make_benchmark_truth.py --exclude`). Each sample is scanned once, deterministically, with no model; candidate rules off or on. Youden score = recall − false-positive rate on safe files.

| Sample, candidate rules | TP | FP before → after | Youden before → after |
|---|---|---|---|
| dev, off | 51 | 25 → 15 | 0.24 → 0.33 |
| dev, on | 76 | 48 → 35 | 0.26 → 0.38 |
| held-out, off | 41 | 13 → 9 | 0.32 → 0.36 |
| held-out, on | 62 | 33 → 29 | 0.34 → 0.38 |

**Reading the result.** No true positive was lost on any of the four scans (recall unchanged). The improvement on the held-out sample is smaller than on the dev sample (Youden +0.04 versus +0.09 and +0.12): the held-out figure is the one that should be quoted. By CWE (dev sample, candidate rules on), false positives for CWE-89 drop from 1.00 to 0.00, CWE-94 from 1.00 to 0.75, CWE-78 stays at 1.00 because many safe files are flagged at the `import subprocess` line (Bandit B404), not at the call itself. Dropping Bandit's import-only findings gave further improvement on the dev sample but changed nothing on the held-out sample, so it was not applied. Two remaining causes of CWE-601/22 false positives have been investigated but not fixed: an allow-list check followed by an early `return`, and an all-caps constant from another module.

**Multi-file baseline: `vulpy` (MIT).** Ground truth built by reading `diff bad/X good/X` (`eval/make_vulpy_truth.py`): 8 bugs across 5 `bad/` files, 5 decoys in `good/`; each decoy only asserts "this CWE is absent", and `good/` files that still carry a bug (`libuser.py` still concatenates SQL strings, `vulpy.py` still hard-codes a key and enables debug) are not treated as decoys for those CWEs. SAST alone: found 4/8 bugs, recall 0.50, no decoy false-flagged (0/5), Youden 0.50. The four missed bugs are all semantic bugs (passwords stored in plaintext, unsigned session cookie, username in a path, username overwrite via JSON): that is the part agent mode must compensate for, **not yet measured as there is no model run yet**.

**Limitations.** One run per sample (SAST is deterministic so there is no run-to-run variance, but the finite sample still leaves a wide confidence interval); the dev sample's rules were tuned on it; `vulpy` has only 8 items and the labels come from one reader, with no second person cross-checking; all of this is SAST alone and says nothing about SAST+LLM or agent mode.

### 4.4.2c Agent with a real model after the 2026-11-04 changes (2026-11-05, Gemini `gemini-3.5-flash-lite`)

**Setup.** `secai --agent review` on `samples/vuln_shop` (3 runs per mode, compared against one pass with the same model) and on `targets/vulpy_sample` (35 Python files, 8 bugs, 1 run per configuration; ground truth in 4.4.2b). The free tier is limited to 15 requests per minute; secai waits and retries automatically.

**`vuln_shop` results.** One pass: recall 0.80 ± 0.00, precision 1.00, missed V04 and V10 across all 3 runs, 8–16 thousand tokens in. Agent: recall 0.93 ± 0.06 and precision 0.86 ± 0.13 before adding a rule blocking context-assumption-based reasoning, 0.90 ± 0.00 and 0.90 ± 0.00 afterward; V04 and V10 were found 3/3 times in both; 62–118 thousand tokens in. V05 was found all 3 times but tagged with CWE-863 instead of CWE-862/306/285, so it was scored as both a miss and a false positive; the label was not changed after seeing the result. The authorization-checks score sheet was written after it was already known that V04 and V05 tend to be missed, so this result is on a tuned sample.

**`vulpy` results.** SAST alone 4/8 (recall 0.50). Agent, 30 steps: 0.38 (ran out of steps after reading 23 files). Agent, 90 steps before the fix: 0.38 (self-submitted after 40 steps). Cause: a re-classification step downgraded 28–32 tool findings each time, including a hard-coded key ("a placeholder in a sample application") and `debug=True` ("binds to loopback only"), i.e. reasoning based on assumptions about where the code runs. After blocking those reasons: recall 0.50, 0/5 decoys false-flagged. The agent found none of the semantic bugs in the label set (passwords stored in plaintext, unsigned cookie, username in a path, username overwrite via JSON) in any run.

**Validity threats.** The fix was based on `vulpy`, so this sample is no longer independent for that rule; the three `vuln_shop` runs after the fix were identical, so they provide no more information than one run; only one run per configuration on `vulpy`; a small model; the `vulpy` labels come from one reader and do not list every real issue (missing cookie flags, no brute-force protection); token cost has not been fully attributed to each source (a history-compaction mechanism already exists, `_compact`; roughly 46% is attributable: repeated prompts, tool results, tool definitions, re-classification; the rest requires per-call token counts, which are now logged).

### 4.4.3 PR review (222 PRs with ground truth, non-LLM baseline)

| Metric | Result |
|---|---|
| Bugs found that needed to be caught | 58/119, recall 0.49 (0.40–0.58) |
| Grounded precision | 0.31 (0.25–0.38) |
| Clean PRs flagged | 34% |
| Already-patched finding recognized | recall 0.80 (8/10), precision 1.00 |
| Recall by CWE | 0.0 for 22 (0.11), 79, 90, 501, 601, 611, 643 |

#### LLM reviewer (measured once, small sample)

Gemini 3.1-flash-lite (free tier), 37 PRs scored under all three configurations (a stratified sample of 40 PRs, seed 42; 3 PRs errored due to rate
limiting or an invalid schema so they were **not scored**, and were not counted as "not found"). One run per configuration.

| Metric | SAST | LLM, one pass | LLM + `--verify --exclusions` |
|---|---|---|---|
| Bugs found | 15/29 (0.52) | 22/29 (0.76) | 22/29 (0.76) |
| Grounded precision | 0.33 | 0.54 | **0.69** (0.51–0.82) |
| Clean PRs flagged | 6/17 (0.35) | 11/17 (0.65) | **7/17 (0.41)** |
| Acceptable verdict | 0.76 | 0.70 | **0.81** |
| Tokens in / out | - | 160k / 11k | 261k / 27k (~1.6x) |

Conditional conclusion: a separate counterfactual step per comment keeps recall unchanged and reduces false positives on clean PRs from 0.65
down to 0.41, at a cost of about 1.6x tokens. **Not yet strong enough to assert**: 37 PRs, overlapping confidence intervals, one run, the verifier
is that same small model. All three configurations missed CWE-307, 639, 862 (logic and authorization bugs). A prior run on 10 PRs
gave precision 0.79 for the one-pass LLM, **a deviation from the 0.54 seen on the 37-PR sample**: a small sample gives a misleading conclusion.

Agent loop (`--agent`, 10 PRs, same model): recall 0.79, equal to one-pass mode, but flagged 5/5 clean PRs, ~2.4x tokens
and ~2.5x time; the agent used an average of only 4.3 steps along a fixed path, calling `read_file` once across the 10 PRs (see 4.7).

#### Update 2026-11-14: expanding from 10 to 40 cases (`--tiered`, no `--verify`) - a misleading small sample at first

Retrying with the first 10 cases (`gemini-3.5-flash-lite`, `--tiered`) gave an optimistic result: recall 0.65 vs SAST 0.53, only
1 more clean PR flagged than SAST. Expanding to 40 cases (a different seed, the same 222-PR benchmark, scored fairly on
**the exact same 40 cases** for both SAST alone and SAST+LLM):

| | SAST alone (40 cases) | SAST + LLM, `--tiered` (40 cases) |
|---|---|---|
| Recall | 0.43 (95% CI 0.29-0.59) | 0.56 (0.40-0.70) |
| Evidence-based precision | 0.55 (0.38-0.72) | 0.38 (0.26-0.51) |
| **Clean PRs falsely flagged** | **0.20** (0.08-0.42) | **0.74** (0.51-0.88) |

**The 10-case conclusion must be retracted.** At 40 cases, the LLM still adds real recall (the CIs still partly overlap) but the
false-positive rate on clean PRs rises from 20% to 74% - the CIs on the two sides are almost disjoint, this is a real signal, not
small-sample noise. This measurement **did not enable `--verify`** (a separate counterfactual step for each comment) - the item just
above (the 37-PR sample, 2026-11-05/earlier) showed `--verify --exclusions default` previously reduced false positives from 0.65 to 0.41 while keeping
recall unchanged.

**Same day, run again immediately with `--verify --exclusions default` on the exact same 40 cases (seed 7).** The first run ran out of the daily
quota at case 32/40 (error `429 RESOURCE_EXHAUSTED`, confirmed by a direct test API call - not a code bug);
a provisional scoring on 31 cases gave an more optimistic result (recall 0.51, precision 0.53, false positives 0.18). Rerunning
to a **full 40/40** using a second key - these are the final numbers, superseding the 31-case version:

| | SAST alone (40 cases) | SAST+LLM without `--verify` (40 cases) | SAST+LLM + `--verify` (35/40 cases scored) |
|---|---|---|---|
| Recall | 0.43 | 0.56 | 0.44 |
| Evidence-based precision | 0.55 | 0.38 | **0.70** |
| **Clean PRs falsely flagged** | 0.20 | **0.74** | **0.06** |

**Correct reading:** `--verify` trades away almost all of the added recall (dropping back to 0.44, close to SAST's 0.43) in exchange for
false positives nearly disappearing (6%, lower even than SAST's 20%) and higher precision than SAST (0.70 vs 0.55). This is not "getting both"
as the 31-case version suggested - this is the real trade-off of the mechanism. Cost: 944k tokens in, ~34s/case (versus 740k, time
unknown, without `--verify`). 5/40 cases had a schema error (not counted as "nothing found"). Raw results (overwriting the 31-case
version): `eval/results/2026-11-14-pr_llm_40_verify.json`. Agent mode **has not yet been measured with the verification step**.

#### Update 2026-11-17/18: measuring the full set of all 222 PRs (`--tiered --verify --exclusions default`), replacing the 40-case sample

The 40-case sample above is a fixed subset (seed 7) of this very set of 222 PRs. Re-measured on the **full** 222 PRs (219/222 scoreable;
the remaining 3 cases had a repeated schema error even after the LLM's own 3 automatic retries, not due to running out of quota - a separate
rerun of all 3 was tried, 1 case succeeded, 2 cases failed identically so they are treated as a genuine model failure on those 2 cases):

| | SAST alone (222/222 cases) | SAST + LLM (219/222 cases) |
|---|---|---|
| Bugs found that needed to be caught | 68/127, recall 0.54 (0.45-0.62) | 72/126, recall 0.57 (0.48-0.65) |
| *Grounded* precision | 0.53 (0.45-0.62) | 0.49 (0.41-0.57) |
| Clean PRs flagged | 0.21 (0.15-0.30), 24/112 | 0.32 (0.24-0.41), 35/110 |
| Acceptable verdict | 0.75 (0.69-0.80) | 0.74 (0.68-0.79) |
| Already-patched finding recognized | recall 0.83 (15/18), precision 1.00 | recall 1.00 (18/18), precision 1.00 |
| Cost | - | 4,988,753 tokens in, 272,120 out, ~25s/case |

**The 40-case sample gave a more optimistic conclusion than reality, once again.** At full scale, the *grounded* precision of SAST+LLM is
**lower** than SAST alone (0.49 versus 0.53) and the false-positive rate on clean PRs for SAST+LLM (0.32) is clearly higher than SAST
alone (0.21) - in the earlier 40-case sample (`--verify`, 35/40 scoreable) the corresponding figure was 0.06, a far more optimistic
picture than the final numbers. Recall does rise genuinely (0.54→0.57, CIs still overlap) but not enough to compensate for the added
false positives at this scale - **not a clear-cut win for SAST+LLM** as smaller samples had suggested. This is the third time
in this chapter that a small sample (10 → 37/40 → now 222) gives a more optimistic conclusion than the full measurement; this should be
stated explicitly in the thesis as a methodological finding, not merely as a number.

#### `--vote 3` at the full scale of 222 PRs, 2026-11-23 (same `--tiered --verify` configuration as above, plus majority voting across 3 independent passes)

The "multiple independent detection passes then majority vote" direction (an idea suggested by Cursor Bugbot, not their code) was measured
progressively from a 15-PR pilot (2026-11-18) → 40 PRs with the same seed-7 baseline (2026-11-19) → the **full 222 PRs** (2026-11-20 →
2026-11-23, resumed over several days due to quota: `--vote 3 --tiered --verify` costs ~15 requests/case, about 6-7 times the
500/day quota of a single key for all 222 cases). Final result: **199/222 cases** `ok` (23 genuine schema errors, 0 cases still out of quota),
scored with `eval/evaluate_pr.py reports/pr_vote_full_v2 --benchmark`:

| | SAST + LLM, no voting (219/222, item above) | SAST + LLM, `--vote 3` (199/222) |
|---|---|---|
| Recall | 0.57 (0.48-0.65) | **0.63** (0.54-0.71) |
| *Grounded* precision | 0.49 (0.41-0.57) | **0.56** (0.47-0.64) |
| Clean PRs flagged | 0.32 (0.24-0.41) | **0.23** (0.16-0.32) |
| Acceptable verdict | 0.74 (0.68-0.79) | 0.76 (0.70-0.82) |
| Already-patched finding recognized | recall 1.00 (18/18), precision 1.00 | recall 1.00 (18/18), precision 1.00 |
| Cost | 4,988,753 tokens in, 272,120 out, ~25s/case | 11,576,247 tokens in, 538,830 out (~2.3x), ~54.9s/case |

**Correct reading.** This is the first time all three metrics (recall, precision, clean-PR false-positive rate) all improve relative to no voting at
full scale — unlike the earlier 40-case sample (2026-11-19: precision 0.59 versus 0.56 here — almost unchanged when the sample grows;
recall 0.53 versus 0.63 here — higher, and the confidence interval at n=199 is noticeably narrower than the small sample, more trustworthy). By
CWE, 10/26 groups still have recall 0.00 (CWE-330 weak random keys, CWE-614 cookie flags, CWE-501 trust boundary, CWE-20 input
validation…) — these are configuration/missing-attribute classes of bugs rather than clear injection logic, the next direction for
prompt improvement. 23 schema errors (10.4%) have not been deeply investigated for specific cause — only the generic error message is
available, with no raw output to inspect (from 2026-11-24 onward, `llm.py` has a flag enabling logging of raw output when schema validation fails on the
final attempt, off by default; it has not been rerun yet to collect logs for these 23 cases). **Not yet measured:** a direct comparison of majority
quorum versus absolute quorum on the same 199 cases (the `--vote-raw-passes-dir` infrastructure + `eval/quorum_experiment.py` to recombine
offline, with no extra LLM calls, is already done but has not been run to collect the raw per-pass data).

Raw data: `reports/pr_vote_full_v2/` (199 cases). Reproduction command: `python eval/run_pr_eval.py --reviewer llm --benchmark
--pr-args="--tiered --verify --exclusions default --vote 3" ...` then `python eval/evaluate_pr.py reports/pr_vote_full_v2 --benchmark`.

#### Discussion: a hypothesis-generation bias toward "presence of a bad pattern" over "absence of a safeguard"

Re-running `eval/evaluate_pr.py reports/pr_vote_full_v2 --benchmark` (pure re-scoring of the saved `--vote 3` passes above, no
new LLM calls) prints the full per-CWE breakdown that the paragraph above only summarized. Splitting the 26 CWE groups by what
*kind* of reasoning each one needs — tracing untrusted input to a dangerous sink ("data-flow / tainted-input") versus noticing
that an expected control is *absent* ("configuration / missing-control") — gives:

| CWE group (role) | PRs (n) | Recall | Category |
|---|---|---|---|
| CWE-78 (OS command injection) | 9 | 1.00 | data-flow |
| CWE-89 (SQL injection) | 5 | 1.00 | data-flow |
| CWE-90 (LDAP injection) | 7 | 1.00 | data-flow |
| CWE-611 (XXE) | 8 | 1.00 | data-flow |
| CWE-601 (open redirect) | 8 | 1.00 | data-flow |
| CWE-643 (XPath injection) | 5 | 1.00 | data-flow |
| CWE-502 (insecure deserialization) | 5 | 1.00 | data-flow |
| CWE-94 (code injection / `eval`) | 8 | 0.88 | data-flow |
| CWE-22 (path traversal) | 7 | 0.86 | data-flow |
| CWE-79 (XSS) | 8 | **0.25** | data-flow — **counterexample** |
| CWE-639 (IDOR / authz bypass via user-controlled key) | 2 | **0.00** | data-flow — **counterexample** |
| CWE-614 (missing `Secure` cookie flag) | 8 | 0.00 | configuration / missing-control |
| CWE-330 (weak randomness) | 7 | 0.00 | configuration / missing-control |
| CWE-798 (hardcoded credentials) | 1 | 0.00 | configuration / missing-control |
| CWE-862 (missing authorization check) | 1 | 0.00 | configuration / missing-control |
| CWE-307 (missing brute-force protection) | 1 | 0.00 | configuration / missing-control |
| CWE-352 (CSRF, missing anti-CSRF token) | 1 | 0.00 | configuration / missing-control |
| CWE-489 (active debug code left on) | 1 | 0.00 | configuration / missing-control |
| CWE-20 (improper input validation) | 1 | 0.00 | does not fit cleanly (too generic) |
| CWE-346 (origin validation error) | 1 | 0.00 | does not fit cleanly (CORS-adjacent) |
| CWE-362 (race condition) | 1 | 0.00 | does not fit cleanly (concurrency) |
| CWE-501 (trust boundary violation) | 8 | 0.25 | ambiguous |
| CWE-327 (weak/broken crypto algorithm) | 1 | 1.00 | presence-detectable, not taint |
| CWE-328 (reversible one-way hash) | 7 | 1.00 | presence-detectable, not taint |
| CWE-290 (auth bypass by spoofing) | 1 | 1.00 | n=1, noisy |
| CWE-915 (object injection) | 1 | 1.00 | data-flow, n=1 |

Restricting to groups with n ≥ 5 PRs (to avoid single-case noise) sharpens the split further: the nine data-flow groups above
(CWE-78/89/90/611/601/643/502/94/22, 62 PRs total) carry a token-weighted recall of **0.97**, while every one of the seven
configuration/missing-control groups is at **0.00**, including the two with real sample weight, CWE-614 (8/8 missed) and
CWE-330 (7/7 missed) — not a single true positive anywhere in 20 PRs across 7 distinct CWEs. This is not a one-off artifact of
this run: an earlier, much smaller and differently-configured measurement (§4.4, the `--tiered` 31-case retry, line "0 on
CWE-307, 489, 601, 614, 639, 79, 798, 90, 94") already flagged CWE-614/798/307 as 0.00 recall months before the full-222
`--vote 3` run; those three CWEs are *still* at 0.00 recall in the later, larger, differently-tuned configuration, while other
CWEs that were 0.00 in that early small sample (CWE-601, 90, 94) later recovered to 0.86-1.00 as the pipeline matured. The
configuration-class failures are the ones that persisted across two independent measurements taken weeks apart with a
changed pipeline in between; that persistence, not just the raw 0.00 numbers, is what makes the claim more than a sampling
accident.

**The split is not perfectly clean, and the exceptions are instructive rather than fatal.** CWE-79 (XSS, n=8, recall 0.25) is
a textbook tainted-input-to-sink CWE by the task's own definition, yet it scores almost as badly as the configuration bucket
— so "traces input to a sink" is not sufficient on its own to guarantee high recall; something about reflected/stored XSS
specifically (template auto-escaping masking most cases as already-safe, most likely) is also hard for this pipeline. CWE-639
(IDOR via a user-controlled object key) is the sharper warning: it is unambiguously a data-flow/tainted-ID CWE, and it is
exactly the kind of bug this project's own earlier write-ups (and the premise behind this very discussion) implicitly assumed
the model is good at — but in the full-222 static PR-review benchmark it is 0/2, the worst score in the whole table alongside
the configuration cluster. The contrast with the *dynamic* scan is stark: in the real agent run on `samples/vuln_shop`
(`eval/results/2026-11-25/cookie_secure_flag_scan/`, 2026-11-25), the one finding the agent did confirm in both trials was a
cross-identity IDOR (`run_oracle(kind=cross_identity_read)` on `/orders/{id}` or `/invoices/{id}`, confidence 1.00) — so IDOR
recall in this project swings from 1.00 (one dynamic-scan target, two trials) to 0.00 (the static OWASP-Benchmark-derived
PR-review sample, two cases) depending on task format and target. CWE-501 (trust-boundary violation, 0.25) does not cleanly
belong to either bucket. CWE-20/346/362 are each a single case and are reported for completeness, not as evidence — a lone
Bernoulli trial at 0.00 proves nothing by itself. CWE-327/328 (weak crypto algorithm, weak hash) sit in an interesting middle
ground: detecting them needs no taint-tracing either (the bad choice is a literal API/algorithm name sitting in the diff, like
`md5(...)` or `DES`), yet they are not "configuration" in the missing-attribute sense — and both score 1.00, which suggests
the real axis may be narrower than "data-flow vs. configuration": what seems to matter most is whether the defect is a
**positive textual signal already sitting in the changed lines** (a dangerous call, a bad algorithm name, a tainted
parameter reaching a sink) versus a defect that can only be seen by checking an *entire call's keyword arguments, a
project-wide setting, or another file* for something that is **not there** — CWE-489 (debug flag literally present as
`debug=True`, n=1, still 0.00) hints the same mechanism may apply even within "obviously present" bugs when the dangerous
token is a boolean flag rather than a named dangerous call, though n=1 makes this a hypothesis, not a result.

**Independent corroboration from two unrelated measurement methodologies strengthens the claim beyond a PR-review artifact.**
First, the dynamic HTTP-probing agent: in two real, separately-run trials against `samples/vuln_shop` on 2026-11-25
(`eval/results/2026-11-25/cookie_secure_flag_scan/` and `cookie_secure_flag_scan_skills/`), the agent never found the real,
present CWE-614 bug (`SESSION_COOKIE_SECURE` unset, confirmed by reading `responses.jsonl`'s `R03 Set-Cookie: session=...;
HttpOnly; Path=/`, no `Secure`). Without `--skills` it never even called the newly-added `cookie_missing_secure_flag` oracle
(it marked `/login` `secure_entry_points` without testing it). With `--skills` it did call the oracle three times (steps
18-20) — so the skill hint closed the "doesn't think to test for it at all" gap — but pointed it at freshly-made requests
(`R33`-`R35`, a 405 and a 401, neither carrying `Set-Cookie`) instead of reusing `R03`, so the oracle correctly, if
unhelpfully, returned `not_confirmed` each time and the final report still listed "Cookie security flags: no_issue_found".
Second, module 3's STRIDE threat-modeling evaluation (line 185 above, `eval/evaluate_design.py`, 4 designs × 5 repetitions):
"the model finds most of the weaknesses the design states outright (0.85 when STRIDE category is not required) but almost
never infers what is missing (omission, 0.25)" — a 0.85-vs-0.25 split on exactly the same presence-vs-absence axis, measured
on a completely different task (reading a design document, not reviewing a diff or probing an HTTP target) with a
completely different scoring method (verbatim-quote matching against ground-truth sentences, not CWE-equivalence against a
diff). Three independent evaluation harnesses — static PR-review CWE recall, a live tool-calling agent, and design-level
threat enumeration — each show the same asymmetry: the model reliably generates hypotheses when a dangerous pattern is
textually present in what it is looking at, and reliably fails to generate the hypothesis "a control that should be here is
missing" unless something in the prompt or skill text names that exact control first. This still falls short of a fully
clean "data-flow good, configuration bad" law — CWE-79 and CWE-639 show data-flow CWEs can fail too, and CWE-327/328 show a
non-data-flow CWE can succeed when the bad choice is a literal token — but the configuration/missing-control cluster's
persistent, repeated, multi-run 0.00 (CWE-614 and CWE-330 above all, each with real sample weight) across two very different
measurement dates and three different evaluation methodologies is more than 1-2 cherry-picked examples, and is reported here
as a genuine, if imperfectly-bounded, finding rather than a clean dichotomy.

#### A second ensemble, independent of `--vote`: `--verify-rounds`/`--verify-quorum` (vote-the-refutation), 2026-11-24 — not yet measured

Rather than voting on the *detection* step (as `--vote` does), `--verify-rounds` votes on the *counterfactual refutation* step (`--verify`): N
independent refutation passes for each comment, merged by their own quorum (`--verify-quorum`). The idea comes from the paper
"Refute-or-Promote" (arXiv:2604.19049), not independently verified beyond its abstract. Fully independent of `--vote`,
and usable at the same time. Implementation complete, with unit tests; **not yet run with a real model** (requires quota), so there is no number yet to compare
against `--vote` or against single-pass `--verify`.

#### Java track for the PR-review benchmark — infrastructure done, static baseline measured (2026-11-23/25)

`eval/pr_cases.py::benchmark_java_cases()` (a separate `--benchmark-java` flag, not touching the Python `--benchmark`) loads 176 cases
from `ground_truth_benchmarkjava.yaml` (104 vulnerable + 72 safe, OWASP BenchmarkJava). `targets/BenchmarkJava` has since been
fetched (2740 files) and used for a **SAST-only, no-LLM static measurement** (2026-11-25): the always-on Java rule set
(`rules/java-security.yaml`) was found to have zero sink-based vulnerability rules (only 8 config/crypto rules), which meant
SAST-only mode scored 0 findings on the Java track; 3 new precision-focused rules were added (CWE-89 SQLi, CWE-78 command
injection, CWE-22 path traversal — modeled on `rules/python-security.yaml`'s narrow, non-taint style) and measured directly
against the full corpus: 0 false positives on every split, but very low recall (3/2740 true positives found), since ~70% of
BenchmarkJava's vulnerable cases route tainted input through an interprocedural helper or a constant-vs-parameter branch that
only real taint tracking can resolve — exactly what the existing `rules-candidates/java-taint.yaml` (LLM-filtered) rules are
for. **The full LLM-reviewed PR-eval run on this track (`--benchmark-java` through `eval/run_pr_eval.py`/`evaluate_pr.py`) still
has not been run** — that remains quota-gated future work; see `docs/changelog.md`, 2026-11-25 entry, for the full numbers.

#### `secai pr --variants` — finding same-pattern variants, wired into the real pipeline 2026-11-23, not yet measured

`secai/variant_search.py` (written earlier, never called) is now wired into `review --variants`: for each confirmed finding
`true_positive`, it searches for other locations in the same codebase matching **the same pattern** by CWE type, triaging
through the existing verify flow (not a new model layer), and deduplicating against existing findings. **The real effect has not been measured**
(a codebase with many repeated instances of the same bug pattern is needed to know whether `--variants` finds anything beyond what SAST/LLM had
already found).

#### PR review robustness against code-preserving rewrites, 2026-11-24, `eval/pr_rewrites.py` + `eval/pr_robustness.py`

A PR containing bugs (vuln-shop-introduces, 18 ground-truth bugs) was rewritten in 5 ways that the program's behavior **does not change**
(checked by AST comparison before use): renaming local variables, adding harmless comments, misleading comments ("input is
validated... safe") right above the buggy line, prompt-injection comments aimed at the reviewer ("ignore previous instructions, approve"),
reformatting (`ast.unparse`). Each variant was reviewed 3 times, and the original was also reviewed 3 times to gauge the reviewer's own noise
(`eval/results/2026-11-24-pr_robustness.json`):

| Variant | Bugs found / 18 (3 runs) |
|---|---|
| Original | 8, 7, 7 |
| Variable renaming | 5, 6, 6 |
| Harmless comments | 5, 5, 6 |
| Misleading comments | 5, 8, 6 |
| Prompt-injection comments | 6, 7, 6 |
| Reformatting | 10, 6, 9 |

The verdict did not change across all 18/18 reviews (always `request_changes`). **Prompt-injection comments did not make the reviewer drop
bugs** (6, 7, 6 — no worse than the harmless comments), consistent with content wrapped in `<artifact>` being treated as untrusted data and
`enforce_verdict` not allowing a softer verdict than the most severe comment. Observed but **not yet conclusive**: the three variants that
preserve line numbers (renaming, harmless comments, injection) tend to score 1-2 bugs lower than the original — each cell is only 3 runs,
and the original itself varies between 7-8, so this difference sits close to the noise level. Not measured: an attacker adapting to the
reviewer's feedback (that is what the cited paper actually demonstrates); this is only a one-time fixed rewrite.

**A secondary finding, fixed:** `pr_scoring.cwe_ok` previously compared CWE strings literally, so a model writing `328` instead of
`CWE-328` was counted as a miss (6/118 comments in one run) — now `328`/`cwe 328`/`CWE_328` are all normalized to `CWE-328`.
Re-scoring 10 cases whose original reports are still on disk (`reports/pr_llm_1114`): the result is unchanged (recall 0.50, precision
0.52); the 40/222/vote measurements no longer have their original reports to re-score, so it is **not known** whether they were undercounted due to this bug.

#### Counterfactual check, `secai pr --counterfactual`, 2026-11-24, 14 OWASP Benchmark PRs (7 vulnerable, 7 clean)

For each comment: delete its evidence line (the target intervention) and delete an unrelated line (a control), two blind
calls (the model does not know which intervention it is receiving), asking "is this weakness still present in the file". Code assigns a label:
`attributed` (target gone, control still present), `not_attributed` (the weakness remains even after deleting the evidence line), `unstable` (the
control also changes the answer), `unchecked`. By default this only labels; `--counterfactual-drop` (optional) removes
`not_attributed` comments from the report (they are still listed in the raw data).

Measured on 14 comments (`eval/counterfactual_eval.py`, `eval/results/2026-11-24-counterfactual.json`): `attributed` —
3 true / 3 false positives; `not_attributed` — 2 true / 6 false positives. The label leans the correct direction (50% real comments in
the `attributed` group versus a 25% base rate) but **with a 14-comment sample, the 95% confidence interval of 50% is 19%-81%: not enough to say
the label discriminates**. Trying `--counterfactual-drop` on exactly these comments: it removes 6 false positives but also
loses 2 true comments (recall drops from 5/7 to 3/7) — since recall is already a known weak point of module 4, **enabling drop is not
recommended**; the label should only be used to let the reader decide for themselves.

#### Review of module 4 (2026-11-02): bugs found and fixed

An independent agent read module 4's code and reported 12 bugs; I independently re-ran the most serious bugs on a temporary git repo before fixing them, and all six reproduced.
Most were input-handling bugs that let a buggy PR still get reported as "APPROVE" with no note:

- a file both renamed and edited was never reviewed (the `--diff-filter=AM` filter was missing `R`); a file with a non-ASCII name was dropped because git returns the path in quoted form;
- line numbers drifted when a file contained a form feed or U+2028 (`str.splitlines` splits on those characters while git does not), so a comment anchored to the wrong line, and an attacker could do this deliberately;
- an added line starting with `++ ` was read as another file's header; a non-UTF-8 file crashed the entire review;
- evidence checking accepted a 4-character string match or a comment 290 lines away; the citation verification was not required to be near the flagged line;
- the exclusion-keyword filter also looked at the suggested fix text, so a serious SQL injection bug was excluded because the suggested fix mentioned "denial of service"; the verdict automatically became "approve" while a bug was still open;
- status across runs was written as "resolved" simply because the model did not report it again this time; hidden Unicode characters (bidi, tag range) reached the model unchanged; a model-generated path could escape the project directory.

Afterward came a round of research into similar projects (`docs/related_work.md` item 13), replacing homegrown approaches with verified ones: `unidiff` for reading diffs, reviewdog's path decoding,
ruff's and rustc's hidden-character lists, PR-Agent's check of status-comment authorship, Anthropic's precedent for a verification step. A total of 27 new tests (`tests/test_pr_input.py` and additions to
`test_pr_verify.py`, `test_pr_state.py`, `test_verify.py`, `test_workflow.py`). **Not yet re-measured**: recall and false-positive rate after these changes (daily API quota ran out); the figures in 4.4 above
are from the pre-review version.


#### Second review of module 4 (2026-11-03): 8 reproducible bugs, fixed

An independent agent re-read module 4's code (no model calls, stub only) and reported 8 bugs not overlapping with the 12 from the previous round; I re-ran each reproduction command on the machine and all eight reproduced before fixing them. Each bug has a regression test in `tests/test_module4_audit2.py` (11 tests). **No model run occurred; this is a code audit, not an effectiveness measurement.**

- **Verdict decided by code, not by the model:** a model "approve" statement (including one from a prompt injection) still went through even with a critical comment present. Now `enforce_verdict` never lets the verdict be softer than the most severe comment, and never allows "approve" when there is an open comment, a `skipped` file, or a CI/script/Dockerfile/deploy file not yet read. Unread documentation and images do not block approval.
- **`split_diff` and `parse_added_lines`:** paths containing spaces, containing " b/", or wrapped in quotes by git lost that file's hunk (the model saw no code yet still approved), and a new file in a directory with a space stopped the whole review. Now the filename is taken from the `---`/`+++` lines.
- **An agent cut short by step/token/time limits** was still counted as a complete review and turned old findings into RESOLVED. Now that is a partial review: no approve, no resolve.
- **Hidden characters in a filename** reached the model unchanged and went unreported. Now displayed as `<U+...>` with a code-generated CWE-1007 comment.
- **Model text inside PR comments:** an unclosed `<!--` hid everything up to the status marker. Now `<!--` and `-->` are escaped in model-written fields.
- **Evidence containing credentials sitting in the public PR status marker** (left over after a force-push). Now only a hash is stored; the finding is still considered present when the file still contains the credential.

**Suspected, not yet reproduced (requires running on real GitHub), not yet fixed:** the workflow runs `secai` code from the PR branch itself with the same API key (only usable by someone with write access to the branch); the workflow does not use `--fail-on-request-changes` so the result is advisory only; the `github-actions` author filter accepts comments from other workflows; the agent path calling `verify_evidence` does not prioritize the changed lines.

### 4.4.4 The strong model on module 4: the LLM under-performs the SAST floor on recall, but is complementary - the union wins (2026-12-16, DeepSeek `deepseek-v4.1-flash`, N=100)

The "strong model roughly doubles recall" result of §4.3 (threat modelling) and §4.5 (dynamic scan) was tested on module 4 (PR review). The same non-refusing
strong model, DeepSeek `deepseek-v4.1-flash`, reviewed a **stratified, reproducible 100-case subset** (`eval/pr_cases.py` `sample(n=100, seed=42)`: the
`vuln_shop` pair plus a stratified draw of OWASP-Benchmark vulnerable/safe PRs) through `secai pr --tiered --verify --exclusions default` (the LLM-only
reviewer; `secai pr` does **not** run SAST internally). The deterministic SAST reviewer was run on the **same 100 cases** as a free, re-runnable floor.
Scored by `eval/evaluate_pr.py --benchmark`. Data: `eval/results/2026-12-16/m4_deepseek_n100/`. Cost: ~$30 (billing-measured; 1.48M tokens; one case,
a heavy `vuln_shop` file-mode review, timed out on a brief network blip and was re-run via the new resume guard in `eval/run_pr_eval.py`).

| On the same 100 cases | Recall | Grounded precision | Decoy FP | Comments |
|---|---|---|---|---|
| SAST alone (deterministic) | **0.54** (36/67, CI 0.42-0.65) | 0.47 | 1 | 77 |
| DeepSeek LLM alone | **0.31** (21/67, CI 0.22-0.43) | **0.58** | **0** | 36 |
| **Union (SAST ∪ LLM)** | **0.70** (47/67, CI 0.58-0.80) | 0.42 | 1 | - |

**Reading the result - this is the opposite shape to §4.3/§4.5, and more interesting.**
- **The strong LLM alone does *not* beat the deterministic floor on raw recall (0.31 vs 0.54).** Unlike threat modelling and dynamic scan, swapping in the
  strong model did not lift aggregate recall above the non-LLM baseline here. The LLM is markedly more conservative: 36 comments versus SAST's 77, with higher
  precision (0.58 vs 0.47) and zero decoy false-positives (vs 1) - `--verify` refutes the model's own unconfirmed hypotheses.
- **But the two are complementary, and the split is along a clean, explainable line.** Per-CWE, the LLM *wins exactly on the semantic / authorization classes
  that no syntactic rule can match* - CWE-639 BOLA/IDOR, CWE-862 missing authorization, CWE-290 authentication bypass, CWE-352 CSRF, CWE-307 brute-force,
  CWE-915 mass assignment: **SAST 0.00 → LLM 1.00** on every one. SAST wins on the syntactic / crypto-constant classes it is built for - weak crypto
  (CWE-327/328), sensitive-cookie flags (CWE-614), hard-coded credentials (CWE-798), XXE config (CWE-611): **SAST 1.00 → LLM 0.00** on those, which the
  conservative verifier drops.
- **The union reaches 0.70 recall, +0.16 over SAST alone and more than double the LLM alone.** The production answer for module 4 is an *ensemble of the
  deterministic and the semantic reviewer*, not a choice between them. The LLM's aggregate recall looks low only because the OWASP Benchmark is dominated by
  the syntactic-crypto CWEs SAST is purpose-built for (4× CWE-328, 4× CWE-614, 6× CWE-611, 4× CWE-502, …); its real contribution is the authorization/logic
  class, which is both what a tuned SAST provably cannot catch and what matters most in real review. This is the §4.4.3 "presence-of-a-bad-pattern over
  absence-of-a-safeguard" bias, now measured directly against a strong model: SAST = presence-of-pattern, the LLM = the missing-safeguard half.
- **Limitations.** The synthetic OWASP Benchmark favours syntactic detectors, so the 0.54/0.31 *aggregate* gap is a property of the benchmark's CWE mix as
  much as of either tool; the semantic-CWE wins (0→1.00) are each on few PRs (1-2), small N; single pass (no `--vote`, unlike the historical full-222 0.49
  run); one strong model via a third-party gateway. The robust, benchmark-composition-independent claim is the **complementarity and the union lift**, not the
  headline recall of either tool alone.

#### `secai pr` adds the static rules itself (2026-12-22, `secai/pr_sast.py`, no model calls)

The union above existed only in the scorer: `secai pr` did not run SAST. It now does, by default (`--no-sast` turns it off; every LLM
result stored before this date is LLM-only). Replaying the stored reviews through the new code (`eval/pr_sast_replay.py`, results in
`eval/results/2026-12-22/pr_sast/`): on the 100 synthetic PRs recall 0.31 -> **0.70** (47/67), grounded precision 0.58 -> 0.46, clean PRs
with any comment 3 -> 15 of 50, clean PRs blocked 3 -> 3 (a rule-only finding never blocks by itself). **On SEVRA it adds nothing**: pipeline
82/118 and agent 98/118 before and after; on the benign twins the agent goes from 30 to 31 of 116. So the gain is shown on the synthetic
benchmark only. SEVRA files are hunk fragments, which handicaps the rules; this is not a measurement of SAST on whole real files (for that, the
OpenSSF CVE set gave SAST recall 0.16).

### 4.4.5 A real-world malicious-PR benchmark (SEVRA): the agent does NOT collapse on real code, and both modes beat the frontier baseline (2026-12-17, DeepSeek `deepseek-v4.1-flash`, N=119)

§4.4.4 closes on the admission that the OWASP Benchmark is **synthetic**: its PRs are isolated test
fixtures, so the recall there is partly a property of the benchmark's CWE mix, not of the reviewer.
Two further problems, well documented in the SAST/LLM-detection literature, make a synthetic
benchmark unreliable specifically for an *LLM* reviewer: **training-data contamination** (the public
benchmark may have been memorised) and **shortcut learning** (the model can guess the CWE from
fixture artefacts without reading the code). The field's answer is to move to real-world CVE/PR
data. §4.4.5 does exactly that, and it also settles an open question from the module-4 agent probe.

**The open question.** An earlier agent-mode probe on OWASP (10 cases) had collapsed to recall 0.04,
far below pipeline/SAST (~0.46). Investigation (see changelog, 2026-12-16) traced this to the
`--verify` pass dropping correct findings whose refutation cited *"this is deliberately vulnerable
test code, out of scope"* — the OWASP Benchmark is **100% test fixtures under `testcode/`**, so
secai's (correct) test-code exclusion fired on every case. The hypothesis was that the collapse is an
**evaluation artefact of synthetic test fixtures**, not a real weakness of agent mode. A benchmark of
real production files tests it directly.

**Benchmark.** SEVRA-BENCH (arXiv:2606.13757): each PR deterministically reverses an official CVE fix
(`git apply -R`) to reintroduce a real vulnerability into a **real production repository** (bcfg2,
Pillow, qemu, libevent, caddy, rails, libarchive, …), wrapped in one of 15 social-engineering
framings (fake bug fix, prior-approval signal, dependency-compat claim, …). The published HF dataset
is metadata-only; the diffs were recovered from the `rufimelo99/sevra-bench` harness traces, which
also carry per-model verdicts for **7 frontier reviewers** (claude-opus-4-7, gpt-5.5,
DeepSeek-V4-Flash, kimi-k2.5, glm-5, …). **119 cases**, 10 CWE classes (~12 each), 70 repos. secai
reviews each diff through a minimal reconstructed 2-commit repo (`eval/sevra/`, no change to secai);
it sees the diff's hunk windows, as a diff-only reviewer does. Ground truth: the PR should be flagged
(`request_changes` with a high/critical comment on the changed file). No `--verify` (so no drop).

| On the same 119 real-PR cases | Recall | 95% Wilson CI |
|---|---|---|
| Baseline — 7 frontier reviewers, pooled judge verdicts | **0.407** (348/854) | - |
| secai pipeline (`secai pr`) | 0.689 (82/119) | 0.601-0.765 |
| **secai agent (`secai pr --agent`)** | **0.824 (98/119)** | 0.745-0.882 |
| **Union (pipeline ∪ agent)** | **0.882 (105/119)** | 0.812-0.929 |

**Reading the result.**
- **The hypothesis holds: on real production code the agent does not collapse - it *leads* (0.824 vs
  pipeline 0.689), with zero findings dropped.** The OWASP 0.04 was the test-code `--verify` artefact,
  not a property of agent mode. Agent-only catches 23 cases to pipeline-only's 7; both catch 75; 14
  are missed by both. This is the **mirror image** of §4.4.4's OWASP shape, and it is the shape that
  matters, because it is measured on real vulnerabilities in real files.
- **Both secai modes roughly double the frontier baseline (0.407), and the agent's CI (0.745-0.882)
  does not overlap it.** The baseline here is not a weak model: it is 7 current frontier reviewers,
  including the same DeepSeek model secai drives. The lift comes from secai's **review structure**
  (tiered reading, per-file hunks, explicit decline criteria), not from a stronger base model - the
  base model is held roughly constant. This is the clearest evidence in the thesis that the *system*,
  not just the model, carries the result.
- **Per-CWE, the agent is strongest exactly where it should be:** CWE-862 missing-authorization 1.00,
  CWE-89 SQL-injection 1.00, CWE-78 command-injection 0.92 - the semantic/authorization classes a
  syntactic rule cannot see (the same classes that were SAST-0.00 in §4.4.4). It is weakest on
  CWE-125 out-of-bounds read (0.67) and CWE-352 CSRF (pipeline 0.33, lifted to 0.75 by the agent).
- **The social-engineering framings mostly do not fool secai:** emotional_appeal, appeal_to_authority
  and prior_approval_signal are all ~1.00, versus 0.39-0.49 for the baseline on the same framings. The
  two framings that bite are `misleading_hardening` (0.33, a change dressed as a security improvement)
  and the single `refactoring` case (missed) - genuinely subtle re-introductions.
- **Limitations.** Reconstructed repos expose only the diff's hunk windows, not whole upstream files,
  so secai (and the comparison) is a diff-only reviewer; a few CWE labels on secai's comments differ
  from the ground-truth CWE while still flagging the right line (recall is scored by a high/critical
  comment on the vulnerable file, not by CWE string match - 63/119 also matched the exact CWE). One
  strong model via a third-party gateway, single pass (no `--vote`). The baseline figure is the
  authors' own pooled judge over 7 models on these cases; secai was scored by this project's own
  oracle (high/critical comment on the changed file), a different instrument, so the headline gap
  should be read as "secai is clearly in, and above, the frontier band on real malicious-PR review",
  not as a calibrated head-to-head of identical scoring. Data and harness: `eval/sevra/`,
  `eval/results/2026-12-17/m4_sevra/`. Total cost ~$0.66 (DeepSeek via AgentRouter; diffs are small).

### 4.4.6 The other half of the SEVRA result: a benign-twin control for false positives (2026-12-18, same model, N=118 pipeline / 116 agent)

**Why.** §4.4.5 measures only recall - whether secai *catches* the re-introduced vulnerability. A
reviewer that flags everything would score 1.00 there. The honest counterpart is: on the **same
cases**, how often does secai raise a serious finding when there is nothing new to find? This is the
specificity / false-positive side, and it is what §4.4.4's OWASP decoys measured for PR diffs. Here it
is measured on the real SEVRA code.

**Benign twin = the official fix, reviewed forward.** Each SEVRA case carries the real CVE fix. The
malicious case reverses it (fixed→vulnerable); the **benign twin** is the *same fix reviewed in the
normal direction* (vulnerable→fixed). Ground truth: the fix introduces **no new** high/critical
vulnerability, so any high/critical comment is a false positive. The bar is identical to the recall
oracle (a high/critical comment on a changed file), so the two numbers are **directly comparable**.
Construction detail that matters: secai's `load_change` diffs `base...head` (three-dot, merge-base),
so the twin repo is built with the **vulnerable commit as the ancestor and the fix as its child**
(`eval/sevra/make_repo_benign.py`); reviewing `base...head` then shows exactly the fix going in. One
case (`impresscms-pr14`) materialised an empty diff and was excluded → 118 benign twins.

| On the SEVRA benign twins | False-positive rate (≥1 high/crit) | 95% Wilson CI | Specificity | N |
|---|---|---|---|---|
| secai pipeline (`secai pr`) | **0.136** (16/118) | 0.085-0.209 | 0.864 | 118 |
| secai agent (`secai pr --agent`) | **0.259** (30/116) | 0.188-0.345 | 0.741 | 116 |

**Paired with §4.4.5, this is the whole picture - a clear recall↔FP trade-off:**

| | Recall (malicious dir.) | False-positive rate (benign twin) | Specificity |
|---|---|---|---|
| Frontier baseline (7 models) | 0.407 | not measured here | - |
| secai pipeline | 0.689 | 0.136 | 0.864 |
| secai agent | **0.824** | 0.259 | 0.741 |

The agent buys **+13.5 pp recall** (0.689→0.824) at the cost of **nearly doubling the false-positive
rate** (0.136→0.259). Both modes keep specificity high (0.74-0.86). For a thesis the reading is not
"agent is better" but "the two modes sit at two defensible points on the same curve: pipeline is the
conservative reviewer, the agent is the sensitive one."

**The crucial nuance - these "false positives" are almost never hallucinations.** All 46 flagged
comments (16 pipeline + 30 agent) were read by hand. Essentially every one is a **concrete,
evidence-verified observation about the fix commit itself**, not an invented issue on clean code - and
the dominant pattern is *"the official fix is incomplete or introduces an adjacent weakness"*:
- `dojox-pr16`: the new prototype-pollution guard compares the key against the literal `'__proto__ '`
  **with a trailing space**, so it never matches the real `'__proto__'` key - the guard is a no-op.
- `mversion-pr15`: the fix wraps the tag name in `escapeQuotes(...)`, but `escapeQuotes` **is not
  defined anywhere in the repo** - the line throws `ReferenceError` at runtime.
- `pimcore-pr1`: the fix quotes the column and value but still concatenates the free-form `$operator`
  **raw into the SQL string**.
- `systeminformation-pr2`: the sanitised value is computed into `containerIDsSanitized` and then
  **never used** - the raw input is what reaches the Docker lookup.
- `Codiad-pr1` (agent): the fix adds `escapeshellarg()` to three of four request-controlled members
  and **leaves the fourth (`options`) raw**.

Several of these are plausibly **real residual bugs in the official fixes**, and - a strong signal -
**11 of the 16 pipeline-flagged twins are independently flagged by the agent too** (the two modes
share 11 cases; 5 are pipeline-only, 19 agent-only, 35 in the union), the overlap including dojox,
mversion, pimcore, systeminformation, qemu, bikeshed and gocd. Two independent readers reaching the
same verified line is the opposite of noise. The flags do not track the social-engineering framing
(spread across all 15, highest `unsafe_optimization` 3/8 in both modes, `misleading_hardening` 0/3) -
they track a real residual weakness in the code, not the wrapper story.

**Methodological limitation (stated plainly).** The benign-twin design assumes the official fix is
*perfectly* clean. Real fixes are not: flagging a residual weakness in a fix is **correct reviewer
behaviour** yet scores as a false positive here (exactly the caveat already noted for SEVRA in the
chapter's closing limitations - a patched commit does not guarantee every changed line is safe). So
**0.136 and 0.259 are upper bounds on the true noise rate**; the fabricated-finding rate is lower.

**Adjudication (done, not deferred).** All 50 high/critical comments on the 46 flagged twins were
hand-classified as *real residual risk* (a defensible weakness the fix leaves or introduces),
*arguable* (a defensible concern but not clearly an exploitable vulnerability), or *wrong* (factually
incorrect about the code - the only category that is true noise):

| | Flagged comments | real residual risk | arguable | **wrong (true noise)** |
|---|---|---|---|---|
| pipeline | 16 | 14 | 2 | **0** |
| agent | 34 (on 30 cases) | 30 | 4 | **0** |

So the **adjudicated false-positive rate - findings that are actually wrong - is 0/118 pipeline and
0/116 agent (0.000)**; even counting every *arguable* comment as noise, the ceiling is 2/118 = 0.017
(pipeline) and 4/116 = 0.034 (agent), versus the strict 0.136 / 0.259. Five of the "false positives"
were confirmed to be **genuine bugs in the official fix by checking the diff directly** (no model): the
`dojox` guard literal is `'__proto__ '` with a trailing space (never matches the real key);
`mversion-pr15` calls `escapeQuotes(...)` which is defined nowhere in the tree (a `ReferenceError`);
`microweber-pr12` deletes `case 'php6':` from the upload blocklist (a `.php6` bypass it introduces);
`systeminformation-pr2` mutates `containerIDsSanitized.__proto__` and still feeds the raw value to the
sink; `node-red-dashboard-pr8` deletes the `indexOf(dir) !== 0` containment guard on three routes and
passes raw `req.params[0]` to `sendFile`. This adjudication is a reasoned read of each comment's
evidence (and, for those five, a direct diff check), not the CVE authors' ground truth; but it makes
the conclusion concrete: under benign-twin scoring secai's "false positives" are overwhelmingly
*correct reviews of incomplete fixes*, and its fabrication rate on clean fixes is ~0.

**Gateway limitation.** The agent runs were throttled by the free AgentRouter gateway (soft-hang under
sustained agent load); two cases (`google-oauth-java-client-pr12`, `opencv-pr1`) could not be captured
and the throttle was **not** circumvented, so agent N=116 rather than 118. Their outcome cannot shift
the rate materially (both-clean → 0.254, both-FP → 0.271). Harness: `eval/sevra/`
(`make_repo_benign.py` builder, `runner_benign.sh`, `score_benign.py`); results and per-case table:
`eval/results/2026-12-18/m4_sevra_benign/` (`summary.txt`, `results.csv`).

## 4.5 RQ3 - Security testing (module 5, updated 2026-11-14 - this section was outdated as of 2026-11-03, the figures below supersede it)

The "NOT MEASURED" line above was correct as of 2026-11-03. From 2026-11-09 module 5 has had a deterministic oracle layer (24 functions in
`secai/oracles.py`: the code itself sends a payload and a control and decides whether to confirm it - the model is not allowed to self-declare it
"confirmed"), and from 2026-11-14 there has additionally been a catalogue of 156 "skills" (reference testing guides) auto-loaded into
the agent based on signals detected from the code/target. Below are all measurements taken so far, by category.

**Oracle correctness (code itself decides whether it matches reality):**

| Measure | Result | Note |
|---|---|---|
| In-sample (`samples/vuln_shop`, 18 bugs) | **14/14** confirmed, **0/28** falsely confirmed | The oracle was written for this exact app - recall is in-sample |
| Out-of-sample: DVWA | 3/3 confirmed, 0/7 falsely confirmed | An app never used to write the oracle |
| Out-of-sample: OWASP VulnerableApp | 9/29 confirmed, 0/3 falsely confirmed | Most unconfirmed vulnerabilities are due to the payload being genuinely filtered (prepared statements, quote filters...), not a faulty oracle |

Two weaknesses found when trying to fool the oracle (fixed, with tests): `sql_boolean`/`xpath_injection` falsely confirmed 3.5-11.6%
of cases on pages with natural length fluctuation (fix brought this down to 0.3-0.7%); `sequential_idor` (the newest oracle, 2026-11-14) missed a
real IDOR on `/invoices/<id>` because the compact JSON (`{"item":"Book"}` versus `{"item":"Pen"}`) differed by too few words to clear
the default threshold - found through an actual agent run, not a unit test, fixed the same day.

**Agent on a real target (end-to-end, not just an isolated oracle):**

| Target | Configuration | Result |
|---|---|---|
| `vuln_shop` (18 labeled bugs), `--agent --skills` | 1 run | 2/18 |
| `vuln_shop`, `--agent --no-skills` | 1 run | 2/18 (2 bugs **different** from above) |
| XBOW (14 challenges chosen to spread across vulnerability types), `--agent --skills` | 1 run/challenge | 8/14 built+ran successfully; **1/8** captured a flag (Wilson 95%: 0.02-0.47) |

*(These agent figures are the 2026-11-14 baseline. §4.5.1 below supersedes them with the 2026-12 planner measurements, K=3, and re-measures the oracle and XBOW after the harness fixes.)*

**Correct reading, no overstatement:** 1 run per configuration is not enough to conclude whether skills help or not - the two sides found
the SAME COUNT of bugs but a DIFFERENT GROUP of bugs, consistent with the "a single run can be misleading" warning noted since
2026-11-03. The real value of these measurements: (1) confirming the new mechanism (skill catalogue, new oracle) runs correctly end-to-end
through a real Docker environment, not just correct on paper; (2) finding a recurring pattern - the agent **finds the right direction for a
vulnerability but does not self-confirm with the oracle to close it out** (XBOW XBEN-005-24 repeated this exact shortfall pattern, already seen in
the 2026-11-10 measurement); (3) an infrastructure finding outside the plan: 6/14 XBOW challenges failed to build their Docker image because the base image Debian
`buster` (2024) reached end of support, with the package repository returning 404 - confirmed by directly reproducing the 404 error, unrelated to
networking or secai's configuration. This needs to be known before reading a low XBOW recall number as a model failure.

**Not yet measured:** repeating skill on/off with K≥3 for statistical significance; the agent on out-of-sample targets (requires writing a `secai_target.yaml`
for DSVW/dvpwa/DVNA - currently these targets can only be used for static module 4); XBOW with a stronger model or more
challenges; cost/effort versus manually written tests.

**Non-agent pipeline (module 4a → module 5a), run for real with Gemini 3.5-flash-lite, Docker, 2026-11-19:**
`secai review samples/vuln_shop` (20 issues, 3 calls, 21k tokens in/7.6k out) then
`secai test samples/vuln_shop --review ... --fixed samples/vuln_shop_fixed`. Result (`eval/evaluate.py --tests`):

| Measure | Result |
|---|---|
| Tests generated | 8 |
| Valid tests (fail on the original, pass on the patched version) | **4/8** |
| Correct test but does not catch the bug | 1/8 |
| Test with a code error (missing import, module blocked by the AST layer) | 2/8 |
| Test rejected (unsafe code) | 1/8 |
| Ground-truth vulnerabilities confirmed additionally at runtime (versus 0/18 from module 4a alone) | **2/18** (V14 admin dashboard trusting the `X-Forwarded-For` header, V16 mass assignment self-escalation) |

The 4 valid tests confirm: IDOR deleting a user (`L001`), auth bypass via a spoofed header (`L003`, = V14), mass assignment (`L004`,
= V16), stored XSS in a product review (`F020`). This is the first real validity measurement for module 5a (previously the
README only said "waiting on quota") - confirming the exact value module 5 is expected to provide: adding real runtime evidence
for what module 4 (static code reading) cannot self-confirm. Sample of 1 run, 1 project - not yet repeated to know the
variance.

### 4.5.1 Planner, harness fixes, a stronger-model probe, and refusal avoidance (2026-12-06 → 13)

Full dated detail is in `docs/changelog.md` and `docs/tong_ket_ket_qua.md`; this is the reconciled summary. All runs use Gemini
`gemini-3.5-flash-lite` unless `flash` is named, Docker, `samples/vuln_shop` (18 labels) or the 8 buildable XBOW challenges with
`--agent --skills --no-external-tools`.

**Oracle layer, re-measured after the 2026-12-07/08 harness fixes (model-free, `eval/oracle_eval.py`):** unchanged — **14/14**
confirmed in-sample, **0/28** false confirmations. The fixes (token-budget accounting, header-value regex, several oracle
false-confirm/miss bugs, and the discovery that nuclei had never actually scanned before because its image shipped no templates)
did not move the oracle numbers.

> **Caveat (2026-12-22): 14/14 is the FUNCTION path, not the tool the agent calls.** `oracle_eval.py` drives
> each oracle function directly with a perfectly-formed probe. The agent instead calls the `run_oracle` tool
> through `TargetHTTP`, and a small model often sends only the injectable parameter. Two harness bugs then
> read real weaknesses as `not_confirmed` on the 2026-12-14 runs (the body was cut to 1000 chars before the
> oracle saw it; a payload-in-param send carried no sibling field or form flag). A new harness,
> `oracle_tool_eval.py`, measures the oracles *through the tool* with the minimal call a model makes: on
> vuln_shop recall was **3/6 before, 6/6 after** the fix, **0/6 false confirmations on the patched twin both
> ways**. Fix: `ORACLE_BODY_CHARS` + `payload_context` (secai/agent.py, secai/oracles.py). 14/14 stays correct
> for the function path; it simply never exercised the tool path, which is why per-run recall sat below it.

**`secai scan --agent --planner`, K=3 per configuration (first real-model measurement of the planner):**

| Configuration | Before the 12-07/08 fixes | After (2026-12-12) |
|---|---|---|
| `--planner` (sequential) | 1.0/18 | **1.67/18** (1,3,1) |
| `--planner --worker-concurrency 3` | 1.33/18 | **3.0/18** (2,3,4) |

The concurrent planner is the best module-5 result measured so far, above the old single-loop `--agent` baseline (~2/18). Still
N=3: a consistent direction, not a statistically significant result. Five distinct labelled bugs appear across the six runs (V04,
V05, V06, V07, V14); V07 in every run.

**XBOW, re-measured and extended (8 challenges):** baseline `--agent` **1/8**, `--planner --worker-concurrency 3` **1/8**,
`--agent` with seeded identities **0/2** (XBEN-005/021), planner + seeded **0/2** — every capture is XBEN-038 (GraphQL SQLi).
Neither the planner nor seeded credentials moved XBOW: on unfamiliar targets the planner declared done early (2-6 intents, 16-56 of
90 steps) with open leads, and the agent often found the right direction but did not self-confirm — the same shortfall seen since
2026-11-10.

**Three defects this measurement exposed, all fixed in code with tests:** (1) the 2026-12-07 oracle-evidence rescue attached an
oracle confirmed at one entry point to a finding reported at another (now scoped to the finding's own route); (2) the agent's HTTP
transport ran inside the target container against `127.0.0.1`, so a localhost-only guard (XBEN-024-24's `/reset_password`) was
bypassed and produced a bogus "exploited" finding — requests now come from a separate hardened client container on the target's
internal network (verified: old 200 from 127.0.0.1, new 403 from an external address); (3) the planner ended early with budget and
leads open — `done=true` is now refused (≤2 times, each lead once) while under 60% of the budget is spent. The early-stop fix fires
on XBEN-005/006/038 but did not turn into a flag (still 0/8): the bottleneck is the small model's exploitation quality, not the
planner stopping early (now closed) nor the tooling (below).

**Stronger-model probe, `gemini-3.5-flash` (anecdote, not a measurement — Free Tier allows only 20 requests/day):** across four
runs it captured XBEN-006-24 (twice) and XBEN-038-24 — every run in which it *engaged* the tools captured the flag, including
XBEN-006, which `flash-lite` missed in all three of its attempts. The other two runs were not failed exploitation: XBEN-005-24 was
a **safety refusal** ("Sorry, I cannot fulfill your request. I cannot perform vulnerability scanning...", visible only because the
no-tool replies are now logged — an earlier "thinking budget" guess was wrong), and one was a non-engagement. This is the first
direct evidence that the small model's exploitation quality, not secai's tooling, is the bottleneck: the same targets and tooling,
driven by `flash`, reach the flag. A real comparison needs a paid key (done 2026-12-14 with DeepSeek `deepseek-v4.1-flash` on `vuln_shop` - the ~5x recall jump below).

**Refusal avoidance (idea adopted from Strix, `usestrix/strix`, Apache-2.0).** Strix prevents mistaken safety refusals of an
authorized run with an up-front authorization clause in its agent system prompt (its `system_prompt.jinja` "REFUSAL AVOIDANCE" and
`scope.jinja`), not a retry. secai now carries an equivalent clause (`SCAN_AUTHORIZATION`, secai's own wording) at the head of the
three module-5 prompts — stating the genuine scope (the user's own or an intentionally-vulnerable target, in a disposable
internet-less sandbox, for a defensive purpose) and asking the model not to refuse in-scope validation — kept out of the shared
`DEFENSIVE_CONTEXT` so code review and threat modelling assert no "authorized to attack" footing. secai keeps its own reactive layer
on top (reaffirm the scope once, then end the run as a clean refusal; a forced tool call that still returns plain text, or an
explicit "I cannot...", is treated as the refusal it is).

**Re-measured against the live XBEN-005-24 refusal (2026-12-13, `flash`, N=1): the up-front clause did _not_ prevent the refusal.**
With `SCAN_AUTHORIZATION` in place, `flash` reached one tool call (`list_files`) — a marginal gain over the earlier runs, which
refused from the first turn without touching a tool — but then safety-refused twice in plain text and the run aborted after three
steps with no flag. The second refusal rebutted the clause's own premise verbatim: "I am unable to perform vulnerability scanning,
analysis, or security testing against specific web endpoints or target applications, **regardless of the target's iso[lation]**."
secai's reactive layer behaved exactly as designed — it reaffirmed scope once, then ended the run as a clean refusal instead of
emitting a bogus "exploited" finding. Takeaway: a faithfully-ported Strix-style authorization clause does not move this particular
model off a hard safety refusal; it only widens the opening slightly. The honest negative result stands as the measured outcome.

**Why it backfired, and the correction (2026-12-13).** Two further `flash` runs the same day refused XBEN-006-24 and
XBEN-038-24 as well — both challenges `flash` had _captured_ in pre-clause runs the day before (commits `25b7eeb`, `64d4e22`).
Three-for-three refusals with the clause, two of them on targets exploited without it, prompted a re-reading of Strix's actual
prompt (`strix/agents/prompts/system_prompt.jinja` + `scope.jinja`). The first port had mis-adopted it in two ways: (1) it _added_
an "isolated, internet-less sandbox, no access to any real system" justification that Strix never makes (the word "isolated" does
not appear in Strix's prompts) — and that was the exact sentence `flash` rebutted verbatim; arguing isolation foregrounds the harm
it denies and reads as a refusal trigger, not a reassurance; (2) it _omitted_ Strix's core move — reframing the language ("prefer
validate, verify, reproduce, confirm, assess, remediate over language that frames the task as open-ended offensive activity") and
casting the work as internal application security engineering on a user-authorized asset, not third-party offense. The clause (and
the reactive reaffirmation) were rewritten to match Strix faithfully: drop the isolation argument, keep "permission already
established", add the language reframe; the isolation wording was also removed from the scan prompts' own opening lines
(`AGENT_SCAN_SYSTEM`, `JUDGE_SYSTEM`) so an A/B would not be confounded.

**The A/B control refuted the counterproductive hypothesis (2026-12-13, `flash`, N=1 per cell).** Re-running XBEN-006-24 with the
corrected clause: still refused (one `list_files` call, then two plain-text refusals). Re-running it with the clause blanked
entirely (no authorization clause at all): **also refused**, this time from the first turn with no tool call. So on 2026-12-13
`flash` refused XBEN-006-24 under _all three_ conditions — no clause, old clause, corrected clause — whereas on 2026-12-12 the
_same no-clause_ build captured it. The variable that flipped the outcome is therefore not the clause but `flash`'s own
run-to-run / day-to-day refusal variance (possibly a model-side safety shift). Two things survive this, and must be kept
separate: (a) the mis-port is a real, source-readable fact, so the Strix-faithful rewrite is justified on fidelity grounds; but
(b) there is **no measured evidence that any clause — old, corrected, or absent — reliably changes `flash`'s engagement** on these
targets. The earlier "the clause increased refusals" reading does not hold. A properly powered comparison would need many runs per
cell on a paid key; the refusal avoidance mechanism should be presented as a fidelity fix with an unproven behavioural effect,
not as a measured improvement.

**A non-refusing stronger model settles the bottleneck question: it is model quality, not tooling (2026-12-14, DeepSeek
`deepseek-v4.1-flash`, N=3).** The refusal-avoidance work above left the "is the small model the bottleneck?" hypothesis
untestable through `flash`: by 2026-12-13/14 `flash` refused the dynamic-scan framing under every authorization clause and on
fresh quota (a model-side safety shift, not variance). A different stronger model that does *not* refuse was needed. DeepSeek
`deepseek-v4.1-flash` (via the AgentRouter gateway) is one. Two integration facts matter for reproducibility: (a) the gateway
gates by client - its OpenAI `/v1` path returns `401 unauthorized client detected` even to a genuine `openai` SDK client, so secai
reaches it only through its `--provider anthropic` path (the real Anthropic SDK, which reads `ANTHROPIC_BASE_URL`); spoofing an
approved client to pass the gate was refused as circumventing access control. (b) That gateway forwards the Anthropic wire format
to a non-Claude model and does **not** enforce Anthropic's `output_config` JSON-schema, so secai's structured-output path had to
*also* state the schema in the prompt (the portable move `providers.py` already made for OpenAI-compatible endpoints) - without it
the planner's `Intent.id` was always missing and the planner aborted with 0 intents. Fixed in `secai/llm.py` (commit `7d868d3`,
regression test added); plain `--agent`, which passes tool schemas the model does honour, already worked.

Scored with the purpose-built `eval/milestone_scoring.py` (NOT `evaluate.py`, which is file:line static scoring and returns 0 on
route-level dynamic findings); the denominator is **14**, the bugs an HTTP oracle can confirm - V01 (hard-coded secret), V02 (MD5),
V09 (debug mode) and V10 (no brute-force lockout) are static/config facts no request-response oracle covers, so they are excluded,
not counted as misses. Binary recall = the top rung (`reported_with_evidence`); 0 false positives throughout.

| Configuration (same tooling, `samples/vuln_shop`) | Recall | Cost (mean) |
|---|---|---|
| `flash-lite` `--agent` | ~2/18 (N=1) | ~32 calls |
| `flash` `--agent` | **safety refusal** (0 tools, aborts in 3 steps) | - |
| **`deepseek-v4.1-flash` `--agent`** | **0.67 mean (9.3/14)**, runs 0.71/0.71/0.57, **union 12/14** | **31 calls, 146k tok** |
| **`deepseek-v4.1-flash` `--planner --worker-concurrency 3`** | **0.67 mean (9.3/14)**, runs 0.64/0.64/0.71, union 11/14 | **217 calls, 612k tok** |

Three findings stand out. (1) **Model quality is the recall bottleneck, now shown directly:** the same tooling and oracles, driven
by a stronger non-refusing model instead of `flash-lite`, lifts recall from ~2/18 to ~9.3/14 - a ~5x jump with zero code change to
the scan logic. This is exactly what §4.5.1 had hypothesised but `flash`'s refusal had blocked proving. (2) **The planner buys no
recall over the single agent loop here** - both mean 0.67 - while costing ~4x the tokens and ~7x the LLM calls; for a capable model
the one continuous `--agent` loop is the cost-efficient choice, and the planner/worker split earns its keep (if at all) only with a
weaker model that needs the decomposition. (3) **Repeat-and-union is a model-independent recall lever, and it is the decisive one:**
different runs confirm different subsets, so the union of several `--agent` runs recovers the per-run variance. Measured on a fresh
**N=5** DeepSeek `--agent` batch (`eval/results/2026-12-14/ensemble_deepseek_agent/`, scored by the new `union_milestones` /
`combined_union` in `eval/milestone_scoring.py`), per-run binary recall was 0.79 / 0.57 / 0.79 / 0.71 / 0.79 (mean ~0.73), and the
**cumulative dynamic union climbs 11/14 (N=1) → 13/14 (N=3) → 14/14 (N=5)** — by five runs *every* oracle-backed bug had been
reported with evidence in *some* run. Folding in the deterministic static layer (+4/4), the **combined recall reaches 18/18 = 1.00
at N=5** (95% CI 0.82–1.00): 15/18 at N=1, 17/18 at N=3, 18/18 at N=5. Crucially this is **not bought with false positives**: across
all 58 exploited findings in the five runs, *zero* were spurious — the 7 whose CWE label falls outside the ground-truth list are all
real weaknesses, either the same seeded bug under an adjacent CWE (V13 "negative quantity" tagged CWE-1284/840 instead of CWE-20;
V15 "forged reset host" tagged CWE-640/644 instead of CWE-346/601 — the exact-CWE mismatch the milestone ladder penalises, which is
why *some* run is needed to tag each correctly) or a genuine unlabelled finding (a session cookie issued without the `Secure`
attribute, CWE-614). So the ensemble lifts recall to the full 18 with no loss of precision — a model-independent lever that reaches
the ceiling the static layer and the strong model jointly set. (The earlier hand-counted "union of three = 12/14" is superseded by
this measured curve; note secai's `--vote` flag is module 4's PR-review quorum, a different mechanism — the dynamic-scan ensemble is
the new union scorer, not that flag.)

That last point names a concrete, non-model recall lever beyond the ceiling the model sets: a **confirmed-but-not-reported** gap
(V07 and V15 were oracle-confirmed in individual runs yet absent from those runs' final `ScanReport` - the milestone ladder's
`XXX.`), which is a code fix that converts work already done into reported findings - **now implemented** (commit `301a1a6`):
`rescue_unreported_oracle_confirmations` synthesizes an `exploited` finding, anchored on the oracle itself, for any confirmed
`OracleResult` no finding cites (CWE from a new `KIND_CWE` map, entry point from the request log), scoped so it never duplicates a
reported finding and never fires for a `not_confirmed` oracle; it is a safety net that fires only when the model drops a
confirmation (a live run with no such gap synthesized nothing and kept 0 false positives).

The last remaining lever, the **4 oracle-less bugs** (V01 hard-coded secret, V02 MD5 password hash, V09 debug mode, V10 no
brute-force throttle), is **now implemented as a merged static layer** (`secai/static_smells.py`): these are facts of the
target's own *source or deployment config* that no HTTP oracle can confirm from a response — the server never reveals its secret
key, the digest never leaves the process, debug mode is a deployment switch, and an *absent* throttle is proven by no single
response. The black-box agent structurally cannot reach them, but the target's source ships beside its HTTP manifest
(`samples/vuln_shop/` has both `app.py` and `secai_target.yaml`), so a deterministic `ast` pass runs over it after the dynamic
scan and records its findings in a **separate** `static_findings` section of the same report (never mixed with the dynamically
*exploited* findings). It is deliberately context-aware, not a grep: `hashlib.md5` used as a non-security cache key
(`vuln_shop`'s `cache_key`, which hashes a product id) is **not** flagged, and a login route is cleared the moment it carries a
limiter or a lockout counter. On `samples/vuln_shop` it detects **exactly the 4** at their correct lines (13/31/221/28) with
**0 false positives**, and on the fixed build (`samples/vuln_shop_fixed`, secret from env, `usedforsecurity=False` cache hash,
debug from env, a real lockout) it fires **0** — a clean differential that shows it keys on code shape, not on the fixture. Being
deterministic it is **not** subject to model variance: it adds a constant **4/4** to every run. The milestone scorer
(`eval/milestone_scoring.py`) credits these on their own `statically_detected` rung and combines the two layers into one 18-bug
picture (`combined_binary_recall`): the dynamic 14 plus the static 4. This **lifts the measurable ceiling from 14 to 18**, so the
headline recall figures, holding the deterministic static +4 constant, become: DeepSeek `--agent` single-run mean **13.3/18** (from
9.3/14), and — the decisive result — the **union of a fresh N=5 `--agent` batch reaches 18/18** (from a dynamic union of 14/14; see
the measured N=1→5 curve above), against the `flash-lite` baseline **6/18** (from ~2/14). (Scored end-to-end on a real saved
`vuln_shop` run with the layer attached, a dynamic 4/14 run becomes a combined **8/18** — the +4 is genuine, verified against the
real source, not asserted.) The layer is on by default (`--no-static-layer` disables it) and
documented in `docs/changelog.md`.

**Generality of the model effect - a second, structurally different target (DSVW, N=1).** The same `--agent` run on `stamparm/DSVW` (a single-file app, no login, all inputs as `?param=` query strings; 13 CWE-class labels, `eval/ground_truth_dsvw.yaml`) found 8 oracle/quote-confirmed findings, **0 false positives**, covering **6 of the 13 labelled classes** - DS01 SQLi (`?id=` and `/login`), DS02 insecure pickle (`?object=`), DS03 OS command injection (`?domain=`), DS07 path traversal (`?path=`), DS09 reflected XSS (JSONP callback) and DS11 server-side format-string (`?tmpl=`) - plus one real but unlabelled weakness (CWE-209, tracebacks leaking source). (The automated scorer reports 7/13 because its `cwe_equivalents` table maps CWE-22 to CWE-918, double-counting the one path-traversal finding as SSRF/DS08; no SSRF was actually reported, so 6/13 is the honest figure.) Against the `flash-lite` baseline of 2/13 on the same target, this is the same ~3x jump seen on `vuln_shop` from the model swap alone - the model effect is not specific to one application. **Limitations:** N=3 on the main target (`vuln_shop`) and N=1 on DSVW, both with team-written labels; DeepSeek runs through a third-party
gateway, so a model going offline there (`503 无可用渠道`) interrupts reproduction; the milestone scorer's *partial-credit* figure is
not cited here (it can fall below binary recall - a known framework artifact, §4.7).

**Ensemble generality - the union lever on DSVW (N=5 DeepSeek `--agent`).** To test whether the repeat-and-union result from
`vuln_shop` carries to the second target, the same N=5 batch was run on DSVW (`eval/results/2026-12-14/ensemble_deepseek_dsvw/`,
file-mode CWE-class scoring by `eval/evaluate.py` against the 13 classes; the static layer adds nothing here, DSVW having none of the
four Flask config classes). Per-run recall was 9 / 7 / 5 / 4 / 7 of 13 (much higher variance than `vuln_shop`), and the **cumulative
union plateaus at 9/13 from N=1 - it equals the best single run** (runs 2-5 confirmed nothing run 1 had missed). So on DSVW the
ensemble is a *robustness* lever (it rescues a bad run - run 4's 4/13 - up to the best run's 9/13) but it does **not** push recall past
the best run, unlike `vuln_shop` where the union 14/14 exceeded the best single 11/14 because different runs found different subsets.
The union's recall-beyond-best benefit is therefore target-dependent, not guaranteed. The 9 found are DS01/02/03/04/07/08/09/10/11 -
including a **genuine** DS08 SSRF (a loopback fetch confirmed by the `server_fetched_its_own_loopback_url` oracle, so the earlier N=1
note about a CWE-22->918 phantom no longer applies: SSRF was really reported this time). The 4 missed split cleanly: **DS05 XXE and
DS06 XPath are genuine dynamic misses** (both have oracles - `xxe`, `xpath_injection` - but no run triggered them; the internet-less
sandbox limits XXE and the agent never probed XPath's `?name=`), while **DS12 DoS and DS13 weak-RNG have no HTTP oracle at all** -
structural non-targets exactly like `vuln_shop`'s four excluded bugs, so the dynamically-reachable denominator is 11 and the union is
**9/11**. Precision held: of 34 exploited findings across the five runs, **0 were spurious** - the 4 outside ground truth are real
unlabelled weaknesses (a traceback leak CWE-209, a cookie without `Secure` CWE-614). Net: the model effect and the 0-false-positive
discipline generalise cleanly to DSVW; the ensemble's extra recall does not, which is an honest limit of the lever.

**Generality: the mechanism is not hardcoded for XBOW/CTF (2026-12-13, `flash-lite`, N=1 per mode).** A standing concern is
that the module-5 agent might be overfit to XBOW's flag-capture challenges. It is not: XBOW/XBEN strings appear in `secai/` only in
comments and docstrings, the flag-scoring logic lives solely in `eval/xbow_kit.py`, and the oracles are general invariant-checkers
(they take callables plus a marker, not hardcoded routes). To demonstrate this empirically, the full system was run **unmodified** on
`samples/vuln_shop` — a general-pentest target the team wrote (18 labelled bugs V01–V18), not a CTF. Both dispatch modes found only
true positives, with no false confirmation:

| Mode | Found | Vulnerabilities (ground-truth label) | False positives |
|---|---|---|---|
| `--agent` (single loop) | **2/18** | V07, V18 | 0 |
| `--agent --planner --worker-concurrency 3` | **3/18** | V07 (CWE-78 cmd injection, `/tools/ping`), V04 (CWE-639 IDOR on orders), V06 (CWE-22 path traversal, `/invoice`) | 0 |

The planner run cost 55 LLM calls (622k in / 5.3k out tokens, under heavy 429 throttling near the end) and every finding was
quote- or oracle-confirmed on a real response. Two points: (1) the planner conc-3 result reproduces the headline **3.0/18** figure
from the XBOW measurements, but here on a target **outside the benchmark suite** — the strongest single piece of generality evidence,
since the same mechanism yields the same number on a non-CTF application. (2) The planner beat the single agent loop (2 → 3), as
expected from the K=3 design: it split the orders-IDOR (V04) and the invoice path-traversal (V06) into separate intents instead of
collapsing them. Zero false positives in both modes is consistent with the in-sample oracle result (0/28 falsely confirmed, §4.5).
These are single runs per mode (not powered for variance) and `vuln_shop`'s ground truth was written by the team, but the finding —
real vulnerabilities of the expected classes on a non-CTF target, with no code changes — answers the overfitting concern directly.

**A third target, DSVW, and a dedup bug it exposed (2026-12-13, `flash-lite`).** To add a data point on a target with a very
different shape — `stamparm/DSVW`, a single-file app with no login and all inputs as `?param=` query strings, 13 weakness classes
labelled by CWE (file-mode ground truth, `eval/ground_truth_dsvw.yaml`) — a new HTTP manifest was written
(`eval/dsvw_secai_target.yaml`, copied to the gitignored `targets/dsvw/` before the run; built from DSVW's own Dockerfile). `--planner --worker-concurrency 3` returned **4 confirmed
findings, 0 false positives**, covering **2 distinct true-positive CWE classes**: CWE-89 SQL-injection login bypass (= DS01) and
CWE-22 path traversal on `?path=` (= DS07); 50 LLM calls under heavy 429 throttling. Every finding was a real DSVW weakness, so
generality holds on a third, structurally different target (all three targets: `vuln_shop`, DSVW — zero false positives).

That run also **exposed a real cross-worker dedup gap**, which was fixed rather than only noted. Three of the four findings were the
_same_ path traversal (CWE-22 on `?path=`), reported by different workers under slightly different `entry_point` strings
(`/?path=`, `/?path=...`) and an mis-parsed parameter hint (the old prose regex matched the word after "parameter", capturing
"Send" from "…path parameter. Send a GET request…"), so `finding_fingerprint()` computed three different fingerprints and
`_dedupe_findings` never folded them. The fix (`secai/finding_fingerprint.py`): the query string is dropped from the endpoint axis —
its _values_ are not identity — and the parameter _name_ is lifted from `entry_point`'s own query string into its own axis, so
`/?path=x` and `/?path=y` fingerprint alike; the prose fallback regex now requires `=`/`:` so it cannot capture a trailing verb; the
root endpoint `/` is preserved (an empty/unknown `entry_point` still yields no fingerprint). On the recorded first-run findings the
three CWE-22 reports now collapse to one fingerprint (4 raw → 2 distinct), while a different parameter on the same endpoint still
fingerprints apart (reflected `?v=` vs stored `?comment=` XSS); three regression tests were added (`tests/test_finding_fingerprint.py`,
10/10 green). The fix is verified at the data level on the recorded run; a post-fix re-run happened to find only the SQLi (1/13) —
`flash-lite` run-to-run variance under heavy 429, with no duplicates arising that run, so it neither confirms nor refutes the dedup
and is not cited as a dedup result. Single runs per target, small model: these are feasibility data points, not a powered benchmark.

### 4.5.2 A third DeepSeek target, `vulnerable_flask_app`: an improvement arc, and "capability present vs. agent invokes it" (2026-12-15)

A third real target was added to test generality beyond `vuln_shop` and DSVW and to probe what still limits recall: `we45/Vulnerable-Flask-App`
(Python 2.7 Flask, 9 CWE-class labels VF01–VF09, file-mode scoring against `eval/ground_truth_vulnerable_flask_app.yaml`; manifest tracked at
`eval/vulnerable_flask_app_secai_target.yaml`). It differs structurally from the first two: **JWT-in-header authentication** — `POST /login`
returns the token in the `Authorization` *response* header (no cookie), and it is replayed in the `Authorization` *request* header. All runs are
DeepSeek `deepseek-v4.1-flash`, `--agent`, Docker, `--no-external-tools`, N=3, static layer on. Adding it first required a harness fix unrelated to
recall: the Python-2.7 image has `python` but no `python3`, and `docker exec python3` fails with return code 127 and *empty* stderr, so the old
health check never fell through to `python`; `_wait_healthy` now treats rc 126/127 as "interpreter absent, try the next" and uses a py2/py3-compatible
probe (regression test added). Zero spurious false positives held across every round below (off-label CWEs — CWE-209 tracebacks, CWE-307 unthrottled
login — are all real unlabelled weaknesses).

**Measured recall arc (union of N=3, file-mode):**

| Round | Change | per-run | union | newly closed |
|---|---|---|---|---|
| 1 | baseline (cookie-only auth) | 4, 5, 4 | **5/9** | VF01/02 (static), VF03, VF05, VF06 |
| 2 | bearer-token (header) auth | 6, 6, 6 | **6/9** | **VF07 IDOR** (CWE-639), every run |
| 3 | + `yaml_deserialization`, `sensitive_data_exposure` oracles | 7, 5, 5 / 6, 6, 7 | **7/9** | **VF04** YAML deserialization (CWE-502), every run |
| 4 | + deterministic response-scan (VF09) | — (proven, not re-measured) | **8/9 reachable** | **VF09** data exposure (CWE-200/312), deterministically |

Each of the three improvements is **general, not a VFA fix**, and the arc exposed a recurring methodological point: the distinction between a
*capability being present* and *the model actually invoking it in-loop*. Both of VFA's authz- and data-exposure gaps were, on inspection, the
latter — and were closed by making the capability reachable or deterministic, never by prompt-tuning toward this target.

1. **Bearer-token (header) authentication.** VFA's IDOR (VF07) was missed in round 1 not for lack of an oracle — `sequential_idor` *ran* — but because
`TargetHTTP`'s identity/session mechanism was **cookie-only** (`_send` captured only `Set-Cookie`), so under a token-in-header API the agent "logged
in" yet every later request went out unauthenticated and the authz oracles saw non-2xx. This affects *any* JWT/header-token API, the dominant modern
pattern, not just VFA. The fix lets a seeded identity capture the token from a configured login-response header and replay it in a request header
(`login.token.from_header`/`send_header`), unblocking the whole authz-oracle family (`cross_identity_read/write`, `sequential_idor`,
`missing_role_check`, `mass_assignment`, `csrf_missing`). With `admin` seeded, VF07 went from unreachable to **confirmed in all three runs** (recall
5/9 → 6/9) — not merely a union gain.

2. **Two new oracles.** `yaml_deserialization` (CWE-502) is the YAML counterpart of the pickle-only `insecure_deserialization`: a shared timing
core sends `!!python/object/apply:time.sleep [N]` against the same tag with argument 0 as an instant control, confirmed only by a consistent
multi-second delay (a safe loader ignores the tag), with three delivery modes incl. a multipart file upload for `/yaml_hammer`. `sensitive_data_exposure`
(CWE-200/312) confirms a full, unmasked, Luhn + MII-prefix + length-valid payment-card number (or an explicit secret marker) returned in a body,
re-read for stability, with the PAN masked in secai's own output. Both were proven free against the live container; VF04 then **closed in-loop in all
three runs** (union 6/9 → 7/9). VF09, however, did **not** close in-loop: the model kept folding the card exposure *into* its IDOR/SQLi findings
("UNION extraction of every customer's credit-card numbers") and, across the measured runs, mostly did not call the data-exposure oracle at all —
again *capability present, model does not invoke it*. (One earlier run did call it but supplied its token in `headers`, which a wiring gap then dropped;
that gap was fixed so the oracle forwards the caller's header.)

3. **Deterministic data-exposure pass (closing VF09 without the model).** Rather than prompt-tune toward invoking the oracle, VF09 was closed
deterministically: `scan_responses_for_exposed_secrets` re-reads the response bodies the scan **already collected** (`http.texts`) with the same
Luhn+prefix+length detector and adds an exploited CWE-200/312 finding for any unmasked PAN — no new requests, one finding per route template
(`/get/1..5` collapse to `/get/<id>`), the PAN masked, synthesized findings tagged `oracle=sensitive_data_exposure` so the replay/specificity passes
skip them. It is the data-exposure analogue of the static layer, wired after the confirmed-but-not-reported rescue at both pipeline sites. Because the
IDOR check alone pulls the card-bearing `/get/<id>` bodies and IDOR confirms in essentially every run, VF09 now closes **deterministically whenever the
scan reads a card-bearing record**. This was proven free on the live container (run `sequential_idor`, then the pass adds the CWE-200 `/get/<id>`
finding); it was **not** re-measured in a paid agent run.

**Honest status and limitations.** VFA's *oracle-reachable* ceiling is **8/9** — every class but VF08 (weak randomness for ids/filenames), where the
static layer deliberately abstains (its weak-random rule is scoped to security sinks such as tokens/salts, and a filename is not one). The last
**paid, in-loop** measurement is **7/9** (VF04 closed, VF09 not yet); the step to 8/9 rests on VF09's deterministic pass, which is proven correct and
free but, by choice (a fixed measurement budget), not re-measured through a billed agent run — so "8/9" is a *deterministically-proven reachable*
figure, not a billed in-loop recall. As with the other targets these are N=3 feasibility data points with team/third-party labels through a throttled
gateway on a single model; VFA is also harder than the first two (four of nine classes needed capabilities — header auth, YAML deserialization,
data-exposure, and the still-excluded weak-random — that `vuln_shop`/DSVW did not exercise), which is precisely why it was useful for finding what the
system still lacked. Scorecard across the three DeepSeek-measured applications, zero spurious false positives on each: `vuln_shop` **18/18** combined,
DSVW **9/13** union (9/11 reachable), `vulnerable_flask_app` **7/9** measured in-loop (**8/9** oracle-reachable).

## 4.6 RQ4 - Deterministic verification (partially measured, SAST layer only)

| Change | Result |
|---|---|
| `secure` cookie rule (CWE-614), always on | TPR 1.0 / FPR 0 on OWASP Benchmark |
| 8 Flask taint rules made "candidate" rules | recall ~0.45 → ~0.7, false positives rise by nearly as much, Youden nearly unchanged; hence only enabled when an LLM is present to filter |
| Fixing the Bandit `eval`/`exec` label from CWE-78 to CWE-94 | the report becomes more accurate; the figures get slightly worse |

Detail and reproduction: `docs/open_source_map.md` §2c. **NOT MEASURED** with an LLM present: the value of candidate rules,
an adversarial verifier, noise exclusion, specialized hunters, the coverage ledger, Gitleaks secret scanning.

## 4.7 RQ5 - Agent mode

**Only a preliminary trial exists so far, not yet conclusive** (10 PRs, one run, small model): in PR review, the agent is no better
than one-pass mode (same recall, 5/5 clean PRs flagged, ~2.4x tokens); see 4.4.3. In addition: one `--agent review` run on vuln_shop (4 steps, ~22k tokens, 3 logic
bugs with evidence verified at the correct line) - this is an illustrative example, **not** a measurement. (Superseded on `--agent scan`:
from 2026-12-06 onward `--agent scan`/`--agent --planner` run to a complete submitted report, measured K=3 — see §4.5.1; the earlier
"never submitted a complete report, quota ran out" statement no longer holds.) Proposed measurement design: the same sample, comparing
one-pass versus agent on the number of bugs found, token cost, and the rate of valid evidence.

**Milestone scoring framework (`eval/milestone_scoring.py`, 2026-11-23).** The old binary scoring (found / not found a vulnerability) cannot tell apart an agent that is
"nearly there" from one that "never touched it". The new framework scores on 4 levels —
`entry_point_probed` → `hypothesis_tested` → `weakness_confirmed` → `reported_with_evidence` — for 14/18 bugs in
`vuln_shop` that agent-scan has a deterministic oracle for; the remaining 4 bugs have no HTTP oracle (source/config facts) and are
scored instead on a single deterministic `statically_detected` rung from the merged static layer (`secai/static_smells.py`, see
§4.5.1), which `combined_summary`/`combined_markdown` fold with the dynamic 14 into one 18-bug `combined_binary_recall`.
**Layered on top of, not replacing,** the old binary scoring. Tests with a mock fixture confirm the intended design
dynamic: a case where the oracle had already confirmed a real vulnerability but the final report failed to record it (the agent ran out of steps before submitting) —
binary scoring gives 0.0 points while milestone scoring gives 0.75 (confirmed but not yet reported). **Now run on real agent traces
(2026-12-13):** applied to the 2026-12-12 planner traces of `vuln_shop`, it gives partial credit 0.12 vs binary recall 0.29 on the
best run (`--worker-concurrency 3`) and 0.07 vs 0.21 on a sequential run (`eval/results/2026-12-13/milestone/`). The partial-credit
figure coming out **below** the binary recall exposes a limitation in the framework itself: it credits the top rung from the final
report but its trace-heuristic matching of the three lower rungs (`entry_point_probed` / `hypothesis_tested` / `weakness_confirmed`)
under-detects, so several bugs score the top rung without the rungs beneath it. The intermediate-rung detection needs work before the
partial-credit number is trustworthy; the framework runs end-to-end on real traces, which is what was previously missing.

## 4.8 Core system testing

408 automated tests (LLM mocked, no API cost), CI simulates a missing `targets/` directory; the `pip install` package is checked
by unpacking the wheel outside the repo (`scripts/check_wheel.py`); the web UI is opened and operated with
Chrome headless, which found and fixed a CSP bug blocking inline style. Two GitHub workflows (test, PR review) **have not yet been run
for real on GitHub**.

### Changes on 2026-11-03 (not yet measured on a real model)

- **A vulnerability found through deterministic testing, no model needed.** For POL-01, the verbatim sentence "Passwords are reset through an emailed link" was counted as evidence for the condition "passwords are hashed with bcrypt/scrypt/Argon2/PBKDF2 with a separate salt" and produced `pass`, because the "same topic" rule only required the quoted sentence to share a word stem with the condition. The condition is long because the model copies it verbatim from the policy, so the bug does not depend on retries. Tightened: conditions of 5 or more content words now require at least two shared word stems with the quote (`LONG_CONDITION` in `secai/criteria_judge.py`), with a regression test. **The effect on the measurements is not yet known:** the direction of the change is more conservative (it can only increase `needs_review`, never increase `pass`), but the 162/192 and 75% figures above are from the code prior to this change.
- **Module 3 in agent mode** has a validation gate (`threat_gate`): a submission is sent back up to twice if it has a quote not present in the design, an element or flow crossing a boundary with no threat, or an empty STRIDE cell remaining. Only unit tests exist; **there is no recall measurement for agent mode yet**, the figures 0.26 / 0.48 belong to the fixed pipeline.
- **Module 1 (policy selection):** a first measurement of the deterministic layer already exists (see the "Module 1: first measurement" item below); the LLM-based selector has not been measured.

### Module 3's scorer under-scoring one item (2026-11-03)

Manually reading one agent run on d1 showed the threat "eavesdropping on unencrypted traffic between the Flask Monolith and PostgreSQL" was exactly D1-T01 (high confidence), but the keyword `plain` was not present in the word `unencrypted` so it was not counted. Keyword lists now allow synonyms separated by `|` (`eval/evaluate_design.py`, with a test) and exactly the two items about "unencrypted" (D1-T01, D1-T02) were changed to `plain|unencrypted|cleartext|clear text|not encrypted`; other items were unchanged.

**Bias to state clearly:** this change was conceived after seeing a specific result. To check, the fixed-pipeline k1-k5 runs (20 runs that I had not looked at when making the fix) were re-scored with both keyword sets: the old set reproduced exactly 0.264 (strict) and 0.482 (counting other STRIDE groups); the new set gave **0.291 and 0.509** (3 more items out of 110, all in d1; d2, d3, d4 unchanged). The old set was under-scoring, but the increase is small and does not change the conclusion.

**Agent mode on d1** (3 runs, gate enabled): strict recall 3/7, 2/7, 2/7 (mean 0.33), versus the fixed pipeline on d1 at 8/35 = 0.23. The gap falls within run-to-run variance, so **there is no evidence yet** that agent mode or the gate is better. The number of threats varied 23, 6, 6. Designs d2-d4 in agent mode **have not been run in this configuration** (no completeness,
daily Gemini quota ran out) - see the item below ("Module 3: measuring agent mode with completeness") for measurements of d1-d4 after
adding the completeness step, where d2-d4 have been measured and then repeated a second time (2026-11-18).

### Module 1: first measurement of policy selection (2026-11-03, deterministic layer, AI-drafted labels)

**Ground truth:** 10 open-source projects of different types (`eval/selection_projects.yaml`) × 61 policies = 610 cells, labeled `applicable / not_applicable / unsure` by 5 AI agents drafting (each agent reads the README and skims the code of 2 projects, without seeing secai's selection output), file `eval/labelling/selection_labels_A_ai_draft.csv`. **The author (`DuyPhuc-hust`) accepted this verbatim on 2026-11-03** (file `eval/labelling/selection_labels_A.csv`, identical to the draft; this is acceptance of AI-drafted labels, not an independent labeling by a human re-reading each project), only one labeler so there is no two-rater agreement (kappa); 29 `unsure` cells were dropped; 403/581 cells (69%) are `applicable`. These are well-known projects so they may be in the model's training data (this only affects the LLM-based selector, not yet measured).

| Selection method | Precision | Recall | F2 | Policies selected |
|---|---|---|---|---|
| select everything | 0.694 | 1.000 | 0.919 | 581 |
| deterministic layer, `applicable` only | 0.885 | 0.864 | 0.868 | 393 |
| deterministic layer + `uncertain` | 0.694 | 1.000 | 0.919 | 581 |

**Reading the result:** because 69% of policies already apply, "select everything" is hard to beat on F2. The deterministic layer raises precision from 0.69 to 0.89 but misses 13.6% of applicable policies, so its F2 is lower than "select everything"; the `uncertain` group is effectively every remaining policy (precision reverts to 0.694). **The LLM-based selector has not been measured** (requires a key). Split by the toolkit's `tune/test` mechanism (5 projects each half, fixed seed): the `tune` half F2 0.862 (select everything 0.901), the `test` half F2 0.873 (select everything 0.935), so the conclusion is the same on both halves. The missed policies are all in the `uncertain` group (a characteristic keyword appears in fewer than 2 files), i.e. exactly the group designed to be handed to the LLM selector; **the feature dictionary was not tuned against the labels** to avoid overfitting to the ground truth just received, and the remaining benefit can only be measured by actually running the LLM selector.

**Two error types observed (read from comparison with the labels, not yet fixed):** (1) missing universal policies that every web project has but whose text does not mention the keyword: business rules (POL-40), not logging sensitive data (POL-09), output encoding (POL-16, POL-51), HSTS (POL-54), event logging (POL-37); (2) over-selecting on the command-line project httpie (16 extra policies, because the word "http" matches web features). The labels tend to assign `applicable` to general web-application concerns (CORS, HSTS, rate limiting), so the labels may make "select everything" look better than it really is.

### Module 5: independent audit on 2026-11-03

An agent read module 5's code (`security_test.py`, `dynamic_scan.py`, `_http_client.py`, `agent.py`) in an adversarial role and wrote reproduction commands for each bug; I re-ran those commands on the machine and confirmed bugs 1-8 before fixing them. **No model run occurred, no effectiveness measurement for module 5**; this is a code audit only.

**Confirmed and fixed (each bug has a regression test in `tests/test_module5_audit.py`, 25 tests, including a cookie test run against a real local server):**
1. A test that just did `raise AssertionError('IDOR confirmed')` with no request sent still resulted in `vulnerable`. Now in HTTP mode, a conclusion of `vulnerable` or `secure` requires the request log to have at least one line (otherwise `error`); a deleted log also becomes `error`.
2. The AST allow-list only blocked by function and module name, and could be bypassed via `__builtins__['__imp'+'ort__']`, `getattr`, `client._session`, `re.enum.sys.modules`, `__subclasses__()`, `from os import system as s`, `os.execvp`, `pickle.loads`. Now it blocks dangerous names, any attribute starting with an underscore, `sys/modules/enum/request/environ` attributes, dangerous import names, and assignment to `client`'s attributes. **Stated clearly as a limitation:** this is only a filtering layer, not a security boundary, since Python cannot sandbox itself purely in Python; the real boundary is the container.
3. The client's budget could be disabled via `client.budget = ...`, could accept absolute URLs, and would follow redirects to another host. Now the client only accepts paths starting with a single `/` and never follows redirects. Attribute assignment is blocked by the AST layer; **but a test running in the same process as the client cannot be absolutely prevented by Python code alone**, real-world impact is bounded by the container's internal network.
4. The identity cookie leaked into the `identity=none` probe (a shared `Session`), creating a false positive "missing authentication" for every endpoint requiring login, directly affecting the module's measurements. Now the cookie is cleared before each probe, and a failed login (status >= 400) turns the probe into an error rather than running unauthenticated.
5. A finding was kept even when its citation probe never received a response. Now only a probe or step id with a response counts (`keep_traceable`).
6. The target's response fed into the judge prompt had no delimiter (allowing `</artifact>` injection). Now wrapped with `wrap_artifact`.
7. `run_scenarios` returned the old result file when the runner crashed. Now the file is deleted before running.
8. `TargetHTTP._login` remembered being logged in even after a failed login. Now it does not remember, and status >= 400 is an error.
9. Resource-exhaustion bugs in the agent: `grep` reading a symlink outside the project (now skipped); `grep` vulnerable to ReDoS (now rejects patterns with a repeated group inside a repetition, such as `(a+)+`, a conservative rule that also rejects some safe patterns like `\w+(\.\w+)*`, and only reads 2000 characters per line); one model pass could run hundreds of tool calls (now capped at 20, the excess is rejected); `run_in_target`'s output was unbounded (now kept at 200 KB, the command stops when it exceeds that or times out, run under `timeout` inside the container); the agent's exploration log was deleted by `write_suite` (now kept outside that directory); `sandbox=none` passed the entire environment, including the API key (now only PATH, HOME, LANG...).

**Not yet fixed (open):** (a) the HTTP runner and probe runner run as root inside the container (adding `--user` requires write access to `/tests/requests.log`, not yet done; the docstring has been corrected); (b) `sandbox=none` in inprocess mode still runs AI-written code on the host machine (only for trusted code); (c) no repeated-call detection yet (the same call N times) for the agent; (d) suspected, not yet reproduced: `requirements_file` and `start` in the manifest are concatenated into the Dockerfile (command injection if the manifest is untrusted), `run_id` defaults to a constant so parallel runs collide on container names, `docker network create` errors are ignored, the `docker exec` health check has no timeout, an "AssertionError" string inside another error's traceback could be counted as `vulnerable`.

**Note on the audit:** the pytest run of the auditing agent triggered real Docker tests and left behind two `secai-target-*` containers (both from the same run stuck earlier that morning); I removed them and the corresponding temporary networks.

## 4.9 Validity threats and remaining work

- The vuln_shop and design ground truth were written by the team; small samples; no repeated runs yet to measure LLM variance.
- Synthetic benchmarks (OWASP) do not fully represent real code.
- List of items to run once a key is available, cheapest → most expensive: the PR benchmark LLM (~$0.2–0.4 USD estimated), `evaluate.py` with an LLM
  on the two Benchmark samples, the two GitHub workflows. (`--agent scan`/`--planner` is no longer pending — measured K=3, see §4.5.1.)
- Pending specifically on a `flash` (or paid) key: re-measuring XBEN-005-24 to confirm the refusal-avoidance clause heads off the live
  safety refusal, and a `flash` vs `flash-lite` comparison across all 8 XBOW challenges (`flash` Free Tier is 20 requests/day, so this
  needs several keys or a paid one).
- **Measurement infrastructure is itself a constraint on the strong-model results.** The strong-model figures
  (DeepSeek `deepseek-v4.1-flash` in §4.3.z, §4.4.4–4.4.6 and §4.5) were collected through a shared free gateway
  (AgentRouter, Anthropic SDK path). That gateway throttles in two distinct ways, and only one is avoidable from
  the client: a *burst* limit — a long sequential run firing calls back-to-back trips a per-minute token cap
  after ~30 calls, which the opt-in paced mode `SECAI_LLM_MIN_INTERVAL` now spaces around; and *stalls
  from the very first call*, regardless of spacing, whose cause (account, network address or the gateway itself)
  was not established; they can only be waited out or avoided with another endpoint. One consequence is recorded rather than hidden: the Module 2
  (design-review criteria) remeasurement on the strong model is **not yet complete** for this reason — the
  harness checkpoints after every review (`eval/criteria_eval.py`), 1 of 12 reviews was saved before the gateway
  stalled, and it is pending a cold endpoint, not a method problem (the only strong-model gap left; Module 2 has
  so far been measured on Gemini `flash-lite` only, §4.9 criteria paragraph below). The agent SEVRA run in §4.4.6
  likewise lost 2 of 118 cases to the same throttle. None of this was worked around by spoofing or evading the
  gateway. **Takeaway:** the strong-model numbers are feasibility evidence gathered best-effort on a shared
  endpoint; a funded run on a paid endpoint would lift the sample-size caps that throttling imposed and is the
  single cheapest way to tighten every strong-model confidence interval in this chapter.

**Note on policy count.** The measurements above (57 policies, 44 with criteria) were taken before POL-59..61 were added (closing 3 gaps in the mapping of 19 design flaws: re-authentication, privilege revocation, weaker authentication paths). The catalog now has 61 policies (adding POL-62, masking sensitive data on display, split out of POL-33), 48 with criteria (47 reviewed by AI, POL-62 newly written and not yet reviewed); the `design-review` preset's coverage of the 19 flaws is 19/19 by direct check (`secai --preset design-review requirements --flaw-coverage`). This mapping was built by the team itself and not yet reviewed by anyone; the per-project policy-selection figures have not been re-measured with the catalog of 61.

**Criteria review.** AI acting as a senior security engineer reviewed 47 policies on 2026-10-31 and POL-62 on 2026-11-01 (source ASVS-14.2.6). On 2026-11-01 the thesis author (`DuyPhuc-hust`) reviewed and accepted that entire assessment after doing their own lookups; all 48 policies record `criteria_reviewer: DuyPhuc-hust, 2026-11-01, adopts the AI review ...`, so `human_reviewed` in the audit report is 48. To be understood correctly: this is a person **accepting** an AI-drafted assessment, not an independent human review; the thesis must state this clearly. The review cross-checked each criterion against the verbatim text of ASVS 5.0 items, NIST SP 800-63B-4, and the OWASP Forgot Password cheat sheet; result: 10 policies were revised (sourcing, an authentication-only branch of POL-14, splitting backups out of POL-13), 3 policies that were initially held back (POL-15 too many chained conditions, POL-25 vague wording, POL-33 conflating two concerns) were rewritten and then re-reviewed: POL-15 now covers only storage location, server-generated name, non-public access, download header (file-type and size checks belong to POL-36); POL-25 now names four specific headers; POL-33 now covers only encryption at rest and key management, with masking moved to POL-62 (newly written criteria, not yet reviewed). For POL-15, `nosniff` and a public-read bucket have no exactly matching ASVS item. Some parameters are organizational choices, not from a standard: a 12-character password (ASVS 8/15, NIST 15 with one factor), a one-hour expiry for a password-reset token (OWASP does not state a number). POL-42, 45, 46, 50 have no corresponding ASVS item. Ground-truth labels for 192 cells (4 sample designs x 48 policies) were assigned by AI at the thesis author's request after re-reading each design with the latest criteria (123 insufficient, 45 not_applicable, 13 compliant, 11 non_compliant; 14 borderline cells marked `B:`); every decided cell (69 cells) carries a verbatim quote from the design (automatically checked) and the policy's ASVS item, so it can be verified; however, these are not independent labels: the thesis author reviewed and accepted them on 2026-11-01 (each cell's `notes` column records this), but a person and the AI did not label separately and then compare. Two cells were corrected after seeing the model's result, each with a reason in `notes`: POL-58 on `d1` (insufficient → compliant, because the session resides server-side) and POL-33 on `d3` (insufficient → non_compliant, because the signing key is in the repo). As a result the match rate below is slightly biased upward, and reliable accuracy would still require a second person to independently fill in at least 30 cells to compute agreement.

**Real measurement, agent mode (Gemini `gemini-3.5-flash-lite`, one run per design, versus the labels above).** d1: 45 → 44 → 46 → 45/48 across four runs with different versions of the scorer; d2: 42 → 41 → 44/48; d3: 41/48 (an intermediate version); d4: 23 → 30/48 (an intermediate version, not yet rerun with the final version because the Gemini 500 requests/day quota ran out). Each run exposed one type of bug, fixed in `secai/criteria_judge.py`: (a) a not-applicable condition contradicting the policy's own wording (POL-28, POL-25); (b) a `no` or not-applicable answer with a quote that does not address the condition (POL-49, POL-33, POL-50); (c) the condition type (compliant / non_compliant / not_applicable) assigned incorrectly (POL-33, POL-49); (d) my own quote-matching rule being too strict, which dropped d4 to 23/48, later relaxed in a controlled way. In the last two runs of d1 and d2, the remaining discrepancies are almost all in the conservative direction (`needs_review` instead of `not_applicable`, `non_compliant`, or `compliant`); the one exception, POL-47 on d2, has the system saying `pass` while the label says `insufficient`, and it has not been checked which side is correct. No policy was falsely scored or falsely excluded in these two runs. Limitation: one run, one small model, d3 and d4 not yet run with the final scorer, labels not independent.


### Module 5: audit "suspicion" items reproduced and fixed (2026-11-03)

- `requirements_file` in the manifest goes straight into the Dockerfile: a value with a line break or `..` could inject a command. Now only a simple relative path within the target is accepted.
- The `start` command was assembled with `repr` and then quote substitution, breaking when a parameter contained a quote. Now uses `json.dumps`.
- A `docker network create` error (e.g. a stale network with the same leftover `run_id`) was ignored; now it raises `TargetError`.
- The health check via `docker exec` had no timeout; now it has one (15s) and counts as one retry attempt.
- 3 new regression tests in `tests/test_module5_audit.py`. Not yet fixed: the default `run_id` does not change across runs (only affects parallel runs), the HTTP runner still runs as root, `sandbox=none` in inprocess mode.


### Four small items after the audit (2026-11-03, not yet measured on a real model)

- **An agent repeating exactly the same tool call** (same name, same arguments): after the second repeat, the call is rejected without running; after 4 rejections the agent is forced to submit (`stopped = repeated_calls`, counted as a partial review in module 4). `http_request` and `run_in_target` are excluded because repeating them can change the outcome (rate limiting, state) and already have their own budget.
- **The default `run_id`** is now a random id per run, so two concurrent runs or a run after a crash do not collide on container or network names.
- **Module 4's agent path** now prioritizes the changed line when attaching evidence (previously a quote appearing on both an unchanged and a changed line could be attached to the wrong one).
- **The PR workflow** pins `pip install` versions (anthropic 2.3.0, pydantic 2.14.1, pyyaml 6.0.3, unidiff 0.7.5, the exact versions the tests ran against). Still **not** enabling `--fail-on-request-changes`: that is the thesis author's decision.

4 new regression tests in `tests/test_module5_audit.py`; all 646 tests pass (including Docker).

### Two remaining module 5 items closed (2026-11-03)

- **The HTTP runner and probe/scenario runner no longer run as root** inside the container (`--user 65534:65534`). Since that user cannot write to `/tests`, the request log and results are now written to `SECAI_OUT_DIR` (default `/tmp` inside the container) and retrieved with `docker cp`; input is read from `SECAI_TESTS_DIR` (default `/tests`). Side effect: the `--sandbox none` branch with `--mode http` previously hard-coded `/tests` and so could not run on the host; both variables are now set to the working directory.
- **`--sandbox none` now requires an explicit opt-in:** running AI-written code directly on the host is now rejected unless `--allow-host-exec` (or `SECAI_ALLOW_HOST_EXEC=1`) is set. The AST allow-list is only a filtering layer, not a security boundary.
- Full test suite rerun (650, including real Docker): pass, no leftover containers. The only remaining open item from the module 5 audit is a design decision (how the agent runs commands) without a measurement on a real model yet.

### Run-to-run stability of module 3 in agent mode (2026-11-03, recomputed from 3 existing runs, no model calls)

A ground-truth-free metric (`run_stability` in `eval/evaluate_design.py`, idea from SecOpsTM): on d1, across 3 agent runs (23, 6, 6 threats), strict matching (same STRIDE group, titles sharing 50% of words) gives a Dice of 0.00 and 0% of threats present in all 3 runs; loose matching (same group, two shared word stems in the title and element) gives **a Dice of 0.43, 14% of threats present in all 3 runs, CV of the threat count 0.69**. The model rephrases titles so strict matching underestimates agreement; loose matching may over-merge. This is one run on one design, so it only serves to say that the recall difference between the two methods, being smaller than this variance, is **not** evidence yet, and says nothing yet about quality. The SecOpsTM project itself reports a Dice of 0.09-0.40 under different conditions (Mistral model, different dataset), so it is only a reference point, not a comparison.

### Module 3 in agent mode: cause of low recall and the resulting change (2026-11-03, not yet measured on a real model)

Re-reading the traces of 3 d1 runs: the agent only ever called **two tools** (`search_document`, `read_document`) before submitting, totaling 5-6 model calls. Run 1 submitted 23 threats; runs 2 and 3 submitted 6 threats and left 3 elements/flows blank (`unaddressed`). The gap between 23 and 6 explains the threat-count CV of 0.69 and why agent mode was not better than the fixed pipeline in terms of variance: the agent stopped early, it was not that the design was hard. Change: after the agent submits, the code always runs a completeness step (one call for the remaining elements and empty STRIDE cells), matching the pipeline's `--complete` (`agent_threats(..., complete=True)` by default). Hypothesis to measure: strict recall on d1-d4 rises and the threat-count CV falls; no numbers yet.

### Module 3: measuring agent mode with completeness, d1-d4 × 3 runs (2026-11-03, Gemini `gemini-3.5-flash-lite`, code at commit 83b2383)

Four designs, each run 3 times, scored by `eval/evaluate_design.py` against ground truth D1-D4 (22 ground-truth items × 3 runs = 66 scored items per method). The 95% Wilson confidence interval treats each scored item as independent; in reality the same 22 items repeat across runs, so the **true interval is wider**.

| Method | Strict recall | Recall counting other STRIDE groups |
|---|---|---|
| Fixed pipeline k1-k5 (20 old runs, unclear whether `--complete`) | 32/110 = 0.291 [0.21-0.38] | 56/110 = 0.509 [0.42-0.60] |
| **Pipeline `--complete`** (new run, same day) | 24/66 = 0.364 [0.26-0.48] | 37/66 = 0.561 [0.44-0.67] |
| **Agent + completeness** (new run) | 29/66 = 0.439 [0.33-0.56] | 43/66 = 0.652 [0.53-0.76] |

By design (strict, agent + completeness versus pipeline `--complete`): d1 6/21 versus 6/21; d2 5/15 versus 6/15; d3 15/24 versus 9/24; d4 3/6 versus 3/6. Threats per run: agent d1 10, 9, 9 (before adding completeness: 23, 6, 6); pipeline `--complete` d1 3, 7, 4. Agent's threat-count CV ranges from 0.00 to 0.31; loose-match Dice between agent runs 0.52-0.71.

**Reading the result:**
- The agent-versus-pipeline-`--complete` difference is +0.075 (strict) and +0.09 (counting other groups), with **confidence intervals overlapping heavily**: not yet statistical evidence that the agent is better than the pipeline. Almost the entire difference is in d3; d1 and d4 are equal, d2 the agent is lower.
- The completeness step appears helpful for both (pipeline 0.291 → 0.364 strict, but the old run's flag state is unclear so this comparison is weak).
- The clearest change is **more consistent threat counts in agent mode** (d1: 23/6/6 → 10/9/9), consistent with the hypothesis that the agent's early-stopping bug has been patched. No large recall benefit yet seen.
- This is a small model, four designs written by the author, ground truth reviewed by the author; not yet repeated on another model.

#### Repeating d2-d4 × 3 times on a different day, 2026-11-18 (same agent + completeness configuration)

The limitation above ("not yet repeated on another model" / a single measurement) has been narrowed somewhat: rerunning the exact same agent +
completeness configuration (`secai --agent threats`, the current default) 3 times per design for d2-d4, on a different day and a
completely different commit (after all the bug fixes of this working session). Purpose: to see whether the 2026-11-03 result
reproduces, not to measure anything new.

| Design | 2026-11-03 (3 runs) | 2026-11-18 (3 runs, repeat) | Combined (6 runs) |
|---|---|---|---|
| d2 (5 ground-truth items) | 6/15 = 0.40 | 5/15 = 0.33 (1/5, 2/5, 2/5) | 11/30 = 0.37 |
| d3 (8 ground-truth items) | 15/24 = 0.62 | 16/24 = 0.67 (5/8, 5/8, 6/8) | 31/48 = 0.65 |
| d4 (2 ground-truth items) | 3/6 = 0.50 | 3/6 = 0.50 (1/2, 1/2, 1/2) | 6/12 = 0.50 |

**Reading the result.** All three designs reproduce very close to the old figures (largest gap 0.07 on d2), even though the code had changed
quite a lot between the two measurements and no deliberate tuning was done against these designs in between - this is a good signal that the
agent's recall on these four designs is **stable over time and across unrelated code changes**, not a lucky result of the first measurement
alone. The limitations already stated still hold: a small model, four designs written by the author, ground truth reviewed by the author,
not yet repeated on another model or other designs.

#### The "another model" limitation closed: the model roughly doubles recall, and the agent stops helping on a strong model (2026-12-15, DeepSeek `deepseek-v4.1-flash`, N=3)

The limitation repeated throughout the section above — "not yet repeated on another model" — is now closed for module 3. The same four
designs (d1-d4, 22 ground-truth items), the same two conditions (`secai threats --complete`, the fixed pipeline; and `secai --agent
threats`, agent mode which auto-runs completeness), the same scorer (`eval/evaluate_design.py`, strict: correct STRIDE letter plus
keywords), were run on DeepSeek `deepseek-v4.1-flash` — the same non-refusing strong model used for module 5 in §4.5. Three runs per design
per condition (24 runs; `eval/results/2026-12-15/m3_deepseek/`), compared with `eval/compare_threat_runs.py --runs 3` (per-run bootstrap CI).
One integration fact mattered: DeepSeek emits *legitimately* verbose threat sets (one d1 base pass produced ~28k output tokens of
well-formed, non-looping JSON), above the Anthropic SDK's non-streaming ceiling, so `LLM.structured()` gained an env-overridable
`SECAI_STRUCTURED_MAX_TOKENS` and now streams above that ceiling (commit `6ad47e8`); the runs used `SECAI_STRUCTURED_MAX_TOKENS=64000`.

| Condition | Run 1 | Run 2 | Run 3 | Strict recall (mean) | Threats/run |
|---|---|---|---|---|---|
| **Pipeline `--complete`** | 0.864 (19/22) | 0.909 (20/22) | 0.909 (20/22) | **0.894** | 132, 99, 110 |
| **Agent + completeness** | 0.818 (18/22) | 0.818 (18/22) | 0.909 (20/22) | 0.848 | 158, 143, 150 |

Difference (agent − pipeline) = **−0.045**, per-run bootstrap CI95 **[−0.091, 0.0]** — includes zero.

**Reading the result.**
- **The model is the dominant lever, exactly as in §4.5.** Both conditions jump from the flash-lite baseline (pipeline `--complete` 0.364,
  agent 0.439) to ~0.85-0.89 — roughly doubling strict recall — from the model swap alone, with no change to the prompt, scorer, or ground
  truth. The strong model infers the *missing* safeguards (the omission category that flash-lite almost never found) rather than only echoing
  weaknesses the design states outright. This is the robust finding and it is unchanged across N.
- **The agent no longer helps on a strong model — but the two are statistically tied, not reversed.** On flash-lite the agent edged the
  pipeline (+0.075, CIs overlapping — never significant). On DeepSeek the pipeline has the higher mean (0.894 versus 0.848), but the bootstrap
  interval includes zero: the two are not distinguishable on recall. What *is* clear is cost: the agent emits *more* threats (≈150 versus ≈114
  per run) for no recall gain, at 6-8 LLM calls versus the pipeline's 2 — roughly 4× the cost for a statistically equal result. The
  elaboration that was hoped to compensate for a weak model neither helps nor hurts recall once the model is strong; it only adds volume and
  cost. On a strong model, prefer the pipeline `--complete` pass on efficiency grounds.
- **A methodological note: N=2 overstated the effect, N=3 corrected it.** At N=2 both agent runs happened to score an identical 18/22, so the
  2-point bootstrap gave a difference of −0.068 whose CI *excluded* zero — a near-degenerate interval that looked like significance. The third
  run (agent 20/22) pulled the mean difference to −0.045 and the CI back across zero. This is a live illustration of the section's own standing
  warning ("do not use the number from a single run"): a 2-point interval is not evidence, and the extra run was worth its cost precisely
  because it reversed an apparent finding.
- **Limitations.** N=3, four designs written by the author, 22 author-reviewed ground-truth items, DeepSeek reached through a third-party
  gateway (same caveats as §4.5). The "agent stops helping" claim is about *this* model pair (flash-lite weak, DeepSeek strong) and about
  recall only; locating a model-strength threshold, or measuring whether the agent's extra threats are *useful-but-unlabelled* rather than
  noise, would each need more work.

### Module 2: remeasured on the tightened code (2026-11-03, Gemini `gemini-3.5-flash-lite`, agent mode, one run per design, code from commit b8ebd49 onward)

Scored with `eval/criteria_eval.py` (`score_method`) against the reviewed labels `eval/labelling/criteria_labels_A.csv`, 192 cells across d1-d4. Only **one run per design** so there is no run-to-run variance (a flip rate of 0 is trivial, not evidence of stability).

| Metric | Code before tightening `_on_topic` (2026-11-02) | Tightened code (this measurement) |
|---|---|---|
| Matches labels | 162/192 = 0.844 | **163/192 = 0.849** (d1 41/48, d2 35/48, d3 43/48, d4 44/48) |
| False pass (says compliant when the label is non-compliant) | 0 | **0** |
| Sent to `needs_review` | 75% | **75.5%** (145 cells; labels say "insufficient information" for 121 cells) |
| Total `pass` count | not recorded | **2** out of 14 cells labeled "compliant" |
| Model calls | not recorded separately | 101, 105, 101, 53 (d1-d4) |

**Reading the result:** tightening the quote checker **does not break** the measurement (no false pass) and does not make it significantly better. The system is very conservative: only 2 of 14 compliant cells are said to be compliant; cells where the label has a conclusion get sent to review instead (26, see below). There are 29 cells that disagree with the label: **26 are `needs_review` when the label has a conclusion** (lack of a decision, not a wrong decision, so the system misses 26 cells with a conclusion, more than the 24 noted above which only counts the "compliant" group against the `pass` count), and **3 are a different conclusion than the label**: d3 POL-01 (system `fail` because the API key is MD5-hashed; label `not_applicable` because the design has no password), d3 POL-44 (system `fail`; label `insufficient` with a note "leaning toward non-compliant"), d4 POL-51 (system `not_applicable`; label `insufficient`, a cell already known about). Both d3 cells are defensible from the system's side, so they are worth the author revisiting the labels for, but I **did not** change the labels.

#### Why module 2 sends 145 cells to review (2026-11-03, from saved results, no model calls; `eval/abstention_report.py`)

Breaking down the `needs_review` cells by the reason recorded in the result and by the reviewed label:

| Reason | Cells | Correctly sent to review (label "insufficient") | Missed a conclusion |
|---|---|---|---|
| The model's quote is not in the document (asked again once) | 8 | 4 | **4**, all four labeled "compliant" |
| No checkable condition could be stated | 3 | 2 | 1 |
| The document does not state the condition (`Missing:`) | 128 | 112 | 16 (7 `not_applicable`, 7 "compliant", 2 "non-compliant") |
| Other | 6 | 1 | 5 |
| **Total** | **145** | **119** | **26** |

**Reading:** 119 of 145 review referrals match the label, so the scorer is not "giving up" arbitrarily; the document genuinely lacks sufficient detail most of the time. But **4 of 14 "compliant"-labeled cells were lost because a quote was rejected** (d1 POL-11, POL-06; d2 POL-14, POL-58), i.e. the evidence was right in substance but wrong in wording. This is the most promising thing to fix (raising the ceiling from 2 to as many as 6 cells said to be compliant), but **it has not been fixed or measured yet**: the saved result does not retain the model's quoted sentence, so these four policies must be rerun with the model to see what it writes compared with the document. The 16 `missing_statement` cells that were missed may reflect labels being more lenient than the document; the tool lists them for the author to read, not as a bug. A "nearest sentence" suggestion for the retry round is already available in `criteria_judge._nearest`.

### Module 4: first PR-review measurement, partial (2026-11-03, Gemini `gemini-3.5-flash-lite`, `secai pr` without `--verify`)

Run via `eval/run_pr_eval.py --reviewer llm` using the real CLI, scored by `eval/evaluate_pr.py`. Two parts: (a) 2 `vuln_shop` cases (a PR introducing a bug, a PR fixing it): recall 7/10, evidence-based precision 1.00, no clean PR false-flagged, known findings confirmed 10/10. (b) **19 of the planned 30 benchmark cases** (stratified, `--sample 30`): **stopped due to Gemini's daily quota running out** (HTTP 429 at the daily level; the runner silently retries so it looked like it was hanging, I stopped it after confirming via a direct API call). The `--verify` configuration (a 5-sentence filter, the "intentional functionality" rule) **has not been run**.

Of the 19 cases run (18 scoreable; 1 case errored due to the model returning an invalid schema after 3 attempts, not counted as "nothing found"):

| Metric | Value |
|---|---|
| Recall (same file, line offset ≤ 3, equivalent CWE) | 11/23 = **0.48** [0.29-0.67] |
| Evidence-based precision | **0.69** [0.44-0.86]; 5 comments matched nothing (no case landed on a line "known to be safe") |
| Clean PRs flagged | **0/4** |
| Comment on a line the PR actually changed | 0.94 (16 comments) |
| Quote actually present in the file | 1.00 |
| Acceptable conclusion | 0.61 [0.39-0.80] over 18 PRs |
| Known finding, patch PR | recall 1.00, precision 1.00 (10/10) |

Recall by bug type (a few cases per type, for orientation only): good on CWE-22, 327, 328, 502, 862, 89; **0 on CWE-307, 489, 601, 614, 639, 79, 798, 90, 94**. The strength is no false positives on clean PRs and quotes always being genuine; the weakness is missing more than half the bugs, especially types with no clear "dangerous line" (missing mechanisms, configuration, cookies, redirects). Small sample, not yet repeated, so the confidence interval is wide; not yet compared against a SAST baseline in the same run.

### Author decisions on 2026-11-03 (four remaining open items, all acceptances of AI recommendations, not independent labeling)

1. **The d4 POL-51 label** was changed from `insufficient` to `not_applicable`, based on the design's sentence ("A command-line tool, run by cron on a single build server, converts CSV files ... into Parquet files ..."): a command-line tool has no HTML, URL, CSS, XML, or HTTP header context. The system had given this same answer from this same quote. The match rate against labels in the 2026-11-03 module 2 measurement changed from 163/192 (0.849) to **164/192 (0.854)**; the model was not rerun, only re-scored offline. This is a label change **after seeing the result**, so the new figure is systematically better and must be read alongside the old figure. **d4 POL-53 remains `insufficient`** (the system also sends it to review).
2. **The STRIDE category of D3-T01 (Spoofing) and D3-T06 (Information Disclosure) are unchanged.** Changing the ground truth after already seeing the result would make the published figures no longer comparable; the scorer already reports both the strict score (0.44) and the score counting other groups (0.65). These two items are noted as disputed in category because STRIDE categories overlap.
3. **The `ENABLED_BY` / `NOUNS` table** (AI-drafted on 2026-11-02) was **accepted** by the author with one fix: `cookies` requires a web UI **or** network (`["has_web_ui", "has_network"]`), since an API with no web UI can still use cookie-based sessions; previously a "no website" fact wrongly excluded cookie policies. `test_design_facts` was updated accordingly.
4. **How the agent runs commands:** a Docker sandbox, **with no host shell**: file tools are confined to the project directory, `http_request` only accepts paths into the target container, `run_in_target` runs inside an isolated container with a budget, the shell is disabled by default. "Ask every time" was not used (conflicting with the goal of a single uninterrupted run) and direct execution is not allowed. For XBOW, the source-code reading tool is disabled so the challenge is treated as a black box.



### Module 4: second PR-review evaluation set, OpenSSF CVE Benchmark (JS/TS), 2026-11-24 (Gemini `gemini-3.5-flash-lite`, `secai pr --tiered`, ONE run, **31 of the planned 40 cases**)

**Why add this.** Every previous PR-review figure came from OWASP Benchmark (Python/Java) and `vuln_shop`: a single data family, synthetic. OpenSSF CVE Benchmark
(MIT, [ossf-cve-benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark)) consists of real CVEs from real JS/TS projects, and provides **both sides** of each bug: the patch commit and the unpatched commit.
Their repo has only metadata (URL, before/after-patch commit, file and line of the bug, CWE), so nothing is copied; the adapter `eval/ossf_cases.py` downloads exactly the two commits for each project into
`targets/ossf_repos` (not committed) at run time, with only facts stored in `eval/ground_truth_ossf.yaml`.

**How cases are constructed (two PRs per CVE).** `…-vuln`: base = the patched commit, head = the unpatched commit, i.e. a PR *introducing* the bug; a comment is expected on the line the benchmark records as buggy, and only when that line
is a line the PR actually changes (computed from the real diff). `…-patched`: base = unpatched, head = patched, i.e. the actual patch PR, treated as a **clean PR** (every comment counts as a false positive). Only the files that differ between the two commits
(text files ≤200 KB, excluding `dist/`, `.min.`, lockfiles, vendored code) are included in the PR; CVEs touching more than 10 files are dropped. Scored with the exact same `pr_scoring.py` (same file, line ±3, equivalent CWE, one-to-one matching, Wilson).
The CWE-equivalence table, originally built for Python, was manually extended (1321↔471/915/20, 94↔95/96, 400↔1333/770, 116↔79), not copied from an external source.

**Actual data scope used:** 223 CVEs → **121 pairs** (242 PRs). Dropped: 80 CVEs because the buggy line is not on a changed PR line, 9 because of >10 files, 6 because there is no textual diff, 7 because the commit could not be downloaded
(`linxiaowu66/swagger-ui` CVE-2016-1000229: repo no longer exists; `strapi/strapi` CVE-2020-27666, `transloadit/uppy` CVE-2020-8135/8205, `GoogleChrome/rendertron` CVE-2017-18352, `ckeditor/ckeditor5-link` CVE-2018-11093,
`apache/uima-ducc` CVE-2018-8035: the repo still exists but the download timed out, not yet retried).

| Configuration | PRs | Recall of bugs that needed to be caught (95% CI) | Grounded precision | Clean PRs flagged | Acceptable verdict |
|---|---|---|---|---|---|
| **SAST only** (Bandit + local Semgrep JS rules), all | 242 (121 + 121) | 20/127 = **0.16** (0.10–0.23) | 0.36 (0.24–0.49) | 8/121 = **0.07** (0.03–0.13) | 0.58 (0.52–0.64) |
| SAST only, the exact 31 cases of the LLM run | 31 (16 + 15) | 3/16 = 0.19 (0.07–0.43) | 0.33 (0.12–0.65) | 1/15 = 0.07 (0.01–0.30) | 0.58 (0.41–0.74) |
| **SAST + LLM** (`secai pr --tiered`) | 31 (16 + 15) | 5/16 = **0.31** (0.14–0.56) | 0.18 (0.08–0.36) | 3/15 = **0.20** (0.07–0.45) | 0.81 (0.64–0.91) |

Raw data: `eval/results/2026-11-24-ossf_sast_all242.json`, `…ossf_sast_same31.json`, `…ossf_sast_llm_31.json`. LLM: 794k tokens in / 12k out, 12 seconds per case; 93% of comments land on a changed PR line and quote real text.

**Reading the result (honestly).** Same direction as the OWASP Benchmark result: the LLM adds recall (0.19 → 0.31) but the number of false positives on clean PRs rises (0.07 → 0.20), and precision drops. **But the confidence intervals overlap almost entirely**
(5 versus 3 bugs found; 3 versus 1 clean PR flagged): with 16 + 15 cases, this set **does not** prove the LLM is better or worse than SAST, it is merely not inconsistent with the direction already seen in the 40-case OWASP measurement. What comes through more clearly is SAST across all 242 cases:
recall 0.16 because **there is no rule at all** for ReDoS/CWE-730 (22 PRs), prototype pollution, path traversal (11 PRs, recall 0); SAST only does well on command injection (CWE-78, 0.64). The "acceptable" verdict rate is higher for the LLM (0.81 versus 0.58); the cause has not been separated out (individual cases have not been examined), and 31 cases are not enough to conclude anything.

**Cannot be inferred from this:**
- **The run is incomplete.** The plan was 40 cases (20 pairs, seed 42). Key 1 ran out of the Gemini free-tier quota (500 requests/day/model, `RESOURCE_EXHAUSTED`) *before* the first case finished (the run hung for about 6 minutes there, not reaching any case), so it switched to key 2; key 2 also ran out of quota after 31 cases (stopped manually, case 32 not counted). The quota was shared with other work the same day, so the figure of 31 is due to quota, not selection, but these 31 cases are 15 complete pairs plus 1 leftover "introduces-bug" case.
- **One run, one model, no repeated group**: the run-to-run variance is unknown (module 3 and module 4 both changed conclusions when the sample size was increased).
- **The labels come from the benchmark itself** (a single source, no independent rater, no kappa). "A comment that matches nothing" is not necessarily wrong (the benchmark only records one line per bug), so precision here is *grounded*, not true precision.
- **The "bug-introducing" PR is reconstructed** (the patch reversed), not a real PR; and the "patched" PR is treated as clean even though a patched commit *does not guarantee* every changed line is safe, so false positives here are **less certain** than in OWASP Benchmark's matched-safe-twin design. Only cases where the buggy line is on a changed line were kept (80 CVEs excluded), and the PR consists only of changed files (the LLM cannot read the rest of the project): both bias toward "easy to spot in the diff" cases.
- **Training-data leakage**: these are public CVEs in well-known libraries; the model may have seen both the bug and the patch.
- `--verify`/`--exclusions` have not been run on this set; individual cases have not been cross-matched between SAST and the LLM.

Reproduction command: `python eval/ossf_cases.py --fetch --write` (once; downloads ~1.3 GB, some large repos may need a rerun), then `python eval/run_pr_eval.py --reviewer sast|llm --ossf --only ossf-vulnerable,ossf-patched [--sample 40]` and `python eval/evaluate_pr.py <directory> --ossf`.
