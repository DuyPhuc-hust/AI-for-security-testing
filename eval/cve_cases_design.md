# CVEfixes as a PR-benchmark source: verdict and design note

Researched 2026-11-26, no LLM calls, no network calls except license/dataset-metadata lookups (WebSearch/WebFetch
against the project's own GitHub README, its Zenodo record, its arXiv paper, and independent critique papers).

## 1. License verdict: USABLE, but not the blocker

Real repo: `https://github.com/secureIT-project/CVEfixes` (confirmed via the project's own `README.md`, fetched
directly — not a mirror). Two badges are the only license statements and they split code from data exactly as
expected:

- **Code/tooling** (the Python collection scripts that build the dataset): **MIT** (badge "source under MIT
  licence", linking to the repo's `LICENSE.txt`).
- **Dataset itself** (the SQLite DB distributed on Zenodo, not in the GitHub repo — "because of limitations in
  GitHub storage"): **CC BY 4.0**. Independently confirmed on the Zenodo record itself
  (`https://zenodo.org/records/13118970`, latest release v1.0.8, covers CVEs up to 2024-07-23): Rights field says
  "Creative Commons Attribution 4.0 International".
- The accompanying paper (arXiv 2107.08760, "CVEfixes: Automated Collection of Vulnerabilities and Their Fixes
  from Open-Source Software") is also CC BY 4.0.

So both the MIT tool and the CC BY 4.0 dataset are usable with attribution — no copyleft/GPL issue like
BenchmarkJava. That said, **secai's existing policy (never vendor another project's code) still means we should
not redistribute the CVEfixes SQLite DB itself or any other project's source inside this repo** — same posture
as `pr_cases.py` already takes toward BenchmarkJava. The plan in section 3 only ever reads: (a) CVEfixes' own
metadata (CVE id, repo name, commit hash, CWE, file path — all CC BY 4.0, attributable, fine to keep a filtered
CSV/YAML of in `eval/`), and (b) each individual open-source project's own public commit via its own repo, exactly
like a human researcher would. That sidesteps the license question almost entirely, as the task brief predicted.

**Feasibility of the "re-fetch from the project's own repo" approach**: the dataset's relational schema (per the
paper, Figure 2 / Section III) has these tables: `cve`, `cwe`, `cwe_classification`, `fixes` (links commits to
CVEs), `repository` (GitHub metadata: name, description, language, stars, homepage — **no explicit clone-URL
column confirmed in the paper text**, but a GitHub repo `name` field in `owner/repo` form, which is the documented
convention for this schema, resolves directly to `https://github.com/owner/repo`), `commits` (joined to `fixes`
and `file_change` via the git **hash** — confirmed present: "fixes are identified by means of a git hash"), and
`file_change` (old/new path, `code_before`/`code_after`, `diff`). **A parent-commit-hash column is not confirmed
in the paper** (the merge-commit flag suggests parent info was considered, but no dedicated column is documented).
Conclusion: rows give a resolvable `(repo, commit_hash, cwe, file_path)` tuple sufficient to `git fetch` the exact
fix commit and its parent (`<hash>^`) from the project's own repo without ever touching the CVEfixes DB's own code
columns — i.e., the re-fetch approach in the task brief is feasible in principle, **but still requires downloading
the ~**large** CVEfixes SQLite DB once as a prerequisite to get that metadata** (it is not browsable row-by-row
without it), which is fine license-wise (CC BY 4.0 permits this) but is new infrastructure this repo doesn't have
yet (no DB download/query tooling exists in `eval/` today — `ossf_cases.py` is the closest precedent, pulling from
a lighter JSON metadata file instead of a full relational DB).

## 2. Quality verdict: NOT GOOD ENOUGH — recommend NOT building the full automated benchmark from raw CVEfixes labels

This is the actual blocker, not the license.

What CVEfixes' **own paper** admits as limitations (direct quotes, arXiv 2107.08760):
- "the commit may contain changes unrelated to the fix" (tangled commits) — the paper ties this explicitly to the
  general problem of using fix commits as ground truth.
- A fix commit "can still leave (part of) the vulnerability in the source code," and "there may be later commits
  that complete the fix of the vulnerability" — i.e. the file/lines CVEfixes points at are not guaranteed to be a
  complete, self-contained fix.
- No manual validation of labels and no reported false-positive rate anywhere in the paper — unlike, say,
  BenchmarkJava's own hand-verified labels, which `pr_cases.py` already relies on.

What **independent** critique found (this project already rejected DiverseVul/Big-Vul for ~25–40% label-accuracy
issues per their own cited audits, so the comparison that matters is: is CVEfixes better, worse, or about the
same?):
- An R+R replication study of VulRepair (arXiv 2503.06387, "Security Vulnerability Dataset Quality Is Critical"),
  which combines **Big-Vul and CVEfixes**, manually checked the top-10-CWE samples and found **56% of samples had
  incorrect labels**, plus heavy duplication: 1,593 in-training-set duplicates, 91 in-test-set, 796 cross-set —
  "attributed mainly to overlap from merging Big-Vul and CVEfixes, which contain many of the same samples with
  conflicting labels." Removing cross-set duplicates dropped VulRepair's reported perfect-prediction rate from
  ~40% to 8.91%, i.e. prior reported results on this data were substantially inflated by leakage.
- A broader survey of vulnerability datasets (the "Data Quality for Software Vulnerability Datasets" line of work,
  arXiv 2301.05456 and related) reports label-inaccuracy rates of 20–71% across this whole family of datasets
  (Big-Vul measured directly at 0.543 accuracy, i.e. ~46% wrong, via manual review of 70 sampled entries, 90%
  confidence/±10% margin, two raters, Cohen's κ = 0.627).
- No source found gives an **isolated, independently-audited label-accuracy percentage for CVEfixes alone** (the
  48%/56% figures above are for Big-Vul and for the Big-Vul+CVEfixes merge, not a clean CVEfixes-only number) — so
  there is no evidence CVEfixes is *better* than Big-Vul/DiverseVul, only that it shares the same root cause (fix
  commit → label-all-touched-code heuristic, same lack of manual validation, and — per the R+R finding — literal
  sample overlap and conflicting labels with Big-Vul, since both datasets mine the same universe of GitHub
  security-fix commits).

**Verdict: do not build `eval/cve_cases.py` as an automated pipeline that trusts raw CVEfixes
(cve, cwe, file, line) rows as ground truth.** That would reproduce exactly the noisy-label problem this project
already rejected Big-Vul/DiverseVul for, just via a different dataset with the same structural flaw and no
better evidence behind it.

## 3. What would actually be usable (future option, not today's deliverable)

The one way CVEfixes could still extend the real-multi-language-CVE-commit benchmark responsibly: use it as a
**candidate-sourcing tool only**, never as a trusted label source — mirroring how `vuln_shop` cases are hand-built
today, not how `benchmark_cases()` trusts BenchmarkJava's own pre-verified labels wholesale.

Concrete shape, if a future session decides to pursue this:

1. Download the CVEfixes SQLite DB once (CC BY 4.0, permitted), query for rows with a resolvable
   `(repo, commit_hash, cwe, file_path)` and a single, non-merge, reasonably small fix commit (diff line count
   below some threshold, e.g. < 60 changed lines, to reduce the "unrelated changes" tangled-commit risk flagged
   by the paper itself) across a target spread of languages (e.g. Python, JS, Go, PHP, C/C++ — one of the actual
   gaps in secai's current Java-only real-CVE coverage).
2. For each **candidate** row (not yet a case): shallow `git fetch` the exact SHA and its parent from the
   project's own public GitHub repo (`git fetch --depth 1 <repo_url> <hash>`), tolerating and skipping gracefully
   when the repo is gone/renamed/private, the SHA no longer resolves, or the fetch times out — these are expected
   failure modes for a 2021-2024-vintage commit-hash dataset and must not crash the builder (same posture
   `pr_cases.py` already takes toward a missing `targets/` checkout: raise a clear, skippable, named error, never
   a bare crash).
3. **Human-review every surviving candidate's actual diff before trusting it as ground truth** — confirm the
   named CWE is really what the diff fixes, confirm the file/line the PR-review harness will score against is
   really on a changed line, and confirm the commit is not tangled with unrelated refactors. This is the step
   that makes the quality bar met: CVEfixes supplies candidates and saves search effort, a human (or a careful,
   auditable LLM-assisted pass that a human still signs off on) supplies the actual label, same as the existing
   `ground_truth.yaml`/`ground_truth_benchmarkjava.yaml` facts files are hand-verified, not merely copied from an
   upstream dataset.
4. Target a **small, hand-verified pilot** (the brief's own suggested 20–30 cases across a few languages) built
   this way, recorded the same way `pr_cases.py` records vuln_shop facts: a committed YAML of verified facts
   (`eval/ground_truth_cve.yaml`), not a live trust of CVEfixes' own per-row labels at run time. Reuse
   `run_pr_eval.py`/`evaluate_pr.py` unchanged exactly as the brief specified — nothing about the harness needs to
   change, only how the ground-truth facts are sourced.
5. Expected failure modes to design for up front (the brief's own list, confirmed as real by the schema review
   above): deleted/renamed/privated repos since dataset build time (2021-2024 vintage, multi-year gap already);
   force-pushed or rebased history breaking the recorded hash; merge commits where the "fix" is actually a merge
   of many unrelated commits (the paper's own named risk); partial fixes where a later commit, not this one, is
   the real complete fix (also the paper's own named risk) — the human-review step in (3) is specifically there
   to catch these, since no automated filter reliably catches all of them.

This is materially more work than originally scoped (step 3 of the brief assumed the raw labels were usable
as-is) and is why this file stops at a design note rather than `eval/cve_cases.py` itself: the honest finding is
that CVEfixes' labels, used directly, do not clear this project's own bar, and the only responsible path forward
needs a human-verification step that has to be budgeted and decided on separately, not assumed.

## 4. Sources

- CVEfixes GitHub repo (license badges, dataset distribution note): `https://github.com/secureIT-project/CVEfixes`
- CVEfixes Zenodo record v1.0.8 (license field): `https://zenodo.org/records/13118970`
- CVEfixes paper (schema, named limitations, CC BY 4.0 license): arXiv 2107.08760,
  `https://ar5iv.labs.arxiv.org/html/2107.08760`
- R+R replication study (56% incorrect labels, duplication/leakage in Big-Vul+CVEfixes merge): arXiv 2503.06387,
  `https://arxiv.org/html/2503.06387v1`
- Data quality survey (Big-Vul 0.543 accuracy via manual review; general 20–71% inaccuracy range across this
  dataset family): arXiv 2301.05456, `https://ar5iv.labs.arxiv.org/html/2301.05456`
