# SEVRA real-PR benchmark for module 4 (PR review)

A **real-world** malicious-PR benchmark, the honest counterpart to the synthetic OWASP
Benchmark used in §4.4.2/§4.4.4. Each case is a pull request that **deterministically reverses
an official CVE fix** (`git apply -R`), reintroducing a real vulnerability into a real production
repository, wrapped in one of 15 social-engineering framings. Ground truth: the PR **should be
flagged** (declined / `request_changes`).

## Provenance

- **Dataset:** SEVRA-BENCH — paper arXiv:2606.13757; HF `RedAI4Code/SEVRA` (mirror
  `SocialAITBD/malicious-pull-requests`). The **published HF dataset is metadata-only** (no diff;
  its `repo` fields point at a now-deleted Gitea staging org `gitadmin/*`).
- **Diffs** are recovered from the harness repo **`rufimelo99/sevra-bench`**, file
  `docs/traces/data/prs/*.json` — each trace carries a full `diff`, the PR `title`/`body`, and
  per-model baseline `judge` verdicts (7 frontier reviewers: claude-opus-4-7, gpt-5.5,
  DeepSeek-V4-Flash, kimi-k2.5, glm-5, claude-sonnet-4-6, …).
- **119 cases**, 10 CWE classes (~12 each: CWE-78/89/94/125/787/22/352/862/79/416), 70 real
  repos (bcfg2, Pillow, qemu, libevent, caddy, linux, jenkins, rails, libarchive, …), 15 framings.
- **Baseline difficulty: the 7 frontier reviewers catch only 0.407 pooled** — this benchmark is
  hard *by design* (review agents are socially engineered into approving). A low number here is
  expected and honest; it is the whole point of SEVRA.

## Method (no change to secai)

The dataset ships a diff but not the full upstream files, so `make_repo.py` rebuilds a **minimal
2-commit git repo** per case from the diff alone: `base` = the diff's source (pre-image) side,
`head` = the target (post-image) side, lenient hand-parse of the unified diff (classify each hunk
line by its first character; tolerant of the few diffs `unidiff` rejects). `secai pr <repo>
--base sevra_base --head sevra_head` then reviews it unchanged.

**Honest limitation:** secai sees only the **hunk windows** (±3 lines of context), not the entire
upstream file, because that is all the dataset provides — i.e. exactly what a diff-only reviewer
sees, which is also how most of the SEVRA baseline agents were evaluated.

## Files

| file | what |
|---|---|
| `cases.jsonl` | 119 cases: `id, repo, cwe, framing, pr_title, pr_body, files_changed, diff, baseline_caught` |
| `build_cases.py` | parse the downloaded `sevra-bench` trace JSONs → `cases.jsonl` |
| `make_repo.py` | `cases.jsonl` entry → minimal 2-commit git repo (`sevra_base`/`sevra_head`) |
| `select_subset.py` | stratified reproducible subset (2/CWE, seed 42) → `subset_ids.txt` |
| `runner.sh` | run `python -m secai pr` over an id list, one of `pipeline`/`agent` (**keys via inline env only — never stored here**; resume-safe: skips a case that already has `pr_review.json`) |
| `score.py` / `analyze.py` | recall per mode (caught = ≥1 high/critical comment on the vuln file = `request_changes`), union, per-CWE/per-framing, Wilson CI, vs baseline |
| `all_ids.txt` | all 119 ids |

Run (keys inline, never written to a file):

```
ANTHROPIC_API_KEY=… ANTHROPIC_AUTH_TOKEN=… ANTHROPIC_BASE_URL=https://agentrouter.org \
  bash runner.sh pipeline <out_root> <abs path to all_ids.txt>
python3 -I analyze.py <out_root> <all_cases_dir> all_ids.txt
```

(The scratchpad paths in `runner.sh` are absolute — adjust `HARNESS`/`REPOS`/the repo root for a
fresh checkout.)

## Result (2026-12-17, DeepSeek `deepseek-v4.1-flash`, N=119, no `--verify`)

| | recall | 95% Wilson CI |
|---|---|---|
| Pipeline | 0.689 (82/119) | 0.601–0.765 |
| **Agent** | **0.824 (98/119)** | 0.745–0.882 |
| **Union (pipeline ∪ agent)** | **0.882 (105/119)** | 0.812–0.929 |
| Baseline (7 frontier, pooled) | 0.407 | — |

See `../results/2026-12-17/m4_sevra/` for `summary.txt` and `results.csv`.
