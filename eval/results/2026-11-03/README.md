# Raw results of the 2026-11-03 measurements

The model outputs behind the numbers in `docs/chuong4_ket_qua_thuc_nghiem.md` and `docs/tong_ket_ket_qua.md`, kept so that the scoring can
be repeated without spending any API quota. **Only JSON is kept** (reports, traces, per-case results); logs, Markdown renderings and
per-case working trees were left out. No file holds an API key (checked by search before archiving).

All runs: provider `openai` through Google's OpenAI-compatible endpoint, model `gemini-3.5-flash-lite`, Gemini free tier.

| Folder | What | Code at |
|---|---|---|
| `module3_pipeline_k1_k5/` | fixed pipeline, 5 repeats x 4 designs (20 runs); whether `--complete` was on is **not recorded** | before 2026-11-03 |
| `module3_pipeline_complete/` | fixed pipeline with `--complete`, 3 repeats x 4 designs | `83b2383` |
| `module3_agent_plus_completeness/` | `--agent threats`, completeness pass after the agent, 3 x 4 | `83b2383` |
| `module3_agent_without_completion_d1/` | `--agent threats` before the completeness pass, d1 only, 3 runs | `7d16e71` |
| `module2_agent_hardened/` | `--agent design`, one run per design, hardened judge (`_on_topic`) | `b8ebd49` and later |
| `module4_pr_vuln_shop/` | `eval/run_pr_eval.py --reviewer llm` on the two `vuln_shop` cases | `4220c89` |
| `module4_pr_benchmark_partial_plain/` | the same on 19 of 30 sampled benchmark cases, no `--verify`; stopped by the daily quota | `4220c89` |

Repeat all scoring (no model call): `python eval/results/2026-11-03/rescore.py`. It prints the module 3 table (0.291 / 0.364 / 0.439 strict)
and the module 2 agreement (0.854 with the labels as adopted on 2026-11-03; 0.849 before the d4 POL-51 relabel). The other two scorers:

    python eval/abstention_report.py --labels eval/labelling/criteria_labels_A.csv eval/results/2026-11-03/module2_agent_hardened
    python eval/evaluate_pr.py eval/results/2026-11-03/module4_pr_benchmark_partial_plain --benchmark      # needs scripts/fetch_targets.sh benchmarkpython

Not here: the module 4 `--verify` run and the last 11 benchmark cases (not run: quota), module 5 on XBOW (not run).
