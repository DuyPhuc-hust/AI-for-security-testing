# Ensemble (repeat-and-union) — DeepSeek `--agent` on DSVW, N=5

2026-12-14. Second target, to test generality of the ensemble lever. Command per run (key env-only):
`python -m secai --provider anthropic --model deepseek-v4.1-flash --agent --out <dir> scan targets/dsvw --sandbox docker --no-external-tools`

Scored file-mode (CWE-class) by `eval/evaluate.py:score_file_mode` against `eval/ground_truth_dsvw.yaml` (13 classes). Static layer adds 0 (DSVW has none of the four Flask config/crypto/auth classes the layer targets).

Per-run recall /13: 9, 7, 5, 4, 7 (high variance; best = run1 9/13).

| N | cumulative union /13 |
|---|---|
| 1 | 9 |
| 2 | 9 |
| 3 | 9 |
| 4 | 9 |
| 5 | **9** |

**Union = 9/13 = the best single run.** Runs 2–5 found nothing run1 missed, so here the union does not exceed the best run — its value is robustness (it rescues a bad run: run4's 4/13 → 9/13), not recall-beyond-best. This differs from vuln_shop, where the union (14/14) exceeded the best single run (11/14) because runs found different subsets.

Found (9): DS01 SQLi (89), DS02 pickle (502), DS03 cmd-injection (78), DS04 code-exec/RFI (94), DS07 path-traversal (22), DS08 SSRF (918 — a **genuine** loopback SSRF, oracle `server_fetched_its_own_loopback_url`, not a CWE-22 phantom), DS09 XSS (79), DS10 open-redirect (601), DS11 format-string (134).

Missed (4):
- DS05 XXE (611) and DS06 XPath (643): both have oracles (`xxe`, `xpath_injection`) — **genuine dynamic misses** (no run triggered them; XXE is limited by the internet-less sandbox, XPath `?name=` was never probed).
- DS12 DoS (400) and DS13 weak-RNG (330): **no HTTP oracle exists** — structural non-targets, like vuln_shop's four excluded bugs. Excluding these two, the dynamically-reachable denominator is 11, and the union is **9/11**.

**False positives: 0 spurious.** Of 34 exploited findings across the 5 runs, 4 carry a CWE outside ground truth — all real unlabelled weaknesses: a traceback leak (CWE-209, ×3) and a session cookie without `Secure` (CWE-614, ×1).

Conclusion: the ensemble generalises as a **robustness** lever (unions away bad runs up to the best run's coverage), but its recall-beyond-best benefit is target-dependent — strong on vuln_shop, nil-over-best on DSVW, where the remaining gap is 2 genuine dynamic misses (XXE, XPath) plus 2 oracle-less classes.
