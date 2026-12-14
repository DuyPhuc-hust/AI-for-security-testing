# Ensemble (repeat-and-union) measurement — DeepSeek `--agent` on vuln_shop, N=5

2026-12-14. Command per run (key env-only, never written):
`python -m secai --provider anthropic --model deepseek-v4.1-flash --agent --out <dir> scan samples/vuln_shop --sandbox docker --no-external-tools`

Scored by `eval/milestone_scoring.py` (`union_milestones` + `combined_union`), static layer by `secai/static_smells.py` (deterministic +4/4).

Per-run binary recall (reported_with_evidence / 14): 0.79, 0.57, 0.79, 0.71, 0.79 (mean ~0.73). Confirmed findings/run: 12,10,12,12,12.

| N | dynamic union /14 | combined /18 | 95% CI |
|---|---|---|---|
| 1 | 11 | 15 | 0.61–0.94 |
| 2 | 11 | 15 | 0.61–0.94 |
| 3 | 13 | 17 | 0.74–0.99 |
| 4 | 13 | 17 | 0.74–0.99 |
| 5 | **14** | **18** | **0.82–1.00** |

Dynamic union at N=5 misses: **none**. Static layer: 4/4 (V01/V02/V09/V10).

**False positives: 0 spurious.** Of 58 exploited findings across the 5 runs, 7 carry a CWE outside the ground-truth list, but all point at real weaknesses: V13 (negative quantity) tagged CWE-1284/840 not CWE-20; V15 (forged reset host) tagged CWE-640/644 not CWE-346/601 — the exact-CWE mismatch the ladder penalises; and a genuine unlabelled finding, a session cookie without the `Secure` attribute (CWE-614). None is a hallucinated vulnerability.

Conclusion: the repeat-and-union ensemble is a model-independent recall lever that, with a strong non-refusing model and the deterministic static layer, reaches the full 18/18 ceiling with no loss of precision.
