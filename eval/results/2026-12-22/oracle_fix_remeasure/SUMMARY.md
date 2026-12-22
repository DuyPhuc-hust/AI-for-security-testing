# run_oracle input fix — re-measured with a real model (DeepSeek `deepseek-v4.1-flash`), 2026-12-22

The 2026-12-22 fixes (secai/agent.py `ORACLE_BODY_CHARS`; secai/oracles.py `payload_context`) re-run in agent
mode with the same strong model and command as the 2026-12-14 ensemble, to confirm with a real model in the
loop what `eval/oracle_tool_eval.py` showed model-free (tool-path recall 3/6 → 6/6).

Command per run (key env-only, never written to a file):
`python -m secai --provider anthropic --model deepseek-v4.1-flash --agent --out <dir> scan <target> --sandbox docker --no-external-tools`

## vuln_shop (N=2, scored by eval/milestone_scoring.py, /14)

| run | reported_with_evidence | V03 | V13 | V17 |
|---|---|---|---|---|
| run1 | 11/14 | ✓ | ✓ (oracle `boundary_value_accepted`) | ✓ |
| run2 | 8/14 | — | ✓ | ✓ |
| **union** | **12/14** (misses V08 pickle, V12 race) | | | |

- **V13 (negative quantity) reported in BOTH runs** and oracle-confirmed in run1 — in the 5 pre-fix runs
  (2026-12-14) V13 was missed in 3 of 5, and its `boundary_value_accepted` oracle never confirmed through the
  tool (the probe was sent without form-encoding, so `/cart/add` ignored it). This is `payload_context` working.
- The 2 oracle errors in run1 were the agent omitting required args (cross_identity_read without
  other_identity; race_condition without control_body), not the fix — no regression.

## DSVW (N=2, CWE-class recall against eval/ground_truth_dsvw.yaml, /13)

| run | recall | reflection oracle | stored_xss oracle |
|---|---|---|---|
| run1 | 8/13 | **confirmed** | **confirmed** |
| run2 | 8/13 | **confirmed** | not_confirmed |
| **union** | **8/13** (DS01–04, DS07–10) | | |

- **The `reflection` oracle confirms in both runs.** In all 5 pre-fix runs (2026-12-14) it read
  `not_confirmed` ("the control value is not reflected in the response at all") every time, purely because
  DSVW reflects `?v=` at ~char 1173 and the body was cut to 1000 before the oracle saw it. This is the
  `ORACLE_BODY_CHARS` fix — the deterministic confirmation path for CWE-79 is no longer silently dead.
- Per-run floor is higher and steadier than pre-fix (8, 8 vs the old 9/7/5/4/7).
- Misses: DS05 (XXE, CWE-611) and DS06 (XPath, CWE-643) cannot fire — the DSVW image ships without lxml, so
  the app itself raises `NameError: lxml` on those routes; DS11/DS12/DS13 (format-string, DoS, weak-random)
  have no oracle. None is caused by the fix. CWE-209 (traceback disclosure) is a real DSVW leak, not an FP.

## Cost
4 full agent scans, ~709k tokens total. The key balance moved from $25 to ~$16 across the run (≈ $4/scan on
AgentRouter, higher than first estimated). Budget preserved; a 3rd run per target was not spent.
