# Payload-arsenal A/B on vuln_shop — powered N=3

**Date:** 2026-12-23 · **Model:** DeepSeek (AgentRouter, anthropic SDK path) · **Target:** vuln_shop · **Mode:** agent scan · **Scorer:** `eval/milestone_scoring.py` (dynamic /14 HTTP-oracle milestones)

## What was compared

Two arms, identical target/mode/model, scored run-by-run:

- **with arsenal** — the 8 `*_payloads.md` skills present + wired into `policies/scan_categories.yaml` (the shipped tree, commit 6895902).
- **without arsenal** — the 8 skills moved out and `scan_categories.yaml` reverted to its pre-6895902 state, so the agent has no payload-arsenal reference.

The toggle was mechanical and symmetric (move 8 files + swap one yaml); the tree was restored verbatim afterwards (refs=3, files=8).

## Result

| arm | run 1 | run 2 | run 3 | mean |
|---|---|---|---|---|
| with arsenal | 10/14 | 10/14 | 8/14 | **9.33/14** |
| without arsenal | 9/14 | 12/14 | 10/14 | **10.33/14** |

**delta (with − without) = −1.0/14.**

## Reading

**No measurable effect.** Both arms span the same 8–12/14 band and overlap completely, so the −1.0 point estimate is vuln_shop run-to-run noise, not a regression. The payload-arsenal skills do **not** change measured recall on this target at N=3.

The earlier N=1 directional reading (with 10 vs without 9, at `../vuln_shop_ab/`) showed +1; the larger N erased it. That reversal is exactly why the N=1 number was labelled "directional, not powered" and is not a basis for any claim.

The arsenal remains in the tree as a **design** artifact: generic per-class reference payloads the agent draws from via `get_skill`, with deterministic oracles doing confirmation. No recall claim is attached to it. See `docs/report_evidence_map.md` (RQ3 row) and §3.7 of the Chapter 3 draft.

## Provenance

Harness: `scratchpad/run_arsenal_ab.sh` (not committed — reads the API key from the environment, never from a file). API key supplied inline via environment variable only. No key, email, or gateway URL appears in any file in this directory.
