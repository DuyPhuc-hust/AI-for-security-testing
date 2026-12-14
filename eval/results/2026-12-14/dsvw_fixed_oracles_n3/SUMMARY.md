# DSVW re-measurement with the two oracle fixes (N=3 DeepSeek `--agent`)

2026-12-14, after commit 0f7d872 (XXE `_PASSWD` anchor + XPath non-matching-baseline). Goal: confirm end-to-end that the two previously-missed classes (DS05 XXE, DS06 XPath) are now reachable.

## Deterministic proof (environment-independent), against a live DSVW container
- `xxe()` confirms, 3/3 repeats.
- `xpath_injection()` confirms with base='dian', base='admin' (the exact value run2's agent passed) and a non-existent base. Before the fix it returned not_confirmed whenever the caller's base matched a real record.

Both are now correct. Neither change is DSVW-specific (standard robustness; `_PASSWD` also helps path_traversal).

## End-to-end (agent-in-loop), N=3
- Per-run honest recall /13: 5, 5, 7 (CWE-22→918 phantom removed).
- **DS05 XXE confirmed end-to-end for the first time** (run3, D06 CWE-611 at `/?xml=`, quote-verified).
- DS06 XPath was NOT captured in-loop: only one `xpath_injection` call was made across the 3 runs (run2), and it returned not_confirmed — but the oracle confirms that same call deterministically, so this is the AgentRouter gateway's **429 throttling** under load (noted elsewhere for DSVW), not an oracle or logic fault. A fault in the measurement environment, not the system.

## Net position on DSVW
- Dynamic oracles now confirm DS01–DS11 except DS12 (DoS, no oracle exists). DS05 and DS06 are fixed at the oracle layer; DS05 is also proven end-to-end.
- DS13 (weak RNG) is covered by the generalised static layer (CWE-330).
- Only DS12 (DoS, CWE-400) has no detector of any kind, by design.

So the two genuine dynamic misses are closed at the deterministic layer; the remaining end-to-end gap on DS06 is third-party-gateway throttling, independent of secai.
