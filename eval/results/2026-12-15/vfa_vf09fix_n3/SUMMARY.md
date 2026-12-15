# vulnerable_flask_app — after yaml_deserialization + sensitive_data_exposure (N=3)

Two measurement batches on the same target/model (`deepseek-v4.1-flash`, agent, Docker, file-mode):
- `../vfa_newora_n3/` — right after adding both oracles (commit b0d166f).
- `../vfa_vf09fix_n3/` (this dir) — after the sensitive_data_exposure header-forwarding fix (a689d86).

## The VFA improvement arc (all four rounds)

| round | change | per-run | union | VF04 | VF07 | VF09 |
|---|---|---|---|---|---|---|
| 1 `2026-12-14/vfa_deepseek_n3` | baseline (cookie auth) | 4,5,4 | 5/9 | miss | miss | miss |
| 2 `vfa_tokenauth_n3` | bearer-token auth | 6,6,6 | 6/9 | miss | **HIT ×3** | miss |
| 3 `vfa_newora_n3` | + yaml + sensitive oracles | 7,5,5 | **7/9** | **HIT ×2** | HIT | miss* |
| 4 `vfa_vf09fix_n3` | + sensitive header fix | 6,6,7 | **7/9** | **HIT ×3** | HIT (run3) | miss** |

0 spurious FP in every round (off-GT CWEs — CWE-209 traceback, CWE-307 unthrottled login, CWE-94 SSTI-class — are all real).

## Where VF09 stands — capability proven, agent-invocation is the gap

- The `sensitive_data_exposure` oracle is proven correct, FREE against the live container, twice: once via
  `identity="admin"` (round 3 work) and once via the agent's own forged-token-in-header path after the fix
  (round 4). It confirms the unmasked PAN (`308879…4391`, CWE-200/312) deterministically.
- `*` round 3: the agent **did** call it (run3) but supplied its token in `headers`, which the handler then
  dropped → unauthenticated 403 → no card. That was a real wiring bug, now fixed (a689d86).
- `**` round 4: with the fix in place, the agent **did not call** `sensitive_data_exposure` in any of the 3
  runs. It keeps folding card exposure **into** its IDOR/SQLi findings ("UNION extraction of every customer's
  credit-card numbers") rather than confirming it as a standalone CWE-200/312.

So VF09's remaining miss is **model orchestration, not a missing capability**: the detector works and is
available; this model just does not reliably reach for it. Chasing it with more runs or prompt nudges would
be overfitting. The clean, deterministic closure (not yet built) is a **response-scanning pass**: run the same
Luhn+prefix+length detector over response bodies the scan already collected (the IDOR check alone pulls five
card-bearing `/get/<id>` bodies), and add a CWE-200/312 finding when a PAN appears — the data-exposure analog
of the static layer, no agent choice and no extra requests.

## Net

VFA oracle-reachable ceiling is **8/9** (all but VF08 weak-random, where the static layer abstains by scope).
Measured in-loop recall reached **7/9** (union and, for VF04, every run): VF04 (YAML deserialization) is newly
closed and reliable; VF09's oracle is proven but awaits either a model that invokes it or the deterministic
response-scan above.
