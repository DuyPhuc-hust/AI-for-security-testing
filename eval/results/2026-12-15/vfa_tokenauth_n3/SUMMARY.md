# vulnerable_flask_app — re-measure with bearer-token auth (N=3)

Same target, same model (`deepseek-v4.1-flash`, agent, Docker, no external tools, static layer on),
same file-mode scoring — the one change is the new **header-token auth** (commit 3a093a9): the manifest
now seeds `admin/admin123` with `login.token.from_header: Authorization`, so secai captures the JWT from
the login response header and replays it on admin's later requests. This gives the authz-oracle family a
token-bearing identity it never had on this target.

## Before → after

| | per-run recall | union | VF07 (IDOR) |
|---|---|---|---|
| **before** (cookie-only, `eval/results/2026-12-14/vfa_deepseek_n3/`) | 4, 5, 4 /9 | **5/9** | miss (hypothesis only; `sequential_idor` ran tokenless → not_confirmed) |
| **after** (token-auth, this dir) | 6, 6, 6 /9 | **6/9** | **HIT, every run** (`exploited`, oracle-confirmed) |

Not just +1 on the union: VF07 went from *unreachable* to confirmed in **all three runs**. The agent now
picks `identity="admin"`, `sequential_idor` walks `/get/1..5` carrying the captured token, and the oracle
confirms "one account can read other accounts' private records" (run2 carries three CWE-639 `exploited`
findings, incl. "sequential idor confirmed by oracle at /get/1", and the `/fetch/customer` body-id BOLA).

## Union hits (6/9)

VF01 secret (static) · VF02 MD5 (static) · VF03 SQLi CWE-89 · VF05 SSTI CWE-1336 · VF06 JWT-not-verified
CWE-347 · **VF07 IDOR CWE-639 (new)**.

0 spurious FP: off-ground-truth CWEs are all real (CWE-209 verbatim traceback; CWE-307 unthrottled
login/register from the static layer).

## Still missing (3/9) — the other two improvement directions

- **VF04** CWE-502 `yaml.load` deserialization — `insecure_deserialization` exists but is pickle/sleep-gadget
  shaped; a YAML gadget (`!!python/object/apply:time.sleep`) variant would reach it.
- **VF08** CWE-330 `random` for ids/filenames — the static layer deliberately abstains (security-sink scope).
- **VF09** CWE-200/312 `cc_num` returned in clear — no sensitive-data-exposure oracle. (Visible in every
  `/get/<id>` 200 body the IDOR check already reads — a future oracle would flag it there.)

## Reading

Bearer-token auth is a **general** capability, not a VFA fix: any JWT/header-token API can now be
authz-tested at all (`cross_identity_read/write`, `sequential_idor`, `missing_role_check`,
`mass_assignment`, `csrf_missing` all depend on a token-bearing identity). On this target it raised recall
5/9 → 6/9 reliably (per-run, not just union) and closed VF07 end-to-end.
