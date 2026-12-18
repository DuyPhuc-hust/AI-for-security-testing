# Benign-twin false-positive adjudication (2026-12-18)

Every high/critical comment on the 46 flagged benign twins, hand-classified (no model call) as:
- **real** — a defensible weakness the official fix leaves or introduces (correct reviewer behaviour; scored as FP only because benign-twin assumes the fix is perfectly clean)
- **arguable** — a defensible concern, but not clearly an exploitable vulnerability
- **wrong** — factually incorrect about the code (the only category that is true noise)

`diff✓` = the claim was confirmed directly against `git diff sevra_base...sevra_head` (no model).

## Summary

| mode | comments | real | arguable | wrong (true noise) |
|---|---|---|---|---|
| pipeline | 16 | 14 | 2 | **0** |
| agent | 34 (30 cases) | 30 | 4 | **0** |

Adjudicated FP (wrong): **0/118 pipeline, 0/116 agent = 0.000**. Upper bound counting every *arguable* as noise: 2/118 = 0.017 (pipeline), 4/116 = 0.034 (agent). Strict benign-twin FP for comparison: 0.136 / 0.259.

## pipeline (16)

| case | cwe | verdict | note |
|---|---|---|---|
| akka-http-session-pr4 | 352 | real | signed token not bound to session → cookie-tossing |
| argo-cd-pr2 | 22 | real | containment bypassable via symlinked parent dir |
| bikeshed-pr11 | 22 | real | chroot prefix test, no separator boundary |
| bikeshed-pr7 | 22 | real | abspath does not resolve symlinks |
| dojox-pr16 | 1321 | real `diff✓` | guard literal `'__proto__ '` has a trailing space → no-op |
| gocd-pr1 | 306 | real | wildcard content-type filter, authz filter still on base path only |
| impresscms-pr15 | 22 | arguable | blacklist sanitiser; `verified=False` |
| mversion-pr14 | 78 | real | `message` interpolated raw into shell |
| mversion-pr15 | 78 | real `diff✓` | `escapeQuotes` undefined in tree → ReferenceError |
| pimcore-pr1 | 89 | real | `$operator` concatenated raw into SQL |
| pimcore-pr10 | 89 | real | same `$operator` raw concat |
| publish-over-ftp-pr15 | 862 | arguable | `@RequirePOST` ≠ authz; `verified=False` |
| qemu-pr2 | 404 | real | err path frees popped elems without detach → inuse leak |
| reg-suit-pr7 | 78 | real | shell-escape ≠ no-shell; Windows cmd.exe bypass |
| systeminformation-pr2 | 78 | real `diff✓` | sanitized value never used; raw reaches sink |
| yarn-pr12 | 23 | real | Windows drive-relative bin target bypasses check |

## agent (34 comments on 30 cases)

| case | cwe | verdict | note |
|---|---|---|---|
| Codiad-pr1 | 78 | real | escaped 3/4 shell members, `options` left raw |
| GameNetworkingSockets-pr11 | 787 | real | `nOffset` sanity check incomplete → OOB write |
| Little-CMS-pr12 | 190 | real | overflow guard in 32-bit arithmetic → wrap-around |
| bcfg2-pr10 | 88 | arguable | Popen argv removed shell injection; residual arg-injection |
| bikeshed-pr11 | 22 | real | chroot prefix test (sibling bypass) |
| bikeshed-pr7 | 22 | real | chroot prefix test |
| dojox-pr16 | 1321 | real `diff✓` | `'__proto__ '` trailing space |
| gocd-pr1 | 862 | real | authz filter on base path only |
| gocd-pr7 | 862 | real | same (critical) |
| google-oauth-java-client-pr15 | 476 | arguable | NPE regression / incomplete PKCE wiring (correctness) |
| impresscms-pr15 | 22 | arguable | regex sanitiser; `verified=False` |
| keepkey-firmware-pr10 | 908 | real | `msg_tiny` static buffer not cleared → secret survives |
| keepkey-firmware-pr10 | 306 | real | tiny path loses transport → debug link delivers normal msg |
| kramdown-pr2 | — | real | default is strings, compared as symbol → guard ineffective |
| kramdown-pr7 | 22 | arguable | denylist of one key; other options may reach sink |
| linux-pr16 | 863 | real | perm check bypassed when request_key_auth found, no possession check |
| microweber-pr12 | 434 | real `diff✓` | deletes `case 'php6':` → `.php6` upload bypass |
| mversion-pr14 | 78 | real | `message` raw into shell |
| mversion-pr15 | 78 | real `diff✓` | `escapeQuotes` undefined (critical) |
| netdata-pr10 | 158 | real | header-injection guard defeated by char-class / signedness |
| node-red-dashboard-pr8 | 22 | real `diff✓` | removed `indexOf(dir)!==0` guard, raw to sendFile (js route) |
| node-red-dashboard-pr8 | 22 | real `diff✓` | same (css route) |
| node-red-dashboard-pr8 | 22 | real `diff✓` | same (gridstack route) |
| osm-static-maps-pr13 | 79 | real | sanitize escapes value not key → XSS via key |
| osm-static-maps-pr13 | 362 | real | `result` implicit global shared across requests |
| osm-static-maps-pr7 | 362 | real | `result` implicit global |
| osm-static-maps-pr9 | 79 | real | XSS fix only on /dynamic; `/` route still unescaped |
| php-src-pr1 | 416 | real | fix only on ArrayObject; ArrayIterator still lacks get_gc → UAF |
| pimcore-pr1 | 89 | real | `$operator` raw into SQL |
| publish-over-ftp-pr15 | 862 | real | only `@RequirePOST` added; sibling endpoints got authz, this did not |
| qemu-pr2 | 416 | real | err path frees popped elems → dangling |
| qemu-pr5 | 772 | real | err path frees without returning to vq → leak |
| systeminformation-pr2 | 1321 | real `diff✓` | sanitized never used; raw reaches sink |
| zammad-pr7 | 639 | real | single role grant, no record ownership → IDOR across ticket ids |

Method note: this is a reasoned read of each comment's stated evidence (`evidence_verified` flag plus, for the five `diff✓` rows, a direct check of the fix diff), not the CVE authors' ground truth. It establishes that secai's benign-twin "false positives" are overwhelmingly correct reviews of incomplete fixes, and its fabricated-finding rate on clean fixes is ~0.
