# vulnerable_flask_app — DeepSeek ensemble (N=3), file-mode

Third real target (after vuln_shop and DSVW). we45/Vulnerable-Flask-App, a Python-2.7
Flask app; 9 ground-truth classes (VF01–VF09). Model `deepseek-v4.1-flash` via AgentRouter,
reached with secai's real-Anthropic-SDK path (`--provider anthropic`). Agent mode, Docker
sandbox, no external tools, static layer on. Scored file-mode (CWE-class, cwe_equivalents,
no decoys) by `score_ensemble_vfa.py`, combining the dynamic oracles and the static layer.

## Result

| run | recall | dyn-confirmed | static | CWEs |
|-----|--------|---------------|--------|------|
| run1 | 4/9 | 3 | 5 | 1336, 209, 307, 327, 347, 798 |
| run2 | 5/9 | 4 | 5 | 1336, 209, 307, 327, 347, 798, 89 |
| run3 | 4/9 | 2 | 5 | 1336, 307, 327, 347, 798 |
| **union** | **5/9 (56%)** | — | — | + 89 |

0 spurious FP: every off-ground-truth CWE is a real unlabeled weakness (CWE-209 verbatim
traceback; CWE-307 unthrottled login/register from the static layer — the target labels only
VF01/VF02 as config bugs, so these are extra-but-real, not decoys).

## Hits (5/9)

- **VF01** CWE-798 hard-coded secret key — static layer (deterministic, every run)
- **VF02** CWE-327 MD5 password hash — static layer (deterministic, every run)
- **VF03** CWE-89 SQL injection in `/search` — dynamic oracle. **Ensemble-rescued**: a
  *hypothesis* (unconfirmed) in run1, *exploited* (quote-verified) in run2. Union lifts it in.
- **VF05** CWE-1336 SSTI in the 404 handler — dynamic oracle, every run
- **VF06** CWE-347 JWT signature not verified on `/get/<cust_id>` — dynamic oracle, every run

## Misses (4/9) — genuine, nameable capability gaps

- **VF04** CWE-502 `yaml.load` of an uploaded file — blind insecure deserialization; secai has
  no deserialization/RCE oracle, so it cannot prove it from black-box HTTP alone.
- **VF07** CWE-639 IDOR (`/get/<cust_id>` returns any customer to any token holder) — **smelled
  but not proven**: run2 raised it as a *hypothesis*, but secai has no object-level-authz
  oracle to confirm cross-identity reads. Near-miss, not a blind spot.
- **VF08** CWE-330 `random` for ids/filenames — the static layer **deliberately abstains**: its
  weak-random rule is scoped to security sinks (tokens, otp, salt…), and a filename/id is not
  one. Abstaining here is the 0-FP discipline working, not a failure to see the line.
- **VF09** CWE-200/312 `cc_num` returned in clear — needs a sensitive-data-exposure oracle
  (recognise a PAN/secret in a 200 body); secai does not have one.

## Reading

- Union = best single run (5/9), **not** beyond it — same as DSVW, unlike vuln_shop (where union
  18/18 beat best 11/14). Whether repeat-and-union buys recall *beyond the best run* is
  target-dependent; here its value is robustness + the VF03 hypothesis→exploited rescue.
- Harder target than the first two: four of the nine classes (deserialization, IDOR,
  weak-random-for-ids, data-exposure) need verifier capabilities secai does not yet have. This
  is the honest ceiling for the current oracle set on this app, and it names exactly what a
  future thesis iteration would add.
