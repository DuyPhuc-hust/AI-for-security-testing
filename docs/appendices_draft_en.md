# Appendices (English draft)

> Supporting material referenced from the body. Each appendix is self-contained and cites the repository
> file it is drawn from, so a reader can reproduce it. Code and data shown here are real excerpts, trimmed
> for length.

## Appendix A — Additional web-application screenshots

Chapter 4 (§4.1.3, Figures 4.1–4.4) shows one run of each module in the web application. The remaining
qualitative runs are collected here so the body stays readable:

- **A.1** Module 3 STRIDE threat models for designs d2 (internal SSO tool), d3 (API service) and d4
  (batch tool) — the companions to Figure 4.2 (d1).
- **A.2** Module 5 dynamic scan of DSVW (Damn Small Vulnerable Web) — the companion to Figure 4.4
  (vulnerable_flask_app), showing the confirmed findings and the coverage ledger on a second application.
- **A.3** The Module 5 black-box URL-scan form (Figure 3.3) with the authorisation gate and the seed-login
  block, in light and dark themes.

(Image files: `docs/figures/m3_threat_d2.png`, `m3_threat_d3.png`, `m3_threat_d4.png`,
`m5_pentest_dsvw.png`, `web_blackbox_scan_{card,runtab}_{light,dark}.png`.)

## Appendix B — A security requirement and how it is judged

Every requirement in the catalog (`policies/catalog.yaml`) is a typed record. The authentication
requirement **POL-01** is shown verbatim as a representative entry; it illustrates the fields the design
judge (Module 2) relies on — `compliance_criteria`, `not_applicable_when`, and the human-sign-off
provenance (`criteria_reviewed`, `criteria_reviewer`).

```yaml
- id: POL-01
  title: Passwords stored with an adaptive hash
  requirement: >-
    User passwords must be hashed with bcrypt, scrypt, Argon2 or PBKDF2 with a per-user salt.
    Fast hashes (MD5, SHA-1, SHA-256) are forbidden for passwords.
  applies_to: [code, design]
  severity: high
  category: authentication
  references: [ASVS 4.0.3 2.4.1]
  cwe: [CWE-327, CWE-328, CWE-916, CWE-759]
  criteria_source: [ASVS-11.4.2]
  criteria_reviewed: true
  not_applicable_when: >-
    The system stores no passwords it verifies itself ... If the design does not say how users
    authenticate, do NOT mark this not applicable; use needs_review.
  compliance_criteria: |-
    Compliant if the design demonstrates that passwords ... are hashed with bcrypt, scrypt, Argon2 or
    PBKDF2 and a per-user salt, or that verification is delegated to a named identity provider.
    Non-compliant if the design stores passwords in plaintext ... or hashes them without a per-user salt.
    Insufficient evidence if passwords are mentioned but how they are stored is not described ... Report
    needs_review and name 'password storage method' as missing.
  requires_any: [passwords]
```

**How the judge uses it.** For each applicable requirement, Module 2 asks the model to return a
`PolicyResult{status ∈ {pass, fail, not_applicable, needs_review}, rationale, evidence:[{location,
detail}], remediation}`. The three branches of `compliance_criteria` map to the three decidable verdicts;
the `not_applicable_when` clause makes "silence is not applicability" explicit; and a verdict is kept only
if its cited evidence quotation is found in the design document (`verify_flaws`). This is the mechanism
behind the low false-pass rate of §4.5.2.

## Appendix C — A ground-truth list

Ground-truth lists are version-controlled YAML of *facts only* — no model output. The design
ground truth for the shop design (`eval/ground_truth_design.yaml`, used by `eval/evaluate_design.py`) is
shown in part. A ground-truth item counts as recovered (a *hit*) if some reported item's
title + description + evidence, lowercased, contains every one of its `keywords`; this measures recall
automatically, while precision needs a human to read each unmatched item (§4.1.1, principle P1).

```yaml
design_flaws:
  - id: DF01
    title: JWT never expires, stored in localStorage
    keywords: [localstorage]
    note: "'Tokens never expire' + stored in localStorage — stolen via any XSS, usable forever (CWE-613)."
  - id: DF02
    title: Admin panel has no network/trust-boundary separation from the public API
    keywords: [admin, public]
  - id: DF03
    title: Cardholder data (PAN + CVV) sent over plaintext HTTP between Shop API and Payment service
    keywords: [http, card]
  - id: DF04
    title: JWT signing key committed to the Git repository
    keywords: [git]
# … DF05 …, followed by the STRIDE `threats:` list scored the same way.
```

## Appendix D — A security test that confirms a vulnerability

Module 5's generated tests, and the human reference suite they are compared against
(`eval/reference_tests.py`), all assert *safe* behaviour: the test **fails on the vulnerable build and
passes on the patched build**, so a failure is a confirmed vulnerability and, after the fix, the same test
is a regression guard. Each test is AST-checked (no network imports, no file escapes) and run in an
internet-less container. The real reference test for the login SQL-injection weakness (V03, CWE-89) is:

```python
def test_v03_sqli_login_bypass(client, env):
    r = client.post("/login", data={"username": "admin' --", "password": "wrong"})
    assert r.status_code == 401, "logged in as admin with an SQL injection payload"
```

On the vulnerable `vuln_shop` build the injection logs the tester in as `admin` (status 200) and the
assertion fails — the vulnerability is confirmed; on `vuln_shop_fixed` the login is rejected (401) and the
test passes. The IDOR test for V04 (CWE-639) has the same shape: log in as `alice`, request another
customer's order, and assert `403/404`.

## Appendix E — Reproducibility

Every number in Chapter 4 is traceable to a result file under `eval/results/<date>/` and re-scorable
offline. Two representative pipelines:

**SAST baseline on the OWASP Benchmark for Python (RQ4, §4.8):**

```bash
scripts/fetch_targets.sh benchmarkpython                      # clone at a pinned commit (GPL code not committed)
python eval/make_benchmark_truth.py --per-cwe 8 \
    --copy-to targets/benchmark_sample                        # facts only → ground_truth_benchmarkpython.yaml
python -m secai --out reports/bench review targets/benchmark_sample --no-llm
python eval/evaluate.py reports/bench/code_review.json \
    --truth eval/ground_truth_benchmarkpython.yaml            # recall / FPR / Youden, Wilson 95% CI
```

**Design review + STRIDE recall (RQ1, §4.5):**

```bash
python -m secai --out reports/d1 design  samples/design/shop_design.md
python -m secai --out reports/d1 threats samples/design/shop_design.md --complete
python eval/evaluate_design.py reports/d1 --truth eval/ground_truth_design.yaml
```

The model and gateway are selected by environment variables only (never written to a file); all runs in
this report used DeepSeek-V4.1 over the Anthropic-protocol path, or Gemini flash-lite over the
OpenAI-compatible path, as stated per experiment (§4.3.1). The deterministic test suite
(`pytest`) runs with no API key and no network.
