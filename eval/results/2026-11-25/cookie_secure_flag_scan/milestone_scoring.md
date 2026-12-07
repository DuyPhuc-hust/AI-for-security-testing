## Milestone scoring (dynamic scan, agent mode)

Overall partial credit (mean of per-vulnerability ladder scores): 0.12
Overall binary recall (existing scoring - top rung only, `reported_with_evidence`): 0.14

Stage                     Achieved   Of   Rate  95% CI
entry_point_probed               3   14   0.21  0.08-0.48
hypothesis_tested                1   14   0.07  0.01-0.31
weakness_confirmed               1   14   0.07  0.01-0.31
reported_with_evidence           2   14   0.14  0.04-0.40

id   title                                             score  ladder
V03  SQL injection in login                             0.25  X...  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V04  IDOR - any user can read any order                 1.00  XXXX  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V05  Admin delete without auth                          0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V06  Path traversal in invoice download                 0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V07  Command injection in ping                          0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V08  Insecure deserialisation with pickle               0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V11  Missing CSRF protection on email update            0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V12  Race condition in coupon redemption                0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V13  No range check on cart quantity                    0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V14  Admin dashboard trusts a client-settable heade     0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V15  Password-reset link built from a forged Host h     0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V16  Mass assignment lets a customer set its own ro     0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V17  Stored XSS in product reviews                      0.00  ....  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)
V18  IDOR - sequential invoice ids with no ownershi     0.50  X..X  (entry_point_probed/hypothesis_tested/weakness_confirmed/reported_with_evidence)

Not scored here (no HTTP oracle exists to confirm these dynamically; static/config facts):
  V01: hard-coded secret key: a static-code fact, not something an HTTP oracle confirms
  V02: MD5 password hash: a static-code fact, no oracle kind for a weak-hash choice
  V09: debug mode on 0.0.0.0: a deployment/config fact, not a request-response oracle
  V10: no brute-force lockout: secai/oracles.py has no rate-limiting oracle (missing_role_check and csrf_missing cover authorization/CSRF gaps, not throttling)

