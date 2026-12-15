# Threat model (STRIDE) - d2_sso_internal_tool.md

## System summary
An internal reporting tool: staff use a single-page application (SPA) backed by a REST API to read internal reports. Authentication is delegated to the corporate OpenID Connect identity provider; the API validates the JWT signature against the provider's published keys (RS256 only, exp/iss/aud checked). Authorisation is per-report owning team, enforced server-side in the report service against the caller's team claim. All traffic uses TLS with mesh mTLS between services; the database password and export signing key come from a cloud secret manager at start-up; reports live in a managed PostgreSQL instance accessed only via parameterised queries.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Staff User | user | user device / corporate network |
| Single-Page Application | web app (browser SPA) | user device (untrusted) |
| Corporate Identity Provider | external service (OIDC provider) | third-party |
| REST API | API | internal (entry point) |
| Report Service | backend service | internal (service mesh) |
| Managed PostgreSQL | database | internal (data tier) |
| Cloud Secret Manager | secret store | internal (cloud secrets) |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Staff User | Single-Page Application | page requests and user interactions | HTTPS | yes | yes |
| Single-Page Application | Corporate Identity Provider | OIDC authorization request (client id, redirect URI, state, PKCE challenge) | HTTPS (OpenID Connect) | yes | yes |
| Corporate Identity Provider | Single-Page Application | authorization code / JWT and identity claims | HTTPS (OpenID Connect) | yes | yes |
| Single-Page Application | REST API | JWT bearer token, report identifiers | HTTPS | yes | yes |
| REST API | Corporate Identity Provider | provider public signing keys (JWKS) | HTTPS | yes | unknown |
| REST API | Report Service | validated JWT, caller team claim, report request | mutual TLS (service mesh) | yes | yes |
| Report Service | Managed PostgreSQL | parameterised SQL queries and report rows | TLS (SQL) | yes | yes |
| Report Service | Cloud Secret Manager | database password, export signing key | HTTPS | yes | unknown |
| REST API | Single-Page Application | internal report contents (JSON) | HTTPS | yes | yes |

```mermaid
flowchart LR
  subgraph z0["user device / corporate network"]
    n0["Staff User"]
  end
  subgraph z1["user device untrusted"]
    n1["Single-Page Application"]
  end
  subgraph z2["third-party"]
    n2["Corporate Identity Provider"]
  end
  subgraph z3["internal entry point"]
    n3["REST API"]
  end
  subgraph z4["internal service mesh"]
    n4["Report Service"]
  end
  subgraph z5["internal data tier"]
    n5["Managed PostgreSQL"]
  end
  subgraph z6["internal cloud secrets"]
    n6["Cloud Secret Manager"]
  end
  n0 -->|"page requests and user interactions (HTTPS)"| n1
  n1 -->|"OIDC authorization request client id, redirect URI, state, P (HTTPS OpenID Connect)"| n2
  n2 -->|"authorization code / JWT and identity claims (HTTPS OpenID Connect)"| n1
  n1 -->|"JWT bearer token, report identifiers (HTTPS)"| n3
  n3 -.->|"provider public signing keys JWKS (HTTPS)"| n2
  n3 -->|"validated JWT, caller team claim, report request (mutual TLS service mesh)"| n4
  n4 -->|"parameterised SQL queries and report rows (TLS SQL)"| n5
  n4 -.->|"database password, export signing key (HTTPS)"| n6
  n3 -->|"internal report contents JSON (HTTPS)"| n1
```

**Trust boundaries:** user device / corporate network | internal service network; corporate network | corporate identity provider (third-party trust); REST API | Report Service (independent process, mesh mTLS identity); Report Service | Managed PostgreSQL (application tier | data tier); workloads | Cloud Secret Manager (secrets management boundary)

## Assumptions
- The tool is internal and reachable only from the corporate network, not the public internet; likelihoods are scored accordingly.
- The report service trusts the team claim forwarded by the REST API rather than re-validating the end-user JWT.
- The SPA holds the JWT in browser storage because token handling for a single-page application is not described.
- No access audit logging, rate limiting or stored-data integrity controls are described; their absence is treated as a gap.
- JWKS caching, pinning and rotation are unspecified, so key-fetch integrity is unknown.
- The database uses one shared password reachable only from the report service segment, with no per-user row-level security stated.
- Export generation, storage and delivery are not described, so export threats are scoped to the signing key only.
- Ruled out by design: SQL injection (parameterised queries only), JWT algorithm confusion (RS256 only), iss/aud/exp confusion (verified on every request), server-side authorisation bypass by editing the SPA (check is server-side), eavesdropping on internal or database traffic (TLS and mesh mTLS).
- Not modelled: provider-side infrastructure of the managed PostgreSQL, secret manager and identity provider; DoS against the user's browser tab; Repudiation for the two datastores (they are not audit logs); Elevation of Privilege for Staff User and Corporate Identity Provider (external entities, covered under Spoofing/Repudiation); no AI/LLM or agentic components exist, so owasp_llm and owasp_asi stay empty.
- Flow categories that hold no separate threat because a named control in the design removes the weakness: Tampering/Info Disclosure of the SPA-to-IdP and IdP-to-SPA exchanges beyond the threats listed (PKCE, state and nonce are implicit in OIDC delegation), and DoS on the corporate identity provider flows beyond the listed outage threat (provider availability is outside customer control).
- No threat identified for Single-Page Application -&gt; REST API (Tampering): Modification of the bearer token or its claims in the browser does not survive: the API validates the signature against the provider's published keys and accepts only RS256, so an altered token is rejected; manipulation of report identifiers is already covered as T06. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for REST API -&gt; Corporate Identity Provider (Tampering): The key set returned on this flow cannot be altered in transit because the design encrypts all traffic with TLS; substitution of the endpoint that serves the keys is the spoofing threat already recorded as T07. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for REST API -&gt; Corporate Identity Provider (Information Disclosure): The only data on this flow is the provider's published signing keys, which are public verification material by design, so disclosure of the flow content reveals no secret. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for REST API -&gt; Single-Page Application (Information Disclosure): The response leaves the API only over TLS, so report contents cannot be read off the wire; exposure of the JSON once it is in the untrusted browser is already recorded on the Single-Page Application element as T04. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- Reason not accepted for Single-Page Application (Spoofing) (no sentence of the design backs it): The SPA holds no credential or identity of its own to be spoofed, because sign-in is delegated to the identity provider; user impersonation is recorded at the Staff User element (T15) and provider impersonation at the SPA -&gt; identity provider flow (T16).
- Reason not accepted for Single-Page Application (Repudiation) (no sentence of the design backs it): The SPA takes no authoritative action of its own: every access decision is made server-side, so there is no client-side act to deny. The user-level gap is recorded as T26 and the service-level gap as T09.
- Reason not accepted for Single-Page Application (Denial of Service) (no sentence of the design backs it): The SPA is client code running in the staff member's own browser and stores no credentials or shared state, so taking it down denies nothing to other users; the only client-side exhaustion path in this design is the API response, recorded as T39.
- Reason not accepted for Single-Page Application (Elevation of Privilege) (no sentence of the design backs it): The SPA is granted no privilege that could be raised: the owning-team check is enforced in the report service, so editing or bypassing client-side logic grants no additional access.
- No threat identified for REST API (Tampering): Tampering with the token presented to the API is detected because the signature is verified against the provider's published keys, only RS256 is accepted, and the issuer, audience and expiry claims are re-checked on every request. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for REST API (Information Disclosure): The API returns report contents only after the owning-team check has been enforced in the report service, so it does not disclose one team's report to another; exposure after delivery to the browser is recorded as T04. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for REST API (Elevation of Privilege): There is no privilege tier at the API to elevate into: the only authorisation decision is the per-report owning-team match, and it is made server-side in the report service rather than from anything the caller controls; cross-team access is already recorded as T06. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for Report Service (Spoofing): The report service is reached only through the service mesh, which issues and verifies a workload identity with mutual TLS, so a rogue workload cannot present itself as the report service or as its caller. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report Service (Tampering): The service builds its database statements only from parameterised queries, so request data cannot change the SQL it executes; tampering on its inbound and outbound flows is already recorded as T24 and T23. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for Report Service (Elevation of Privilege): The service cannot be reached around the API by an untrusted client: the mesh enforces mutual TLS between services, so only a workload holding a mesh-issued identity can call it, and the team-claim abuse path is already recorded as T01. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Managed PostgreSQL (Denial of Service): The database is reachable only through the report service's parameterised queries and has no client-facing path, so load can only be generated by report requests; that availability threat is already recorded as T11 on the report service -&gt; database flow. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for Cloud Secret Manager (Denial of Service): Secrets are read once at start-up rather than on the request path, so an outage of the secret manager cannot deny service to running report requests; the availability risk on the fetch itself is already recorded as T12. \[design: "The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up."\]
- Reason not accepted for Staff User (Repudiation) (no sentence of the design backs it): Each action the staff user takes travels on a request carrying an identity-provider-issued JWT whose signature, issuer, audience and expiry are verified, so it is bound to a named authenticated identity rather than being anonymous; the remaining logging gap is recorded as T26 and T40.
- No threat identified for Corporate Identity Provider (Spoofing): A party cannot pass itself off as the provider to the API, because a token is accepted only when its signature verifies against the provider's published keys with RS256 and its issuer and audience claims match; impersonation of the key endpoint itself is already recorded as T07. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for Corporate Identity Provider (Repudiation): Authentication is entirely the provider's function and it issues a signed assertion for each sign-in; the design gives the provider no role in recording report access, so there is no report action at this element that a user could deny. \[design: "Sign-in is delegated entirely to the corporate identity provider (OpenID Connect)."\]

## Checks by code
- Threat evidence found verbatim in the design: 42/42.
- STRIDE per element (Microsoft SDL, 2006): 36/55 applicable (element, category) cells have a threat, 14 more were explained away by the completeness pass.
  - without a threat: Staff User (external) - Repudiation; Single-Page Application (process) - Spoofing; Single-Page Application (process) - Repudiation; Single-Page Application (process) - Denial of Service; Single-Page Application (process) - Elevation of Privilege
- Structural rules (Threagile-style): 8/10 met.
  - missing-authentication (CWE-306) on Staff User -&gt; Single-Page Application: expected a Spoofing or Elevation of Privilege threat; who is calling must be established where an untrusted source reaches a process
  - missing-authentication (CWE-306) on Corporate Identity Provider -&gt; Single-Page Application: expected a Spoofing or Elevation of Privilege threat; who is calling must be established where an untrusted source reaches a process
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 151/153.
  - not found (invented?): CAPEC-118 (T21), CAPEC-118 (T22)

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Staff User | 1 | · | · | · | · | · | 1 |
| Single-Page Application | · | 1 | · | 1 | · | · | 2 |
| Corporate Identity Provider | · | · | · | · | 1 | · | 1 |
| REST API | 1 | · | 1 | · | 1 | · | 3 |
| Report Service | · | · | 1 | 1 | 1 | · | 3 |
| Managed PostgreSQL | · | 1 | · | 1 | · | · | 2 |
| Cloud Secret Manager | · | 1 | · | 1 | · | · | 2 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Elevation of Privilege | REST API -&gt; Report Service | Forged team claim accepted by the report service |
| T02 | 6 | high | Information Disclosure | Cloud Secret Manager | Over-privileged read of the secret manager |
| T03 | 6 | high | Information Disclosure | Managed PostgreSQL | Shared database credential bypasses team authorisation |
| T04 | 6 | high | Information Disclosure | Single-Page Application | JWT theft from the SPA via cross-site scripting |
| T05 | 6 | high | Spoofing | REST API | Replay of a stolen JWT against the REST API |
| T06 | 3 | high | Elevation of Privilege | Single-Page Application -&gt; REST API | Missing team claim matches unowned reports |
| T07 | 6 | high | Denial of Service | REST API -&gt; Corporate Identity Provider | Signing-key retrieval outage invalidates every request at the API |
| T08 | 3 | medium | Spoofing | REST API -&gt; Corporate Identity Provider | Substituted JWKS lets attacker-signed tokens validate |
| T09 | 3 | medium | Tampering | Report Service -&gt; Cloud Secret Manager | Attacker-chosen secrets returned at start-up fetch |
| T10 | 4 | medium | Repudiation | Report Service | No attributable record of report access or export |
| T11 | 4 | medium | Denial of Service | REST API | Unthrottled report requests exhaust the REST API |
| T12 | 4 | medium | Denial of Service | Report Service -&gt; Managed PostgreSQL | Long-running report queries exhaust the database connection pool |
| T13 | 4 | medium | Denial of Service | Report Service -&gt; Cloud Secret Manager | Start-up secret fetch failure prevents the report service starting |
| T14 | 3 | medium | Tampering | Cloud Secret Manager | Insider tampering with secrets and delayed detection |
| T15 | 3 | medium | Tampering | Managed PostgreSQL | Report rows modified at rest without integrity control |
| T16 | 4 | medium | Spoofing | Staff User | Corporate credentials phished at the delegated identity provider |
| T17 | 3 | medium | Spoofing | Single-Page Application -&gt; Corporate Identity Provider | Authorization code interception through redirect URI manipulation |
| T18 | 3 | medium | Information Disclosure | Corporate Identity Provider -&gt; Single-Page Application | Token leakage from the OIDC redirect response |
| T19 | 3 | medium | Tampering | REST API -&gt; Single-Page Application | Untrusted report content delivered to the SPA and rendered as script |
| T20 | 2 | medium | Information Disclosure | Single-Page Application -&gt; REST API | Report identifiers and team names exposed in URLs and logs |
| T21 | 3 | medium | Information Disclosure | REST API -&gt; Report Service | Tokens and report payloads captured in mesh proxy logs |
| T22 | 2 | medium | Information Disclosure | Report Service -&gt; Managed PostgreSQL | Report parameters exposed in database query logs |
| T23 | 3 | medium | Information Disclosure | Report Service -&gt; Cloud Secret Manager | Secrets exposed on the unspecified secret-fetch channel |
| T24 | 3 | medium | Tampering | Report Service -&gt; Managed PostgreSQL | Compromised report service can write to report tables |
| T25 | 2 | medium | Tampering | REST API -&gt; Report Service | Forwarded report request altered by the REST API hop |
| T26 | 2 | medium | Denial of Service | REST API -&gt; Report Service | Concurrent mesh calls saturate the report service |
| T27 | 4 | medium | Denial of Service | Single-Page Application -&gt; REST API | Client-chosen report identifiers let one session buy unbounded backend work |
| T28 | 4 | medium | Repudiation | REST API | No request-level audit record at the API entry point |
| T29 | 3 | medium | Information Disclosure | Report Service | Export signing key lives in report service memory for the process lifetime |
| T30 | 4 | medium | Denial of Service | Report Service | Unbounded export signing exhausts report service memory and CPU |
| T31 | 2 | low | Repudiation | Staff User -&gt; Single-Page Application | Client-side state tampering obscures user activity |
| T32 | 2 | low | Information Disclosure | Staff User -&gt; Single-Page Application | Token and report capture on an unmanaged staff device |
| T33 | 2 | low | Tampering | Staff User -&gt; Single-Page Application | Client-side restriction bypass from the browser |
| T34 | 1 | low | Denial of Service | Staff User -&gt; Single-Page Application | Excessive concurrent report views in the browser |
| T35 | 2 | low | Tampering | Single-Page Application -&gt; Corporate Identity Provider | Authorization request parameters altered on the client |
| T36 | 2 | low | Information Disclosure | Single-Page Application -&gt; Corporate Identity Provider | Authorization code or PKCE verifier exposed on the client |
| T37 | 1 | low | Denial of Service | Single-Page Application -&gt; Corporate Identity Provider | Repeated authorize requests consume the SPA client quota |
| T38 | 2 | low | Tampering | Corporate Identity Provider -&gt; Single-Page Application | Token response altered on the client device |
| T39 | 2 | low | Denial of Service | Corporate Identity Provider | Identity provider outage blocks all report access |
| T40 | 2 | low | Tampering | Single-Page Application | Compromised third-party script in the SPA |
| T41 | 1 | low | Denial of Service | Corporate Identity Provider -&gt; Single-Page Application | Replayed or oversized authorization responses lock the SPA out of sign-in |
| T42 | 1 | low | Denial of Service | REST API -&gt; Single-Page Application | Untruncated report payload freezes the single-page application |

### T01 - Forged team claim accepted by the report service
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor or compromised workload holding a valid mesh certificate can call the report service directly and set the team claim to any team, leading to cross-team disclosure of internal reports held in Managed PostgreSQL.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Forward the original end-user JWT and verify signature/exp/iss/aud in the report service, deriving the team claim only from the verified token, and pin the REST API's mesh identity in an mTLS authorisation policy.

**References:** CWE-639, CWE-863, CAPEC-122, ASVS-8.3.1

### T02 - Over-privileged read of the secret manager
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who compromises the report service workload identity, or an insider granted read on the secret path, can retrieve the database password and export signing key, leading to full read of every team's reports and forgery of signed exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Scope the workload identity read policy to the two named secrets, separate identities for DB password and signing key, rotate into short-lived DB credentials, and keep the signing key behind a KMS sign operation so it never leaves the HSM.

**References:** CWE-522, CWE-732, CAPEC-122, ASVS-13.3.1

### T03 - Shared database credential bypasses team authorisation
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A threat actor who obtains the single database password, from service memory, logs or the secret manager, can connect to PostgreSQL directly and select every row regardless of owning team, leading to disclosure of all teams' reports and bypass of the team-claim check.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Enable row-level security keyed on a per-request team setting, replace the shared password with short-lived generated credentials, restrict the instance's security group to the report service, and audit queries from outside the service account.

**References:** CWE-250, CWE-566, CAPEC-122, ASVS-14.1.1

### T04 - JWT theft from the SPA via cross-site scripting
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who gets script execution into the SPA, through a rendering sink in report content or a vulnerable dependency, can read the bearer JWT the SPA holds, leading to disclosure of every report the victim's team claim reaches.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Render report content as text, sanitise any HTML with a maintained sanitiser, deploy a strict CSP with no inline script, and keep tokens in memory or in an HttpOnly cookie handled by a backend.

**References:** CWE-79, CWE-522, CAPEC-63, ASVS-3.4.1

### T05 - Replay of a stolen JWT against the REST API
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An unauthorised external user holding a JWT leaked from a browser, proxy log or shared workstation can replay it to the REST API until exp passes, leading to impersonation of the staff member and disclosure of that team's reports.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Keep access-token lifetimes at a few minutes with OIDC refresh, add revocation/introspection checks on sign-out, use DPoP or sender-constrained tokens, and alert when one token is used from two source addresses.

**References:** CWE-294, CWE-613, CAPEC-60, ASVS-9.2.1

### T06 - Missing team claim matches unowned reports
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** high

A malicious or misconfigured client can send a request whose token carries no team claim, and because the check is a bare equality test such a request can match reports that have no owner, leading to disclosure of reports that were never intended for that caller.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team

**Mitigation:** Reject tokens without a team claim with 403, treat a missing or empty claim as never matching, validate the claim against a server-side team allowlist, and unit-test the null-claim cases in the authorisation suite.

**References:** CWE-863, CWE-636, CAPEC-1, ASVS-8.3.1

### T07 - Signing-key retrieval outage invalidates every request at the API
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** high · **Severity:** high

The API validates each bearer token against the provider's published keys fetched on this flow, and the design states no caching, pre-fetch or last-known-good fallback for that key set. If the provider or the path to it is slow or unavailable, every request fails validation at the same moment and the whole tool becomes unusable for all staff.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Cache the provider key set with a bounded refresh interval, keep the last known good keys on refresh failure, and serve already-cached keys instead of failing closed on a fetch timeout.

**References:** CWE-400, CWE-703

### T08 - Substituted JWKS lets attacker-signed tokens validate
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker able to control DNS, TLS termination or the response on the key-fetch path can serve their own public key to the REST API, leading to acceptance of attacker-signed JWTs and access to all teams' reports.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Cache JWKS with a bounded TTL, reject unknown kid values, validate the issuer host and TLS chain of the key endpoint, restrict API egress to that endpoint, and alert on JWKS changes outside documented rotation windows.

**References:** CWE-347, CWE-350, CAPEC-148, ASVS-12.1.1

### T09 - Attacker-chosen secrets returned at start-up fetch
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker able to control the channel or the endpoint name used for the start-up secret fetch can return attacker-chosen values, so the report service loads an attacker-held export signing key or database password, leading to forged exports attributed to the tool.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Resolve the secret manager endpoint through pinned TLS with certificate validation, use workload-identity-bound secret access rather than a bootstrap token, verify a known key fingerprint at start-up and refuse to start on mismatch.

**References:** CWE-345, CWE-295, CAPEC-148, ASVS-12.1.1

### T10 - No attributable record of report access or export
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An authenticated staff member can read or export a report and afterwards deny it, because the design states no access or export audit trail bound to the authenticated subject, leading to disputed access and unattributable exports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Emit a structured audit event per read and export with subject, team claim, report id, timestamp and request id to a write-once store the service cannot modify, and embed the event id in export signature metadata.

**References:** CWE-778, CWE-117, CAPEC-93, ASVS-16.4.1

### T11 - Unthrottled report requests exhaust the REST API
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker or misbehaving client on the corporate network can send a high volume of report listing requests to the REST API, which the design gives no rate limit, quota or caching for, leading to the API being unresponsive for staff.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Apply per-token and per-team rate limits plus a global concurrency cap at the REST API, set request timeouts and bounded pagination, cache per-team responses, and alert on sustained 429/5xx rates.

**References:** CWE-770, CWE-799, CAPEC-125, ASVS-2.4.1

### T12 - Long-running report queries exhaust the database connection pool
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An authenticated staff user can issue repeated wide-range report queries with no stated server-side row or time limit, saturating the service's database connection pool, leading to denial of reporting for all teams.

> Design evidence: All traffic, including calls between the API, the report service and the database, uses TLS.

**Mitigation:** Enforce mandatory pagination and maximum result-size limits, cap per-team concurrent queries, set PostgreSQL statement timeouts and a bounded pool with a queue timeout, and return 429 with retry hints.

**References:** CWE-400, CWE-770, CAPEC-125, ASVS-13.3.1

### T13 - Start-up secret fetch failure prevents the report service starting
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker able to disrupt the report service's path to the secret manager, or a fetch misconfiguration, can make the start-up fetch fail, and because secrets are read only at start-up the service fails closed permanently, leading to an outage of reporting.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Fetch secrets with bounded retry and backoff, refresh them on rotation events and on a schedule instead of only at start-up, never fall back to default credentials on failure, and alert on repeated fetch failures with a runbook.

**References:** CWE-1188, CWE-798, CAPEC-125, ASVS-13.3.1

### T14 - Insider tampering with secrets and delayed detection
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor with write access to the secret manager can replace the export signing key or database password, and because secrets are read only at start-up the change goes undetected until the next restart, leading to forged exports or an outage.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Restrict write access to secret versions with approval and MFA for the signing-key secret, enable versioning with alerts on new versions, re-validate secrets at runtime, and verify export signatures at the consumer.

**References:** CWE-732, CWE-349, CAPEC-122, ASVS-13.3.1

### T15 - Report rows modified at rest without integrity control
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A threat actor with write access to the database, via the shared password or a misconfigured superuser, can alter or delete report rows, and the design states no integrity control over stored reports, leading to staff acting on falsified reports.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Make the report service's role read-only on report tables with writes restricted to the ingest job, store a per-report digest computed at ingest and verify it on read, and audit privileged DDL/DML.

**References:** CWE-345, CWE-285, CAPEC-176, ASVS-14.3.1

### T16 - Corporate credentials phished at the delegated identity provider
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An external attacker who phishes or password-sprays a staff member's corporate credentials can complete the delegated OpenID Connect sign-in and be issued a valid JWT, leading to impersonation of that staff member and disclosure of their team's reports.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Require phishing-resistant MFA at the identity provider and enforce its acr/amr claim in the API, add conditional access for managed devices, and monitor IdP risk signals for this client id.

**References:** CWE-287, CWE-290, CAPEC-98, ASVS-6.3.1

### T17 - Authorization code interception through redirect URI manipulation
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can influence the OIDC authorization request, by tampering with redirect URI, state or PKCE parameters, can have the authorization code redirected to their own endpoint, leading to interception of the code and issue of a valid token.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Register an exact allowlist of redirect URIs for the SPA client, require PKCE with S256, validate state and nonce, keep client configuration in reviewed IaC, and monitor IdP logs for unexpected client ids or redirect URIs.

**References:** CWE-601, CWE-352, CAPEC-222, ASVS-10.6.1

### T18 - Token leakage from the OIDC redirect response
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who controls a resource the SPA loads, or who lures the SPA to a crafted post-login URL, can cause the token or code in the redirect to be sent to a third-party origin, leading to disclosure of a valid JWT and access to the victim's team reports.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Use the authorization-code flow with tokens fetched by a backend, avoid tokens in the URL fragment, set Referrer-Policy no-referrer and a strict CSP, and validate the post-login redirect target against an allowlist.

**References:** CWE-598, CWE-200, CAPEC-37, ASVS-3.4.1

### T19 - Untrusted report content delivered to the SPA and rendered as script
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can place crafted content into a report can have it delivered by the REST API and rendered by the SPA, and because no output encoding for report bodies is stated this yields script execution in staff browsers, leading to token compromise across the team.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Encode and sanitise report fields at ingest and at render time, serve a CSP that blocks inline and third-party script, and set Cache-Control no-store on report responses.

**References:** CWE-79, CWE-116, CAPEC-63, ASVS-1.2.1

### T20 - Report identifiers and team names exposed in URLs and logs
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker with access to browser history, proxy logs or API access logs can read report identifiers and team names carried in request URLs and headers, leading to disclosure of the internal reporting structure and which teams own which reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Send report identifiers in request bodies or opaque ids rather than readable URLs, redact query strings and tokens in access and proxy logs, set Cache-Control no-store, and shorten log retention on the API tier.

**References:** CWE-598, CWE-532, CAPEC-37, ASVS-16.2.1

### T21 - Tokens and report payloads captured in mesh proxy logs
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with read access to mesh sidecar or proxy access logs can see the bytes forwarded on the hop, including the JWT and report contents, leading to token replay and disclosure of internal reports.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Disable request/response payload logging in the mesh for this route, redact Authorization headers in sidecar and gateway logs, restrict log-store access to a small operations group, and shorten retention.

**References:** CWE-532, CWE-522, CAPEC-118, ASVS-16.2.1

### T22 - Report parameters exposed in database query logs
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker with access to database statement logs, slow-query logs or a driver debug log can read parameter values containing report rows, leading to disclosure of internal report content outside the team-authorisation control.

> Design evidence: The service issues parameterised queries only.

**Mitigation:** Turn off log_min_duration_statement parameter logging for report queries, use log_parameter_max_length_on_error=0, restrict managed-database log export scope to security events only, and keep the query log retention short.

**References:** CWE-532, CWE-209, CAPEC-118, ASVS-16.2.1

### T23 - Secrets exposed on the unspecified secret-fetch channel
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with a network position on the secret fetch path can read the database password and export signing key if the fetch channel relies on transport security the design leaves unspecified, leading to full database access and export forgery.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Require TLS 1.2+ with certificate and hostname validation on the secret manager client, use the provider's workload-identity-authenticated API instead of a static bootstrap credential, and send the fetch through a private endpoint.

**References:** CWE-319, CWE-295, CAPEC-94, ASVS-12.1.1

### T24 - Compromised report service can write to report tables
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who compromises the report service can rewrite report rows because its single credential is not limited to reads, and parameterised queries only protect the query path, leading to falsified internal reports served to every team.

> Design evidence: The service issues parameterised queries only.

**Mitigation:** Grant the report service a read-only role on report tables, keep writes in a separate ingest identity, require an integrity digest per report row, and alert on any UPDATE/DELETE from the reporting role.

**References:** CWE-285, CWE-732, CAPEC-176, ASVS-8.3.1

### T25 - Forwarded report request altered by the REST API hop
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** medium

A compromised REST API workload can alter the fields it forwards, such as the requested report id or headers, so the report service serves a different report than the one the SPA asked for while the response is still attributed to the original caller.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Sign or HMAC the forwarded request context (subject, team, report id) with a key only the API and report service share, have the report service re-derive the report id from its own lookup, and log both hops with a shared request id.

**References:** CWE-345, CWE-472, CAPEC-153, ASVS-8.3.1

### T26 - Concurrent mesh calls saturate the report service
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker who compromises the REST API can open many concurrent mesh connections to the report service, which the design states no client-side or server-side concurrency limit for, leading to report requests queueing and staff losing access to reports.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Set mesh-level connection and request limits plus per-caller circuit breakers on the report service route, cap the report service worker pool with a bounded queue, and shed load with 429 rather than queueing.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-13.3.1

### T27 - Client-chosen report identifiers let one session buy unbounded backend work
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Apart from the bearer token this flow carries only report identifiers chosen by the client, and every request costs the API a signature verification plus a server-side authorisation check and report fetch. With no per-token rate limit or per-report cost bound stated, a script in the browser can repeatedly request the heaviest reports and consume API and report-service capacity for other staff.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Apply per-user and per-token request quotas, cap concurrent requests per session, and bound report size and generation cost before the report service starts work.

**References:** CWE-770, CWE-799

### T28 - No request-level audit record at the API entry point
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The API binds every request to an authenticated identity through the validated JWT, but the design names no audit record that keeps the token subject, the requested report identifier and the outcome. Once the request completes nothing remains to attribute the access, so a staff member who reads a sensitive report can credibly deny having done so.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Write a tamper-evident audit record per request containing the JWT subject, team claim, report identifier and decision, and ship it to a log store the application cannot rewrite.

**References:** CWE-778, CWE-223

### T29 - Export signing key lives in report service memory for the process lifetime
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

The key that signs exports is fetched from the secret manager at start-up and kept in the report service process, and the design states no rotation, per-request re-fetch or in-memory protection. A heap dump, crash dump or verbose error raised while signing discloses the key, after which an attacker can mint exports that verify as genuine.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Use a KMS-backed signing operation so the key never enters process memory, or load it into a protected keystore with short-lived rotation; disable core dumps and scrub secrets from error output.

**References:** CWE-316, CWE-522

### T30 - Unbounded export signing exhausts report service memory and CPU
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Producing a signed export forces the service to materialise the report and compute a signature with the key loaded at start-up, and the design states no limit on export size or on concurrent exports. Repeated export requests for the largest reports therefore exhaust the service's memory and CPU and stall report reads for every other staff member.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Cap export size and concurrent export jobs per caller, run signing as a bounded background task with a queue, and stream report data rather than buffering it whole.

**References:** CWE-400, CWE-770

### T31 - Client-side state tampering obscures user activity
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** low · **Severity:** low

A staff user can alter the page state or requests from their own browser, and because the SPA is the only interface for reading reports the user can obscure what they accessed, leading to actions that the access audit cannot attribute clearly.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Never rely on client state for authorisation and log the authoritative server-side decision for each request rather than client-reported intent, including the endpoint, subject and report id.

**References:** CWE-602, CWE-778, CAPEC-207, ASVS-16.4.1

### T32 - Token and report capture on an unmanaged staff device
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** low

A staff user who opens the tool from an unmanaged or shared device carrying a malicious browser extension or local proxy can have the SPA's requests and stored token read by that software, leading to disclosure of the reports that user can access.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Require managed, compliant devices through conditional access before tokens are issued, apply a strict CSP and Trusted Types, keep tokens memory-only, and shorten session lifetime on unmanaged devices.

**References:** CWE-522, CWE-602, CAPEC-662, ASVS-3.4.1

### T33 - Client-side restriction bypass from the browser
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A staff user with a scripted browser session can bypass client-side UI restrictions and issue report requests the UI would not offer, and since no client-side control is authoritative this is caught only if the API enforces every restriction.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Enforce every restriction server-side in the REST API and report service, treat all SPA input as untrusted, and add authorisation tests that bypass the UI and call the API directly.

**References:** CWE-602, CWE-863, CAPEC-207, ASVS-8.3.1

### T34 - Excessive concurrent report views in the browser
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** low · **Severity:** low

A staff user or a script on their device can keep many report views open or repeatedly reload large listings, consuming their browser's resources and local connection budget, leading to loss of usability of the tool for that user.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Debounce and cancel in-flight requests, use virtualised lists with server-side pagination, and cap concurrent fetches in the SPA client.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-2.4.1

### T35 - Authorization request parameters altered on the client
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A malicious extension or local proxy on a staff device can alter the authorization request the SPA builds, changing scope, prompt or redirect parameters, leading to a weaker authentication or consent outcome than the tool intended.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Request a fixed, minimal scope set with prompt=login where needed, validate the returned id_token claims (acr, amr, aud) against expectations in the API, and reject tokens whose authentication context is weaker than the policy.

**References:** CWE-472, CWE-345, CAPEC-153, ASVS-10.4.1

### T36 - Authorization code or PKCE verifier exposed on the client
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** low

A staff user or an attacker with access to the shared workstation can recover the authorization code or PKCE verifier from browser history, devtools or a referrer header, leading to disclosure of a credential that can be exchanged for a valid token.

> Design evidence: The tool has no login form and stores no credentials.

**Mitigation:** Use PKCE with a fresh verifier per request and discard it after use, keep codes out of URLs where possible and clear them from history, set Referrer-Policy no-referrer, and enforce single-use, short-lived codes at the IdP.

**References:** CWE-598, CWE-522, CAPEC-37, ASVS-3.4.1

### T37 - Repeated authorize requests consume the SPA client quota
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** low · **Severity:** low

A script running in the SPA can hammer the identity provider's authorize endpoint with repeated sign-in attempts, consuming the SPA client's quota and slowing legitimate sign-ins, because the design states no client-side throttling.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Rely on IdP-side per-client rate limits and bot defence, throttle sign-in attempts in the SPA client, and alert on abnormal authorize-request volume for this client id.

**References:** CWE-770, CWE-799, CAPEC-125, ASVS-2.4.1

### T38 - Token response altered on the client device
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A malicious extension or local proxy can modify the token response before the SPA reads it, injecting or changing claims that the SPA then displays and forwards, leading to client-side decisions based on altered identity data.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Never trust SPA-side claim interpretation: validate every claim server-side against the signature, use token binding or DPoP so a modified token fails validation, and pin the IdP host with certificate validation.

**References:** CWE-345, CWE-472, CAPEC-153, ASVS-9.1.1

### T39 - Identity provider outage blocks all report access
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker able to degrade the identity provider, or a provider outage, can stop staff obtaining JWTs, and since sign-in is delegated entirely with no alternative access path, no reports can be read, leading to total loss of the reporting capability.

> Design evidence: The tool has no login form and stores no credentials.

**Mitigation:** Cache JWKS tolerantly so already-issued tokens stay valid for their lifetime, document and rehearse an IdP outage runbook, and monitor IdP availability plus token-validation failure rates at the REST API.

**References:** CWE-770, CAPEC-125, ASVS-13.1.1

### T40 - Compromised third-party script in the SPA
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker who compromises or typosquats a JavaScript dependency bundled into the SPA can alter the page so it forwards bearer tokens or report data to an attacker host, leading to disclosure of the reports the staff user can see.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Commit a lockfile with integrity hashes, enforce Subresource Integrity for external scripts, forbid third-party script via CSP, and review dependency and bundle diffs in CI before release.

**References:** CWE-829, CWE-1104, CAPEC-538, ASVS-15.1.1

### T41 - Replayed or oversized authorization responses lock the SPA out of sign-in
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** low · **Severity:** low

The SPA processes whatever authorization response is delivered to its redirect URI, and the design states no bound on the number or size of responses the client will handle. A loop of replayed or junk authorization responses (or an oversized JWT/claim set) keeps the browser cycling through failed token handling, so the staff member cannot reach the reports even though the identity provider itself is healthy.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Bound the work done on an authorization response: reject responses whose state/nonce does not match the pending request, cap token and claim size before processing, and abort repeated failed callbacks instead of retrying.

**References:** CWE-400, CWE-770

### T42 - Untruncated report payload freezes the single-page application
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** low · **Severity:** low

Responses on this flow carry the internal report contents as JSON to a browser client, and the design states no pagination, streaming or response size cap. A single large report, or several opened at once, exhausts the browser's memory and stalls rendering, so the staff member cannot use the tool until the tab is discarded.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Paginate or stream report contents, enforce a maximum response size in the API, and render large reports incrementally in the client.

**References:** CWE-400, CWE-770

## Catalog gaps (OWASP pytm threat library)
46 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC03 | Subverting Environment Variable Values | Very High | Process, Lambda | 13 |
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC21 | Cross Site Request Forgery | Very High | Process | 62 |
| DS06 | Data Leak | Very High | Dataflow | - |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP05 | Command Line Execution through SQL Injection | Very High | Server | 108 |
| INP06 | SQL Injection through SOAP Parameter Tampering | Very High | Server | 110 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP23 | File Content Injection | Very High | Process | 23 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC12 | Privilege Escalation | High | Process | 233 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| DR01 | Unprotected Sensitive Data | High | Dataflow | - |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |

*21 more in the JSON report.*
