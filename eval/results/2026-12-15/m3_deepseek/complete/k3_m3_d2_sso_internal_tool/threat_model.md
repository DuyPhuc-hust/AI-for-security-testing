# Threat model (STRIDE) - d2_sso_internal_tool.md

## System summary
An internal reporting tool for company staff: a single-page application talks to a REST API, which delegates every report read to a report service backed by a managed PostgreSQL instance. Authentication is fully delegated to the corporate OpenID Connect identity provider (JWT signed RS256, signature checked against the provider's published keys, exp/iss/aud verified on every request). Authorisation is coarse and team-based: a report is returned only when the caller's team claim matches the owning team, and that check lives in the report service. All traffic uses TLS and the mesh enforces mTLS between services; the database password and the export signing key are held in a cloud secret manager and fetched at start-up; queries are parameterised. The design describes no audit logging, no encryption at rest, no token binding or revocation, no rate limiting, and no verification of the token inside the report service itself.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Single-page application | browser single-page application | corporate workstation network |
| REST API | public-to-staff REST API service | internal service network |
| Report service | backend report service holding the ownership check | internal service network (service mesh) |
| Managed PostgreSQL instance | managed relational database | internal data tier |
| Cloud secret manager | managed secret store | cloud account / managed service |
| Corporate identity provider | external OpenID Connect identity provider | third-party / corporate IT |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Single-page application | Corporate identity provider | OpenID Connect authentication request and the staff member's sign-in | HTTPS (OpenID Connect) | yes | yes |
| Corporate identity provider | Single-page application | ID/access token (JWT) carrying the caller's team claim | HTTPS (OpenID Connect redirect) | yes | yes |
| Single-page application | REST API | JWT bearer token and report requests | HTTPS | yes | yes |
| REST API | Corporate identity provider | JWKS public signing keys and OIDC metadata | HTTPS | yes | yes |
| REST API | Report service | Authorised report request including the caller's team claim and report identifier | mTLS (HTTP over service mesh) | yes | yes |
| Report service | REST API | Report content belonging to the caller's team | mTLS (HTTP over service mesh) | yes | yes |
| REST API | Single-page application | Report content as JSON | HTTPS | yes | yes |
| Report service | Managed PostgreSQL instance | Parameterised SQL queries and report rows | PostgreSQL over TLS | yes | yes |
| Report service | Cloud secret manager | Database password and the export signing key fetched at start-up | HTTPS (not stated in the design) | yes | unknown |

```mermaid
flowchart LR
  subgraph z0["corporate workstation network"]
    n0["Single-page application"]
  end
  subgraph z1["internal service network"]
    n1["REST API"]
  end
  subgraph z2["internal service network service mesh"]
    n2["Report service"]
  end
  subgraph z3["internal data tier"]
    n3["Managed PostgreSQL instance"]
  end
  subgraph z4["cloud account / managed service"]
    n4["Cloud secret manager"]
  end
  subgraph z5["third-party / corporate IT"]
    n5["Corporate identity provider"]
  end
  n0 -->|"OpenID Connect authentication request and the staff members  (HTTPS OpenID Connect)"| n5
  n5 -->|"ID/access token JWT carrying the callers team claim (HTTPS OpenID Connect redirect)"| n0
  n0 -->|"JWT bearer token and report requests (HTTPS)"| n1
  n1 -->|"JWKS public signing keys and OIDC metadata (HTTPS)"| n5
  n1 -->|"Authorised report request including the callers team claim a (mTLS HTTP over service mesh)"| n2
  n2 -->|"Report content belonging to the callers team (mTLS HTTP over service mesh)"| n1
  n1 -->|"Report content as JSON (HTTPS)"| n0
  n2 -->|"Parameterised SQL queries and report rows (PostgreSQL over TLS)"| n3
  n2 -.->|"Database password and the export signing key fetched at star (HTTPS not stated in the design)"| n4
```

**Trust boundaries:** Corporate workstation network | internal service network (Single-page application to REST API); Internal service network | corporate identity provider (third party); Internal service network | cloud secret manager (cloud account / managed service); REST API | Report service (service-to-service boundary inside the mesh); Application services | managed PostgreSQL instance (data tier)

## Assumptions
- The design does not state how the JWT is stored or moved inside the browser between sign-in and API calls; browser-storage threats assume in-memory or local-storage retention of the token.
- No audit, log or SIEM store is described anywhere in the design, so logging is treated as absent rather than as a modelled datastore.
- The design describes only a read path; it does not say who writes reports or how report content reaches the SPA, so write-side threats are scoped to the report service and the database.
- SQL injection is not raised as a threat: the design states that the service issues parameterised queries only, and that control is taken as holding.
- Tampering of report content in transit is not raised separately because TLS is stated for all traffic and mTLS between services; those stated controls are not contradicted.
- Denial of service against the Single-page application in the user's browser affects no server-side asset and is therefore not raised; API-side availability is covered by the flooding threat on the Single-page application -&gt; REST API flow.
- Report service availability is covered by the database-flow query-exhaustion threat, so no separate report-service denial-of-service threat is raised.
- Repudiation at the Single-page application is not raised separately because the SPA keeps no authoritative record; attribution depends on the server-side audit gap, which is captured as a REST API threat.
- The Cloud secret manager is treated as a customer-configured datastore; provider-side internals are out of scope.
- Provider-side infrastructure (managed PostgreSQL platform patching, identity provider operations, secret-manager internals) is out of scope under the shared responsibility model.
- The design is silent on rate limiting, WAF, CSP/SRI, PKCE/nonce, token binding and revocation, row-level security, encryption at rest, image signing and audit logging; each absence is treated as an omission, not as a documented control.
- The `aud` value and which client applications the API accepts are not stated; the analysis assumes only this tool's SPA is registered for that audience.
- Team membership is managed at the identity provider and the tool does not re-check it between token issuances.
- Authorisation is intentionally coarse (whole owning team), so access to individual reports within one's own team is assumed to be intended behaviour.
- No component in the design calls a language model or acts as an AI agent, so OWASP LLM and Agentic categories are not applicable to any threat here.
- Reason not accepted for Single-page application -&gt; Corporate identity provider (Tampering) (no sentence of the design backs it): The sign-in leg is the browser's OIDC authorisation request over TLS, carrying no report data and no credential of the tool's own, so there is nothing of value to alter and on-path modification is prevented.
- Reason not accepted for Single-page application -&gt; Corporate identity provider (Information Disclosure) (no sentence of the design backs it): Nothing confidential travels on the sign-in request: the tool delegates authentication and keeps no credential of its own to leak.
- Reason not accepted for Single-page application -&gt; Corporate identity provider (Denial of Service) (no sentence of the design backs it): This leg is the staff member's own user agent being redirected to the provider; the tool issues no server-side traffic on it, so it offers no amplifier with which to degrade the provider.
- No threat identified for Corporate identity provider -&gt; Single-page application (Tampering): The token returned in the redirect is not trusted on its own: the API re-verifies its signature against the provider's published keys, accepts only RS256 and checks exp, iss and aud, so a modified token is rejected. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for Single-page application -&gt; REST API (Tampering): The request carries a provider-signed JWT that the API fully re-verifies before any work is done, over an encrypted channel, so an altered token or request cannot take effect. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for Single-page application -&gt; REST API (Information Disclosure): The only sensitive value on this leg is the bearer token, and the design states all traffic is encrypted, so it is not exposed to anyone on the network path. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for REST API -&gt; Corporate identity provider (Information Disclosure): This leg retrieves only the provider's published signing keys and OIDC metadata, which are public by definition, so there is no confidential data to disclose. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for REST API -&gt; Report service (Tampering): The call runs inside the service mesh under mutual TLS between the two services, so its content cannot be altered or spoofed by another party on the network. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for REST API -&gt; Report service (Information Disclosure): Only the caller's team claim and a report identifier travel on this leg, inside service-mesh mutual TLS; the report content itself comes back on the reverse leg. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for REST API -&gt; Report service (Denial of Service): The report service accepts calls only from the mutually authenticated API inside the mesh, so no unauthenticated party can drive volume at it over this leg; load generated by staff requests is already the inbound SPA-to-API flow's threat. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service -&gt; REST API (Tampering): The report content is returned inside the service mesh under mutual TLS, which protects its integrity between the two services. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service -&gt; REST API (Denial of Service): This leg only returns the single report the API asked for, to a peer authenticated by the mesh, so it provides no way to direct traffic at the API. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for REST API -&gt; Single-page application (Tampering): The response is delivered over TLS end to end, so it cannot be modified on the network path between the API and the staff member's browser. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for REST API -&gt; Single-page application (Denial of Service): This leg returns one authorised report to the browser that asked for it, so no third party can be denied service through it; the API's own capacity is already the inbound flow's threat. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for Report service -&gt; Managed PostgreSQL instance (Tampering): The service issues parameterised statements only, so a caller cannot inject or alter SQL, and the connection itself is encrypted. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- Reason not accepted for Report service -&gt; Managed PostgreSQL instance (Information Disclosure) (no sentence of the design backs it): Query results return over an encrypted connection to the same service that issued the query, and no other party sits on the leg.
- No threat identified for Report service -&gt; Cloud secret manager (Tampering): The secret fetch is covered by the design's statement that all traffic is encrypted, so the database password and export signing key cannot be substituted on the wire. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Report service -&gt; Cloud secret manager (Information Disclosure): The values fetched are the database password and the export signing key, both used by this same service, so reading this leg would convey nothing the report service does not already hold. \[design: "The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up."\]
- No threat identified for Report service -&gt; Cloud secret manager (Denial of Service): The secrets are fetched at start-up rather than on the request path, so secret-manager latency cannot deny service to reports already being served; the store's own availability is already the secret manager element's threat. \[design: "The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up."\]
- Reason not accepted for Single-page application (Repudiation) (no sentence of the design backs it): The browser application keeps no authoritative record: every action is a request to the API carrying the provider's JWT, so attribution is settled where the token is verified, not in the SPA.
- No threat identified for Single-page application (Denial of Service): The SPA is a browser-side client with no server state or shared resource, so degrading it affects only the staff member's own tab and everything it shows comes from the API. \[design: "Staff of the company use a single-page application backed by a REST API to read internal reports."\]
- No threat identified for REST API (Denial of Service): Every request must carry a JWT that the API verifies - signature against the published keys, RS256 only, exp/iss/aud - before any report handling, so unauthenticated load cannot reach the report path; volume from authenticated staff is already the inbound flow's threat. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for Report service (Denial of Service): The service is reachable only from the mutually authenticated API inside the mesh, and its downstream load is already the PostgreSQL leg's threat, so no separate element-level denial of service arises. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service (Elevation of Privilege): The report service has no user accounts or role tiers of its own - it runs under a single service identity and performs the team check itself - so escalation would mean bypassing it from the API leg, which is already recorded. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]

## Checks by code
- Threat evidence found verbatim in the design: 32/32.
- STRIDE per element (Microsoft SDL, 2006): 29/53 applicable (element, category) cells have a threat, 19 more were explained away by the completeness pass.
  - without a threat: Single-page application (process) - Repudiation; Single-page application -&gt; Corporate identity provider (flow) - Tampering; Single-page application -&gt; Corporate identity provider (flow) - Information Disclosure; Single-page application -&gt; Corporate identity provider (flow) - Denial of Service; Report service -&gt; Managed PostgreSQL instance (flow) - Information Disclosure
- Structural rules (Threagile-style): 5/6 met.
  - unencrypted-communication (CWE-319) on Report service -&gt; Cloud secret manager: expected a Information Disclosure or Tampering threat; the flow carries Database password and the export signing key fetched at start-up and the design does not say if it is encrypted
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 96/96.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Single-page application | 1 | 1 | · | 1 | · | 1 | 4 |
| REST API | 1 | 1 | 1 | 1 | · | 1 | 5 |
| Report service | 1 | 1 | 1 | 1 | · | · | 4 |
| Managed PostgreSQL instance | · | 1 | · | 1 | 1 | · | 3 |
| Cloud secret manager | · | 1 | · | 1 | 1 | · | 3 |
| Corporate identity provider | 1 | · | 1 | · | · | · | 2 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Elevation of Privilege | REST API -&gt; Report service | Report service trusts the team claim asserted by its caller |
| T02 | 6 | high | Spoofing | REST API | Replay of a stolen staff bearer token |
| T03 | 6 | high | Information Disclosure | Cloud secret manager | Over-broad read access to the database password and export signing key |
| T04 | 6 | high | Information Disclosure | Managed PostgreSQL instance | Internal reports stored without encryption at rest |
| T05 | 6 | high | Elevation of Privilege | Single-page application | Script injection in the SPA runs with the staff member's token |
| T06 | 6 | high | Repudiation | REST API | No audit trail of who read which report |
| T07 | 6 | high | Denial of Service | REST API -&gt; Corporate identity provider | Token validation stalls on the identity provider's key endpoint |
| T08 | 3 | medium | Tampering | REST API -&gt; Corporate identity provider | Signing-key substitution on the identity provider key fetch |
| T09 | 3 | medium | Spoofing | Corporate identity provider | Compromise of the corporate identity provider or an issuer key |
| T10 | 3 | medium | Tampering | Cloud secret manager | Replacement of the export signing key in the secret manager |
| T11 | 3 | medium | Spoofing | Report service | Any mesh workload can call the report service directly |
| T12 | 3 | medium | Tampering | Managed PostgreSQL instance | Report ownership and content tampering through the database |
| T13 | 4 | medium | Denial of Service | Report service -&gt; Managed PostgreSQL instance | Unbounded report queries exhaust the database |
| T14 | 4 | medium | Denial of Service | Single-page application -&gt; REST API | Request flooding of the REST API from the staff network |
| T15 | 3 | medium | Spoofing | Single-page application -&gt; Corporate identity provider | OIDC redirect interception at the identity provider |
| T16 | 3 | medium | Information Disclosure | Corporate identity provider -&gt; Single-page application | Token exposure through the browser redirect or referrer |
| T17 | 3 | medium | Tampering | Report service | Tampered report data is signed into an export |
| T18 | 3 | medium | Information Disclosure | Report service | Report service database credentials bypass the team check |
| T19 | 3 | medium | Tampering | Single-page application | Tampering with the SPA bundle served to staff |
| T20 | 3 | medium | Tampering | REST API | Deployment tampering disables token validation in the REST API |
| T21 | 3 | medium | Elevation of Privilege | Report service -&gt; Cloud secret manager | Workload identity reuse to pull secrets from the secret manager |
| T22 | 4 | medium | Elevation of Privilege | REST API | Stale team claim keeps access after a team change or leaver event |
| T23 | 3 | medium | Spoofing | Single-page application | Look-alike SPA proxy captures the staff session |
| T24 | 3 | medium | Denial of Service | Managed PostgreSQL instance | Deletion or locking of report tables with the shared database credential |
| T25 | 3 | medium | Information Disclosure | Report service -&gt; REST API | REST API relays report content on the report service's word alone |
| T26 | 4 | medium | Denial of Service | Corporate identity provider -&gt; Single-page application | Corporate sign-in outage makes the whole tool unusable |
| T27 | 2 | low | Information Disclosure | REST API | Report enumeration across teams through response differences |
| T28 | 2 | low | Information Disclosure | Single-page application | Report content left in browser storage on shared workstations |
| T29 | 2 | low | Denial of Service | Cloud secret manager | Secret deletion or unavailability blocks service start-up |
| T30 | 2 | low | Repudiation | Report service | Insider edits to reports leave no trace in the service |
| T31 | 2 | low | Repudiation | Corporate identity provider | Identity provider audit records are the only evidence of sign-in |
| T32 | 2 | low | Information Disclosure | REST API -&gt; Single-page application | Report JSON persists in browser and proxy caches |

### T01 - Report service trusts the team claim asserted by its caller
**STRIDE:** Elevation of Privilege · **Actor:** insider · **Likelihood:** medium · **Impact:** high · **Severity:** high

A staff member or a compromised mesh workload, with the ability to influence the request that crosses from the REST API to the report service (or to call the report service on that path), can assert an arbitrary team claim because the whole ownership decision is delegated downstream and no token verification inside the report service is described, leading to read access to every team's internal reports on the managed PostgreSQL instance.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Have the report service validate the same JWT itself (signature against the identity provider's JWKS, RS256 only, exp/iss/aud with an audience naming the report service) and derive the team claim only from the verified token, never from a header or body field; if user identity is propagated as a header, sign it with a short-lived service-to-service token scoped to the end-user subject; add a mesh AuthorizationPolicy allowing only the REST API workload to reach the report service.

**References:** CWE-285, CWE-639, CWE-306, CWE-345, ASVS-8.3.1

### T02 - Replay of a stolen staff bearer token
**STRIDE:** Spoofing · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who has captured a staff member's JWT (from a browser, a TLS-terminating proxy log or a shared workstation), with no other prerequisite, can replay it against the REST API because only signature, RS256, exp, iss and aud are checked and no sender-constrained token, token binding or revocation check is described, leading to full impersonation of that staff member's report access on all reports their team claim permits.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Issue access tokens with a lifetime of 15 minutes or less plus rotating refresh, bind tokens to the client with DPoP or mTLS-bound tokens, keep a revocation/deny-list the REST API checks on every request, and never write the raw JWT to logs or browser storage that survives the session.

**References:** CWE-294, CWE-613, CWE-522, CAPEC-60

### T03 - Over-broad read access to the database password and export signing key
**STRIDE:** Information Disclosure · **Actor:** insider · **Likelihood:** medium · **Impact:** high · **Severity:** high

An engineer or workload principal holding the broad read permission that the design does not constrain, with access to the cloud account or the report service's workload identity, can read the stored database password and export signing key because both secrets sit in one secret manager fetched by the service at start-up with no least-privilege scope or separate paths described, leading to direct read/write of every report in the managed PostgreSQL instance and to forged signed exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Split the database password and the export signing key into two secrets with separate resource-scoped IAM policies; grant read only to the report service's workload identity with no standing human principals; enable secret access audit logging with alerts; rotate on a schedule; move the export key into a managed KMS/HSM that never exports private key material; prefer short-lived IAM database authentication over a static password.

**References:** CWE-522, CWE-732, CWE-269, CAPEC-122

### T04 - Internal reports stored without encryption at rest
**STRIDE:** Information Disclosure · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who obtains a database snapshot, a backup copy or the underlying storage volume, through a permissive snapshot-share setting or a misconfigured backup export, can read every internal report because the design mandates TLS in transit but says nothing about storage, backup or snapshot encryption, leading to disclosure of all owning teams' report contents.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Enable storage encryption with a customer-managed KMS key, enable encryption for automated backups and snapshots, block public or cross-account snapshot sharing with an organisation policy, and add an IaC guardrail that refuses to create an unencrypted instance.

**References:** CWE-311, CWE-312, ASVS-14.1.1

### T05 - Script injection in the SPA runs with the staff member's token
**STRIDE:** Elevation of Privilege · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who gets script into the single-page application, through unescaped report content or an unverified third-party library, can execute in the staff member's browser with the application's token because the design describes no output encoding, Content-Security-Policy or token-handling rule for the SPA, leading to the attacker acquiring the victim's privileges and reading every report the victim's team claim permits.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Encode all report content in the SPA and never render it as raw HTML; ship a strict Content-Security-Policy with nonces and no inline script; load no third-party script without Subresource Integrity; keep the access token in memory only with a short lifetime so injected script has a narrow window.

**References:** CWE-79, CAPEC-63, ASVS-3.2.1

### T06 - No audit trail of who read which report
**STRIDE:** Repudiation · **Actor:** insider · **Likelihood:** high · **Impact:** medium · **Severity:** high

A staff member with a valid token, with no further prerequisite, can read any report their team claim allows and later credibly deny it because the design describes no access log, correlation id or retention for report reads and the identity provider only records the sign-in, leading to an inability to attribute or dispute access to internal reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Emit a structured audit event for every report read containing the subject from the verified token, team claim, report id, outcome, timestamp and a request id, write it to an append-only store with its own access control and retention, and propagate the request id from the REST API into the report service logs.

**References:** CWE-778, CWE-223, ASVS-16.3.3

### T07 - Token validation stalls on the identity provider's key endpoint
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** high · **Severity:** high

The API validates every request against signing keys retrieved from the provider, and the design states no key caching, timeout or fallback; provider latency or an outage at key retrieval therefore stalls or fails all authenticated requests, turning a provider problem into an API outage.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Cache the provider's JWKS with a long TTL, refresh it in the background and keep the last good key set on retrieval failure, and apply connect/read timeouts plus a circuit breaker so validation fails fast instead of blocking request threads.

**References:** CWE-400, CWE-703, CAPEC-125

### T08 - Signing-key substitution on the identity provider key fetch
**STRIDE:** Tampering · **Actor:** apt · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can intercept or redirect the JWKS retrieval on this flow, through DNS or route hijacking or a compromised proxy on the path, can serve their own public keys because the entire trust decision rests on validating signatures against the provider's keys fetched at runtime with no pinning described, leading to forged tokens being accepted for any user and any team on the REST API.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Fetch JWKS over HTTPS with full certificate validation and HSTS, use OIDC discovery from a pinned issuer URL, cache keys and refresh on an unknown `kid` with a minimum refresh interval, pin the issuer's CA or keys in configuration, and alert on any unexpected key rollover.

**References:** CWE-345, CWE-347, CWE-494, CAPEC-473

### T09 - Compromise of the corporate identity provider or an issuer key
**STRIDE:** Spoofing · **Actor:** apt · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who compromises the corporate identity provider, its RS256 signing key or a privileged administrative account can mint tokens for any staff member with any team claim because the tool performs no identity check of its own and trusts every token that provider signs, leading to read access to all internal reports held in the managed PostgreSQL instance.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Restrict and monitor identity-provider signing-key and administrator operations, require hardware-backed MFA for those administrators, alert in the REST API on any key rollover, and keep an issuer allow-list in configuration so trust in a compromised issuer can be withdrawn quickly.

**References:** CWE-290, CWE-345, CAPEC-115

### T10 - Replacement of the export signing key in the secret manager
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with write permission on the secret store, obtained through an over-permissive IAM role or a compromised deployment identity, can replace the signing key the report service fetches at start-up because the design describes no key-version pinning, dual control or integrity check on that secret, leading to forged exports that downstream consumers accept as genuine.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Hold the signing key in a managed KMS/HSM with non-exportable keys, require change approval and dual control on any version change, pin the key version the service uses at start-up, publish the verification key so consumers validate signatures, and alert on every new secret version.

**References:** CWE-345, CWE-347, CWE-732, CAPEC-473

### T11 - Any mesh workload can call the report service directly
**STRIDE:** Spoofing · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who holds any workload identity inside the service mesh, for example after compromising a neighbouring pod, can call the report service directly and bypass the REST API because the design states only that mutual TLS is enforced and describes no caller authorisation policy, leading to report access under an arbitrary team claim.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Apply a default-deny mesh AuthorizationPolicy so only the REST API's workload identity may call the report service, keep the report service in its own namespace with NetworkPolicy, enforce JWT validation inside the report service regardless of caller, and rotate and scope workload certificates per service account.

**References:** CWE-306, CWE-284, ASVS-8.2.1

### T12 - Report ownership and content tampering through the database
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who has obtained the shared database password (for example through the secret-manager disclosure threat) or any database-level account can change a report's owning-team value or its content because ownership is stored as ordinary data and the design describes no row-level security or change audit, leading to that attacker reading other teams' reports and to falsified reports being presented to staff.

> Design evidence: Each report has an owning team.

**Mitigation:** Enforce PostgreSQL row-level security keyed on the owning team with the team set per transaction from the verified token, use least-privilege database roles with no broad UPDATE on the ownership column, and record ownership and content changes in an append-only audit table.

**References:** CWE-639, CWE-284, CWE-732

### T13 - Unbounded report queries exhaust the database
**STRIDE:** Denial of Service · **Actor:** negligent · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An authenticated staff member or a scripted client, with a valid token for any team, can issue repeated large report requests that the report service turns into unbounded queries because the design describes no pagination cap, statement timeout or connection-pool limit on this path, leading to the managed PostgreSQL instance being saturated and every team's reports becoming unavailable.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Enforce server-side pagination and a maximum row count, set statement_timeout and idle_in_transaction_session_timeout on the service's database role, cap the connection pool size, and add per-user request quotas at the REST API.

**References:** CWE-770, CWE-400, CAPEC-125

### T14 - Request flooding of the REST API from the staff network
**STRIDE:** Denial of Service · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker on the corporate network, or a runaway client script, with any path to the API, can flood the REST API with report requests because the design describes no rate limiting, request-size limit or gateway in front of the API, leading to the API and the report service being unavailable to staff.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Apply per-user and per-source rate limits plus request-size limits at the ingress, cache the identity provider's keys in memory instead of fetching them per request, add timeouts and circuit breakers on the REST API to report service hop, and alert on anomalous request rates.

**References:** CWE-770, CWE-799, CAPEC-125

### T15 - OIDC redirect interception at the identity provider
**STRIDE:** Spoofing · **Actor:** opportunistic · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who registers a look-alike client at the identity provider or manipulates the redirect URI, with control of a redirect target or a laxly validated client registration, can capture the authorization response because the design delegates sign-in to OpenID Connect but describes no PKCE, state/nonce binding or redirect-URI allow-list, leading to tokens issued for the staff member being used to read that team's reports.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Use the authorisation-code flow with PKCE and a per-request state and nonce, register an exact redirect-URI allow-list with the identity provider, verify the ID token nonce and audience, and reject any token issued to a client other than this tool.

**References:** CWE-384, CWE-601, CWE-352, CAPEC-62

### T16 - Token exposure through the browser redirect or referrer
**STRIDE:** Information Disclosure · **Actor:** negligent · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can read the URL returned on this flow, through browser history on a shared workstation, a Referer header sent to an external resource, or a proxy log, can obtain the JWT because the design does not state how the token is transported back into the SPA, leading to impersonation of the staff member's report access.

> Design evidence: The tool has no login form and stores no credentials.

**Mitigation:** Use the authorisation-code flow with a code exchange so tokens never appear in a URL, set Referrer-Policy: no-referrer on the SPA, avoid persisting tokens in localStorage on shared machines, and keep token lifetimes short.

**References:** CWE-598, CWE-200, CWE-522

### T17 - Tampered report data is signed into an export
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can alter the report rows or the data the report service assembles, using the database credential or a compromised dependency in the service, can have falsified content signed with the export key because the design describes signing exports but no integrity check of the content before signing, leading to downstream consumers trusting a forged report as official.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Sign a canonical hashed representation of the export that includes report id, owning team, generation timestamp and content hash, log every export with the requesting subject and content hash, restrict who can trigger an export, and re-verify source rows before signing.

**References:** CWE-345, CWE-347, CWE-353

### T18 - Report service database credentials bypass the team check
**STRIDE:** Information Disclosure · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who compromises the report service or one of its dependencies, with code execution or a crafted query path in the service, can read every team's reports directly because the single database credential fetched at start-up is not described as row-level restricted and all tenant separation lives in application code, leading to full read access to the report store.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Enable PostgreSQL row-level security on the report table keyed on the owning team, use a least-privilege database role, set the current team per transaction from the verified token so a crafted query cannot widen scope, and alert on queries that run without a team predicate.

**References:** CWE-639, CWE-284, CWE-566

### T19 - Tampering with the SPA bundle served to staff
**STRIDE:** Tampering · **Actor:** supply-chain · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can modify the JavaScript staff download, through a compromised build pipeline, a malicious package dependency or a weakly controlled static host, can alter the reports displayed or exfiltrate the session token because the design describes no integrity or provenance control for the SPA, leading to staff acting on falsified internal reports and to token theft.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Sign builds and verify provenance at deploy time, serve assets with Subresource Integrity where applicable, pin and scan npm dependencies, publish a Content-Security-Policy that blocks unknown script origins, and monitor the deployed asset hashes for unexpected change.

**References:** CWE-494, CWE-829, CWE-1104

### T20 - Deployment tampering disables token validation in the REST API
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can change the REST API's image or runtime configuration, through deploy rights or a compromised pipeline, can weaken the RS256/iss/aud validation it performs because that validation is the only gate in front of the report service and no image signing or config-integrity control is described, leading to acceptance of attacker-chosen tokens for any user and any team.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Sign images and enforce admission control on verified provenance, keep issuer, audience and algorithm values in immutable configuration managed through IaC with review, add a start-up self-test that fails closed if validation is misconfigured, and separate deploy rights from code ownership.

**References:** CWE-494, CWE-345, CWE-1104

### T21 - Workload identity reuse to pull secrets from the secret manager
**STRIDE:** Elevation of Privilege · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can schedule a pod in the report service's identity or steal its workload credentials, with a foothold in the cluster, can call the secret manager on this flow and fetch the database password and export signing key because no audience restriction or proof-of-workload is described for the secret fetch, leading to direct database access that bypasses every application-level team check.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Bind the secret-read permission to one workload identity with an audience-restricted, short-TTL projected service-account token, deny secret reads from every other principal, alert on reads from unexpected source workloads, and prefer dynamic database credentials issued per instance.

**References:** CWE-522, CWE-269, CWE-732, CAPEC-122

### T22 - Stale team claim keeps access after a team change or leaver event
**STRIDE:** Elevation of Privilege · **Actor:** negligent · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A staff member who has moved to another team or left the company, holding a still-valid token, can keep reading their former team's reports because authorisation is derived only from the team claim in the JWT and the design describes no re-check against a current directory or revocation list, leading to continued access to reports they should no longer see.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Keep access tokens to 15 minutes or less, invalidate sessions on team change and leaver events through the identity provider's back-channel logout or a revocation list checked by the REST API, and re-evaluate the team claim against the directory for sensitive reports.

**References:** CWE-613, CWE-672

### T23 - Look-alike SPA proxy captures the staff session
**STRIDE:** Spoofing · **Actor:** opportunistic · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who lures staff to a reverse-proxy copy of the single-page application, with a convincing internal-looking domain, can relay the real sign-in and capture the issued token because the design describes no origin or audience binding of the token and staff have no in-app way to verify the genuine deployment, leading to the attacker acting as the staff member against the REST API.

> Design evidence: The tool has no login form and stores no credentials.

**Mitigation:** Bind tokens to the tool's origin and audience, serve the tool only from a stable internal domain with HSTS and a verified certificate, use DPoP-bound tokens so a relayed token cannot be replayed from another client, and direct staff to the tool only from the intranet portal.

**References:** CWE-290, CWE-346, CAPEC-154

### T24 - Deletion or locking of report tables with the shared database credential
**STRIDE:** Denial of Service · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who has obtained the database password, through the secret-manager disclosure threat, can drop or lock report tables or exhaust storage because the design describes no separation between read and write roles and no backup or restore objective for the instance, leading to reports being unavailable or lost for every team.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Use least-privilege roles with a read-only role for the query path and DDL restricted to a migration role, enable automated backups with point-in-time recovery and periodically tested restores, set storage quotas and alerts, and require change approval for schema operations.

**References:** CWE-732, CWE-400

### T25 - REST API relays report content on the report service's word alone
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

The team-ownership decision is taken only inside the report service; the API accepts whatever report content comes back on this leg without independently checking the caller's team claim against the report. A defect or a mis-scoped query in the report service, or a team claim forwarded inconsistently by the API, therefore exposes another team's report to the caller with no second line of defence.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Re-assert the ownership decision at the API as defence in depth, return only the report fields the caller's team needs, and add tests asserting that a token without the owning team claim never receives report content.

**References:** CWE-863, CWE-285, OWASP ASVS V8.2

### T26 - Corporate sign-in outage makes the whole tool unusable
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Single sign-on is the only way in and the tool keeps no session of its own; if the provider is unavailable, throttles the client, or the client registration breaks, no staff member can obtain a token and the reporting tool is down, with no fallback or monitoring stated.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Monitor provider availability and the client registration, tune token/session lifetimes so short outages are survivable, and agree a break-glass procedure with the identity team.

**References:** CWE-703, CAPEC-125

### T27 - Report enumeration across teams through response differences
**STRIDE:** Information Disclosure · **Actor:** insider · **Likelihood:** medium · **Impact:** low · **Severity:** low

An authenticated staff member, with a valid token for their own team, can probe report identifiers belonging to other teams because the only stated check is the team-claim comparison and the design describes no uniform not-found response, object-level logging or rate limit for failed lookups, leading to disclosure of other teams' report identifiers, titles and existence.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Return an identical not-found response for both missing reports and reports owned by another team, use unguessable report identifiers, log and alert on repeated cross-team lookups by the same subject, and rate limit failed lookups per user.

**References:** CWE-639, CWE-209, CWE-200

### T28 - Report content left in browser storage on shared workstations
**STRIDE:** Information Disclosure · **Actor:** negligent · **Likelihood:** medium · **Impact:** low · **Severity:** low

A staff member or a later user of the same shared workstation, with access to the browser profile, can recover report content from cache, history or local storage because the design describes no cache-control, client-side retention or sign-out clearing rule for the SPA, leading to disclosure of internal reports to unauthorised colleagues.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Send Cache-Control: no-store on report responses, hold report data in memory only and clear it on sign-out and tab close, keep report identifiers out of the URL, and enforce a short idle timeout in the SPA.

**References:** CWE-525, CWE-200, CWE-522

### T29 - Secret deletion or unavailability blocks service start-up
**STRIDE:** Denial of Service · **Actor:** negligent · **Likelihood:** low · **Impact:** medium · **Severity:** low

An actor with delete or disable rights on the secret store, or an outage of the secret manager during a restart, can make the database password and signing key unavailable because the design says the secrets are fetched only at start-up with no cached fallback or retry policy described, leading to the report service failing to start and reports being unavailable to all teams.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Enable deletion protection and a soft-delete recovery window on both secrets, cache the fetched value in memory with bounded retry and back-off at start-up, use short-lived dynamic database credentials so re-authentication is possible, and alert on secret-fetch failures.

**References:** CWE-693, CWE-522

### T30 - Insider edits to reports leave no trace in the service
**STRIDE:** Repudiation · **Actor:** insider · **Likelihood:** low · **Impact:** medium · **Severity:** low

A privileged insider or a compromised service instance, with database write access through the service, can change or delete report rows without an attributable record because the design describes no audit trail at the report service and the database is the only record of the change, leading to staff being unable to prove what a report said or who changed it.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Write every report change to an append-only audit table or external log with the acting subject, request id and before/after content hashes, restrict direct write access to the service's role, enable pgaudit on the instance, and ship database logs off the instance.

**References:** CWE-778, CWE-223

### T31 - Identity provider audit records are the only evidence of sign-in
**STRIDE:** Repudiation · **Actor:** insider · **Likelihood:** low · **Impact:** medium · **Severity:** low

A staff member whose account was used can dispute having signed in because the tool keeps no record of its own and relies on the external provider's logs, whose retention and access sit outside the tool's control, leading to unattributable access to internal reports during a dispute.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Export the identity provider's authentication events into the organisation's own SIEM with a defined retention period, and correlate them with the tool's per-report audit events using the token's `sub` and `jti` claims.

**References:** CWE-778, CWE-223

### T32 - Report JSON persists in browser and proxy caches
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** low

Report content is handed to a browser application as JSON and the design states no cache directives or client-side storage rules for it, so reports can persist in the HTTP/disk cache or an intermediary proxy on a shared corporate workstation and be read by a different person using that machine.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Send Cache-Control: no-store (and Pragma) on report responses, keep report content out of localStorage/IndexedDB, and clear in-memory report state on sign-out.

**References:** CWE-524, CWE-525, OWASP ASVS V8.3

## Catalog gaps (OWASP pytm threat library)
43 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP05 | Command Line Execution through SQL Injection | Very High | Server | 108 |
| INP06 | SQL Injection through SOAP Parameter Tampering | Very High | Server | 110 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AA04 | Exploiting Trust in Client | High | Server | 22 |
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |
| INP03 | Server Side Include (SSI) Injection | High | Server | 101 |
| INP04 | HTTP Request Splitting | High | Server | 105 |
| INP08 | Format String Injection | High | Lambda, Process, Server | 135 |

*18 more in the JSON report.*
