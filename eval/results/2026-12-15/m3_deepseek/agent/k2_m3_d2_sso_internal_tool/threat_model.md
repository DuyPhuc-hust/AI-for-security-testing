# Threat model (STRIDE) - d2_sso_internal_tool.md

## System summary
An internal reporting tool: staff use an SPA calling a REST API; sign-in is delegated to a corporate OIDC identity provider and the API validates the JWT (RS256, exp/iss/aud). Authorisation matches the caller's team claim to each report's owning team inside the report service. Reports live in managed PostgreSQL, all traffic is TLS with mesh mTLS, and the DB password plus export-signing key are fetched at start-up from the cloud secret manager.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| SPA | single-page application | internal (browser) |
| Identity Provider | OpenID Connect provider | corporate identity |
| API | REST API | internal |
| Report service | backend service with authorisation logic | internal |
| PostgreSQL | managed PostgreSQL database | data |
| Secret manager | cloud secret manager | cloud control plane |
| Service mesh | mTLS-enforcing service mesh | internal platform |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Identity Provider | SPA | OIDC response carrying the JWT with identity and team claim | HTTPS (OIDC) | yes | unknown |
| SPA | API | JWT bearer token and report requests | HTTPS | yes | yes |
| Identity Provider | API | published signing keys (JWKS) | HTTPS | yes | unknown |
| API | Report service | authenticated report request with caller team claim | HTTPS / mTLS | yes | yes |
| Report service | PostgreSQL | parameterised SQL queries and report contents | SQL over TLS | yes | yes |
| Secret manager | Report service | database password and export-signing key at start-up | cloud secret manager API | yes | unknown |
| Service mesh | Report service | enforced mutual-TLS workload identity and policy | mTLS | yes | yes |

```mermaid
flowchart LR
  subgraph z0["internal browser"]
    n0["SPA"]
  end
  subgraph z1["corporate identity"]
    n1["Identity Provider"]
  end
  subgraph z2["internal"]
    n2["API"]
    n3["Report service"]
  end
  subgraph z3["data"]
    n4["PostgreSQL"]
  end
  subgraph z4["cloud control plane"]
    n5["Secret manager"]
  end
  subgraph z5["internal platform"]
    n6["Service mesh"]
  end
  n1 -.->|"OIDC response carrying the JWT with identity and team claim (HTTPS OIDC)"| n0
  n0 -->|"JWT bearer token and report requests (HTTPS)"| n2
  n1 -.->|"published signing keys JWKS (HTTPS)"| n2
  n2 -->|"authenticated report request with caller team claim (HTTPS / mTLS)"| n3
  n3 -->|"parameterised SQL queries and report contents (SQL over TLS)"| n4
  n5 -.->|"database password and export-signing key at start-up (cloud secret manager API)"| n3
  n6 -->|"enforced mutual-TLS workload identity and policy (mTLS)"| n3
```

**Trust boundaries:** browser | internal network (SPA -&gt; API); internal application | corporate identity provider; internal application | cloud secret manager; internal application | data tier (PostgreSQL); service | service (mTLS enforced by service mesh)

## Assumptions
- The design mentions an export-signing key but describes no export endpoint, so export functionality is assumed to live in the report service.
- No audit logging, rate limiting or DDoS protection is described anywhere in the design.
- The design does not state JWKS refresh frequency, pinning, or log storage and log access controls.
- The SPA is assumed to hold the JWT in browser memory or storage; the design is silent.
- Availability controls on the API and database are not described, so DoS likelihood is judged medium rather than high.
- The secret manager API and the browser-to-IdP legs are assumed to use TLS even though the design only says 'all traffic' generically.
- Flows where the design names no direction and no encryption are modelled as Identity Provider -&gt; SPA and Identity Provider -&gt; API (the consumer fetches).
- No threat identified for Identity Provider -&gt; SPA (Tampering): The token on this flow is signed by the identity provider and the API validates that signature against the provider's published keys with RS256 only, so a modified JWT is rejected rather than acted on. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- Reason not accepted for Identity Provider -&gt; SPA (Information Disclosure) (no sentence of the design backs it): The OIDC response travels over TLS and carries only the caller's own identity and team claim back to that same caller, so no other party's data is exposed on this flow.
- No threat identified for SPA -&gt; API (Tampering): The flow is TLS-protected and its only security-relevant content is a signed bearer token that the API verifies, so a request cannot be modified in flight without being rejected. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for SPA -&gt; API (Information Disclosure): The browser-to-API hop is protected by TLS, so the bearer token and report requests cannot be read on the wire. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Identity Provider -&gt; API (Information Disclosure): This flow carries only the provider's published signing keys, which are public verification material by design, so their disclosure reveals nothing secret. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for API -&gt; Report service (Information Disclosure): The hop is protected by TLS and additionally by the mesh's mutual TLS between the two workloads, so the team claim and the report content it carries cannot be read on the wire. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service -&gt; PostgreSQL (Tampering): The service issues parameterised queries only, so a crafted report request cannot alter stored data through SQL injection. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for Report service -&gt; PostgreSQL (Information Disclosure): Database traffic is TLS-protected and the queries are parameterised, so report contents cannot be captured from this flow or widened through injected predicates. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Service mesh -&gt; Report service (Information Disclosure): This flow delivers only workload identity and policy material to the report service, and that delivery itself runs over mutual TLS, so no report data or secret is exposed. \[design: "The service mesh enforces mutual TLS between services."\]
- Reason not accepted for SPA (Spoofing) (no sentence of the design backs it): The SPA performs no authentication of its own and holds no credentials, so there is no identity at the SPA for an attacker to spoof.
- Reason not accepted for SPA (Repudiation) (no sentence of the design backs it): Every action taken through the SPA is carried on a JWT issued by the identity provider and validated by the API, binding it to an authenticated subject the user cannot disown.
- Reason not accepted for SPA (Elevation of Privilege) (no sentence of the design backs it): Privileges are never decided in the SPA: the team comparison is performed on the server in the report service, so tampering with the client grants nothing.
- No threat identified for API (Tampering): The only client-supplied security-relevant input is the JWT, and the API validates its signature and accepts only RS256, so the token cannot be altered or re-algorithmed into something the API accepts. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for API (Repudiation): Each request carries a signed JWT whose issuer, audience and expiry the API verifies, so the caller's identity is established on every call and can be attributed. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for Service mesh (Spoofing): Workload identity is enforced by mutual TLS between services, so one workload cannot present itself as another inside the mesh. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Service mesh (Tampering): Inter-service traffic is mutually authenticated and integrity-protected by the mesh, so it cannot be altered in flight between the API and the report service. \[design: "The service mesh enforces mutual TLS between services."\]
- Reason not accepted for Service mesh (Repudiation) (no sentence of the design backs it): Each service-to-service connection carries the caller's cryptographic workload identity, so a call cannot credibly be denied by the workload that made it.
- No threat identified for Service mesh (Information Disclosure): The mesh protects all inter-service traffic with mutual TLS, so service-to-service messages cannot be read on the wire. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for PostgreSQL (Tampering): The service issues parameterised queries only, so report rows cannot be altered through the service's SQL path. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for Identity Provider (Repudiation): The provider issues a signed JWT whose `iss`, `aud` and `exp` the API verifies on every request, binding each request to an authenticated subject that cannot later be repudiated. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]

## Checks by code
- Threat evidence found verbatim in the design: 40/40.
- STRIDE per element (Microsoft SDL, 2006): 33/53 applicable (element, category) cells have a threat, 15 more were explained away by the completeness pass.
  - without a threat: SPA (process) - Spoofing; SPA (process) - Repudiation; SPA (process) - Elevation of Privilege; Service mesh (process) - Repudiation; Identity Provider -&gt; SPA (flow) - Information Disclosure
- Structural rules (Threagile-style): 6/6 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 107/107.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| SPA | · | 1 | · | 1 | 1 | · | 3 |
| Identity Provider | 1 | · | · | · | 1 | · | 2 |
| API | 1 | · | · | 1 | 1 | 1 | 4 |
| Report service | 1 | 1 | 2 | 1 | 1 | 2 | 8 |
| PostgreSQL | · | · | · | 1 | 1 | · | 2 |
| Secret manager | · | 1 | · | 1 | 1 | · | 3 |
| Service mesh | · | · | · | · | 1 | 1 | 2 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Elevation of Privilege | Report service | Single team claim grants broad cross-team report access |
| T02 | 6 | high | Spoofing | API | Foreign-client token with forged team claim accepted by API |
| T03 | 6 | high | Information Disclosure | PostgreSQL | Direct database access discloses all teams' reports |
| T04 | 3 | high | Tampering | Identity Provider -&gt; API | Provider signing keys can be substituted on the JWKS path |
| T05 | 3 | high | Information Disclosure | Secret manager -&gt; Report service | Long-lived secrets fetched over a channel the design does not state is encrypted |
| T06 | 6 | high | Information Disclosure | SPA | Bearer token and report contents persist in the browser |
| T07 | 3 | high | Elevation of Privilege | API | Authorisation rests on a team claim the tool does not control |
| T08 | 6 | high | Spoofing | Report service | Report service trusts a data-borne team claim from any caller |
| T09 | 3 | high | Tampering | Secret manager | Stored secrets can be replaced and are only read at start-up |
| T10 | 3 | high | Spoofing | Identity Provider | The corporate identity provider is the single root of trust for report access |
| T11 | 3 | medium | Elevation of Privilege | Service mesh | Trusted mTLS workload identity bypasses user authorisation |
| T12 | 3 | medium | Tampering | Secret manager -&gt; Report service | Substituted secret response at start-up |
| T13 | 3 | medium | Tampering | Service mesh -&gt; Report service | Mesh identity rewritten by compromised control plane |
| T14 | 4 | medium | Repudiation | Report service | Report access decisions are not audit-logged |
| T15 | 3 | medium | Information Disclosure | Report service | Long-lived secrets resident in service memory |
| T16 | 3 | medium | Spoofing | Identity Provider -&gt; API | JWKS poisoning enables forged token acceptance |
| T17 | 3 | medium | Spoofing | SPA -&gt; API | Captured JWT replayed within its validity window |
| T18 | 3 | medium | Tampering | SPA | Script injection into reports rendered by the SPA |
| T19 | 3 | medium | Spoofing | Identity Provider -&gt; SPA | Token interception on the identity provider redirect |
| T20 | 4 | medium | Denial of Service | PostgreSQL | Unbounded report queries exhaust the database |
| T21 | 3 | medium | Spoofing | Report service -&gt; PostgreSQL | Unverified TLS peer on the database connection |
| T22 | 3 | medium | Information Disclosure | Secret manager | Over-permissive secret manager access reveals all secrets |
| T23 | 3 | medium | Elevation of Privilege | Report service | Insider deployment disables the team authorisation check |
| T24 | 4 | medium | Denial of Service | Identity Provider -&gt; SPA | Sign-in has no fallback if the OIDC response is disrupted |
| T25 | 4 | medium | Denial of Service | Identity Provider -&gt; API | Per-request key validation with no stated caching or limit |
| T26 | 4 | medium | Denial of Service | Secret manager -&gt; Report service | Start-up-only secret fetch with no stated retry or cache |
| T27 | 4 | medium | Denial of Service | Service mesh -&gt; Report service | Report service fails closed when mesh identity or policy is unavailable |
| T28 | 4 | medium | Denial of Service | Report service -&gt; PostgreSQL | Unbounded report queries exhaust the database |
| T29 | 4 | medium | Denial of Service | API -&gt; Report service | Synchronous dependency lets report-service saturation take out the API |
| T30 | 4 | medium | Denial of Service | SPA -&gt; API | No per-user quota on report requests reaching the API |
| T31 | 4 | medium | Information Disclosure | API | Bearer tokens and team claims may leak through API diagnostics |
| T32 | 4 | medium | Tampering | Report service | Export signing without stated input canonicalisation or verification |
| T33 | 4 | medium | Denial of Service | Report service | Report generation has no stated quota or timeout |
| T34 | 4 | medium | Denial of Service | Service mesh | Mesh data plane sits in the path of every service call |
| T35 | 2 | medium | Denial of Service | Secret manager | Secret deletion or access denial permanently blocks the service |
| T36 | 2 | low | Denial of Service | API | Invalid-token flood degrades API validation |
| T37 | 2 | low | Repudiation | Report service | Signed exports shareable without provenance |
| T38 | 2 | low | Tampering | API -&gt; Report service | Report content altered between API and report service |
| T39 | 2 | low | Denial of Service | Identity Provider | Identity provider unavailability blocks all report access |
| T40 | 1 | low | Denial of Service | SPA | No client-side bound on report payload size |

### T01 - Single team claim grants broad cross-team report access
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A staff member whose JWT carries a team claim can request another team's report, leading to disclosure and modification of that team's reports because the design exposes no finer privilege granularity.

> Design evidence: Each report has an owning team. The API returns a report only if the caller's team claim matches the owning team

**Mitigation:** Enforce object-level authorisation on every read in the report service with a per-report policy, add CI tests asserting cross-team denial, and log every denial.

**References:** CWE-863, CAPEC-122, ASVS-8.2.1

### T02 - Foreign-client token with forged team claim accepted by API
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker holding a token issued to any other client of the corporate IdP but carrying a team claim for the reporting tool's teams can present it to the API, leading to impersonation of staff and read access to their reports.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys

**Mitigation:** Pin the accepted `aud`/`azp` to the reporting tool's client, derive teams from IdP groups server-side instead of a user-controlled claim, and reject tokens from other clients.

**References:** CWE-290, CWE-345, CAPEC-194, ASVS-8.2.1

### T03 - Direct database access discloses all teams' reports
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor or holder of a stolen DB credential with network reach can read every row in the shared instance, leading to disclosure of all teams' internal reports.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Enable PostgreSQL row-level security keyed on team, grant the service a least-privilege role that cannot bypass RLS, and scope and rotate the DB password per environment.

**References:** CWE-284, CAPEC-122, ASVS-8.3.1

### T04 - Provider signing keys can be substituted on the JWKS path
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** high

The API validates JWT signatures against the key set it fetches from the provider, and the design states nothing about how that key set is pinned, cached or rotated; an attacker who can influence that response (the design's TLS statement names only API, report service and database traffic) can install their own signing key so stolen or forged tokens validate as genuine.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Pin the JWKS endpoint and restrict egress to it, cache keys with a bounded lifetime and refetch only on an unknown `kid`, record key-id fingerprints in validation logs, and alert on unexpected key rotation.

**References:** CWE-345, CWE-347, CWE-494

### T05 - Long-lived secrets fetched over a channel the design does not state is encrypted
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** high

The database password and the export-signing key are retrieved from the cloud secret manager at start-up, but the design's TLS statement covers only API, report service and database traffic, so the plaintext secret may cross the network unprotected and be captured, yielding full database access or the ability to forge signed exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Require TLS with certificate validation on every secret-manager call, prefer an attested workload-identity pull with short-lived credentials, and never place secret values in environment variables or command lines.

**References:** CWE-319, CWE-522

### T06 - Bearer token and report contents persist in the browser
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The SPA reads internal reports through the API and must hold the bearer token that carries the user's identity and team claim; on a shared workstation, or with a malicious browser extension or an injected script, that token and the rendered report content can be read from browser storage, history or memory and replayed against the API.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Keep tokens in memory rather than persistent storage, shorten token and session lifetimes, send the token in the Authorization header rather than the URL, apply a strict Content-Security-Policy with no third-party scripts, and avoid browser caching of report responses.

**References:** CWE-522, CWE-539, CWE-79

### T07 - Authorisation rests on a team claim the tool does not control
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** high

Access is granted by comparing the caller's team claim with the owning team, and the design states no local allow-list or mapping that confirms the claim reflects an entitlement this tool granted; anyone who can influence how team claims are assigned in the corporate identity provider, or obtain a token carrying another team's claim, reads that team's reports with no further check.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Maintain a tool-side mapping of subjects to teams that is independent of self-asserted IdP attributes, derive the team on the server from the authenticated subject, and alert when a token's team claim differs from the mapping.

**References:** CWE-863, CWE-639, CWE-269

### T08 - Report service trusts a data-borne team claim from any caller
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

The team check happens inside the report service using a team claim that arrives as request data, and the design does not state that the service verifies the caller is the API or that the claim is bound to the caller's own token, so any workload able to reach the service can present itself as the API with an arbitrary team claim.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Have the report service verify the JWT itself (or a signed, short-lived delegation token) and derive the team from the verified token rather than from a request field, and authorise only the API's workload identity for these routes.

**References:** CWE-290, CWE-306, CWE-863

### T09 - Stored secrets can be replaced and are only read at start-up
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** high

The database password and the export-signing key live in the secret manager and are fetched at start-up, and the design states no version pinning, rotation procedure or integrity check, so an actor able to write to the secret store, or a mistaken rotation, can substitute the signing key and produce exports that verify as genuine.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Restrict write access to the secret store, pin secret versions in deployment, alert on secret modification, and rotate the export-signing key with a published key-rollover procedure so substitutions are detectable.

**References:** CWE-345, CWE-522

### T10 - The corporate identity provider is the single root of trust for report access
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** high

The tool delegates all authentication to the corporate identity provider and derives the authorisation team claim from it, so anyone who can create or take over an identity there, or set its team claim, becomes a legitimate reader of that team's reports without any tool-side approval.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Require strong authentication and joiner/mover/leaver controls on the identity provider, restrict who can set team claims, and add a tool-side check that the subject is still an active employee with the claim before serving a report.

**References:** CWE-287, CWE-290

### T11 - Trusted mTLS workload identity bypasses user authorisation
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who compromises any workload holding a valid mesh identity can call the report service directly with that identity, leading to bypass of the SPA flow and unrestricted report retrieval.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Apply mesh authorisation policies limiting which identities may call the report service, and keep end-user authorisation enforced inside the report service rather than delegated to mesh identity.

**References:** CWE-306, CAPEC-94, ASVS-8.3.1

### T12 - Substituted secret response at start-up
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker present on the start-up path to the secret manager API can return a substituted secret response so the service starts with an attacker-selected DB password or signing key, leading to database takeover and forged signed exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Authenticate and verify the secret manager endpoint with pinned TLS, use the platform workload-identity SDK with integrity-checked responses, and fail closed if retrieval cannot be verified.

**References:** CWE-345, CWE-295, CAPEC-94, ASVS-8.3.1

### T13 - Mesh identity rewritten by compromised control plane
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who compromises the mesh control plane or a sidecar can rewrite the identity presented to the report service, leading to calls attributed to the API workload and unauthorised report access without traceable origin.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Restrict control-plane write access to a break-glass role, verify caller identity in application code as well as mesh policy, and alert on mesh policy changes.

**References:** CWE-863, CAPEC-122, ASVS-8.3.1

### T14 - Report access decisions are not audit-logged
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A staff member who reads reports outside their team can later deny the access, leading to unattributable disclosure because the design specifies no access logging for the server-side check.

> Design evidence: the check is made on the server in the report service

**Mitigation:** Emit an append-only audit record per report access with caller `sub`, team claim, report id and decision, and forward it to a tamper-evident log store.

**References:** CWE-778, CWE-117, ASVS-8.3.1

### T15 - Long-lived secrets resident in service memory
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with code execution or debug access on the report service can read the DB password and export-signing key held from start-up, leading to database compromise and forgery of signed report exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Use short-lived dynamic DB credentials and a KMS-backed signing key that is never exported, and keep secret values out of heap dumps and error output.

**References:** CWE-522, CWE-798, ASVS-8.3.1

### T16 - JWKS poisoning enables forged token acceptance
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with a network position can substitute the key set the API fetches, leading to acceptance of attacker-signed JWTs and impersonation of any team.

> Design evidence: validates the signature against the provider's published keys

**Mitigation:** Fetch JWKS only over verified TLS to the configured issuer host, cache with a bounded lifetime, and reject tokens whose `kid` is not in the verified key set.

**References:** CWE-345, CWE-295, CAPEC-194, ASVS-8.3.1

### T17 - Captured JWT replayed within its validity window
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who obtains a staff JWT from browser storage, XSS or a logging pipeline can replay it against the API until `exp`, leading to read access to that team's reports.

> Design evidence: The API receives a JWT issued by the identity provider

**Mitigation:** Keep tokens in memory with short lifetimes, check audience and client binding on each call, support revocation, and require sender-constrained tokens where the IdP allows.

**References:** CWE-522, CWE-384, CAPEC-60, ASVS-8.3.1

### T18 - Script injection into reports rendered by the SPA
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker able to place active content into report data can execute script in the SPA when staff open the report, leading to theft of the JWT and cross-team report disclosure.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Render report content with contextual escaping and a strict Content-Security-Policy instead of raw HTML, and treat ingested report fields as untrusted.

**References:** CWE-79, CAPEC-63, ASVS-8.3.1

### T19 - Token interception on the identity provider redirect
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker able to intercept the OIDC response leg, whose protection the design leaves implicit, can capture the JWT, leading to impersonation of the signed-in staff member and access to their team's reports.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Require HTTPS with HSTS for the OIDC redirect, use PKCE with strict redirect-URI allowlisting, and keep token lifetimes short.

**References:** CWE-319, CWE-522, CAPEC-102, ASVS-8.3.1

### T20 - Unbounded report queries exhaust the database
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An authenticated staff member can issue many or wide report queries, leading to connection-pool and CPU exhaustion on the shared instance and unavailability of reports for every team.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Apply statement timeouts, page-size caps and per-user rate limits in the report service, and set connection and statement limits on the database role.

**References:** CWE-770, CWE-400, ASVS-8.3.1

### T21 - Unverified TLS peer on the database connection
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with a foothold in the data tier can present an unverified TLS endpoint to the report service, leading to capture of the DB password and report contents sent over that connection.

> Design evidence: All traffic, including calls between the API, the report service and the database, uses TLS.

**Mitigation:** Enable full peer certificate verification with a pinned CA for the PostgreSQL connection, and place the database outside the general service network segment.

**References:** CWE-295, CAPEC-94, ASVS-8.3.1

### T22 - Over-permissive secret manager access reveals all secrets
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with a leaked cloud identity and read permission on the secret path can retrieve the database password and export-signing key, leading to database access and forged exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager

**Mitigation:** Scope read policy to the report service workload identity only, enable secret-access logging with alerting, and rotate both secrets on any policy change.

**References:** CWE-732, CAPEC-122, ASVS-8.3.1

### T23 - Insider deployment disables the team authorisation check
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

An internal actor with deployment access can push a build that skips the team comparison or widens the DB role, leading to cross-team disclosure of all reports.

> Design evidence: the check is made on the server in the report service

**Mitigation:** Require independent review and signed artefacts for report service deploys, and run authorisation regression tests in CI that fail on any cross-team success.

**References:** CWE-863, CAPEC-122, ASVS-8.3.1

### T24 - Sign-in has no fallback if the OIDC response is disrupted
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Because sign-in is delegated entirely to the corporate identity provider and the tool has no login form, any disruption of the OIDC redirect or token response (provider outage, blocked third-party redirect, throttling of the token endpoint) leaves every user unable to obtain a JWT, and the design states no fallback authentication path.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Document and rehearse an identity-provider outage procedure; monitor provider availability; use a same-site redirect flow that browser privacy controls cannot silently block; keep token lifetimes short so a brief outage is survivable and agree an approved break-glass path.

**References:** CWE-400, CWE-703

### T25 - Per-request key validation with no stated caching or limit
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Signature validation against the provider's published keys happens on every request, and the design states no key caching, rate limit or handling of unknown `kid` values, so a flood of tokens with random key ids forces repeated JWKS fetches to the corporate identity provider until the API or the provider throttles and real users are rejected.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Cache the key set in memory with a minimum refetch interval, never refetch per unknown `kid`, apply request rate limits and token size limits at the edge, and fail closed on JWKS timeouts with a clear operational alert.

**References:** CWE-400, CWE-770

### T26 - Start-up-only secret fetch with no stated retry or cache
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The service obtains its database password and export-signing key only at start-up; if the secret-manager API is slow, throttled or unavailable when an instance starts, the instance never becomes ready, and with no stated retry, local cache or fallback the report service cannot restart or scale out during an incident.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Add bounded retry with backoff around the start-up fetch, cache the last known good secret in memory with a documented refresh, and alert when the fetch fails so the dependency is visible.

**References:** CWE-703, CWE-636

### T27 - Report service fails closed when mesh identity or policy is unavailable
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The report service relies on the mesh to deliver workload identity and policy for every connection it accepts; if the control plane is unreachable or a policy push is rejected, the service cannot authenticate its callers and correctly rejects all traffic, turning a mesh control-plane fault into a full reporting outage with no stated bypass.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Run the mesh control plane with high availability and tested failover, keep identity and policy material cached on the nodes, alert on identity rotation failures, and document the expected fail-closed behaviour in the incident plan.

**References:** CWE-400, CWE-703

### T28 - Unbounded report queries exhaust the database
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The service reads report contents straight from PostgreSQL with no stated statement timeout, row limit, pagination or connection-pool cap, so a few very large reports, or one authenticated user repeating them, can consume every database connection and block report reads for all teams.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Set per-statement and per-transaction timeouts, cap result sizes and paginate report content, bound the connection pool, and monitor slow queries and pool saturation per caller.

**References:** CWE-400, CWE-770

### T29 - Synchronous dependency lets report-service saturation take out the API
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Every API request is completed by the report service, which performs the team check on the server; with no stated timeout, bulkhead or circuit breaker on this hop, a slow or saturated report service holds API worker threads until the API stops serving any caller, including those whose reports are unaffected.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Apply short timeouts, a per-dependency concurrency limit and a circuit breaker on the API-to-report-service hop, and return a degraded error rather than holding the request open.

**References:** CWE-400, CWE-1088

### T30 - No per-user quota on report requests reaching the API
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Authenticated staff call the API directly from the SPA, and the design states no rate limit, quota or request-size cap per user or per team, so one account (or a script reusing a stolen bearer token) can drive enough report requests to consume the capacity every other team depends on.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Enforce per-user and per-team rate limits and concurrent-request caps at the API edge, reject oversized requests, and alert on anomalous request volume per subject.

**References:** CWE-770, CWE-799

### T31 - Bearer tokens and team claims may leak through API diagnostics
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The API receives the JWT bearer token on every request and the design states no rule for what may be logged or returned in errors, so a request log, error trace or debug header that includes the Authorization header exposes a replayable token carrying the user's identity and team claim.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Redact Authorization and cookie headers at the logging layer, return generic error bodies, disable debug output in production, and review log retention and access for request metadata.

**References:** CWE-532, CWE-209

### T32 - Export signing without stated input canonicalisation or verification
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The report service signs exports with a key it fetches from the secret manager, and the design does not state what exactly is signed or how a recipient verifies it, so an export can be modified after signing, or a valid signature lifted onto a different report, and still appear authentic.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Sign a canonical serialisation of the full export, bind the signature to the report identifier and issuing service, publish verification keys, and have consumers reject exports whose signature does not verify.

**References:** CWE-345, CWE-347

### T33 - Report generation has no stated quota or timeout
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Every read passes through the server-side team check in the report service before content is returned, and the design states no rate limit, queue bound or generation timeout, so a caller can keep expensive report requests in flight until the service stops answering for every team.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Bound concurrent report generation per subject and per team, add generation timeouts and a bounded work queue, and shed load with a clear error instead of queueing without limit.

**References:** CWE-400, CWE-770

### T34 - Mesh data plane sits in the path of every service call
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

All service-to-service traffic is forced through the mesh's mTLS proxies, and the design states no capacity limit or graceful degradation, so exhausting the sidecars with connection or handshake floods removes the report path for every user at once.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Size sidecar resources and connection limits for expected peaks, apply rate limits at the mesh ingress, keep session resumption enabled for mTLS, and monitor handshake failures and sidecar saturation.

**References:** CWE-400, CWE-770

### T35 - Secret deletion or access denial permanently blocks the service
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** medium

Because an instance can only start with the database password and export key from the secret manager, an actor or automation error that deletes the secrets, removes the service's read permission or exhausts the quota prevents any instance from starting or restarting until the secrets are restored, and the design states no break-glass or cached copy.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Enable soft-delete and versioning on the secret store, scope read permissions to the workload identity, alert on access-denied and deletion events, and document a tested recovery path for lost secrets.

**References:** CWE-400, CWE-703

### T36 - Invalid-token flood degrades API validation
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker with network reach to the API can flood it with invalid JWTs, leading to repeated signature verification and unkeyed key lookups that crowd out legitimate callers.

> Design evidence: validates the signature against the provider's published keys, accepts only RS256

**Mitigation:** Reject malformed tokens before verification, cache JWKS aggressively, and apply edge rate limiting plus request-size caps on the API.

**References:** CWE-770, CWE-405, ASVS-8.3.1

### T37 - Signed exports shareable without provenance
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** low

A staff member who signs and shares an export can later deny producing it, leading to unaccountable leakage of internal reports when export events are not tied to a verified identity.

> Design evidence: the key used to sign exports are stored in the cloud secret manager

**Mitigation:** Record export id, signing identity and requesting user in an append-only audit log, and embed a traceable export id inside each signed artefact.

**References:** CWE-778, ASVS-8.3.1

### T38 - Report content altered between API and report service
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker able to tamper with report payloads on the service-to-service path can corrupt stored report contents, leading to staff acting on falsified internal reports.

> Design evidence: All traffic, including calls between the API, the report service and the database, uses TLS.

**Mitigation:** Restrict write endpoints to a privileged role, validate and integrity-protect report payloads on ingest, and audit every report mutation.

**References:** CWE-345, CWE-778, ASVS-8.3.1

### T39 - Identity provider unavailability blocks all report access
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker or outage affecting the corporate identity provider can stop token issuance or key publication, leading to total loss of report availability for all staff.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Cache JWKS with a safe refresh policy, monitor IdP availability from the API, and document an incident runbook for identity provider outage.

**References:** CWE-400, ASVS-8.3.1

### T40 - No client-side bound on report payload size
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** low · **Severity:** low

The SPA renders whatever report content the API returns, and the design states no size limit, pagination or client-side timeout for a report, so one oversized or pathologically structured report can hang the browser tab and block that user from working.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Paginate and stream large reports, enforce a maximum response size at the API, and render untrusted report content in a bounded, sandboxed view with a load timeout.

**References:** CWE-400, CWE-770

## Catalog gaps (OWASP pytm threat library)
48 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC03 | Subverting Environment Variable Values | Very High | Process, Lambda | 13 |
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC21 | Cross Site Request Forgery | Very High | Process | 62 |
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
| DS06 | Data Leak | Very High | Dataflow | - |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP05 | Command Line Execution through SQL Injection | Very High | Server | 108 |
| INP06 | SQL Injection through SOAP Parameter Tampering | Very High | Server | 110 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| DE04 | Audit Log Manipulation | High | Datastore | 268, 93 |
| DR01 | Unprotected Sensitive Data | High | Dataflow | - |

*23 more in the JSON report.*
