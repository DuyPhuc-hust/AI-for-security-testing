# Threat model (STRIDE) - d2_sso_internal_tool.md

## System summary
An internal reporting tool for company staff. A browser single-page application obtains an OpenID Connect token from the corporate identity provider and calls a REST API, which validates the JWT (RS256, exp/iss/aud) and forwards the request over mesh mTLS to a report service. The report service checks the caller's team claim against each report's owning team and reads reports from a managed PostgreSQL instance using parameterised queries over TLS. The database password and the export signing key are fetched at start-up from the cloud secret manager. No LLM or agentic components are present.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Staff member | corporate employee using the reporting tool | corporate user network / internet |
| Single-page application | browser single-page application | user browser on corporate workstation |
| Corporate identity provider | OpenID Connect identity provider | third-party / corporate identity |
| REST API | public-facing web API | DMZ |
| Report service | backend microservice performing report authorisation and retrieval | internal service mesh |
| Managed PostgreSQL | managed relational database holding reports | data tier |
| Cloud secret manager | managed secret store holding the database password and export signing key | cloud management plane |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Staff member | Single-page application | user actions and rendered report content | HTTPS (browser session) | no | yes |
| Single-page application | Corporate identity provider | OIDC authorization request (client_id, redirect_uri, scopes) | HTTPS | yes | yes |
| Corporate identity provider | Single-page application | authorization code, ID token, access token (JWT) with team claim | HTTPS | yes | yes |
| Staff member | Corporate identity provider | corporate credentials and MFA response | HTTPS | yes | yes |
| Single-page application | REST API | bearer JWT and report identifiers | HTTPS | yes | yes |
| REST API | Single-page application | report content and error responses | HTTPS | yes | yes |
| REST API | Corporate identity provider | JWKS published signing keys | HTTPS | yes | yes |
| REST API | Report service | JWT / caller team claim and report request | HTTP over mutual TLS | yes | yes |
| Report service | REST API | report content | HTTP over mutual TLS | yes | yes |
| Report service | Managed PostgreSQL | parameterised SQL queries and report rows | PostgreSQL over TLS | yes | yes |
| Report service | Cloud secret manager | database password and export signing key | HTTPS | yes | yes |

```mermaid
flowchart LR
  subgraph z0["corporate user network / internet"]
    n0["Staff member"]
  end
  subgraph z1["user browser on corporate workstation"]
    n1["Single-page application"]
  end
  subgraph z2["third-party / corporate identity"]
    n2["Corporate identity provider"]
  end
  subgraph z3["DMZ"]
    n3["REST API"]
  end
  subgraph z4["internal service mesh"]
    n4["Report service"]
  end
  subgraph z5["data tier"]
    n5["Managed PostgreSQL"]
  end
  subgraph z6["cloud management plane"]
    n6["Cloud secret manager"]
  end
  n0 -->|"user actions and rendered report content (HTTPS browser session)"| n1
  n1 -->|"OIDC authorization request client_id, redirect_uri, scopes (HTTPS)"| n2
  n2 -->|"authorization code, ID token, access token JWT with team cla (HTTPS)"| n1
  n0 -->|"corporate credentials and MFA response (HTTPS)"| n2
  n1 -->|"bearer JWT and report identifiers (HTTPS)"| n3
  n3 -->|"report content and error responses (HTTPS)"| n1
  n3 -->|"JWKS published signing keys (HTTPS)"| n2
  n3 -->|"JWT / caller team claim and report request (HTTP over mutual TLS)"| n4
  n4 -->|"report content (HTTP over mutual TLS)"| n3
  n4 -->|"parameterised SQL queries and report rows (PostgreSQL over TLS)"| n5
  n4 -->|"database password and export signing key (HTTPS)"| n6
```

**Trust boundaries:** Internet / corporate user network | DMZ (REST API); DMZ (REST API) | internal service mesh (Report service); Internal service mesh (Report service) | data tier (Managed PostgreSQL); Internal service mesh (Report service) | cloud management plane (Cloud secret manager); Corporate network | third-party Corporate identity provider; User browser | corporate network

## Assumptions
- The design contains no language-model or AI-agent component, so no OWASP LLM or Agentic threats are reported.
- Export generation and delivery are referenced only through the export signing key; the export pipeline and its downstream consumers are not described and are not modelled.
- The design does not state whether the report service re-validates the JWT itself or trusts a claim forwarded by the REST API; the weaker case is assumed.
- The design does not state where bearer tokens are stored in the browser or how long the identity provider's session and access tokens live.
- Rate limiting, WAF and ingress protections for the REST API and the report service are not described and are assumed absent.
- No audit-log or log-store component is described anywhere in the design; per-read audit trails are assumed missing.
- Transport eavesdropping is ruled out: TLS is stated for all traffic and mesh mTLS is stated between services.
- JWT algorithm confusion is ruled out because the API accepts only RS256; SQL injection is ruled out because the service issues parameterised queries only.
- Denial of service against the Single-page application is not modelled: it is static content whose availability does not depend on the API.
- Elevation of privilege through the Single-page application is treated on the Single-page application -&gt; REST API flow, because the SPA holds no authorisation logic of its own.
- The Corporate identity provider's internal patching, key custody and log retention are the provider's responsibility and are out of scope; only the tool's reliance on it is modelled.
- Reports are assumed to hold sensitive internal business data, so disclosure and tampering impacts default to high.
- Reason not accepted for Single-page application -&gt; Corporate identity provider (Tampering) (no sentence of the design backs it): The authorization request is a browser redirect whose query parameters are carried end to end over TLS, so no party on the path can alter client_id, redirect_uri or scopes; the session-binding weakness on the return leg is recorded once in T23.
- Reason not accepted for Single-page application -&gt; Corporate identity provider (Information Disclosure) (no sentence of the design backs it): The request carries no credential and no token, only the client identifier, redirect URI and requested scopes, and the whole hop is TLS-protected, so an eavesdropper gains nothing usable.
- Reason not accepted for Single-page application -&gt; Corporate identity provider (Denial of Service) (no sentence of the design backs it): This is a single interactive browser redirect to an identity provider operated outside the tool's boundary; it consumes no resource of the application itself, so flooding it is a load question for the provider, not for this design.
- Reason not accepted for Staff member -&gt; Corporate identity provider (Tampering) (no sentence of the design backs it): Credentials are submitted over a TLS-protected hop directly to the identity provider; there is no unencrypted segment in which an intermediary could alter them.
- Reason not accepted for Staff member -&gt; Corporate identity provider (Information Disclosure) (no sentence of the design backs it): The tool never sees or retains the credentials: it presents no login form and stores none, so the only copy travels over TLS to the provider itself.
- No threat identified for Staff member -&gt; Corporate identity provider (Denial of Service): The interaction is one interactive sign-in against an externally operated provider and consumes nothing in the tool's own resources, so there is no component here that this flow can exhaust. \[design: "Sign-in is delegated entirely to the corporate identity provider (OpenID Connect)."\]
- No threat identified for REST API -&gt; Single-page application (Tampering): Report content and error responses are returned over a TLS-protected hop to the browser that made the request, so an on-path party cannot modify the response. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for REST API -&gt; Single-page application (Information Disclosure): The response crosses the trust boundary only inside TLS and contains just the report the server-side team-claim check already authorised, so there is no cleartext path on which content could be read. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- Reason not accepted for REST API -&gt; Single-page application (Denial of Service) (no sentence of the design backs it): The flow is a point-to-point reply to the caller's own request, so consuming it degrades only that one browser; the API's own availability exposure is already recorded in T13.
- No threat identified for Report service -&gt; REST API (Tampering): The reply runs over the mutually authenticated service mesh, so only mesh identities holding a valid certificate can participate on the channel and alter what is returned. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service -&gt; REST API (Information Disclosure): Report content crosses a single mesh hop to the API that requested it, protected by mutual TLS, so there is no unauthenticated or cleartext segment to read from. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service -&gt; REST API (Denial of Service): Only the API, an authenticated mesh identity, can be the peer on this channel, so the service sees exactly the volume the API admits; that admission gap is recorded once in T13. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service -&gt; Managed PostgreSQL (Tampering): The service issues parameterised queries only, so a report parameter supplied by a user cannot rewrite the SQL statement that reaches the database. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for Report service -&gt; Managed PostgreSQL (Information Disclosure): Queries and returned rows travel over TLS on the service-to-database hop; exposure of the stored reports at rest is recorded once in T02. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Report service -&gt; Managed PostgreSQL (Denial of Service): The channel carries only the service's own parameterised queries under one shared database credential, and the data tier's availability exposure is recorded once in T17. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- Reason not accepted for Corporate identity provider -&gt; Single-page application (Information Disclosure) (no sentence of the design backs it): The authorization code and tokens are returned over TLS to the browser that initiated the request, with no other party on the path, so they cannot be read in transit.
- Reason not accepted for Corporate identity provider -&gt; Single-page application (Denial of Service) (no sentence of the design backs it): The response is a single redirect from an externally operated provider and consumes none of the tool's own resources, so there is no component here whose exhaustion this flow could cause.
- No threat identified for Single-page application -&gt; REST API (Tampering): The only claim-bearing element is the JWT, whose signature the API verifies with RS256 only on every request, so a client cannot alter the team claim it presents. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for Single-page application -&gt; REST API (Information Disclosure): The bearer token and report identifiers travel to the API over a TLS-protected hop, so neither can be read from the network. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- Reason not accepted for Single-page application -&gt; REST API (Denial of Service) (no sentence of the design backs it): The flow terminates at the API, whose admission and availability exposure is recorded once in T13; the client-facing hop adds no separate resource to exhaust.
- No threat identified for REST API -&gt; Corporate identity provider (Tampering): The API fetches the provider's published signing keys over TLS, so a party on the path cannot substitute a key set and thereby forge tokens. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for REST API -&gt; Corporate identity provider (Information Disclosure): What is fetched is the provider's public key set, which is not secret, and it is carried over TLS. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for REST API -&gt; Report service (Information Disclosure): The team claim and the report request cross a single mutually authenticated mesh hop to one fixed peer, so no third party can intercept or alter them. \[design: "The service mesh enforces mutual TLS between services."\]
- Reason not accepted for REST API -&gt; Report service (Denial of Service) (no sentence of the design backs it): The API is the only peer that can use this channel, so the load the report service receives is the load the API admits; that admission gap is recorded once in T13.
- Reason not accepted for Single-page application (Spoofing) (no sentence of the design backs it): The client presents no login form and stores no credential, so there is no credential of its own that an attacker could impersonate.
- Reason not accepted for Single-page application (Repudiation) (no sentence of the design backs it): The browser keeps no authoritative record: every action on a report is a request the API checks against the caller's JWT, so attribution rests on that token rather than on the client.
- Reason not accepted for Single-page application (Information Disclosure) (no sentence of the design backs it): No credential material exists in the client for an attacker to read, and script-driven modification of the content it displays is recorded once in T08.
- No threat identified for Single-page application (Denial of Service): The client runs in the staff member's own browser and serves only that user, so exhausting it degrades one person's session rather than a shared resource. \[design: "Staff of the company use a single-page application backed by a REST API to read internal reports."\]
- Reason not accepted for Single-page application (Elevation of Privilege) (no sentence of the design backs it): Privilege is decided on the server, not in the client: the team-claim check is made in the report service, so altering the browser application grants nothing.
- No threat identified for REST API (Tampering): A tampered request cannot change the outcome, because the report returned is selected by a server-side comparison of the caller's team claim with the owning team. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for REST API (Information Disclosure): The API releases a report only after the server-side team-claim check, so changing the request cannot make it return another team's content. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for Report service (Spoofing): The service accepts callers only across the mutually authenticated service mesh, so the caller's identity is the mesh identity of the API rather than anything a client can assert. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service (Tampering): The service's only data operation is a parameterised query, so its inputs cannot be turned into statement or row changes against the data tier. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for Report service (Repudiation): The access decision is taken inside the service against the caller's team claim, so the acting subject is known from the JWT; the missing record of those decisions is a single logging gap already represented by the existing repudiation threats. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for Report service (Denial of Service): Requests reach the service only from the API over the mesh, so the volume it receives is the volume the API admits; that admission gap is recorded once in T13. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service -&gt; Cloud secret manager (Tampering): The secret is a read fetched over TLS at start-up, and nothing on that path can substitute the returned password or signing key. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Report service -&gt; Cloud secret manager (Information Disclosure): The password and signing key are fetched once at start-up over TLS directly by the service; disclosure at the store, or after retrieval, is recorded once in T05. \[design: "The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up."\]
- No threat identified for Report service -&gt; Cloud secret manager (Denial of Service): The fetch happens only at start-up rather than per request, and unavailability of the secret store is recorded once in T20. \[design: "The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up."\]

## Checks by code
- Threat evidence found verbatim in the design: 24/24.
- STRIDE per element (Microsoft SDL, 2006): 20/58 applicable (element, category) cells have a threat, 24 more were explained away by the completeness pass.
  - without a threat: Single-page application (process) - Spoofing; Single-page application (process) - Repudiation; Single-page application (process) - Information Disclosure; Single-page application (process) - Elevation of Privilege; Single-page application -&gt; Corporate identity provider (flow) - Tampering; Single-page application -&gt; Corporate identity provider (flow) - Information Disclosure; Single-page application -&gt; Corporate identity provider (flow) - Denial of Service; Corporate identity provider -&gt; Single-page application (flow) - Information Disclosure; Corporate identity provider -&gt; Single-page application (flow) - Denial of Service; Staff member -&gt; Corporate identity provider (flow) - Tampering; Staff member -&gt; Corporate identity provider (flow) - Information Disclosure; Single-page application -&gt; REST API (flow) - Denial of Service; REST API -&gt; Single-page application (flow) - Denial of Service; REST API -&gt; Report service (flow) - Denial of Service
- Structural rules (Threagile-style): 4/5 met.
  - dos-risky-access-across-trust-boundary (CWE-400) on Corporate identity provider -&gt; Single-page application: expected a Denial of Service threat; an untrusted source reaches a process across a trust boundary
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 82/82.
- OWASP Top 10 for Agentic Applications, component Staff member: 0/2 relevant items have a threat.
  - no threat names: ASI02, ASI04 (a prompt to ask whether each applies here, not a finding)

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Staff member | 1 | · | 1 | · | · | · | 2 |
| Single-page application | · | 1 | · | · | · | · | 1 |
| Corporate identity provider | 1 | · | 1 | · | · | · | 2 |
| REST API | 1 | · | 1 | · | 1 | 1 | 4 |
| Report service | · | · | · | 1 | · | 1 | 2 |
| Managed PostgreSQL | · | 1 | · | 1 | 1 | · | 3 |
| Cloud secret manager | 1 | 1 | · | 1 | 1 | · | 4 |

**Still unaddressed after the completeness pass:** Single-page application -&gt; Corporate identity provider; Staff member -&gt; Corporate identity provider; REST API -&gt; Single-page application; Report service -&gt; REST API; Report service -&gt; Managed PostgreSQL; Report service -&gt; Cloud secret manager

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Elevation of Privilege | Report service | Mesh workload bypasses API authorization at the report service |
| T02 | 6 | high | Information Disclosure | Managed PostgreSQL | Single database role exposes every team's reports |
| T03 | 6 | high | Spoofing | Single-page application -&gt; REST API | Bearer JWT replayed from a compromised browser session |
| T04 | 6 | high | Spoofing | REST API | Token of a deprovisioned user stays valid until expiry |
| T05 | 6 | high | Information Disclosure | Cloud secret manager | Database password and export signing key exposed in the service runtime |
| T06 | 6 | high | Elevation of Privilege | REST API | Team claim self-asserted through identity provider group membership |
| T07 | 6 | high | Spoofing | Corporate identity provider | Corporate SSO account compromise yields valid report tokens |
| T08 | 6 | high | Tampering | Corporate identity provider -&gt; Single-page application | Authorization response is not bound to the browser session that started sign-in (login CSRF / token injection) |
| T09 | 3 | medium | Tampering | Single-page application | Tampered SPA bundle runs with the staff member's token |
| T10 | 3 | medium | Tampering | REST API -&gt; Report service | Team claim forwarded to the report service as trusted data |
| T11 | 4 | medium | Information Disclosure | Report service | Team-level authorisation over-exposes reports within a team |
| T12 | 4 | medium | Repudiation | Staff member | Report reads cannot be attributed to a staff member |
| T13 | 3 | medium | Spoofing | REST API -&gt; Corporate identity provider | Signing key substitution on the identity provider key set |
| T14 | 4 | medium | Denial of Service | REST API | Unauthenticated request flood forces per-request RSA verification |
| T15 | 3 | medium | Tampering | Managed PostgreSQL | Report content can be altered without detection |
| T16 | 3 | medium | Tampering | Cloud secret manager | Secret replacement redirects the service or forges exports |
| T17 | 3 | medium | Spoofing | Cloud secret manager | Workload identity abuse yields the export signing key |
| T18 | 3 | medium | Denial of Service | Managed PostgreSQL | Destructive database operations remove report availability |
| T19 | 4 | medium | Spoofing | Staff member | Session reuse on a shared or unlocked workstation |
| T20 | 3 | medium | Spoofing | Corporate identity provider -&gt; Single-page application | Untrusted redirect target intercepts the OIDC authorization code |
| T21 | 6 | medium | Denial of Service | REST API -&gt; Corporate identity provider | Token validation depends on fetching the identity provider's published keys on every request, with no stated caching or failure mode |
| T22 | 2 | low | Denial of Service | Cloud secret manager | Start-up dependency on the secret manager blocks the service |
| T23 | 2 | low | Repudiation | Corporate identity provider | Authentication events are outside the tool's audit control |
| T24 | 2 | low | Repudiation | REST API | API authorisation failures and probing are not recorded |

### T01 - Mesh workload bypasses API authorization at the report service
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A workload inside the service mesh with a valid mTLS certificate, which the mesh issues to any service it admits, can call the report service directly and skip the REST API's JWT validation and team-claim check, leading to read access to every team's reports on the internal report data.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Apply a deny-by-default mesh AuthorizationPolicy that permits only the REST API's service account to reach the report service port; have the report service validate the JWT signature, iss, aud and exp itself and derive the team claim from the verified token rather than the caller; log mTLS identities and alert on calls from unexpected workloads.

**References:** CWE-306, CWE-863, CWE-923, ASVS-8.3.1, ASVS-9.1.1

### T02 - Single database role exposes every team's reports
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who obtains the report service's database credential or reads a backup or read replica, because team isolation exists only in application code and no row-level security or per-team database role is described, can read the reports of every team, leading to disclosure of all internal reports in the managed PostgreSQL instance.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Enable PostgreSQL row-level security on the reports table filtered by a per-request session variable set from the verified team claim; grant the service role SELECT only on that view; store backups and replicas with customer-managed keys and restrict restore to a break-glass role; rotate the database credential on a schedule.

**References:** CWE-732, CWE-566, CWE-311, ASVS-8.3.1, ASVS-14.2.1

### T03 - Bearer JWT replayed from a compromised browser session
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who steals a staff member's bearer JWT (script injection in the SPA, a shared workstation, or a proxy that logs the Authorization header), since the token is a plain bearer credential with no proof-of-possession, can replay it to the REST API and read every report the victim's team claim allows, leading to disclosure of internal reports.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Use sender-constrained tokens for the API (DPoP or mTLS-bound access tokens per RFC 9449/8705); cap access-token lifetime at 15 minutes with rotating refresh tokens; keep tokens in memory only with a strict CSP and no third-party script; never log the Authorization header in the API, the mesh or the SPA host.

**References:** CWE-522, CWE-384, CWE-613, ASVS-9.1.1, ASVS-10.3.1

### T04 - Token of a deprovisioned user stays valid until expiry
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

A departing employee or an attacker holding a token issued before the account was disabled, because the API checks only the signature and the exp/iss/aud claims and no revocation, introspection or session-state check is described, can keep calling the API, leading to continued unauthorised access to internal reports.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Cap access-token lifetime at 15 minutes; subscribe to the identity provider's back-channel logout / session-revoked events and keep a jti revocation list checked by the API; call the introspection endpoint for reads of restricted reports; alert when a token subject is inactive at the identity provider.

**References:** CWE-613, CWE-672, ASVS-9.1.1, ASVS-10.3.1

### T05 - Database password and export signing key exposed in the service runtime
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with read access to the report service's runtime (environment variables, process memory, a heap dump, or verbose start-up logs), because the database password and export signing key are pulled into the process at start-up, can obtain both secrets, leading to full read access to all reports and the ability to sign arbitrary exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Mount secrets as in-memory files with restrictive permissions instead of environment variables; use short-lived, dynamically issued database credentials rather than a static password; keep the export signing key in a KMS/HSM and sign through an API so the key material never enters the process; disable heap dumps and secret-bearing start-up logging.

**References:** CWE-522, CWE-532, ASVS-13.3.1, ASVS-14.2.1

### T06 - Team claim self-asserted through identity provider group membership
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A staff member who can change their own team or group membership at the identity provider (self-service groups, or a delegated group owner), since authorisation rests entirely on the team claim carried in the token, can obtain a token whose claim matches another team and read that team's reports, leading to unauthorised access to internal reports.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Map teams to identity-provider groups that staff cannot self-join (owner-approved membership with change auditing); restrict the team/groups claim to the reporting tool's client scope; cross-check the claim against an authoritative server-side team roster before returning a report; alert on team-claim changes for a subject.

**References:** CWE-269, CWE-863, CWE-290, ASVS-8.3.1

### T07 - Corporate SSO account compromise yields valid report tokens
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An external attacker who phishes or password-sprays corporate credentials, because the tool delegates sign-in entirely to the identity provider and adds no authentication control of its own, can authenticate as a staff member, leading to a valid JWT and unauthorised access to that team's internal reports.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Require phishing-resistant MFA (FIDO2/passkeys) and device-compliant conditional access for this OIDC client at the identity provider; request and enforce acr/amr values proving MFA in the REST API; monitor token issuance anomalies and impossible travel for the tool's client_id.

**References:** CWE-287, CWE-308, CAPEC-98, ASVS-10.1.1

### T08 - Authorization response is not bound to the browser session that started sign-in (login CSRF / token injection)
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

Sign-in is delegated to OIDC, but the only parameters the authorization request carries are client_id, redirect_uri and scopes, and on the return leg the application only checks that a JWT is signed by the provider with RS256 and has valid exp/iss/aud. Nothing binds the returned authorization code or tokens to the user agent that initiated the flow (no state, nonce or PKCE verifier is described), so an attacker can complete an authorization flow with their own identity and deliver the resulting code/token into a victim's session, or replay a captured code into another browser, leaving the victim operating inside an identity the attacker controls.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Send an unguessable state value and store it server-side or in the session, use PKCE (S256) for the public SPA client, request and validate the ID token nonce, and verify azp/aud on the returned tokens before establishing the session.

**References:** CWE-352, CWE-384, CWE-294, OWASP ASVS 5.1.2

### T09 - Tampered SPA bundle runs with the staff member's token
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can alter the SPA bundle (a compromised npm dependency, build pipeline or hosting origin), because the design describes no CSP, subresource integrity or bundle signing, can inject code that reads and exfiltrates report content with the staff member's token, leading to disclosure and manipulation of internal reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Serve the SPA with a strict CSP (script-src 'self' with hashes, no unsafe-inline), self-host and integrity-pin all third-party scripts, sign build artefacts in CI with provenance attestation, pin dependency versions and run software composition analysis on the bundle.

**References:** CWE-829, CWE-79, CWE-353

### T10 - Team claim forwarded to the report service as trusted data
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A caller that can reach the report service inside the mesh, or influence the claim the API forwards, can set an arbitrary team claim because the design does not state that the report service re-validates the JWT itself, leading to tampering with the authorisation decision and unauthorised reading of another team's reports.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Forward the original signed JWT end-to-end and have the report service verify signature, iss, aud and exp and derive the team claim from the verified token; strip any client-supplied team header at the API edge and reject requests carrying one; bind the internal claim envelope to the mTLS identity.

**References:** CWE-807, CWE-290, CWE-863, ASVS-8.3.1

### T11 - Team-level authorisation over-exposes reports within a team
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A staff member who belongs to a report's owning team, because authorisation is decided only at team granularity and no per-report entitlement is described, can read every report owned by that team, leading to disclosure of sensitive internal report content to people without a need to know.

> Design evidence: Each report has an owning team.

**Mitigation:** Add a per-report classification and an explicit reader entitlement (a report ACL or a report-readers role per report) checked in the report service; require an additional entitlement for restricted reports; report on reads of restricted reports to the owning team lead.

**References:** CWE-863, CWE-732, ASVS-8.2.1, ASVS-8.3.1

### T12 - Report reads cannot be attributed to a staff member
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A staff member who has read a report, because the design describes no per-user access log or audit trail, can later deny having accessed it, leading to an inability to attribute disclosure of internal reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Emit an append-only audit event for every report read (identity-provider subject, team claim, report id, decision, timestamp, request id, source IP) to an immutable/WORM store with defined retention, writable only by the report service and readable only by a separate audit role.

**References:** CWE-778, CWE-117, ASVS-16.2.1

### T13 - Signing key substitution on the identity provider key set
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can intercept or redirect the JWKS retrieval (DNS or BGP hijack, or a compromised identity-provider endpoint or CDN), because the API trusts whatever keys the provider publishes at runtime, can substitute their own RSA key, leading to acceptance of forged JWTs and impersonation of any staff member.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Pin the JWKS URI and TLS trust anchors, validate the key-set response (RSA &gt;= 2048 bits, expected kid set, expected issuer) before use, cache keys with a bounded refresh interval and rate-limit refreshes, and alert on unexpected key-set changes rather than silently trusting a refetch.

**References:** CWE-347, CWE-345, ASVS-9.1.1

### T14 - Unauthenticated request flood forces per-request RSA verification
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthenticated network attacker with a path to the REST API, because every request triggers signature verification against the published keys and no rate limit is described, can flood the API with malformed or unsigned JWTs, leading to CPU exhaustion and unavailability of report access for staff.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Apply per-source rate and connection limits at the ingress; reject tokens failing cheap structural checks (alg, typ, kid, exp) before signature verification; keep the JWKS cached in-process with a background refresher; set request timeouts, body-size limits and autoscaling caps.

**References:** CWE-400, CWE-770, CAPEC-125

### T15 - Report content can be altered without detection
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who obtains the database credential or direct database access, because the design describes no integrity control such as change auditing, append-only history or signed report snapshots, can modify report rows and remove evidence of it, leading to undetected tampering with internal reports.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Restrict the application role to SELECT on reports and keep writes in a separate audited ingestion path; enable pgaudit plus periodic table checksums or a versioned report-history table; take frequent point-in-time backups; alert on out-of-band changes to the reports table.

**References:** CWE-345, CWE-778, ASVS-14.2.1

### T16 - Secret replacement redirects the service or forges exports
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with write access to the secret path (a permissive secret policy or a compromised deployment pipeline), because the report service reads the database password and signing key from the secret manager at start-up, can replace them, leading to the service connecting to an attacker-controlled database or signing exports with an attacker-held key.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Restrict write on the secret path to a dedicated break-glass role with change approval and secret versioning; monitor secret version changes and the service restarts they cause; pin the expected database host and signing key id in service configuration so a swapped secret fails closed.

**References:** CWE-269, CWE-732, ASVS-13.3.1

### T17 - Workload identity abuse yields the export signing key
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can assume the report service's workload identity or is granted read on its secret path, because the export signing key is retrievable rather than used in place, can retrieve the key, leading to forged exports that downstream consumers accept as genuine.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Use a non-exportable KMS asymmetric key and call the sign API instead of reading key material; scope the secret resource policy to the report service's workload identity only; enable secret-access audit logging and alert on reads from unexpected identities.

**References:** CWE-522, CWE-269, ASVS-8.3.1, ASVS-14.2.1

### T18 - Destructive database operations remove report availability
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who has obtained the database password, because the service uses a single credential and no role separation or statement timeouts are described, can drop, truncate or lock report tables or run resource-heavy queries, leading to loss of availability of the internal reports.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Give the service a least-privilege role with no DDL or DELETE rights; set statement_timeout, lock_timeout and per-role connection limits; enable point-in-time recovery with regularly tested restores; alert on DDL and bulk-delete statements.

**References:** CWE-770, CWE-400

### T19 - Session reuse on a shared or unlocked workstation
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A colleague or visitor with physical access to an unlocked or shared workstation, because the tool has no login form of its own and re-authentication is left entirely to the identity provider's session, can operate the SPA as the signed-in staff member, leading to disclosure of the reports that staff member can read.

> Design evidence: The tool has no login form and stores no credentials.

**Mitigation:** Configure a short identity-provider session lifetime and require re-authentication for the tool's client; enforce screen lock and device compliance through conditional access; bind refresh tokens to the device; show the signed-in user prominently and make log-out revoke the token.

**References:** CWE-613, CWE-384, ASVS-10.3.1

### T20 - Untrusted redirect target intercepts the OIDC authorization code
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can register or manipulate a redirect URI (an open redirect on the SPA's origin, or loosely validated redirect_uri registration), because the design does not describe exact redirect-URI matching or PKCE, can intercept the authorization code and exchange it for tokens, leading to impersonation of a staff member and disclosure of their team's reports.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Use the authorization code flow with PKCE for the SPA; register exact-match redirect URIs at the identity provider with no wildcards; eliminate open redirects on the SPA origin; keep the issued token's audience limited to the reporting tool's API.

**References:** CWE-601, CWE-346, ASVS-10.3.1

### T21 - Token validation depends on fetching the identity provider's published keys on every request, with no stated caching or failure mode
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** high · **Severity:** medium

The API validates each incoming JWT against the provider's published keys and the design states this happens on every request, with no key cache, fetch timeout or stale-key fallback described. Key retrieval is therefore in the synchronous path of every report request: a slow or unavailable JWKS endpoint at the third-party provider (or a burst of requests that forces repeated fetches) makes the API unable to validate tokens and it will refuse all authenticated report access, taking the tool down for every team without any attack on the tool itself.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Cache the provider's JWKS with a bounded TTL, refresh it asynchronously in the background, honour the endpoint's cache headers, keep serving the last known good key set when a refresh fails, and put short timeouts plus a circuit breaker on the outbound key fetch.

**References:** CWE-400, CWE-703, CWE-1188

### T22 - Start-up dependency on the secret manager blocks the service
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker or an outage that makes the secret manager unavailable, because the database password and signing key are fetched only at start-up, can prevent the report service from starting or restarting, leading to unavailability of internal reports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Serve secrets through the platform's local secret cache or CSI driver with a short TTL so a running pod survives a control-plane outage; add retry with backoff and a circuit breaker at start-up; keep a last-known-good secret in an encrypted local volume with a rotation-safe fallback path.

**References:** CWE-400, CWE-703

### T23 - Authentication events are outside the tool's audit control
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** low

A staff member whose account was used by another party, because the tool keeps no authentication record of its own and relies on identity-provider logs it does not control or retain, can dispute involvement, leading to unattributable access to internal reports.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Ingest the identity provider's sign-in and token-issuance events into the tool's own retained audit store, correlate them with API request ids, and agree a retention period with the identity team that matches the report retention policy.

**References:** CWE-778, ASVS-16.2.1

### T24 - API authorisation failures and probing are not recorded
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** low · **Severity:** low

An attacker probing report identifiers with a valid token, because the API records no structured decision log of denials, can deny having made the requests and the activity cannot be reconstructed, leading to undetected attempts to reach other teams' internal reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Log every authorisation decision (allow and deny) with subject, team claim, report id, request id and source, ship it to an append-only store, and alert on a single subject generating repeated denials or enumerating sequential report identifiers.

**References:** CWE-778, CWE-223, ASVS-16.2.1

## Catalog gaps (OWASP pytm threat library)
47 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC21 | Cross Site Request Forgery | Very High | Process | 62 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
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
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| AC19 | Reusing Session IDs (aka Session Replay) - ServerSide | High | Server | 60 |
| AC20 | Reusing Session IDs (aka Session Replay) - ClientSide | High | Process | 60 |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |

*22 more in the JSON report.*
