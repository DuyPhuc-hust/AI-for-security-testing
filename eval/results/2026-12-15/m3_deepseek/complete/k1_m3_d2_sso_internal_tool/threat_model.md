# Threat model (STRIDE) - d2_sso_internal_tool.md

## System summary
An internal reporting tool for company staff. A browser single-page application talks to a REST API; the API authenticates a JWT issued by the corporate OpenID Connect identity provider (RS256 only, signature validated against the provider's published keys, exp/iss/aud verified) and delegates report retrieval to a report service, which enforces an owning-team check against the caller's team claim before returning a report from a managed PostgreSQL instance using parameterised queries. All traffic uses TLS and the service mesh enforces mutual TLS between services. The database password and the export signing key are fetched from a cloud secret manager at start-up.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Single-page application | browser single-page application | internet / staff network |
| REST API | REST API / application entry point | DMZ / application tier |
| Report service | backend service enforcing report authorisation | internal service mesh |
| Managed PostgreSQL | managed relational database storing reports | data tier |
| Cloud secret manager | secrets store (database password, export signing key) | cloud control plane |
| Corporate identity provider | OpenID Connect identity provider | third-party / corporate IdP |
| Service mesh | mTLS service mesh and workload identity | internal |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Single-page application | REST API | OIDC access token (JWT) and report requests | HTTPS | yes | yes |
| REST API | Report service | caller's team claim, report identifier, requested action | HTTPS over mesh mTLS | yes | yes |
| Report service | REST API | report content and owning-team authorisation decision | HTTPS over mesh mTLS | yes | yes |
| REST API | Corporate identity provider | request for the provider's published signing keys (JWKS) | HTTPS | yes | yes |
| Single-page application | Corporate identity provider | OpenID Connect authorisation request (client_id, redirect_uri, scope, state/nonce) | HTTPS redirect | yes | yes |
| Corporate identity provider | Single-page application | authorisation code, ID token and access token | HTTPS redirect | yes | yes |
| Report service | Cloud secret manager | database password and export signing key | not stated in the design | yes | unknown |
| Report service | Managed PostgreSQL | parameterised SQL queries and report rows | PostgreSQL protocol over TLS | yes | yes |
| REST API | Single-page application | report content and signed exports | HTTPS | yes | yes |

```mermaid
flowchart LR
  subgraph z0["internet / staff network"]
    n0["Single-page application"]
  end
  subgraph z1["DMZ / application tier"]
    n1["REST API"]
  end
  subgraph z2["internal service mesh"]
    n2["Report service"]
  end
  subgraph z3["data tier"]
    n3["Managed PostgreSQL"]
  end
  subgraph z4["cloud control plane"]
    n4["Cloud secret manager"]
  end
  subgraph z5["third-party / corporate IdP"]
    n5["Corporate identity provider"]
  end
  subgraph z6["internal"]
    n6["Service mesh"]
  end
  n0 -->|"OIDC access token JWT and report requests (HTTPS)"| n1
  n1 -->|"callers team claim, report identifier, requested action (HTTPS over mesh mTLS)"| n2
  n2 -->|"report content and owning-team authorisation decision (HTTPS over mesh mTLS)"| n1
  n1 -->|"request for the providers published signing keys JWKS (HTTPS)"| n5
  n0 -->|"OpenID Connect authorisation request client_id, redirect_uri (HTTPS redirect)"| n5
  n5 -->|"authorisation code, ID token and access token (HTTPS redirect)"| n0
  n2 -.->|"database password and export signing key (not stated in the design)"| n4
  n2 -->|"parameterised SQL queries and report rows (PostgreSQL protocol over TLS)"| n3
  n1 -->|"report content and signed exports (HTTPS)"| n0
```

**Trust boundaries:** internet / staff network | Single-page application; Single-page application | REST API (application entry point); REST API | Report service (service-to-service boundary, enforced by mesh mTLS); Report service | Managed PostgreSQL (application tier to data tier); company systems | Corporate identity provider (organisational / third-party boundary); workload runtime | Cloud secret manager (cloud control-plane boundary)

## Assumptions
- The tool is internal: the design does not say the SPA or API is reachable from the public internet, so external-attacker likelihood is scored medium rather than high, assuming corporate network or VPN access for staff.
- Reports are assumed to contain confidential internal business information; that drives the high impact rating for disclosure threats.
- How the Single-page application stores the token (memory, sessionStorage, localStorage) is not stated; the model assumes it is reachable from page script, which is what T07 depends on.
- The team claim is assumed to be a single string claim inside the IdP-issued JWT; multi-team membership and claim format are not described.
- The export feature exists only because the design names 'the key used to sign exports'; export endpoints, formats and recipients are unspecified, so T10 and T18 state those prerequisites explicitly.
- The protocol and authentication used to fetch secrets from the cloud secret manager are not stated (flow marked encrypted = unknown); the provider's HTTPS API with workload-identity authentication is assumed.
- Corporate identity provider: only Spoofing is modelled (T01). Repudiation is not modelled because the provider's own logs and infrastructure are provider-side and outside the customer's responsibility; the application-side repudiation gap is covered by T08.
- Corporate identity provider -&gt; Single-page application flow: token and code handling on the return leg is covered by T14 (PKCE/state/nonce) rather than a separate threat.
- REST API: Tampering of requests in transit is ruled out by the stated TLS, and no server-side state is written by the API, so no Tampering threat is raised for the component itself; the claim-forwarding tampering path is covered by T03.
- REST API: Spoofing via 'none' algorithm, algorithm confusion, or wrong issuer/audience is ruled out because the design states RS256 only, signature validation against the provider's keys, and exp/iss/aud verification; the residual spoofing risk is replay (T02).
- REST API: Elevation of privilege against the API itself is analysed as T03 on the 'REST API -&gt; Report service' flow, because the authorisation decision is delegated to the report service.
- Report service -&gt; Managed PostgreSQL: SQL injection is ruled out because the design states the service issues parameterised queries only; no threat is raised for injection.
- Eavesdropping or on-path tampering of any inter-service or database link is ruled out by the stated TLS on all traffic and mesh mTLS between services.
- Single-page application: Denial of service against the SPA is not modelled (static content served to a browser); supply-chain tampering of the bundle is not modelled because no third-party scripts or CDN are described, though integrity controls remain advisable.
- Service mesh: only Spoofing (T13, CA or workload-key compromise) is modelled; Tampering, Information Disclosure, Denial of Service and Repudiation of mesh traffic are covered by the stated mTLS and TLS and are otherwise out of the application's control.
- Cloud secret manager: Repudiation is not applicable (a datastore holds no user actions and there is no audit trail in the design); the logging gap is captured in T08.
- Managed PostgreSQL: Repudiation is not applicable to a data store in this model; the application-side accountability gap is captured in T08.
- No LLM or AI agent is part of this design, so OWASP LLM/ASI fields are empty on every threat.
- No logging, audit-trail or SIEM component is described anywhere in the design; that omission is what T08 and T17 are based on.
- No threat identified for Report service -&gt; REST API (Tampering): The report content and the authorisation decision cross the mesh, where mutual TLS gives integrity and peer authentication, and the design states no other gap on this path. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service -&gt; REST API (Information Disclosure): Both ends of this flow are internal services and the design states the traffic is TLS-protected, so the content is not exposed on the wire; how the API then handles it is already covered by T17 and T18. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Report service -&gt; REST API (Denial of Service): Only a workload holding a mesh certificate can send on this internal response path, and volume abuse against the service is the availability risk already recorded as T12. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Single-page application -&gt; REST API (Tampering): Requests from the browser to the API are carried over TLS, which the design states applies to all traffic, so the token and report request cannot be altered on the network. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Single-page application -&gt; REST API (Information Disclosure): The access token and the report requests on this flow are protected by TLS, which the design states covers all traffic, so they are not readable by a network observer. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Single-page application -&gt; REST API (Denial of Service): Requests are only served after the API has validated an identity-provider-issued JWT, so unauthenticated volume is rejected before any report work; the residual availability risk is the REST API DoS already recorded as T11. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for REST API -&gt; Report service (Tampering): The team claim, report identifier and action pass over the mesh's mutual TLS, so they cannot be modified in transit, and the authorisation decision itself is made inside the report service. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for REST API -&gt; Report service (Information Disclosure): The flow stays inside the mesh over TLS and carries only the caller's team claim, a report identifier and an action — no report content or credential. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for REST API -&gt; Report service (Denial of Service): Only a mesh-authenticated workload can send on this internal flow, and a flood originating from the API is the report-service DoS already recorded as T12. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for REST API -&gt; Corporate identity provider (Tampering): The key fetch is a read-only request over TLS, which the design states applies to all traffic, so a network attacker cannot substitute the signing keys the API trusts. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for REST API -&gt; Corporate identity provider (Information Disclosure): The request only retrieves the provider's published public signing keys, so there is no secret or report data on this flow to disclose. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- Reason not accepted for Single-page application -&gt; Corporate identity provider (Tampering) (no sentence of the design backs it): The authorisation request is sent as an HTTPS redirect, which the design states is used for all traffic, so its client_id, redirect_uri, scope and state/nonce parameters cannot be modified in transit.
- Reason not accepted for Single-page application -&gt; Corporate identity provider (Information Disclosure) (no sentence of the design backs it): The client stores no credentials and the authorisation request carries no secret and no report data, only client_id, redirect_uri, scope and state/nonce.
- No threat identified for Single-page application -&gt; Corporate identity provider (Denial of Service): This redirect only starts the delegated sign-in; the availability risk on the sign-in path is the identity provider outage already recorded as T21, so no separate flow-level threat applies. \[design: "Sign-in is delegated entirely to the corporate identity provider (OpenID Connect)."\]
- Reason not accepted for Corporate identity provider -&gt; Single-page application (Tampering) (no sentence of the design backs it): The token response is delivered over HTTPS, which the design states is used for all traffic, so a network attacker cannot rewrite the code or tokens in transit; handling inside the browser is already T07.
- No threat identified for Report service -&gt; Cloud secret manager (Tampering): The fetch of the database password and export signing key is covered by the stated TLS for all traffic, so the secret cannot be altered on the wire; tampering with the stored secret is already T16. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Report service -&gt; Cloud secret manager (Denial of Service): The secrets are fetched only at start-up, so sustained flooding of this flow cannot affect running report requests, and unavailability of the store itself is already recorded as T19. \[design: "The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up."\]
- No threat identified for Report service -&gt; Managed PostgreSQL (Tampering): The service composes its statements with parameterised queries only, so values on this flow cannot change the shape of the SQL that is executed. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for Report service -&gt; Managed PostgreSQL (Denial of Service): Only parameterised statements issued by the service itself travel on this flow, and unavailability of the database is already recorded as T20. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for REST API -&gt; Single-page application (Tampering): Report content and signed exports are returned over TLS, which the design states applies to all traffic, so they cannot be modified before they reach the browser. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for REST API -&gt; Single-page application (Denial of Service): The destination of this flow is the staff member's own browser, which an external attacker cannot deny; the API-side availability risk is already recorded as T11. \[design: "Staff of the company use a single-page application backed by a REST API to read internal reports."\]
- Reason not accepted for Single-page application (Spoofing) (no sentence of the design backs it): The client keeps no credentials and has no login form of its own, so there is no client-side identity or secret that could be spoofed or stolen from it.
- Reason not accepted for Single-page application (Tampering) (no sentence of the design backs it): A user modifying their own browser client gains nothing, because the authorisation decision is taken on the server in the report service rather than in the client.
- Reason not accepted for Single-page application (Repudiation) (no sentence of the design backs it): The browser holds no login form and no credentials, so actions are attributable to the identity provider identity carried in the JWT rather than to client-side state a user could hide behind.
- Reason not accepted for Single-page application (Denial of Service) (no sentence of the design backs it): The SPA is a browser-delivered client with no server-side component or stored session state, so there is nothing on this element an attacker can make unavailable; API availability is already T11.
- Reason not accepted for Single-page application (Elevation of Privilege) (no sentence of the design backs it): The client cannot raise its own privileges because the owning-team check is enforced on the server in the report service, not in the browser.
- No threat identified for REST API (Spoofing): Callers are authenticated with an identity-provider JWT whose signature, issuer, audience and expiry are verified on every request, and the API itself holds no user credential that could be stolen to impersonate it. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for REST API (Tampering): A caller can change the report identifier or requested action, but the request is only honoured after the server-side owning-team comparison, which is the control against that manipulation. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for REST API (Repudiation): Every request carries a signature-validated, unexpired identity-provider token, so a caller cannot act without an attributable identity; the access outcome is recorded against the report service as T08. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for REST API (Elevation of Privilege): The API makes no privilege decision of its own — the owning-team check is made in the report service — so there is no API-side role or scope a caller could elevate within. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for Report service (Spoofing): The service can only be reached by workloads holding a mesh-issued certificate, which is the peer identity the mesh enforces for every connection. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Report service (Information Disclosure): The service releases a report only after comparing the caller's team claim with the owning team, inside the service itself, so its output path does not disclose reports to another team. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for Report service (Elevation of Privilege): The only privilege decision the service makes is the team-claim comparison, and it performs that itself on the server with no client-supplied role or scope it would honour. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for Service mesh (Tampering): The mesh enforces mutual TLS on every service-to-service connection, giving integrity and peer authentication for the traffic between the API and the report service. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Service mesh (Repudiation): The mesh only enforces mutual TLS and workload identity and makes no business decision, so there is no mesh-level action for a party to deny; report-level repudiation is already T08. \[design: "The service mesh enforces mutual TLS between services."\]
- No threat identified for Service mesh (Information Disclosure): Service-to-service traffic on the mesh is encrypted with mutual TLS, so an observer inside the cluster cannot read the report data or the team claims. \[design: "The service mesh enforces mutual TLS between services."\]
- Reason not accepted for Service mesh (Denial of Service) (no sentence of the design backs it): The mesh is a transport layer rather than a request-handling endpoint: volume applied to it is volume applied to the services, where denial of service is already recorded as T11 and T12.

## Checks by code
- Threat evidence found verbatim in the design: 23/23.
- STRIDE per element (Microsoft SDL, 2006): 18/59 applicable (element, category) cells have a threat, 28 more were explained away by the completeness pass.
  - without a threat: Single-page application (process) - Spoofing; Single-page application (process) - Tampering; Single-page application (process) - Repudiation; Single-page application (process) - Denial of Service; Single-page application (process) - Elevation of Privilege; Managed PostgreSQL (datastore) - Information Disclosure; Cloud secret manager (datastore) - Information Disclosure; Corporate identity provider (external) - Repudiation; Service mesh (process) - Denial of Service; Service mesh (process) - Elevation of Privilege; Single-page application -&gt; Corporate identity provider (flow) - Tampering; Single-page application -&gt; Corporate identity provider (flow) - Information Disclosure; Corporate identity provider -&gt; Single-page application (flow) - Tampering
- Structural rules (Threagile-style): 6/8 met.
  - missing-authentication (CWE-306) on Corporate identity provider -&gt; Single-page application: expected a Spoofing or Elevation of Privilege threat; who is calling must be established where an untrusted source reaches a process
  - unencrypted-asset (CWE-311) on Cloud secret manager: expected a Information Disclosure threat; the store receives credentials or personal/payment data
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 61/61.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Single-page application | · | · | · | 1 | · | · | 1 |
| REST API | · | · | · | 2 | 1 | · | 3 |
| Report service | · | 1 | 1 | · | 1 | · | 3 |
| Managed PostgreSQL | · | 1 | · | · | 1 | · | 2 |
| Cloud secret manager | · | 1 | · | · | 1 | · | 2 |
| Corporate identity provider | 1 | · | · | · | · | · | 1 |
| Service mesh | 1 | · | · | · | · | · | 1 |

**Still unaddressed after the completeness pass:** Report service -&gt; REST API

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | high | Spoofing | Corporate identity provider | Compromised corporate identity account is indistinguishable from a staff member |
| T02 | 6 | high | Spoofing | Single-page application -&gt; REST API | Bearer JWT replay against the REST API |
| T03 | 6 | high | Elevation of Privilege | REST API -&gt; Report service | Arbitrary team claim asserted directly to the report service inside the mesh |
| T04 | 6 | high | Information Disclosure | REST API | Cross-team report read on endpoints that bypass the owning-team check |
| T05 | 6 | high | Information Disclosure | Report service -&gt; Cloud secret manager | Database password and export signing key exposed through the secret fetch path |
| T06 | 6 | high | Information Disclosure | Report service -&gt; Managed PostgreSQL | Single shared database credential gives every query path access to all teams' reports |
| T07 | 6 | high | Information Disclosure | Single-page application | Token theft from the single-page application via script execution |
| T08 | 6 | high | Denial of Service | Corporate identity provider -&gt; Single-page application | Identity provider outage or throttling blocks all staff sign-in |
| T09 | 6 | high | Denial of Service | REST API -&gt; Corporate identity provider | Per-request dependency on the provider's published signing keys lets a JWKS outage reject all API traffic |
| T10 | 6 | high | Information Disclosure | Corporate identity provider -&gt; Single-page application | Authorisation code and tokens exposed in the browser redirect can be intercepted or replayed |
| T11 | 4 | medium | Repudiation | Report service | No audit trail of report reads and exports |
| T12 | 3 | medium | Tampering | Managed PostgreSQL | Report rows altered or deleted directly with the service database credential |
| T13 | 3 | medium | Tampering | Report service | Export signing key in process memory allows forged exports |
| T14 | 4 | medium | Denial of Service | REST API | Unthrottled report requests saturate the REST API |
| T15 | 4 | medium | Denial of Service | Report service | Expensive report and export requests exhaust service workers and connections |
| T16 | 3 | medium | Spoofing | Service mesh | Mesh certificate authority or workload key compromise enables service impersonation |
| T17 | 3 | medium | Spoofing | Single-page application -&gt; Corporate identity provider | OpenID Connect redirect without stated PKCE, state or nonce binding |
| T18 | 3 | medium | Spoofing | REST API -&gt; Corporate identity provider | Signing-key substitution on the identity provider key fetch forges tokens |
| T19 | 3 | medium | Tampering | Cloud secret manager | Write access to the secret manager redirects the service or forges signatures |
| T20 | 2 | low | Information Disclosure | REST API | Error responses enumerate other teams' report identifiers |
| T21 | 2 | low | Information Disclosure | REST API -&gt; Single-page application | Report content persisting in browser or intermediary caches |
| T22 | 2 | low | Denial of Service | Cloud secret manager | Secret fetch only at start-up makes the service fail or run on stale credentials |
| T23 | 2 | low | Denial of Service | Managed PostgreSQL | No stated backup or recovery arrangement for the reports database |

### T01 - Compromised corporate identity account is indistinguishable from a staff member
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An external threat actor, with corporate credentials obtained by phishing or password reuse and no MFA enforced by the design, can sign in to the corporate identity provider as a staff member and call the REST API with a genuinely issued token, which leads to disclosure of the reports owned by that staff member's team, negatively impacting the confidentiality of internal reports.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Require phishing-resistant MFA (FIDO2/passkeys) and device-compliance conditional access on the corporate identity provider for this application, have the REST API check `acr`/`amr` and reject tokens from weaker authentication methods, and cap access-token lifetime at 15 minutes.

**References:** CWE-287, CWE-308, CAPEC-560

### T02 - Bearer JWT replay against the REST API
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An unauthorised external user, with a staff member's bearer JWT captured from a browser, proxy log or shared workstation while still inside its `exp` window, can replay it to the REST API, which leads to the API acting with the victim's team claim and releasing that team's reports, negatively impacting the confidentiality of internal reports.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Sender-constrain tokens (DPoP or mTLS-bound tokens) so a captured bearer cannot be replayed, keep access-token lifetime to minutes, never place tokens in URLs or logs, and maintain a `jti` deny-list checked on every request so a revoked token fails immediately.

**References:** CWE-294, CWE-522, CAPEC-60

### T03 - Arbitrary team claim asserted directly to the report service inside the mesh
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor or a compromised workload, with a valid mesh certificate and a network path to the report service, can call the report service directly with an invented team claim instead of a validated end-user JWT, which leads to reads across every team, negatively impacting the confidentiality of all internal reports.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Re-validate the end-user JWT inside the report service (signature against a pinned JWKS, `iss`, `aud`, `exp`) and take the team from that token, never from a caller-supplied header; add mesh authorisation policy so only the REST API's service identity may call the report service, and deny by default when the team claim is missing or empty.

**References:** CWE-863, CWE-441, CWE-306, ASVS-8.3.1

### T04 - Cross-team report read on endpoints that bypass the owning-team check
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An authenticated staff user, with a valid token for their own team and knowledge or guessing of another team's report identifiers, can call REST API endpoints that do not run the owning-team check described for single-report reads (listing, search, export or error paths), which leads to disclosure of another team's reports, negatively impacting the confidentiality of internal reports.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Put the owning-team predicate in one enforcement point that every endpoint (get, list, search, export, metadata) must pass through, key queries by team at the data layer with PostgreSQL row-level security, and add two-team authorisation tests plus deny-by-default behaviour when the team claim is absent.

**References:** CWE-639, CWE-863, ASVS-8.3.1

### T05 - Database password and export signing key exposed through the secret fetch path
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor or an attacker with code execution in the report service, once the database password and export signing key have been fetched at start-up, can read both secrets from process memory or from the secret manager using the workload's identity, which leads to full read/write access to the reports database and the ability to sign forged exports, negatively impacting the confidentiality and integrity of internal reports and exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Grant the report service's workload identity read on exactly those two secret names (no wildcard), replace the static database password with short-lived dynamic database credentials, keep the export key as a non-exportable KMS/HSM key that never enters process memory, keep secrets out of environment variables and logs, and rotate on a schedule.

**References:** CWE-522, CWE-269, CWE-312

### T06 - Single shared database credential gives every query path access to all teams' reports
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor or a compromised report-service instance, with the single database credential shared by every query path, can issue arbitrary SELECTs against the reports tables with no database-side team filter, which leads to disclosure of all teams' reports, negatively impacting the confidentiality of internal reports.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Enforce team scoping in the database as well: row-level security on the reports table keyed on `app.team_id` set per request with `SET LOCAL`, or per-team schemas and roles; restrict the application role to SELECT on the required views only; log and alert on result sets that span teams.

**References:** CWE-863, CWE-732, ASVS-8.3.1

### T07 - Token theft from the single-page application via script execution
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An external threat actor, with script execution inside the Single-page application via cross-site scripting or a compromised dependency, can read the OIDC access token held by the page, which leads to impersonation of the staff member against the REST API for the token's lifetime, negatively impacting the confidentiality of that team's reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Hold tokens in memory only (never localStorage/sessionStorage), serve a strict Content-Security-Policy with no inline and no third-party script origins, escape report content per output context and enable Trusted Types, and pin dependencies with a reviewed lockfile, SRI and automated vulnerability scanning.

**References:** CWE-79, CWE-522, CAPEC-63

### T08 - Identity provider outage or throttling blocks all staff sign-in
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** high · **Severity:** high

Sign-in is delegated entirely to the corporate identity provider, and the design states no fallback or resilience for the authorisation/token endpoints. If the provider (or the browser redirect path to it) is unavailable, slow or rate-limiting, no staff member can obtain an access token and the whole reporting tool becomes unusable, since there is no local login.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Record the identity provider as a hard availability dependency, monitor its sign-in endpoints, agree an SLA with the provider owner, keep existing sessions alive across short provider outages (token refresh with reasonable grace) and show a clear degraded-state message instead of failing silently.

**References:** CWE-400, CWE-754

### T09 - Per-request dependency on the provider's published signing keys lets a JWKS outage reject all API traffic
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** high · **Severity:** high

The API validates every token against the identity provider's published keys, and the design states no caching of those keys. If the JWKS endpoint is unavailable, slow or throttling the API's fetches, signature validation cannot complete and the API rejects every request, denying service to all callers even though the client's tokens are still valid.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Cache the key set with a sensible TTL, refresh on an unknown `kid`, use bounded timeouts and limited retries, and serve from the cached keys rather than failing closed on transient JWKS errors.

**References:** CWE-400, CWE-703

### T10 - Authorisation code and tokens exposed in the browser redirect can be intercepted or replayed
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The authorisation code, ID token and access token come back to the browser over the redirect, and the design does not state that the code is bound to the client with PKCE, that it is single-use and short-lived, or that tokens are kept out of the URL, browser history and referrer headers. A code or token captured from the redirect can be replayed against the API for its remaining lifetime.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Use authorisation code flow with PKCE and a strict exact-match redirect_uri allowlist, require single-use short-lived codes, validate state and nonce at the client, keep tokens out of the URL where possible and scrub them from history, and apply a restrictive CSP and referrer policy.

**References:** CWE-598, CWE-522, CWE-613

### T11 - No audit trail of report reads and exports
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A staff user or a malicious internal actor, with legitimate report access and no tamper-evident record of reads and exports, can deny having viewed or exported a report, which leads to an inability to attribute a leak during incident response, negatively impacting accountability for internal reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Emit a structured audit event for every report read and export (token `sub`, team, report id, action, result, request id, timestamp) into an append-only store with separate access control and retention, forward it to the central SIEM, and alert on volume anomalies and cross-team access patterns.

**References:** CWE-778, CWE-223

### T12 - Report rows altered or deleted directly with the service database credential
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor or a compromised report-service instance, with the database credential, can UPDATE or DELETE rows in the reports tables outside the application, which leads to falsified or destroyed reports that staff base decisions on, negatively impacting the integrity of internal reports.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Make the application database role read-only on the reports tables, route report writes through a separate ingestion role and path, enable pgaudit and ship database logs off-box, and add row versioning or checksums so silent alteration is detectable.

**References:** CWE-732, CWE-285

### T13 - Export signing key in process memory allows forged exports
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor, with access to the report service process where the export signing key is held after start-up, can sign fabricated report content, which leads to forged exports that appear authentic to recipients, negatively impacting the integrity of exported reports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Perform export signing as a KMS/HSM operation so the key never exists in process memory, bind the signature to export id, report id, recipient and expiry in the signed payload, provide a verification endpoint with a revocation list, and alert on signing-volume anomalies.

**References:** CWE-345, CWE-347, CWE-522

### T14 - Unthrottled report requests saturate the REST API
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthorised external user or a compromised staff account, with any valid or replayed token and no rate limit or quota stated for the REST API, can flood report requests, which leads to saturation of the API and report service for legitimate staff, negatively impacting the availability of internal reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Apply per-subject and per-IP rate limits, request-size and result-size caps and short gateway timeouts, return 429 with Retry-After, and cache the JWKS locally so token validation never triggers a fetch per request.

**References:** CWE-770, CWE-400, CAPEC-125

### T15 - Expensive report and export requests exhaust service workers and connections
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An authenticated staff user, with a token and no stated cap on report size or concurrency, can repeatedly request the largest reports and exports, which leads to exhaustion of the report service's workers and database connections, negatively impacting the availability of internal reports for other teams.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Set statement timeouts and hard row/byte caps on report queries, bound export concurrency through a queue, size the connection pool per instance, and reject unbounded date ranges or result sizes with a clear error.

**References:** CWE-400, CWE-770, CAPEC-130

### T16 - Mesh certificate authority or workload key compromise enables service impersonation
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor, with a compromised mesh certificate authority or a workload's private key, can mint a certificate for the REST API or report service identity, which leads to interception and impersonation of service-to-service calls carrying report data, negatively impacting the confidentiality of internal reports.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Use a short-lived, auto-rotated workload CA with the root kept offline, enforce mesh authorisation policy per service identity and HTTP method, and alert on new identities, unexpected certificate issuance and callers outside the expected service topology.

**References:** CWE-295, CWE-522, CWE-863

### T17 - OpenID Connect redirect without stated PKCE, state or nonce binding
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An external threat actor, with the ability to intercept or force the OpenID Connect redirect in a flow where PKCE, `state` and `nonce` handling are not described, can substitute an authorization code or token, which leads to the victim's session being bound to the attacker's account, negatively impacting the confidentiality of the victim's reports.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Use the authorization-code flow with PKCE for the SPA, validate `state` and `nonce` on every callback, register exact redirect URIs and reject any other value, and verify the token's `azp`/client binding before the SPA accepts it.

**References:** CWE-352, CWE-384, CAPEC-62

### T18 - Signing-key substitution on the identity provider key fetch forges tokens
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An external threat actor, with a network or DNS position that redirects or poisons the API's fetch of the identity provider's published keys, can supply a key set they control, which leads to the API accepting forged JWTs carrying any `iss`, `aud`, `exp` and team claim, negatively impacting the confidentiality of every internal report.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Pin the JWKS URI in configuration rather than deriving it from the token, validate the provider's TLS certificate, cache keys with a bounded TTL keyed by `kid`, and reject unknown `kid` values instead of refetching from an attacker-influenced location.

**References:** CWE-347, CWE-295, CAPEC-473

### T19 - Write access to the secret manager redirects the service or forges signatures
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor, with write permission on the secret manager, can replace the database password or the export signing key, which leads to the service connecting to an attacker-controlled database or issuing attacker-chosen signatures, negatively impacting the integrity of internal reports and exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Restrict secret write permission to a break-glass role with approval workflow and alerting, enable secret versioning and a defined rotation process, validate the secret's expected shape and owning identity on read, and alert on out-of-band secret changes.

**References:** CWE-732, CWE-522, CWE-269

### T20 - Error responses enumerate other teams' report identifiers
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** low

An authenticated staff user, with the ability to probe report identifiers, can exploit error responses that distinguish 'not found' from 'not yours', which leads to enumeration of other teams' report identifiers and existence, negatively impacting the confidentiality of report metadata.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Return an identical 404/403 response for both 'does not exist' and 'not authorised', strip stack traces and claim dumps from error bodies, and record the differentiating detail server-side only.

**References:** CWE-209, CWE-203

### T21 - Report content persisting in browser or intermediary caches
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** low

A subsequent user of a shared or compromised workstation, with access to browser or intermediary caches that stored report responses, can recover report content without a valid token, which leads to disclosure of internal reports, negatively impacting their confidentiality.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Send `Cache-Control: no-store` and `Pragma: no-cache` on every report response, avoid persisting report data in the SPA's local storage or service worker cache, and clear in-memory state on logout and on idle timeout.

**References:** CWE-525, CWE-524

### T22 - Secret fetch only at start-up makes the service fail or run on stale credentials
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker or operational fault, with the ability to make the secret manager unreachable while secrets are only fetched at start-up, can prevent the report service from starting or force it to run on stale credentials, which leads to an outage of report access, negatively impacting availability.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Cache the last-known-good secret with a short lease and refresh in the background, tolerate secret-manager outages with retries and circuit breaking, define a rotation procedure that does not require a simultaneous restart, and alert on fetch failures and credential-version staleness.

**References:** CWE-703, CWE-400

### T23 - No stated backup or recovery arrangement for the reports database
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker or operator error, with the ability to corrupt or delete data in the managed PostgreSQL instance and no stated backup, point-in-time recovery or restore-testing arrangement, can destroy reports with no reliable recovery, which leads to permanent loss of internal reports, negatively impacting availability.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Enable automated backups with point-in-time recovery on the managed instance, restrict DROP/DELETE privileges to a controlled role, test restores on a schedule, and keep an off-account immutable copy of critical reports.

**References:** CWE-693

## Catalog gaps (OWASP pytm threat library)
48 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC03 | Subverting Environment Variable Values | Very High | Process, Lambda | 13 |
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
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
| AA03 | Exploitation of Trusted Credentials | High | Server | 21 |
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| DE04 | Audit Log Manipulation | High | Datastore | 268, 93 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |

*23 more in the JSON report.*
