# Threat model (STRIDE) - d2_sso_internal_tool.md

## System summary
A corporate internal reporting tool: staff use a browser SPA backed by a REST API; authentication is delegated entirely to the corporate OpenID Connect identity provider (JWT validated with RS256, exp/iss/aud), authorisation is a server-side team-claim vs owning-team check in the report service, reports live in managed PostgreSQL accessed only via parameterised queries, and the DB password plus export signing key come from a cloud secret manager at start-up. TLS everywhere and mTLS in the service mesh. The design states no audit logging, no token revocation, no rate limiting and no secret rotation.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Staff User | user | internet |
| SPA | single-page application | internet |
| Identity Provider | external OIDC provider | third-party |
| API | REST API | DMZ |
| Report Service | backend service | internal |
| PostgreSQL | managed database | internal |
| Cloud Secret Manager | secret store | third-party |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Staff User | SPA | report browsing actions, rendered report content | HTTPS | yes | yes |
| SPA | Identity Provider | OIDC authorisation request, state/nonce/redirect parameters, credentials entered at the IdP | HTTPS (OIDC) | yes | yes |
| Identity Provider | SPA | JWT responses, refresh tokens, signing keys (JWKS) | HTTPS (OIDC) | yes | yes |
| SPA | API | JWT bearer token, report requests | HTTPS | yes | yes |
| API | SPA | report content, signed export references | HTTPS | yes | yes |
| API | Report Service | JWT, caller team claim, report identifier | mTLS (service mesh) | yes | yes |
| Report Service | API | report data or signed export | mTLS (service mesh) | yes | yes |
| Report Service | PostgreSQL | parameterised SQL queries and internal report rows | TLS SQL | yes | yes |
| Cloud Secret Manager | Report Service | database password, export signing key | HTTPS API (start-up fetch) | yes | unknown |
| API | Identity Provider | JWKS public keys for signature validation | HTTPS | yes | yes |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Staff User"]
    n1["SPA"]
  end
  subgraph z1["third-party"]
    n2["Identity Provider"]
    n6["Cloud Secret Manager"]
  end
  subgraph z2["DMZ"]
    n3["API"]
  end
  subgraph z3["internal"]
    n4["Report Service"]
    n5["PostgreSQL"]
  end
  n0 -->|"report browsing actions, rendered report content (HTTPS)"| n1
  n1 -->|"OIDC authorisation request, state/nonce/redirect parameters, (HTTPS OIDC)"| n2
  n2 -->|"JWT responses, refresh tokens, signing keys JWKS (HTTPS OIDC)"| n1
  n1 -->|"JWT bearer token, report requests (HTTPS)"| n3
  n3 -->|"report content, signed export references (HTTPS)"| n1
  n3 -->|"JWT, caller team claim, report identifier (mTLS service mesh)"| n4
  n4 -->|"report data or signed export (mTLS service mesh)"| n3
  n4 -->|"parameterised SQL queries and internal report rows (TLS SQL)"| n5
  n6 -.->|"database password, export signing key (HTTPS API start-up fetch)"| n4
  n3 -->|"JWKS public keys for signature validation (HTTPS)"| n2
```

**Trust boundaries:** internet | DMZ (API); DMZ | internal service mesh; internal | database tier; internal | corporate identity provider; internal | cloud secret manager

## Assumptions
- The SPA is a browser public client and holds the JWT somewhere in JavaScript; the design does not say where.
- TLS to the database is server-authenticated only (mTLS is stated only 'between services'), so a rogue CA or DNS compromise of the DB endpoint is modelled rather than assumed away.
- SQL injection is discounted because the design states 'the service issues parameterised queries only'; DB threats target credential reach instead.
- No logging or audit store is named, so Repudiation is modelled on the process that makes the access decision.
- The design states no token revocation, secret rotation, idle timeout or rate limiting; those absences are the basis of the related threats.
- The SPA is assumed to keep or decode token claims client-side for UI gating, which is why claim tampering is modelled as a Tampering risk.
- Identity Provider and Cloud Secret Manager are third-party systems: only customer-controlled configuration, token handling and secret-material risks are in scope; provider-internal compromise is excluded.
- The report service is assumed read-mostly, so write-side DB threats focus on the shared credential.
- No language model or AI agent exists in this design, so OWASP LLM and Agentic fields are empty.
- No threat identified for API -&gt; SPA (Tampering): The response flow is read-only report content and signed export references carried over a TLS channel that detects modification in transit, and the security-relevant part (the export reference) is signed by the report service, so a modified payload cannot be turned into a usable alternate export. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for API -&gt; SPA (Information Disclosure): Report content is only released on this flow after a server-side ownership check on the caller's team claim, so the response is scoped to data the requesting staff member is already authorised to see. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for Report Service -&gt; API (Information Disclosure): The team-ownership decision is made inside the report service itself, so the data it hands back to the API is already restricted to the requesting caller's team and is not over-disclosed up the call chain. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for API -&gt; Identity Provider (Tampering): Algorithm-confusion or key-set modification cannot produce a token the API accepts, because only RS256 is allowed and the signature is checked against the provider's published keys while exp, iss and aud are verified on every request. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for API -&gt; Identity Provider (Information Disclosure): Only public key material is requested on this flow and it is carried over TLS, so there is no credential, token or report data to be disclosed to a network observer. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- Reason not accepted for SPA (Spoofing) (no sentence of the design backs it): There is no login form in the SPA to impersonate: it never collects or stores credentials, so a look-alike page cannot be used to harvest passwords and the SPA itself asserts no identity of its own.
- Reason not accepted for SPA (Repudiation) (no sentence of the design backs it): The SPA is only the browser-side rendering client; every action it performs is a request to the API carrying the staff member's identity-provider-issued JWT, so there is no server-side action of the SPA's own that could be denied.
- Reason not accepted for SPA (Denial of Service) (no sentence of the design backs it): The SPA is delivered as static browser content and runs no shared server-side process that an attacker could exhaust; availability of the data it renders depends on the API and the identity provider, where those threats are already recorded.
- Reason not accepted for SPA (Elevation of Privilege) (no sentence of the design backs it): Altering the client-side code or UI gives no privilege: the team-ownership decision is enforced on the server in the report service, not in the SPA.
- No threat identified for API (Tampering): The only security-relevant client-supplied input is the bearer token, whose signature and exp/iss/aud claims are verified on every request, and the report identifier that remains is constrained by the server-side team check, so a client cannot tamper its way to different data. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for API (Repudiation): Every request reaching the API carries a signed, per-user identity that is validated before any report is released, so there is no anonymous or shared-credential path at the API through which an unattributable report request could be made. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]
- No threat identified for API (Information Disclosure): All of the API's hops, inbound and outbound, are TLS-protected, so report content and bearer tokens are not exposed to a network observer on any leg. \[design: "All traffic, including calls between the API, the report service and the database, uses TLS."\]
- No threat identified for Report Service (Tampering): The report service holds no writable local state and reaches stored reports only through fixed parameterised statements, so request data cannot be shaped into a modification of the stored report rows. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for Report Service (Information Disclosure): The report service is itself the enforcement point for report ownership, so it does not return another team's report content to the API for a caller whose team claim does not match. \[design: "The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service."\]
- No threat identified for PostgreSQL (Denial of Service): The datastore is a provider-managed instance reached only by the report service using parameterised statements, and exhaustion through that single path is already recorded against the Report Service -&gt; PostgreSQL flow, so there is no separate element-level attack surface. \[design: "Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only."\]
- No threat identified for Cloud Secret Manager (Information Disclosure): The database password and export signing key exist only in the dedicated secret store and are not held in code, configuration files or the repository, so there is no other copy of the secret material in the design to be disclosed. \[design: "The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up."\]
- No threat identified for Cloud Secret Manager (Denial of Service): The application has no runtime interface to the secret store at all - the only interaction is a single start-up fetch - so an attacker has no in-design path to drive load against it; the availability risk of that one fetch is recorded on the Cloud Secret Manager -&gt; Report Service flow. \[design: "The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up."\]
- No threat identified for Identity Provider (Spoofing): A rogue or impersonated issuer cannot get tokens accepted, because the API checks the signature against the provider's published keys and validates the iss, aud and exp claims on every request, and only RS256 is accepted. \[design: "The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request."\]

## Checks by code
- Threat evidence found verbatim in the design: 44/44.
- STRIDE per element (Microsoft SDL, 2006): 40/58 applicable (element, category) cells have a threat, 14 more were explained away by the completeness pass.
  - without a threat: SPA (process) - Spoofing; SPA (process) - Repudiation; SPA (process) - Denial of Service; SPA (process) - Elevation of Privilege
- Structural rules (Threagile-style): 10/10 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 148/148.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Staff User | 1 | · | 1 | · | · | · | 2 |
| SPA | · | 1 | · | 1 | · | · | 2 |
| Identity Provider | · | · | 1 | · | · | · | 1 |
| API | 1 | · | · | · | 1 | 1 | 3 |
| Report Service | 1 | · | 1 | · | 1 | 1 | 4 |
| PostgreSQL | · | 1 | · | 1 | · | · | 2 |
| Cloud Secret Manager | · | 1 | · | · | · | · | 1 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | high | Repudiation | Report Service | Untracked report access in Report Service |
| T02 | 6 | high | Spoofing | API | Replay of a captured JWT against the API |
| T03 | 6 | high | Elevation of Privilege | Report Service | Coarse team claim grants whole-team report access |
| T04 | 6 | high | Information Disclosure | SPA | JWT exfiltration from the browser SPA |
| T05 | 6 | high | Denial of Service | API | Unbounded report requests exhaust the API |
| T06 | 6 | high | Spoofing | API -&gt; Identity Provider | JWKS substitution forges API-accepted tokens |
| T07 | 6 | high | Spoofing | Staff User | Phished staff credentials used to mint valid tokens |
| T08 | 3 | high | Tampering | Cloud Secret Manager -&gt; Report Service | Start-up secret fetch can be redirected to substitute the export signing key |
| T09 | 6 | medium | Information Disclosure | PostgreSQL | Shared database credential reads all teams' reports |
| T10 | 6 | medium | Tampering | PostgreSQL | Report rows altered through the service DB credential |
| T11 | 3 | medium | Spoofing | Report Service | Export signing key abused to forge signed exports |
| T12 | 3 | medium | Tampering | Cloud Secret Manager | Secret substitution in the Cloud Secret Manager |
| T13 | 4 | medium | Information Disclosure | Cloud Secret Manager -&gt; Report Service | Long-lived DB password and signing key in process memory |
| T14 | 3 | medium | Elevation of Privilege | API -&gt; Report Service | Mesh workload impersonates the API towards Report Service |
| T15 | 4 | medium | Denial of Service | Report Service | Start-up secret fetch as a single point of failure |
| T16 | 4 | medium | Spoofing | Identity Provider -&gt; SPA | OIDC code or token interception for the public SPA client |
| T17 | 4 | medium | Tampering | SPA | Report content injection alters what staff see in the SPA |
| T18 | 3 | medium | Elevation of Privilege | API | API relies solely on Report Service for authorisation |
| T19 | 3 | medium | Information Disclosure | Report Service -&gt; PostgreSQL | Database TLS interception by a rogue certificate |
| T20 | 4 | medium | Tampering | SPA -&gt; Identity Provider | Authorisation request parameter tampering in the OIDC redirect |
| T21 | 2 | medium | Information Disclosure | SPA -&gt; API | Bearer token leakage from the SPA to API channel |
| T22 | 2 | medium | Repudiation | Identity Provider | Deprovisioned staff retain report access at the Identity Provider |
| T23 | 4 | medium | Spoofing | Staff User -&gt; SPA | Shared-workstation session reuse on the SPA |
| T24 | 2 | medium | Tampering | Report Service -&gt; API | Report content altered between Report Service and API |
| T25 | 3 | medium | Tampering | SPA -&gt; API | Identifier substitution in SPA to API requests |
| T26 | 3 | medium | Tampering | API -&gt; Report Service | Team claim rewritten on the API to Report Service hop |
| T27 | 4 | medium | Information Disclosure | API -&gt; Report Service | JWT exposed in mesh telemetry between API and Report Service |
| T28 | 3 | medium | Information Disclosure | SPA -&gt; Identity Provider | Credential harvesting on the SPA to IdP sign-in path |
| T29 | 4 | medium | Denial of Service | Cloud Secret Manager -&gt; Report Service | No retry or cached fallback when the secret store is unavailable at start-up |
| T30 | 4 | medium | Denial of Service | API -&gt; Identity Provider | Attacker-chosen key ids force repeated JWKS fetches from the identity provider |
| T31 | 4 | medium | Repudiation | Staff User | No record of which staff member read or exported a report |
| T32 | 2 | low | Tampering | Identity Provider -&gt; SPA | Client-side token claim tampering in the SPA |
| T33 | 2 | low | Information Disclosure | Identity Provider -&gt; SPA | Token material retained in client-side storage and telemetry |
| T34 | 2 | low | Denial of Service | API -&gt; SPA | Unbounded report responses exhaust the SPA |
| T35 | 2 | low | Tampering | Report Service -&gt; PostgreSQL | SQL statements rewritten on the database connection |
| T36 | 2 | low | Denial of Service | Report Service -&gt; PostgreSQL | Connection pool exhaustion against PostgreSQL |
| T37 | 2 | low | Denial of Service | API -&gt; Report Service | Report Service saturation stalls the API |
| T38 | 2 | low | Denial of Service | Report Service -&gt; API | Hanging Report Service response exhausts API workers |
| T39 | 2 | low | Denial of Service | SPA -&gt; API | Authenticated request flooding from the SPA |
| T40 | 2 | low | Denial of Service | Identity Provider -&gt; SPA | Identity Provider dependency outage blocks all report access |
| T41 | 1 | low | Denial of Service | SPA -&gt; Identity Provider | Redirect-loop lockout against the corporate IdP |
| T42 | 2 | low | Tampering | Staff User -&gt; SPA | Client-side modification of report data before export |
| T43 | 2 | low | Information Disclosure | Staff User -&gt; SPA | Report residue left in the browser on shared workstations |
| T44 | 2 | low | Denial of Service | Staff User -&gt; SPA | Client-driven refetch storm from the SPA |

### T01 - Untracked report access in Report Service
**STRIDE:** Repudiation · **Likelihood:** high · **Impact:** high · **Severity:** high

A staff user with a valid IdP token and a matching team claim can read internal reports and later deny it, because no access record is produced, leading to unattributable disclosure of internal reports.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Emit a structured audit event per decision in the Report Service (sub, team claim, report id, timestamp, allow/deny) to a write-once log store and alert on deny spikes.

**References:** CWE-778, CWE-223, ASVS-16.1.1

### T02 - Replay of a captured JWT against the API
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An external attacker holding a staff JWT can replay it to the API until exp elapses, since only signature/exp/iss/aud are checked and no revocation or binding is described, leading to impersonation of the staff user.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Use short-lived access tokens, check jti/nbf plus an introspection or revocation list, and require sender-constrained tokens (DPoP or mTLS-bound) or a BFF session cookie.

**References:** CWE-294, CWE-613, CAPEC-60, ASVS-9.1.1

### T03 - Coarse team claim grants whole-team report access
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor who can add a user to another team in the IdP can read every report owned by that team, because the single team claim is the only signal, leading to unauthorised cross-team disclosure.

> Design evidence: Each report has an owning team.

**Mitigation:** Authorise on fine-grained per-report scopes rather than a single team string, require approval plus periodic access review for IdP group changes, and alert on first-time team access.

**References:** CWE-863, CWE-269, CAPEC-122, ASVS-8.2.1

### T04 - JWT exfiltration from the browser SPA
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who gets script running in a staff browser (injected report content, extension, shared machine) can read the token the SPA holds, leading to theft of the staff user's identity and their team's reports.

> Design evidence: The tool has no login form and stores no credentials.

**Mitigation:** Keep tokens out of JavaScript using a backend-for-frontend with HttpOnly/Secure/SameSite cookies, enforce a strict CSP, and sanitise report content before rendering.

**References:** CWE-522, CWE-79, CAPEC-63, ASVS-3.4.1

### T05 - Unbounded report requests exhaust the API
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** high

An unauthorised external user with a network path to the public REST API can flood report requests because no rate limit or query cap is described, leading to unavailability of internal reporting.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Apply per-caller rate limits and quotas at the API edge, cap page size, and add statement timeouts plus bounded connection pools in the Report Service.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-2.4.1

### T06 - JWKS substitution forges API-accepted tokens
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who can poison the API's cached JWKS (DNS or CA compromise, or `kid` handling flaws) can supply their own signing key, because keys are fetched from a URL chosen by the design, leading to forged tokens being accepted as valid.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Pin the discovery/JWKS host, pin the expected issuer and key thumbprints, cache keys with a validated refresh path, reject unknown `kid` values, and never accept keys embedded in the token.

**References:** CWE-347, CWE-295, CAPEC-248, ASVS-9.2.1

### T07 - Phished staff credentials used to mint valid tokens
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who phishes or password-sprays a staff member at the corporate IdP can obtain a genuine token, since the API trusts any IdP-issued token with the right claims, leading to impersonation of staff across the whole tool.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Require phishing-resistant MFA (FIDO2/passkeys) at the IdP for this application, enforce conditional access by device posture, and monitor for impossible-travel and token anomaly signals.

**References:** CWE-307, CAPEC-98, ASVS-6.3.1

### T08 - Start-up secret fetch can be redirected to substitute the export signing key
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** high

The report service obtains both the database password and the export signing key from the cloud secret manager in a single start-up fetch and then trusts that value for the life of the process. A tampered fetch response (compromised store credential, redirected or spoofed secret-manager endpoint, or silently changed secret version) hands the service an attacker-chosen signing key, so exports can be signed with a key the attacker holds, or an attacker-chosen database credential, and the service has no secondary integrity check to notice.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Pin the secret-manager endpoint to a trusted CA/hostname, fetch versioned or checksum-verified secret values, keep the signing key in an HSM/KMS-backed sign operation rather than retrieving raw key material, rotate keys, and fail closed if the fetched value does not match the expected version identifier.

**References:** CWE-345, CWE-494, CWE-522

### T09 - Shared database credential reads all teams' reports
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** medium

An attacker who obtains the report service's DB password can read every team's reports directly because that credential reaches the whole database and no row-level security is described, leading to disclosure of all internal reports.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Enable PostgreSQL row-level security keyed to the caller's team, use a least-privilege read-only role, and switch to short-lived IAM database auth with rotation.

**References:** CWE-250, CWE-566, CAPEC-545, ASVS-14.2.1

### T10 - Report rows altered through the service DB credential
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** medium

An attacker or insider holding the service DB credential can modify or delete report rows with no authorisation check in the path, leading to falsified internal reports served to every team.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Grant the service role SELECT-only where writes are not needed, require a separate audited write role, and version reports with integrity hashes plus DML audit logging.

**References:** CWE-732, CWE-285, CAPEC-122, ASVS-8.2.1

### T11 - Export signing key abused to forge signed exports
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who obtains the export signing key can mint exports downstream consumers treat as genuine, leading to spoofed official reports attributed to the company.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Sign exports with a KMS/HSM-resident asymmetric key, embed issuer, export id, timestamp and expiry in the signed payload, and publish a key-rotation and revocation procedure.

**References:** CWE-321, CWE-522, CAPEC-545, ASVS-11.1.1

### T12 - Secret substitution in the Cloud Secret Manager
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A principal with write access to the secret manager can replace the DB password or signing key so the service starts with attacker-chosen material, leading to hijacked DB sessions or forged exports.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Limit secret write permission to a break-glass role, enable versioning and automatic rotation, verify a pinned key fingerprint at start-up, and alert on any secret version change.

**References:** CWE-732, CWE-345, CAPEC-122, ASVS-13.3.1

### T13 - Long-lived DB password and signing key in process memory
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who reads the service environment, a heap dump or verbose start-up logs can recover the DB password and signing key fetched once at start-up, leading to full database and export compromise.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Inject secrets via workload identity into memory only, redact them from all log paths, prefer short-lived IAM database tokens, and rotate on a schedule.

**References:** CWE-532, CWE-312, ASVS-14.2.1

### T14 - Mesh workload impersonates the API towards Report Service
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor who can run a workload with a mesh identity or exploit a permissive mesh policy can call the Report Service directly, because service identity is the only gate and the forwarded claim is trusted, leading to cross-team report access.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Add mesh authorisation policies restricting Report Service ingress to the API identity, and re-validate the JWT signature and team claim inside the Report Service.

**References:** CWE-287, CWE-863, CAPEC-233, ASVS-8.3.1

### T15 - Start-up secret fetch as a single point of failure
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker able to exhaust the secret manager quota, or a transient outage, can block every instance restart because credentials are fetched only at start-up, leading to unavailability of reporting.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Cache the last good secret with a grace period, add retry with backoff, and run multiple replicas so a restart storm is absorbed.

**References:** CWE-703, CWE-1188, ASVS-13.3.1

### T16 - OIDC code or token interception for the public SPA client
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who can manipulate the redirect URI or intercept the authorisation response can obtain a staff token, because no PKCE, redirect allow-list or state/nonce handling is described, leading to staff impersonation.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Require authorisation code flow with PKCE and strict state/nonce validation, register exact redirect URIs, and forbid implicit-flow responses.

**References:** CWE-346, CWE-352, CAPEC-62, ASVS-10.2.1

### T17 - Report content injection alters what staff see in the SPA
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious internal actor who can influence stored report content can inject markup rendered by the SPA, changing figures shown to other staff, leading to fraudulent internal reporting.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Render report fields as text, allow-list sanitise any rich rendering, apply a CSP that blocks inline script, and verify content integrity at read time.

**References:** CWE-79, CWE-116, CAPEC-63, ASVS-1.2.1

### T18 - API relies solely on Report Service for authorisation
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who finds any API path reaching report data without the report service's check (new route, cached response, error path) can read other teams' reports, because the API performs no authorisation, leading to cross-team disclosure.

> Design evidence: the check is made on the server in the report service

**Mitigation:** Enforce the team-claim check in the API as well (defence in depth), deny by default at the gateway for report routes, and add cross-team contract tests expecting 403.

**References:** CWE-863, CWE-602, CAPEC-122, ASVS-8.3.1

### T19 - Database TLS interception by a rogue certificate
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can redirect the DB endpoint or present a certificate from a trusted-but-compromised CA can intercept the TLS session, since only one-way TLS is stated for the database link, leading to disclosure of all report rows in transit.

> Design evidence: All traffic, including calls between the API, the report service and the database, uses TLS.

**Mitigation:** Enforce verify-full TLS with a pinned CA bundle for the database, add mutual TLS or IAM token auth for the DB connection, and monitor for certificate changes.

**References:** CWE-295, CWE-297, CAPEC-94, ASVS-12.1.1

### T20 - Authorisation request parameter tampering in the OIDC redirect
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who can alter authorisation request parameters in the browser (redirect_uri, scope, prompt) can steer the code to an attacker endpoint, because the design specifies no request-parameter validation on the client, leading to token theft for the victim's identity.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Build the authorisation request server-side or from signed configuration, validate the response `iss`, `aud`, `state` and `nonce`, and validate the redirect URI before navigating.

**References:** CWE-601, CWE-352, CAPEC-62, ASVS-10.2.1

### T21 - Bearer token leakage from the SPA to API channel
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker with access to proxy logs, browser history or analytics can recover the bearer token sent on every request, because the design places the JWT in the request rather than a protected session, leading to token replay and report disclosure.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Send the token only in the Authorization header (never query strings), disable token logging in gateways and APM, and shorten token lifetime with refresh rotation.

**References:** CWE-598, CWE-532, ASVS-14.3.1

### T22 - Deprovisioned staff retain report access at the Identity Provider
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** medium

A leaver or compromised account holder can keep using a still-valid refresh token because the API never consults the IdP for revocation, leading to continued access to internal reports after deprovisioning.

> Design evidence: The tool has no login form and stores no credentials.

**Mitigation:** Drive session lifetime from IdP-side revocation (introspection or back-channel logout), shorten refresh token lifetime, and force re-authentication for report access after HR offboarding events.

**References:** CWE-613, CWE-672, ASVS-9.1.1

### T23 - Shared-workstation session reuse on the SPA
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A later user of a shared or unattended workstation can continue an authenticated SPA session because no idle timeout, re-authentication or explicit logout is described, leading to disclosure of internal reports to an unauthorised person.

> Design evidence: The tool has no login form and stores no credentials.

**Mitigation:** Enforce short idle and absolute session timeouts with silent re-auth via the IdP, clear client state on logout and token expiry, and display an active-session indicator.

**References:** CWE-613, CWE-384, ASVS-7.1.1

### T24 - Report content altered between Report Service and API
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** medium

A malicious internal actor or compromised Report Service can alter report content on the response path so the API serves falsified figures, because the API is described as a pass-through with no integrity check on what it receives, leading to staff acting on fabricated reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Have the Report Service sign report payloads and verify the signature and schema in the API, and log a hash of each served report for later reconciliation.

**References:** CWE-345, CWE-494, ASVS-2.2.1

### T25 - Identifier substitution in SPA to API requests
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can modify requests from a staff browser can substitute the report identifier or any team parameter the UI sends, because the design places authorisation solely on the server-side team comparison, leading to attempted cross-team reads that depend on that single check.

> Design evidence: Each report has an owning team.

**Mitigation:** Derive the team from the verified token only (never from request parameters), validate identifiers as opaque UUIDs, and alert on any request whose body carries a team value.

**References:** CWE-639, CWE-472, CAPEC-88, ASVS-8.3.1

### T26 - Team claim rewritten on the API to Report Service hop
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can compromise a mesh sidecar or terminate mTLS can rewrite the forwarded team claim, because the Report Service trusts the claim arriving over the mesh instead of re-deriving it from the token, leading to cross-team report access.

> Design evidence: The service mesh enforces mutual TLS between services.

**Mitigation:** Forward the original JWT and re-verify it in the Report Service, and restrict mesh identity and attestation so only the API workload can present that identity.

**References:** CWE-345, CWE-306, CAPEC-94, ASVS-9.2.1

### T27 - JWT exposed in mesh telemetry between API and Report Service
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An operator or attacker with access to mesh telemetry, request logs or distributed traces can read bearer tokens and report identifiers in plaintext, because the JWT is forwarded internally with no redaction described, leading to session hijacking from monitoring systems.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Redact Authorization headers at the sidecar and APM layer, sample traces without headers, and propagate only an internal opaque reference instead of the raw JWT.

**References:** CWE-532, CWE-200, ASVS-14.3.1

### T28 - Credential harvesting on the SPA to IdP sign-in path
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who injects script into the SPA page can present a look-alike credential prompt on the redirect path, because credentials are entered at the IdP in a browser context the SPA controls, leading to harvesting of corporate credentials.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Enforce a CSP with frame-ancestors and no inline script, forbid credential collection in the SPA origin, and require FIDO2/passkeys so a harvested password is not sufficient.

**References:** CWE-79, CAPEC-98, ASVS-1.2.1

### T29 - No retry or cached fallback when the secret store is unavailable at start-up
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The report service cannot serve or sign anything until the start-up fetch from the third-party secret store succeeds, and the design states no retry, caching or degraded mode. An outage, quota exhaustion or throttling at the secret store therefore turns into a full outage of report reading and export for all staff, and a crash-loop of the service keeps it down after the store recovers.

> Design evidence: The database password and the key used to sign exports are stored in the cloud secret manager and are fetched at start-up.

**Mitigation:** Retry the fetch with exponential backoff, cache the last-known-good secret in memory for the process lifetime with periodic refresh, run several replicas so one failed start is not fatal, and gate readiness on a successful fetch.

**References:** CWE-754, CWE-703

### T30 - Attacker-chosen key ids force repeated JWKS fetches from the identity provider
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Every request is validated against keys fetched from the identity provider, and the design states no caching, negative caching or rate limit on those lookups. A caller can send RS256 tokens carrying unknown `kid` values and drive a fetch per request, exhausting the API's outbound connections or getting the API throttled or blocked by the identity provider, after which genuinely authenticated staff can no longer be validated.

> Design evidence: The API receives a JWT issued by the identity provider and validates the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud` claims on every request.

**Mitigation:** Cache the JWKS with a TTL and refresh it in the background, negatively cache unknown key ids for a bounded period, cap outbound JWKS fetches per minute with a circuit breaker that falls back to the cached key set, and alert on key-fetch anomalies.

**References:** CWE-770, CWE-400

### T31 - No record of which staff member read or exported a report
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Report release is decided per caller from the JWT team claim, but the design records nothing about which staff member read or exported which report. A staff member who opens or exports a confidential report can deny having done so, and there is no audit source that can reconstruct the access, so a leak of exported report content cannot be attributed to the account that produced it.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team; the check is made on the server in the report service.

**Mitigation:** Emit an append-only audit event for every report read and export containing the JWT subject, team claim, report identifier, timestamp and outcome, ship it to a store the application cannot rewrite, and alert on unusual access or export volume per user.

**References:** CWE-778, CWE-223

### T32 - Client-side token claim tampering in the SPA
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** low · **Severity:** low

An attacker with script in the staff browser can rewrite token claims used by the SPA for display and menu gating, so staff see report references they are not entitled to, leading to misleading authorisation feedback and social-engineering attempts against the API.

> Design evidence: the check is made on the server in the report service

**Mitigation:** Never derive UI entitlement from unverified token contents; verify signatures or use server-provided entitlement responses, and treat all client claims as untrusted display hints.

**References:** CWE-602, CWE-345, ASVS-1.2.1

### T33 - Token material retained in client-side storage and telemetry
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker with access to browser storage, crash reports or client-side monitoring can recover the token response material because the SPA keeps tokens on the client with no storage protection described, leading to disclosure of staff credentials.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Keep tokens server-side (BFF), exclude token material from client error reporting and session replay tools, and set short token lifetimes.

**References:** CWE-312, CWE-532, ASVS-3.4.1

### T34 - Unbounded report responses exhaust the SPA
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** low · **Severity:** low

An attacker able to request very large reports can force unbounded API responses into the browser, because no maximum page size or response cap is described, leading to client memory exhaustion and unusable reporting sessions.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Enforce server-side maximum page size and response byte limits, paginate with cursors, and stream large exports through a bounded download endpoint.

**References:** CWE-770, CWE-400, ASVS-2.4.1

### T35 - SQL statements rewritten on the database connection
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker who can terminate the DB connection at a rogue endpoint can rewrite statements in transit, because the design states only that the link uses TLS and no client-side certificate pinning or mTLS to the database is described, leading to corrupted report data.

> Design evidence: All traffic, including calls between the API, the report service and the database, uses TLS.

**Mitigation:** Require verify-full TLS with a pinned CA, restrict DB network access to the cluster egress identity, and enable database-side statement audit logging to detect unexpected DML.

**References:** CWE-297, CWE-345, ASVS-12.1.1

### T36 - Connection pool exhaustion against PostgreSQL
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** low · **Severity:** low

An attacker or buggy client that opens many concurrent report queries can exhaust the database connection pool, because no pooling cap or statement timeout is described, leading to reporting outages across teams.

> Design evidence: Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.

**Mitigation:** Bound the connection pool per replica, set statement_timeout and lock_timeout on the service role, and add DB connection headroom alerts.

**References:** CWE-770, CWE-400, CAPEC-130, ASVS-2.4.1

### T37 - Report Service saturation stalls the API
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker able to flood the authenticated report path can saturate the fixed internal call capacity, because no timeout, bulkhead or concurrency limit is described for the API to Report Service hop, leading to the whole reporting API stalling.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Set request timeouts and circuit breakers on the API to Report Service hop, add per-caller concurrency limits, and autoscale the Report Service on queue depth.

**References:** CWE-400, CWE-770, ASVS-2.4.1

### T38 - Hanging Report Service response exhausts API workers
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A slow or wedged Report Service can hold API worker threads indefinitely because no response timeout is described, leading to API-wide unavailability even for callers whose reports live elsewhere.

> Design evidence: The API returns a report only if the caller's team claim matches the owning team.

**Mitigation:** Apply strict client-side timeouts and retry budgets on the API's calls to the Report Service, isolate worker pools per downstream, and shed load at the gateway.

**References:** CWE-400, CWE-1088, ASVS-2.4.1

### T39 - Authenticated request flooding from the SPA
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** low · **Severity:** low

An authenticated attacker can send oversized or rapid-fire report requests because the design states no payload or quota limit on the authenticated path, leading to resource exhaustion and cost growth in the API and database.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Enforce request size limits and per-token quotas at the gateway, and alert on cost and query-rate anomalies per identity.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-2.4.1

### T40 - Identity Provider dependency outage blocks all report access
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker or an outage that makes token issuance fail leaves every staff session unusable, because sign-in is wholly delegated and no fallback or cached authorisation exists, leading to unavailability of internal reporting.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Document the IdP as a hard dependency in the availability budget, keep token lifetimes and refresh windows sized for short IdP outages, and monitor IdP error rates with alerting.

**References:** CWE-1188, CWE-703, ASVS-13.3.1

### T41 - Redirect-loop lockout against the corporate IdP
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** low · **Severity:** low

An attacker who can force the SPA into repeated authorisation redirects (state invalidation loops, malicious links) can make staff hit IdP throttling and lockout thresholds, leading to denial of access to the reporting tool.

> Design evidence: Sign-in is delegated entirely to the corporate identity provider (OpenID Connect).

**Mitigation:** Rate-limit authorisation redirects initiated by the client, bound retry attempts with backoff, and monitor IdP lockout metrics per user.

**References:** CWE-400, CWE-307, ASVS-10.2.1

### T42 - Client-side modification of report data before export
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** low · **Severity:** low

A staff user who edits client state or local storage in the browser can alter the report data displayed to themselves before exporting it, because the SPA is the only rendering authority, leading to falsified figures in decisions or exports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Generate exports and signed copies server-side from the database view rather than from client state, and mark client-rendered views as non-authoritative.

**References:** CWE-472, CWE-602, ASVS-2.2.1

### T43 - Report residue left in the browser on shared workstations
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** low

Internal report content left in browser cache, history or auto-complete on a shared workstation can be read by the next user, because the design describes no client-side data retention control, leading to disclosure of internal reports.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Clear report state and local storage on logout or token expiry, avoid persisting report payloads client-side, and set no-store caching on report responses.

**References:** CWE-525, CWE-200, ASVS-14.1.1

### T44 - Client-driven refetch storm from the SPA
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** low · **Severity:** low

A staff user who repeatedly reloads large reports from a slow link can saturate their own client and the API path, because no client throttling or pagination default is described, leading to degraded reporting for that user and cost growth.

> Design evidence: Staff of the company use a single-page application backed by a REST API to read internal reports.

**Mitigation:** Default to paginated report views with a small page size, debounce client refetches, and cache read-only report pages at the API edge with short TTLs.

**References:** CWE-400, CWE-770, ASVS-2.4.1

## Catalog gaps (OWASP pytm threat library)
40 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC03 | Subverting Environment Variable Values | Very High | Process, Lambda | 13 |
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP05 | Command Line Execution through SQL Injection | Very High | Server | 108 |
| INP06 | SQL Injection through SOAP Parameter Tampering | Very High | Server | 110 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| DE04 | Audit Log Manipulation | High | Datastore | 268, 93 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |
| INP03 | Server Side Include (SSI) Injection | High | Server | 101 |
| INP04 | HTTP Request Splitting | High | Server | 105 |
| INP08 | Format String Injection | High | Lambda, Process, Server | 135 |
| INP09 | LDAP Injection | High | Server | 136 |
| INP11 | Relative Path Traversal | High | Server | 139 |
| INP12 | Client-side Injection-induced Buffer Overflow | High | Lambda, Process | 14 |

*15 more in the JSON report.*
