# Threat model (STRIDE) - d3_api_service.md

## System summary
A partner-facing REST API (v2) that lets third-party partner systems create and query shipments. Partners authenticate with a static API key plus a bearer JWT signed with HS256. The design states that tokens never expire, that the signing key lives in the main repository and is shared by every environment, that the API accepts whatever algorithm the token header names, that API keys are stored as unsalted MD5 hashes, that shipment search formats the partner's filter string directly into SQL, and that any valid token may read any shipment by id. Transport is HTTPS for partners but plain HTTP between services inside the cluster. The analysis covers the Partner System, the Partner API, the Partner Database, the Internal Services the API calls, and the shared Signing Key Configuration.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Partner System | third-party partner application | partner organisation (internet) |
| Partner API | REST API service | internet-facing (DMZ) |
| Partner Database | relational database storing shipments and API key hashes | internal data tier |
| Internal Services | backend cluster services called by the API | internal cluster |
| Signing Key Configuration | configuration file / secret store in the main repository | source repository and shared configuration |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Partner System | Partner API | bearer JWT, static API key, shipment creation payload and search filter string | HTTPS | yes | yes |
| Partner API | Partner System | issued JWT, shipment records and search results | HTTPS | yes | yes |
| Partner API | Partner Database | SQL statement built from the partner filter string, shipment records for insert | SQL over TCP | yes | unknown |
| Partner Database | Partner API | shipment rows, API key hashes | SQL over TCP | yes | unknown |
| Partner API | Signing Key Configuration | HS256 signing key read at startup/deploy | config file load from repository | yes | unknown |
| Partner API | Internal Services | bearer token, shipment request and identifiers | HTTP | yes | no |
| Internal Services | Partner API | shipment data and status responses | HTTP | yes | no |

```mermaid
flowchart LR
  subgraph z0["partner organisation internet"]
    n0["Partner System"]
  end
  subgraph z1["internet-facing DMZ"]
    n1["Partner API"]
  end
  subgraph z2["internal data tier"]
    n2["Partner Database"]
  end
  subgraph z3["internal cluster"]
    n3["Internal Services"]
  end
  subgraph z4["source repository and shared configuration"]
    n4["Signing Key Configuration"]
  end
  n0 -->|"bearer JWT, static API key, shipment creation payload and se (HTTPS)"| n1
  n1 -->|"issued JWT, shipment records and search results (HTTPS)"| n0
  n1 -.->|"SQL statement built from the partner filter string, shipment (SQL over TCP)"| n2
  n2 -.->|"shipment rows, API key hashes (SQL over TCP)"| n1
  n1 -.->|"HS256 signing key read at startup/deploy (config file load from repository)"| n4
  n1 -.->|"bearer token, shipment request and identifiers (HTTP)"| n3
  n3 -.->|"shipment data and status responses (HTTP)"| n1
```

**Trust boundaries:** internet | cluster (Partner System to Partner API); partner organisation | our organisation; application layer | data tier (Partner API to Partner Database); application code | source repository and shared configuration (Partner API to Signing Key Configuration); service-to-service inside the cluster (Partner API to Internal Services)

## Assumptions
- The Partner API is reachable from the internet by all partner organisations; no API gateway, WAF or rate limiter is described.
- The Partner Database is a single shared relational database used by the API with one credential; encryption at rest and per-tenant row isolation are not described, so they are not assumed.
- The main repository and config/settings.py are readable and writable by all developers and CI jobs and are deployed to every environment.
- No per-request audit trail or request signing is described; provenance of a shipment action rests only on the bearer token.
- Internal Services is a placeholder for the backend cluster services the Partner API calls; its internal behaviour is not described.
- Data stores are assessed for Tampering, Information Disclosure and Denial of Service only, and external entities for Spoofing and Repudiation only, per the modelling convention; the absence of other categories is by convention, not an oversight.
- Tampering and information disclosure for Internal Services are assessed on the two data flows to and from it (T09, T11) rather than duplicated as component threats.
- Tampering on the Partner API -&gt; Partner Database flow is assessed as T06 on the Partner API, where the injectable query is built.
- The Partner System &lt;-&gt; Partner API flows are stated to use HTTPS, so no eavesdropping threat is raised on those paths; residual risk there is token replay (T05) and static key loss (T08).
- Transport encryption to the Partner Database and the configuration source is not stated (unknown); no plaintext-eavesdropping threat is claimed for those two paths.
- Denial of service against the Signing Key Configuration is assessed once (T21) rather than separately for tampering and availability loss.
- No threat identified for Partner System -&gt; Partner API (Tampering): The partner-facing call is carried over TLS, so the request payload and credentials cannot be altered in transit by a third party on the path. \[design: "The API is served over HTTPS."\]
- Reason not accepted for Partner System -&gt; Partner API (Information Disclosure) (no sentence of the design backs it): The bearer token, static API key and payload on this inbound flow are protected in transit by TLS.
- No threat identified for Partner API -&gt; Partner System (Tampering): The issued JWT, shipment records and search results are protected in transit over TLS, so the response cannot be modified on the path; the authorisation gap is modelled on the API itself. \[design: "The API is served over HTTPS."\]
- No threat identified for Partner API -&gt; Partner System (Information Disclosure): The issued JWT and shipment records leave the service over TLS, so they are not readable on the wire; the missing per-caller authorisation is recorded against the API. \[design: "The API is served over HTTPS."\]
- No threat identified for Partner Database -&gt; Partner API (Tampering): Partner-controlled input only reaches the database on the outgoing query flow; this return flow carries stored rows and key hashes, so there is no partner write path to tamper with here. \[design: "Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters."\]
- Reason not accepted for Partner Database -&gt; Partner API (Information Disclosure) (no sentence of the design backs it): The only credential material moving on this flow is stored hashes rather than plaintext API keys, and the row-level exposure to callers is the API's authorisation gap already recorded.
- No threat identified for Partner Database -&gt; Partner API (Denial of Service): Rows move here only in answer to a query the API itself issued, so response volume is fixed by the outgoing query flow rather than by anything a partner addresses to this path. \[design: "A REST API lets partner systems create and query shipments."\]
- No threat identified for Partner API -&gt; Signing Key Configuration (Tampering): The signing key is a static value defined in a repository file that the API only reads at startup or deploy, so partner traffic has no write path into this flow. \[design: "The signing key is defined in `config/settings.py` in the main repository so that all environments share it."\]
- No threat identified for Partner API -&gt; Signing Key Configuration (Information Disclosure): The key is a fixed repository value loaded into the process rather than data exchanged with a caller; its exposure is the repository-wide sharing already recorded at the configuration element. \[design: "The signing key is defined in `config/settings.py` in the main repository so that all environments share it."\]
- Reason not accepted for Partner API -&gt; Signing Key Configuration (Denial of Service) (no sentence of the design backs it): This flow is a local configuration read performed at startup or deploy, with no runtime request path a partner can drive to exhaust it.

## Checks by code
- Threat evidence found verbatim in the design: 31/31.
- STRIDE per element (Microsoft SDL, 2006): 31/41 applicable (element, category) cells have a threat, 7 more were explained away by the completeness pass.
  - without a threat: Partner System -&gt; Partner API (flow) - Information Disclosure; Partner Database -&gt; Partner API (flow) - Information Disclosure; Partner API -&gt; Signing Key Configuration (flow) - Denial of Service
- Structural rules (Threagile-style): 8/9 met.
  - unencrypted-communication (CWE-319) on Partner Database -&gt; Partner API: expected a Information Disclosure or Tampering threat; the flow carries shipment rows, API key hashes and the design does not say if it is encrypted
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 93/95.
  - not found (invented?): ASVS-5.3.4 (T03), ASVS-2.10.4 (T08)

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Partner System | 1 | · | 1 | · | · | · | 2 |
| Partner API | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| Partner Database | · | 1 | · | 1 | 1 | · | 3 |
| Internal Services | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| Signing Key Configuration | · | 1 | · | 1 | 1 | · | 3 |

**Still unaddressed after the completeness pass:** Partner Database -&gt; Partner API; Partner API -&gt; Signing Key Configuration

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | critical | Elevation of Privilege | Partner API | JWT algorithm confusion allows forged tokens |
| T02 | 6 | critical | Information Disclosure | Signing Key Configuration | Signing key shared across all environments in the main repository |
| T03 | 9 | critical | Information Disclosure | Partner API -&gt; Partner Database | SQL injection in shipment search exposes every partner's data |
| T04 | 9 | critical | Information Disclosure | Partner API | Missing object-level authorization lets any partner read any shipment |
| T05 | 6 | high | Spoofing | Partner API | Non-expiring bearer tokens allow indefinite replay |
| T06 | 6 | high | Tampering | Partner API | SQL injection allows tampering with shipment records |
| T07 | 6 | high | Information Disclosure | Partner Database | Unsalted MD5 API-key hashes are recoverable offline |
| T08 | 6 | high | Spoofing | Partner System | Static partner API keys enable long-term impersonation |
| T09 | 6 | high | Information Disclosure | Partner API -&gt; Internal Services | Plain HTTP between services exposes bearer tokens and shipment data |
| T10 | 6 | high | Tampering | Signing Key Configuration | Repository write access can replace the shared signing key |
| T11 | 6 | high | Denial of Service | Partner System -&gt; Partner API | Never-expiring partner tokens allow unlimited replay flooding of the partner endpoint |
| T12 | 9 | high | Tampering | Partner API -&gt; Partner Database | Injected SQL in the filter string can rewrite or delete shipment rows on the way to the database |
| T13 | 6 | high | Tampering | Partner API -&gt; Internal Services | Cleartext intra-cluster HTTP lets a workload rewrite forwarded tokens and shipment requests |
| T14 | 6 | high | Information Disclosure | Internal Services -&gt; Partner API | Shipment data and status responses return over plain HTTP inside the cluster |
| T15 | 6 | high | Tampering | Internal Services | Backend services accept unauthenticated cluster requests and trust caller-supplied shipment state |
| T16 | 9 | high | Information Disclosure | Internal Services | Backend services return shipment data for any identifier without ownership checks |
| T17 | 2 | medium | Tampering | Internal Services -&gt; Partner API | On-path attacker can tamper with plaintext internal responses |
| T18 | 3 | medium | Tampering | Partner Database | Database write access allows replacement of API-key hashes |
| T19 | 6 | medium | Denial of Service | Partner API | Unbounded search filters exhaust API capacity |
| T20 | 4 | medium | Denial of Service | Partner Database | Adversarial filters saturate the shared database |
| T21 | 4 | medium | Repudiation | Partner API | Shared signing key prevents attributing actions to an environment |
| T22 | 4 | medium | Repudiation | Partner System | Actions under one static partner key cannot be attributed |
| T23 | 4 | medium | Spoofing | Internal Services | Cluster workloads can impersonate the Partner API to Internal Services |
| T24 | 4 | medium | Elevation of Privilege | Internal Services | Compromised low-privilege workload can pivot to Internal Services |
| T25 | 4 | medium | Denial of Service | Internal Services | Internal endpoints can be flooded from any cluster workload |
| T26 | 4 | medium | Denial of Service | Partner API -&gt; Partner System | Unbounded result sets returned to partners exhaust API workers |
| T27 | 4 | medium | Denial of Service | Partner API -&gt; Partner Database | Partner-shaped queries pin database resources |
| T28 | 4 | medium | Denial of Service | Partner API -&gt; Internal Services | Unauthenticated plain-HTTP internal calls let any workload flood the backend services |
| T29 | 4 | medium | Denial of Service | Internal Services -&gt; Partner API | Stalled backend responses hold API request threads open |
| T30 | 2 | low | Repudiation | Internal Services | No audit trail for internal service calls |
| T31 | 2 | low | Denial of Service | Signing Key Configuration | Loss of the shared key file breaks authentication everywhere at once |

### T01 - JWT algorithm confusion allows forged tokens
**STRIDE:** Elevation of Privilege · **Actor:** opportunistic · **Likelihood:** high · **Impact:** high · **Severity:** critical

An unauthenticated external attacker, with network access to the API and knowledge that the verifier trusts the token header, can submit a token declaring alg none or a downgraded algorithm and have it accepted, leading to full impersonation of any partner and unrestricted access to shipment data on the Partner API.

> Design evidence: The API accepts whatever algorithm the token header names.

**Mitigation:** Pin the verification algorithm to HS256 in the JWT library configuration (and migrate to RS256/ES256 with per-environment keys), ignore and reject the token's alg header value, explicitly reject alg none and any unexpected algorithm, and add negative tests asserting that a token with alg none or an asymmetric-to-symmetric switch is rejected.

**References:** CWE-347, CWE-757, CAPEC-473, ASVS-6.2.1

### T02 - Signing key shared across all environments in the main repository
**STRIDE:** Information Disclosure · **Actor:** insider · **Likelihood:** medium · **Impact:** high · **Severity:** critical

An attacker with read access to the main repository (a developer, a CI job, a third-party dependency, or a leaked clone), because the HS256 signing key is committed to config/settings.py and reused by every environment, can read the key and mint valid production tokens, leading to complete authentication bypass and disclosure of all shipments on the Partner API.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Remove the key from source control, generate a distinct key per environment in a secrets manager (AWS Secrets Manager, Vault) and inject it at runtime, rotate the current key now, purge the secret from repository history, and add secret scanning (gitleaks/trufflehog) as a blocking CI check.

**References:** CWE-321, CWE-798, CWE-522, CAPEC-191

### T03 - SQL injection in shipment search exposes every partner's data
**STRIDE:** Information Disclosure · **Actor:** crime · **Likelihood:** high · **Impact:** high · **Severity:** critical

A partner holding a valid token, supplying a crafted filter string that the API interpolates into the search statement, can inject UNION/SELECT clauses that return every row of the shipments table, leading to disclosure of all partners' shipment data and API-key hashes over the Partner API to Partner Database flow.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Replace string formatting with parameterized queries or an ORM using bound parameters for every filter value, expose only an allowlisted set of filterable columns and sort keys, run search under a read-only database role limited to the columns the API returns, and add sqlmap-style injection tests to CI.

**References:** CWE-89, CAPEC-66, ASVS-5.3.4

### T04 - Missing object-level authorization lets any partner read any shipment
**STRIDE:** Information Disclosure · **Actor:** crime · **Likelihood:** high · **Impact:** high · **Severity:** critical

Any partner with a valid token, knowing or enumerating a shipment id, can request that shipment and receive another partner's record, leading to cross-tenant disclosure of shipment contents, addresses and statuses on the Partner API.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Put the partner identifier in a signed token claim and enforce it in every query as a mandatory predicate (WHERE partner_id = :caller_partner), return 404 instead of 403 for objects outside the caller's tenant, use unguessable identifiers, and add per-endpoint authorization tests that replay one partner's token against another partner's objects.

**References:** CWE-639, CWE-566, CAPEC-1, ASVS-4.2.1

### T05 - Non-expiring bearer tokens allow indefinite replay
**STRIDE:** Spoofing · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who obtains a partner's bearer token from a log, a compromised partner host or the plaintext internal HTTP hop, because tokens do not expire and no revocation is described, can replay it indefinitely, leading to persistent impersonation of that partner on the Partner API.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Issue short-lived access tokens (15 minutes or less) with exp, iat, jti, aud and partner_id claims, validate exp server-side on every request, add a refresh flow bound to the client credential, and keep a jti denylist with a documented revocation runbook per partner.

**References:** CWE-613, CWE-294, CAPEC-60, ASVS-3.3.1

### T06 - SQL injection allows tampering with shipment records
**STRIDE:** Tampering · **Actor:** crime · **Likelihood:** high · **Impact:** medium · **Severity:** high

A partner with a valid token and a crafted search filter, exploiting the query that is assembled by string formatting, can inject UPDATE/DELETE statements or stacked queries against the shared tables, leading to modification or destruction of shipment records belonging to any partner in the Partner Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Use parameterized statements for every filter value, disable multi-statement execution in the database driver, give the API a least-privilege role with no DDL and no write access to the credential table, add a WAF SQLi ruleset in front of the API as defence in depth, and retain database audit logs for shipment writes.

**References:** CWE-89, CWE-564, CAPEC-66

### T07 - Unsalted MD5 API-key hashes are recoverable offline
**STRIDE:** Information Disclosure · **Actor:** crime · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who gains read access to the Partner Database through the SQL injection or a stolen backup can crack the unsalted MD5 hashes of the static partner keys with rainbow tables and GPU rigs, leading to recovery of partner credentials and impersonation of those partners against the Partner API.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Store API keys as Argon2id or scrypt hashes with a per-key salt and a pepper held in a secrets manager, keep only a short public key prefix for lookup, rotate every existing partner key after migration, and restrict read access to the credential table to a single service account.

**References:** CWE-916, CWE-759, CWE-328, ASVS-6.1.1

### T08 - Static partner API keys enable long-term impersonation
**STRIDE:** Spoofing · **Actor:** crime · **Likelihood:** medium · **Impact:** high · **Severity:** high

An unauthorised external user who obtains a partner's static API key from a leaked configuration, log or database dump can present it as that partner indefinitely, because the design issues long-lived static keys with no rotation, scope or binding, leading to unauthorised shipment creation and data access on the Partner API.

> Design evidence: Partners also get a static API key.

**Mitigation:** Move partners to OAuth2 client credentials with rotatable, scoped secrets (or at least per-environment keys with an expiry and key id), support overlapping rotation, bind keys to an allowlisted source IP or mTLS client certificate where partners can support it, and alert on anomalous per-key volume and geolocation.

**References:** CWE-798, CWE-522, CAPEC-49, ASVS-2.10.4

### T09 - Plain HTTP between services exposes bearer tokens and shipment data
**STRIDE:** Information Disclosure · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with a foothold on the cluster network, such as a compromised pod or a node-level intruder, can sniff the plain HTTP request from the Partner API to Internal Services, leading to theft of partner bearer tokens and disclosure of shipment data carried on that flow.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Enable mTLS for all service-to-service traffic through a service mesh or built-in TLS, apply default-deny NetworkPolicies so only the Partner API can reach internal endpoints, and stop forwarding the partner's bearer token to internal services by exchanging it for a short-lived, narrowly scoped internal token.

**References:** CWE-319, CWE-522, CAPEC-117, ASVS-9.1.1

### T10 - Repository write access can replace the shared signing key
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious insider or a compromised developer or CI account with write access to the main repository can change the signing key in config/settings.py that every environment shares, leading to forged tokens accepted in production or a simultaneous authentication outage for all partners on the Partner API.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Take the key out of source control entirely, place it in a per-environment secrets manager with access logging and break-glass approval, require signed commits plus two-person review and branch protection for configuration changes, and alert on any commit touching secret material.

**References:** CWE-284, CWE-798, CAPEC-1

### T11 - Never-expiring partner tokens allow unlimited replay flooding of the partner endpoint
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** high

Every inbound partner call carries a bearer JWT that is valid forever, and the design states no rate limit, quota or request-size cap on the internet-facing REST endpoint, so a single partner — or anyone who once obtained a token — can replay shipment-create and search calls indefinitely and saturate the API for all other partners.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Enforce per-partner and per-IP rate limits, concurrency caps and request-size limits at the edge; issue short-lived access tokens with refresh and support revocation.

**References:** CWE-770, CWE-799, CAPEC-125

### T12 - Injected SQL in the filter string can rewrite or delete shipment rows on the way to the database
**STRIDE:** Tampering · **Likelihood:** high · **Impact:** high · **Severity:** high

The statement sent on this flow is assembled by formatting the partner-supplied filter, so a partner can break out of the filter clause and append UPDATE, DELETE or DDL statements that alter or destroy other partners' shipment records before the query ever returns.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Use parameterised queries or an ORM for every statement, run the API under a least-privilege database account without DDL rights, and allow-list permitted filter operators.

**References:** CWE-89, CWE-943, CAPEC-66

### T13 - Cleartext intra-cluster HTTP lets a workload rewrite forwarded tokens and shipment requests
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The API forwards the bearer token and shipment request to the backend over plain HTTP inside the cluster, so any compromised workload or host on that network segment can intercept and rewrite the request — changing shipment fields or substituting the forwarded token — before the services act on it.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Use mTLS with workload identity between the API and the services, sign or authenticate each request, and apply network policies limiting which workloads may reach the services.

**References:** CWE-319, CWE-345, CAPEC-94

### T14 - Shipment data and status responses return over plain HTTP inside the cluster
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Responses carrying shipment records and processing status travel from the backend services back to the API unencrypted, so any host able to sniff or mirror traffic on the cluster network reads partner shipment data without holding any token.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Encrypt service-to-service traffic with mTLS or a service mesh and segment the cluster network so unrelated workloads cannot observe these flows.

**References:** CWE-319, CWE-311, CAPEC-157

### T15 - Backend services accept unauthenticated cluster requests and trust caller-supplied shipment state
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The services sit behind a plain-HTTP hop with no stated caller authentication or request integrity check, so a workload that can reach them can submit or alter shipment requests directly, bypassing the API's token check and rewriting shipment state for other partners.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Authenticate every internal caller (mTLS or signed service tokens), re-check authorisation at the service tier, and validate and constrain all request fields.

**References:** CWE-306, CWE-345, CAPEC-94

### T16 - Backend services return shipment data for any identifier without ownership checks
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** high

The services return shipment records for whatever identifier the API forwards and apply no partner-ownership check at this tier, so every request reaching them — including one made with a token that is valid but belongs to another partner — pulls a foreign partner's shipment straight out of the backend.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Scope every backend lookup to the authenticated partner identity passed from the API and enforce object-level authorisation in the services, not only at the edge.

**References:** CWE-639, CWE-284, CAPEC-122

### T17 - On-path attacker can tamper with plaintext internal responses
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker positioned on the cluster network, exploiting the plain HTTP response path from Internal Services back to the Partner API, can modify shipment statuses and identifiers in transit, leading to corrupted or forged data being returned to partners on the Internal Services to Partner API flow.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Enforce mTLS on all intra-cluster calls, validate internal responses against a strict schema before use, add end-to-end integrity checks (signed payloads or HMACs) for shipment state changes, and segment the network so no unrelated workload shares the path.

**References:** CWE-319, CAPEC-94, ASVS-9.1.1

### T18 - Database write access allows replacement of API-key hashes
**STRIDE:** Tampering · **Actor:** crime · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can write to the Partner Database, through the SQL injection or stolen database credentials, can overwrite a stored MD5 hash with the hash of a key they control, leading to persistent impersonation of that partner even after the legitimate key is rotated, on the Partner Database.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Restrict the API's database role to the shipment tables and forbid writes to the credential table, hold partner credentials in a dedicated secret store rather than the application database, add audit triggers and integrity monitoring on credential rows, and rotate all partner keys after any suspected database compromise.

**References:** CWE-284, CWE-345, CAPEC-1

### T19 - Unbounded search filters exhaust API capacity
**STRIDE:** Denial of Service · **Actor:** hacktivist · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An attacker or a misbehaving partner, exploiting the free-form filter string that is formatted into SQL with no stated rate limit, pagination cap or query-cost limit, can submit expensive wildcard and join queries in bulk, leading to CPU and connection-pool exhaustion and unavailability of the Partner API for every partner.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Put an API gateway with per-partner rate limits and quotas in front of the service, replace the free-form filter with an allowlisted query DSL, cap page size and total result count, set database statement timeouts, and cache common searches.

**References:** CWE-770, CWE-400, CAPEC-130

### T20 - Adversarial filters saturate the shared database
**STRIDE:** Denial of Service · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner with a valid token, issuing unindexed wildcard filters and large result sets that force full table scans, can saturate connections and IO on the single shared database, leading to degraded or unavailable shipment service for every partner and any other consumer of the Partner Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Enforce per-partner connection pool quotas and statement timeouts, index every supported filter column, cap returned rows, and move heavy reporting queries to a read replica so transactional traffic is isolated.

**References:** CWE-400, CAPEC-125

### T21 - Shared signing key prevents attributing actions to an environment
**STRIDE:** Repudiation · **Actor:** negligent · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner that created or queried shipments can later dispute the action, because the same signing key is used in every environment and tokens never expire, so a token minted in a test environment is indistinguishable from one used in production, leading to unresolvable repudiation of shipment transactions on the Partner API.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Use a separate signing key per environment, include env, partner_id, jti and iat claims, and write an append-only audit record (partner id, jti, endpoint, object id, timestamp, source IP, request hash) for every create and query, retained for the contractual period and shipped to immutable storage.

**References:** CWE-778, CWE-223, ASVS-7.1.1

### T22 - Actions under one static partner key cannot be attributed
**STRIDE:** Repudiation · **Actor:** negligent · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner organisation whose systems all authenticate with a single static API key can dispute individual shipment creations, because the design provides no per-request identity, nonce or signed request, leading to disputed shipments and billing disagreements over the Partner System.

> Design evidence: Partners also get a static API key.

**Mitigation:** Issue a distinct credential per partner integration, require an idempotency key and a signed timestamp/nonce on mutating requests, return a signed receipt containing the request id that the partner must retain, and record it server-side in the immutable audit log.

**References:** CWE-778, CWE-223

### T23 - Cluster workloads can impersonate the Partner API to Internal Services
**STRIDE:** Spoofing · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Any workload running in the cluster, having network reachability but no credential, can call Internal Services directly over plain HTTP while claiming to be the Partner API, because no service authentication is described, leading to unauthorised shipment operations on Internal Services.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require mTLS with per-service identities (SPIFFE/SPIRE or a service mesh) on every internal endpoint, authorize the caller identity per route, and apply default-deny NetworkPolicies so only the Partner API's service account can reach shipment endpoints.

**References:** CWE-306, CWE-290, CAPEC-151

### T24 - Compromised low-privilege workload can pivot to Internal Services
**STRIDE:** Elevation of Privilege · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who compromises any pod in a flat cluster network can invoke internal endpoints that require no additional authorization, leading to escalation from a low-value workload to full shipment-processing capability on Internal Services.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Segment namespaces and apply NetworkPolicies and service mesh authorization policies, require service identity on every internal call, disable automounted service-account tokens where unused, and enforce least-privilege Kubernetes RBAC.

**References:** CWE-923, CWE-284, CAPEC-1

### T25 - Internal endpoints can be flooded from any cluster workload
**STRIDE:** Denial of Service · **Actor:** hacktivist · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker with any foothold in the cluster can send high volumes of plain HTTP requests to Internal Services, which has no stated service-to-service rate limiting or circuit breaking, leading to exhausted worker pools and degraded shipment processing on Internal Services.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Apply per-caller rate limits, request timeouts, circuit breakers and bulkheads on internal endpoints, set resource quotas and limit ranges per namespace, and alert on latency and error-budget burn per internal route.

**References:** CWE-770, CAPEC-125

### T26 - Unbounded result sets returned to partners exhaust API workers
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Because the partner's filter string drives the query, a partner can ask for a result set covering the whole shipments table; each small request then produces a maximal response, and repeating it consumes API worker memory and egress until legitimate partners time out.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Enforce pagination and a maximum result size, cap response payloads, and apply per-partner quotas on search calls.

**References:** CWE-400, CWE-770, CAPEC-125

### T27 - Partner-shaped queries pin database resources
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Whatever filter the partner supplies becomes the SQL executed on this flow, so a deliberately expensive predicate, unbounded join or repeated heavy statement can hold database CPU, locks and connections until searches fail for every partner.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Apply statement timeouts and per-partner query budgets, cap result-set size, restrict the database account and consider read replicas for search.

**References:** CWE-400, CWE-770, CAPEC-130

### T28 - Unauthenticated plain-HTTP internal calls let any workload flood the backend services
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The internal hop is plain HTTP with no caller authentication or timeout budget stated, so anything that can reach the services on the cluster network can push its own request stream straight at them, bypassing the internet-facing tier and exhausting the backend cluster.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require mTLS/workload identity for every internal call, add timeouts and concurrency limits on the services, and restrict reachability with network policies.

**References:** CWE-306, CWE-770, CAPEC-125

### T29 - Stalled backend responses hold API request threads open
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Every partner request depends on this backend response arriving over plain HTTP, and the design states no timeout, retry budget or circuit breaker, so a slow or wedged internal service keeps API worker threads blocked until the internet-facing API stops answering partners.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Set aggressive timeouts and bounded retries on internal calls, add circuit breakers and bulkheads, and shed load at the API when the backend degrades.

**References:** CWE-400, CWE-1088, CAPEC-125

### T30 - No audit trail for internal service calls
**STRIDE:** Repudiation · **Actor:** negligent · **Likelihood:** medium · **Impact:** low · **Severity:** low

An internal service that processes a shipment request cannot later prove what it received or returned, because the design describes no correlation identifiers or audit logging for the plain HTTP calls between services, leading to an inability to reconstruct who changed a shipment on Internal Services.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Propagate a W3C traceparent/request id through every internal call, emit structured logs with caller identity, route, object id and outcome to an append-only store, and correlate them with the partner-facing audit record.

**References:** CWE-778, CWE-223

### T31 - Loss of the shared key file breaks authentication everywhere at once
**STRIDE:** Denial of Service · **Actor:** negligent · **Likelihood:** low · **Impact:** medium · **Severity:** low

An operator or CI pipeline that removes or corrupts config/settings.py, the single source of the signing key for all environments, can cause token validation to fail simultaneously, leading to a total authentication outage for every partner on the Partner API.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Move the key into a versioned, replicated secrets manager read at startup with a fail-fast health check, document and rehearse rotation with an overlap window, and decouple environments so a bad configuration change cannot break all of them at once.

**References:** CWE-798, CWE-1188

## Catalog gaps (OWASP pytm threat library)
44 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC03 | Subverting Environment Variable Values | Very High | Process, Lambda | 13 |
| AC06 | Using Malicious Files | Very High | Server | 17 |
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC21 | Cross Site Request Forgery | Very High | Process | 62 |
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP23 | File Content Injection | Very High | Process | 23 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AA04 | Exploiting Trust in Client | High | Server | 22 |
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| AC23 | Credentials Disclosure | High | Dataflow | - |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| DE04 | Audit Log Manipulation | High | Datastore | 268, 93 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |

*19 more in the JSON report.*
