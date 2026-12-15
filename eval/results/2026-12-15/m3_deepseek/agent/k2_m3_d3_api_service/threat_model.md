# Threat model (STRIDE) - d3_api_service.md

## System summary
Partner API (v2) is an internet-facing REST service that lets partner systems create and query shipments using bearer tokens signed with HS256 (no expiry, one key shared across all environments, algorithm taken from the token header) plus a static API key stored as an MD5 hash. Shipment search is built by formatting partner-supplied filter strings into SQL, any valid token can read any shipment by id, HTTPS is used externally while intra-cluster service calls use plain HTTP.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Partner System | external partner client system | internet |
| Partner API | public REST API service | DMZ / internet-facing |
| Shipment Database | relational database (shipments, API key hashes) | internal |
| Signing Key Config (config/settings.py) | configuration file holding the shared token signing key | source repository / deployment configuration |
| Internal Cluster Services | backend services called over plain HTTP | internal cluster |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Partner System | Partner API | bearer token, static API key, shipment filter strings and shipment payloads | HTTPS | yes | yes |
| Partner API | Partner System | shipment records and query result sets | HTTPS | yes | yes |
| Partner API | Shipment Database | SQL statements built from partner filter strings, shipment records, API key hashes | SQL | yes | unknown |
| Signing Key Config (config/settings.py) | Partner API | shared HS256 token signing key | file read at start-up / deployment config | yes | unknown |
| Partner API | Internal Cluster Services | authenticated request context and shipment data | HTTP | yes | no |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Partner System"]
  end
  subgraph z1["DMZ / internet-facing"]
    n1["Partner API"]
  end
  subgraph z2["internal"]
    n2["Shipment Database"]
  end
  subgraph z3["source repository / deployment configuration"]
    n3["Signing Key Config config/settings.py"]
  end
  subgraph z4["internal cluster"]
    n4["Internal Cluster Services"]
  end
  n0 -->|"bearer token, static API key, shipment filter strings and sh (HTTPS)"| n1
  n1 -->|"shipment records and query result sets (HTTPS)"| n0
  n1 -.->|"SQL statements built from partner filter strings, shipment r (SQL)"| n2
  n3 -.->|"shared HS256 token signing key (file read at start-up / deployment config)"| n1
  n1 -.->|"authenticated request context and shipment data (HTTP)"| n4
```

**Trust boundaries:** internet | DMZ (public Partner API surface); DMZ | internal (Partner API to Shipment Database); DMZ | internal cluster (Partner API to Internal Cluster Services); source repository / shared deployment configuration | runtime environments (Signing Key Config to Partner API)

## Assumptions
- No logging, audit trail or monitoring component is described, so non-repudiation controls are treated as absent.
- The database is assumed reachable only from the API with one application credential; no per-partner row-level security is described.
- No WAF, API gateway rate limiting or quota layer is described in front of the Partner API, so it is treated as directly internet-exposed.
- Token issuance/refresh endpoints are not specified; tokens are assumed minted for partners by this service or by any holder of the shared signing key.
- No key rotation, revocation list or per-partner key material is described, so tokens and API keys are treated as static forever.
- Encryption of the API-to-database connection is unknown and is not assumed to be TLS.
- No component in this design calls a language model or acts as an AI agent, so the OWASP LLM and Agentic fields stay empty.
- Cloud/provider-side infrastructure, hypervisor and platform patching are out of scope; only application, credential, configuration and transport controls described are assessed.

## Checks by code
- Threat evidence found verbatim in the design: 36/36.
- STRIDE per element (Microsoft SDL, 2006): 35/35 applicable (element, category) cells have a threat.
- Structural rules (Threagile-style): 9/9 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 137/137.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Partner System | 1 | · | 1 | · | · | · | 2 |
| Partner API | 2 | 1 | 1 | 1 | 1 | 1 | 7 |
| Shipment Database | · | 1 | · | 1 | 1 | · | 3 |
| Signing Key Config (config/settings.py) | · | 1 | · | 1 | 1 | · | 3 |
| Internal Cluster Services | 1 | 1 | 1 | 1 | 1 | 1 | 6 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | critical | Tampering | Partner API | SQL injection through partner-supplied filter strings |
| T02 | 9 | critical | Spoofing | Partner API | Token algorithm confusion permits forged tokens |
| T03 | 9 | high | Spoofing | Partner API | Non-expiring tokens give permanent access |
| T04 | 6 | high | Information Disclosure | Signing Key Config (config/settings.py) | Shared signing key across all environments stored in the repository |
| T05 | 9 | high | Information Disclosure | Partner API | Shipment records readable by any token holder (missing object-level authorization) |
| T06 | 6 | high | Information Disclosure | Shipment Database | Static API keys hashed with MD5 are recoverable |
| T07 | 6 | high | Information Disclosure | Partner API -&gt; Internal Cluster Services | Eavesdropping on plaintext intra-cluster HTTP |
| T08 | 6 | high | Tampering | Shipment Database | Tampering with stored shipment records |
| T09 | 6 | high | Elevation of Privilege | Partner API | Privilege escalation from any valid token to full data access |
| T10 | 6 | high | Tampering | Signing Key Config (config/settings.py) -&gt; Partner API | Substitution of the shared signing key trusted by the API |
| T11 | 6 | high | Elevation of Privilege | Internal Cluster Services | Unauthenticated internal services allow privilege amplification inside the cluster |
| T12 | 6 | high | Information Disclosure | Internal Cluster Services | Shipment data exposed on the internal cluster network |
| T13 | 4 | medium | Spoofing | Internal Cluster Services | Impersonation of internal cluster services over unauthenticated HTTP |
| T14 | 6 | medium | Denial of Service | Partner API | Resource exhaustion on the internet-facing search and create endpoints |
| T15 | 4 | medium | Denial of Service | Partner API -&gt; Shipment Database | Unbounded formatted queries exhaust the database |
| T16 | 4 | medium | Repudiation | Partner API | Partner actions cannot be attributed, allowing false denial |
| T17 | 4 | medium | Spoofing | Partner System | Spoofing a partner with a leaked static API key |
| T18 | 2 | medium | Repudiation | Partner System | Partner can deny having issued shipment requests |
| T19 | 3 | medium | Information Disclosure | Partner API -&gt; Shipment Database | API key hashes and shipment data exposed on an unencrypted database link |
| T20 | 4 | medium | Information Disclosure | Partner API -&gt; Partner System | Bulk shipment data returned to a partner in API responses |
| T21 | 3 | medium | Information Disclosure | Partner System -&gt; Partner API | Bearer token exposed through request logging at the trust boundary |
| T22 | 4 | medium | Denial of Service | Partner System -&gt; Partner API | Single partner saturating shipment create and query capacity |
| T23 | 3 | medium | Tampering | Partner API -&gt; Shipment Database | Modification of SQL and results on an unencrypted database link |
| T24 | 4 | medium | Denial of Service | Signing Key Config (config/settings.py) -&gt; Partner API | Single shared key file is a single point of failure for token validation |
| T25 | 4 | medium | Tampering | Partner API -&gt; Internal Cluster Services | Tampering with intra-cluster requests to backend services |
| T26 | 4 | medium | Denial of Service | Partner API -&gt; Internal Cluster Services | Unauthenticated intra-cluster requests exhaust backend services |
| T27 | 2 | medium | Tampering | Internal Cluster Services | Backend services trusting attacker-influenced data from the API |
| T28 | 2 | medium | Repudiation | Internal Cluster Services | Internal service actions are unattributable |
| T29 | 2 | medium | Denial of Service | Internal Cluster Services | Backend worker exhaustion through internal endpoints |
| T30 | 2 | medium | Denial of Service | Shipment Database | Storage and query exhaustion of the shipment database |
| T31 | 2 | medium | Tampering | Signing Key Config (config/settings.py) | Unsigned configuration file allows silent key changes |
| T32 | 2 | medium | Denial of Service | Signing Key Config (config/settings.py) | Loss or corruption of the shared key configuration |
| T33 | 3 | medium | Information Disclosure | Signing Key Config (config/settings.py) -&gt; Partner API | Signing key leaked through process memory and diagnostic artifacts |
| T34 | 2 | low | Tampering | Partner System -&gt; Partner API | Unvalidated shipment payloads accepted from partner systems |
| T35 | 2 | low | Tampering | Partner API -&gt; Partner System | Unprotected response path lets shipment data be altered before reaching the partner |
| T36 | 1 | low | Denial of Service | Partner API -&gt; Partner System | Unbounded result sets overwhelm partner integrations |

### T01 - SQL injection through partner-supplied filter strings
**STRIDE:** Tampering · **Likelihood:** high · **Impact:** high · **Severity:** critical

A partner or stolen-credential holder who can send a shipment search filter can inject SQL syntax because the filter string is formatted into the query, leading to reading, altering or deleting all shipments and API key hashes, negatively impacting the Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Replace string formatting in the search path with parameterized statements, allow-list filterable columns and operators, and run the API under a DB account limited to the shipment schema with no DDL rights.

**References:** CWE-89, CWE-943, CAPEC-66, ASVS-1.2.4

### T02 - Token algorithm confusion permits forged tokens
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** critical

An unauthenticated internet attacker who crafts their own token header can name the algorithm none or a weaker one because the API trusts the header-named algorithm, leading to forged tokens being accepted as valid partner identities, negatively impacting all shipment records and operations.

> Design evidence: The API accepts whatever algorithm the token header names.

**Mitigation:** Pin the verification algorithm server-side to the single expected value, reject alg=none and unexpected algorithms, and validate issuer, audience and expiry with a maintained token library.

**References:** CWE-347, CWE-345, CAPEC-593, ASVS-6.2.1

### T03 - Non-expiring tokens give permanent access
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An attacker who captures one partner token once, via logs, a compromised partner system or a leaked integration bundle, can replay it indefinitely because tokens never expire, leading to permanent impersonation of that partner, negatively impacting all shipment data it can reach.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Issue short-lived tokens with an enforced expiry claim, add refresh-token rotation, and implement a per-partner revocation list or token version claim.

**References:** CWE-613, CWE-798, CAPEC-600, ASVS-6.3.1

### T04 - Shared signing key across all environments stored in the repository
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor or anyone who can read the main repository or a non-production deployment can copy the shared HS256 signing key and mint valid tokens, leading to a full authentication bypass in production, negatively impacting all shipments and partner identities.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Remove the key from source control, load it at runtime from a per-environment secrets manager, use distinct keys per environment, rotate the key, and scan repository history for the secret.

**References:** CWE-798, CWE-321, CWE-522, CAPEC-37, ASVS-6.2.1

### T05 - Shipment records readable by any token holder (missing object-level authorization)
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** high

An authorized partner or holder of a low-privilege token can enumerate shipment ids and fetch other partners' records because any valid token may read any shipment by id, leading to cross-tenant disclosure of shipment and consignee data, negatively impacting shipment records.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Derive the partner identity from the validated token and enforce a per-object ownership check on every read and write, return 404 for foreign ids, use non-sequential identifiers, and add negative authorization tests to CI.

**References:** CWE-639, CWE-285, CWE-566, CAPEC-594, ASVS-8.3.1

### T06 - Static API keys hashed with MD5 are recoverable
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who gains read access to the database, through T01 SQL injection, a backup leak or a stolen application DB credential, can crack the stored MD5 digests of the static API keys, leading to partner impersonation with a credential that never rotates, negatively impacting shipment integrity.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Store API keys only as salted slow hashes (Argon2id/bcrypt/scrypt) or keyed HMACs with a server-side pepper, compare in constant time, and rotate every existing key.

**References:** CWE-328, CWE-916, CWE-759, CAPEC-55

### T07 - Eavesdropping on plaintext intra-cluster HTTP
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with a foothold in the cluster, such as a compromised pod or an over-privileged internal actor, can sniff or man-in-the-middle the plaintext HTTP calls between services, leading to theft of partner bearer tokens and shipment payloads, negatively impacting shipment data and partner credentials.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Enforce TLS with mTLS between all intra-cluster services, block plaintext listeners with network policy, and stop forwarding raw partner bearer tokens to internal services.

**References:** CWE-319, CWE-311, CAPEC-157, CAPEC-94, ASVS-6.2.1

### T08 - Tampering with stored shipment records
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with database write access, gained via T01 SQL injection or a leaked application DB credential, can modify shipment rows in place because no integrity control over stored shipments is described, leading to falsified status and quantities used for billing and routing, negatively impacting shipment records.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Use a least-privilege DB user without DDL or access to credential tables, apply per-partner row-level security, keep an append-only change history for shipments, and alert on out-of-band row updates.

**References:** CWE-89, CWE-345, CAPEC-153, ASVS-8.3.1

### T09 - Privilege escalation from any valid token to full data access
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker holding a valid but narrowly scoped partner token can reach administrative-shaped shipment routes and arbitrary ids because the design authenticates the token only and grants any valid token full read access, leading to actions far beyond the granted role, negatively impacting all shipment data.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Add deny-by-default role/scope checks in authorization middleware on every route, validate the full claim set against a strict schema, and add automated per-route authorization tests.

**References:** CWE-269, CWE-285, CWE-863, CAPEC-122, ASVS-8.3.1

### T10 - Substitution of the shared signing key trusted by the API
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor with write access to the repository or a deployment's configuration can substitute the shared signing key file so the Partner API starts trusting attacker-minted tokens, leading to full authentication bypass, negatively impacting all shipment records.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Source the key from an access-controlled secrets manager with change audit, enforce branch protection and code review on configuration files, and verify a key fingerprint at service start-up.

**References:** CWE-345, CWE-522, CAPEC-153, ASVS-6.2.1

### T11 - Unauthenticated internal services allow privilege amplification inside the cluster
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A compromised pod or component that can reach the cluster network can call internal service endpoints directly because those calls carry no authentication or authorization, leading to a low-value foothold acting with the full privileges of an internal service, negatively impacting shipment processing.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require authenticated workload identity (mTLS certificates) on every internal endpoint, authorize caller identity per route, and use network policies to restrict east-west reachability to declared call paths.

**References:** CWE-306, CWE-862, CAPEC-122, ASVS-8.3.1

### T12 - Shipment data exposed on the internal cluster network
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with cluster network access can read shipment data directly from intra-cluster requests and internal responses because those calls are plaintext HTTP and are not tied to a caller identity, leading to bulk disclosure that bypasses the public API's authorization, negatively impacting shipment records.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Encrypt intra-cluster traffic with mTLS, minimize fields sent to internal services to what each call needs, and enforce authorization at each service rather than trusting the network.

**References:** CWE-319, CWE-668, CAPEC-157, ASVS-8.3.1

### T13 - Impersonation of internal cluster services over unauthenticated HTTP
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who can reach the cluster network can stand up or hijack a service endpoint and be accepted by callers because intra-cluster calls are plain HTTP without mutual authentication, leading to services trusting forged data and request context, negatively impacting shipment integrity.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require mTLS workload identities (service mesh or SPIFFE/SPIRE), pin expected service identities per call path, and apply Kubernetes network policies so only declared callers reach each service.

**References:** CWE-306, CWE-295, CAPEC-94, ASVS-6.2.1

### T14 - Resource exhaustion on the internet-facing search and create endpoints
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated internet attacker can flood shipment search and create endpoints with expensive or oversized requests because no rate limiting, quota or size control is described, leading to CPU and connection-pool exhaustion and unavailability for all partners, negatively impacting shipment creation and query availability.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Apply per-partner and per-IP rate limits and quotas at an API gateway, cap pagination depth and result size, set per-request timeouts and bounded connection pools, and alert on latency spikes.

**References:** CWE-770, CWE-400, CAPEC-125, CAPEC-130

### T15 - Unbounded formatted queries exhaust the database
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An authorized partner with a crafted filter string can submit a query that scans or joins excessively because the formatted filter reaches the database with no complexity limit, leading to database saturation that blocks all shipment reads and writes, negatively impacting the Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Translate partner filters into a fixed typed predicate builder with allow-listed operators, enforce mandatory pagination and row caps, set statement timeouts, and serve search from an isolated read replica.

**References:** CWE-770, CWE-400, CAPEC-130

### T16 - Partner actions cannot be attributed, allowing false denial
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious or negligent partner can create or read shipments and later deny it because tokens never expire and carry no per-issuance identity and no audit trail of partner actions is described, leading to disputed transactions with no verifiable evidence, negatively impacting shipment records and billing.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Embed per-token identifiers and partner ids in validated claims, log every create/read with subject, request id and source IP to append-only tamper-evident storage, and retain logs for the dispute window.

**References:** CWE-778, CWE-345, CAPEC-21, ASVS-8.3.1

### T17 - Spoofing a partner with a leaked static API key
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthorized external user holding a leaked static partner API key can present it as their own because the keys are static, shared out of band and never rotated, leading to unauthorized calls in a real partner's name, negatively impacting shipment creation and query integrity.

> Design evidence: Partners also get a static API key.

**Mitigation:** Rotate partner API keys with self-service rotation and overlap windows, bind each key to a partner id plus an IP allow-list or client certificate, and alert on key use from new networks.

**References:** CWE-798, CWE-522, CAPEC-59, ASVS-6.2.1

### T18 - Partner can deny having issued shipment requests
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** medium

A partner operator who has sent shipment creation or query calls can deny them because the caller is identified only by a bearer token that any holder of the shared key can mint, leading to disputes that cannot be resolved against a specific partner system, negatively impacting shipment records.

> Design evidence: It does not use cookies; every call carries a bearer token.

**Mitigation:** Authenticate clients with per-partner key material or client certificates, record non-repudiable request logs (partner id, token id, payload hash, timestamp) in append-only storage, and return a receipt id to the partner.

**References:** CWE-778, CWE-287, CAPEC-21, ASVS-8.3.1

### T19 - API key hashes and shipment data exposed on an unencrypted database link
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker able to observe the API-to-database path can capture plaintext SQL carrying shipment records and API key hashes because that link's transport is not stated to be encrypted, leading to bulk shipment disclosure and offline cracking of keys, negatively impacting the Shipment Database.

> Design evidence: \**Transport.** The API is served over HTTPS.

**Mitigation:** Require TLS with certificate verification on all database connections, disable non-TLS listeners, and load the DB credential from a secrets manager.

**References:** CWE-319, CWE-311, CAPEC-157, ASVS-6.2.1

### T20 - Bulk shipment data returned to a partner in API responses
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner with a valid token can pull shipments outside its own business because responses are returned without tenant or field-level filtering, leading to bulk exfiltration of shipment and consignee data at scale, negatively impacting shipment records.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Filter every response to the caller's tenant and an explicit field allow-list, cap page sizes, and monitor and log per-partner row counts for enumeration patterns.

**References:** CWE-639, CWE-213, CAPEC-116, ASVS-8.3.1

### T21 - Bearer token exposed through request logging at the trust boundary
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor at a partner or an attacker on the partner's network can capture the bearer token that every call carries, because the token is sent on each request and no log or proxy redaction is described, leading to reuse of that identity against the API, negatively impacting shipment data and partner accounts.

> Design evidence: It does not use cookies; every call carries a bearer token.

**Mitigation:** Send tokens only over HTTPS (already required), redact Authorization headers in all gateway, proxy and application logging, and shorten token lifetime plus bind tokens to partner identity so a captured one is short-lived.

**References:** CWE-532, CWE-522, CAPEC-157, ASVS-8.3.1

### T22 - Single partner saturating shipment create and query capacity
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious or compromised partner system can flood the create and query endpoints because every authenticated caller can submit unlimited shipment operations, leading to the API being unable to serve other partners, negatively impacting shipment creation availability.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Enforce per-partner request quotas and concurrency limits on shipment creation and search, shed load per partner so one caller cannot starve others, and alert on volume anomalies.

**References:** CWE-770, CWE-400, CAPEC-125

### T23 - Modification of SQL and results on an unencrypted database link
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker positioned on the API-to-database path can alter SQL statements or returned rows because that link is not stated to be encrypted or integrity-protected, leading to corrupted shipment records and falsified query results, negatively impacting the Shipment Database.

> Design evidence: \**Transport.** The API is served over HTTPS.

**Mitigation:** Require TLS with certificate verification on the database connection, restrict the DB to accept connections only from the API's network segment, and add detection on unexpected row-update patterns.

**References:** CWE-319, CWE-345, CAPEC-94, ASVS-6.2.1

### T24 - Single shared key file is a single point of failure for token validation
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious internal actor or misconfiguration that makes the shared key file unreadable or invalid can stop the API from validating any token, because every environment depends on that single file, leading to a full outage for all partners, negatively impacting shipment creation and query availability.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Load the key from a replicated secrets manager with health checks and fail-safe caching, avoid a hard start-up dependency on one file, use per-environment keys, and alert on authentication error-rate spikes.

**References:** CWE-1188, CWE-703, CAPEC-578

### T25 - Tampering with intra-cluster requests to backend services
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker on the cluster network can alter intra-cluster requests and responses in flight because those calls use plaintext HTTP with no integrity protection, leading to tampered shipment state propagating through backend processing, negatively impacting shipment integrity.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Enforce mTLS between services, add request/response integrity checks or signatures for state-changing calls, and make state transitions idempotent with reconciliation.

**References:** CWE-319, CWE-345, CAPEC-94, ASVS-6.2.1

### T26 - Unauthenticated intra-cluster requests exhaust backend services
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who can reach the cluster network can send high volumes of unauthenticated requests to internal service endpoints, because intra-cluster HTTP has no caller authentication or quotas, leading to backend saturation that stalls partner shipment calls, negatively impacting Internal Cluster Services availability.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require mTLS-authenticated callers on internal endpoints, apply per-caller rate limits and circuit breakers inside the cluster, and restrict east-west traffic with network policies.

**References:** CWE-770, CWE-306, CAPEC-125

### T27 - Backend services trusting attacker-influenced data from the API
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** medium

A partner able to shape stored shipment data can propagate attacker-influenced values into backend services that treat API-originated data as trusted, leading to manipulated internal processing state, negatively impacting shipment processing integrity.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Re-validate and normalize all data crossing each service boundary, apply output encoding in each consumer, and keep internal responses untrusted at the next hop.

**References:** CWE-20, CWE-501, CAPEC-153

### T28 - Internal service actions are unattributable
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** medium

A malicious internal actor or compromised pod can perform privileged backend operations that cannot be attributed afterwards because intra-cluster calls are plain HTTP without caller identity and no internal audit log is described, leading to unprovable misuse, negatively impacting shipment records.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Propagate a verified caller identity (mTLS SPIFFE id plus trace/request id) on every internal call, log it with each state change to append-only storage, and alert on calls from unexpected identities.

**References:** CWE-778, CWE-306, CAPEC-21, ASVS-8.3.1

### T29 - Backend worker exhaustion through internal endpoints
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker with a foothold in the cluster can exhaust backend workers and connection pools by sending many plaintext HTTP calls to internal endpoints that enforce no per-caller limits, leading to degraded shipment processing for all partners, negatively impacting Internal Cluster Services availability.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Apply per-caller concurrency and rate limits per internal endpoint, set timeouts and bulkheads per downstream dependency, and alert on queue and pool saturation.

**References:** CWE-770, CWE-400, CAPEC-130

### T30 - Storage and query exhaustion of the shipment database
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker or buggy partner query can fill the database with unbounded formatted searches and unrestricted shipment inserts because no row, storage or statement limits are described, leading to storage exhaustion and write failures for all partners, negatively impacting shipment availability and records.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Set statement timeouts and work_mem/row limits, cap per-partner storage and shipment creation rates, add disk-usage monitoring with alerts, and enforce mandatory pagination in all queries.

**References:** CWE-770, CWE-400, CAPEC-130

### T31 - Unsigned configuration file allows silent key changes
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** medium

A malicious internal actor with commit access can silently change the shared key value because the file has no integrity verification or change audit, leading to unnoticed token-validation trust changes across all environments, negatively impacting authentication integrity for all partners.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Move the secret out of the repository into a versioned secrets manager with access audit, require protected-branch review for any configuration change, and pin a key fingerprint checked at start-up.

**References:** CWE-345, CWE-693, CAPEC-153

### T32 - Loss or corruption of the shared key configuration
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker or negligent operator who can delete or corrupt the shared key definition can prevent the API from starting or validating tokens in every environment at once, leading to a full service outage, negatively impacting shipment API availability.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Serve the key from a redundant, backed-up secrets store with least-privilege write access, monitor config drift, and decouple deployments from a single file so a bad value cannot take down all environments.

**References:** CWE-1188, CWE-693, CAPEC-578

### T33 - Signing key leaked through process memory and diagnostic artifacts
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who obtains process memory dumps, crash reports or deployment artifacts can recover the signing key because the same key is loaded into every environment from one shared configuration value, leading to token forgery, negatively impacting all shipments.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Load keys from a secrets manager at runtime without writing them to disk or crash dumps, use per-environment keys with rotation, disable verbose diagnostics in production, and scrub configuration from support bundles.

**References:** CWE-522, CWE-215, CAPEC-37, ASVS-6.2.1

### T34 - Unvalidated shipment payloads accepted from partner systems
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A compromised or malicious partner system can submit crafted shipment payload fields that reach persistence without server-side validation because no input schema for creation is described, leading to corrupted shipment records and hostile values handed to internal services, negatively impacting shipment data integrity.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Validate every inbound field against a strict allow-listed schema at the API edge, reject unknown fields, enforce type/length/range/encoding rules before persistence, and fuzz the endpoints in CI.

**References:** CWE-20, CWE-472, CAPEC-153, ASVS-1.2.4

### T35 - Unprotected response path lets shipment data be altered before reaching the partner
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker who terminates TLS inside the partner's network or compromises the partner's HTTP client can alter shipment data in responses because responses carry no signature or end-to-end integrity proof, leading to the partner acting on falsified shipment details, negatively impacting shipment data accuracy.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Require TLS verification with pinned/validated certificates on the client side, optionally sign response bodies for critical shipment fields, and reconcile status changes through an authenticated callback or polling with ETags.

**References:** CWE-345, CWE-295, CAPEC-94

### T36 - Unbounded result sets overwhelm partner integrations
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** low · **Severity:** low

A partner can request very large result sets that the API streams back without size caps, because no pagination or payload limit is described, leading to the partner's integration becoming unresponsive or incurring excessive transfer costs, negatively impacting Partner System availability.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Enforce mandatory cursor pagination with a maximum page size, add response compression limits and timeouts in the client contract, and document/enforce maximum query result windows.

**References:** CWE-770, CWE-400, CAPEC-130

## Catalog gaps (OWASP pytm threat library)
36 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC03 | Subverting Environment Variable Values | Very High | Process, Lambda | 13 |
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC21 | Cross Site Request Forgery | Very High | Process | 62 |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC19 | Reusing Session IDs (aka Session Replay) - ServerSide | High | Server | 60 |
| AC20 | Reusing Session IDs (aka Session Replay) - ClientSide | High | Process | 60 |
| AC23 | Credentials Disclosure | High | Dataflow | - |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |
| INP11 | Relative Path Traversal | High | Server | 139 |
| INP12 | Client-side Injection-induced Buffer Overflow | High | Lambda, Process | 14 |
| INP13 | Command Delimiters | High | Lambda, Process | 15 |
| INP16 | PHP Remote File Inclusion | High | Server | 193 |
| INP20 | iFrame Overlay | High | Process | 222 |
| INP25 | Resource Injection | High | Process, Lambda | 240, 240 |

*11 more in the JSON report.*
