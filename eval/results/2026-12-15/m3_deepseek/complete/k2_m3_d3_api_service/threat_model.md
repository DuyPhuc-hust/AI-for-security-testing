# Threat model (STRIDE) - d3_api_service.md

## System summary
A partner-facing REST API (v2) that lets external partner systems create and query shipments. Partners authenticate with a bearer JWT (HS256, non-expiring, algorithm taken from the token header) plus a static API key stored as an MD5 hash, and can pass free-text filter strings that the service formats directly into SQL. There is no object-level authorization (any valid token reads any shipment by id), the signing key is a single value committed to config/settings.py and shared by all environments, the edge is HTTPS but intra-cluster service calls are plain HTTP, and the design describes no logging, rate limiting or revocation.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Partner System | partner integration client (external organisation) | internet / third-party |
| Partner API (v2) | public REST API service that issues/validates tokens, builds shipment SQL and serves partner requests | DMZ (internet-facing) |
| Partner Database | relational database holding shipment records and MD5 API key hashes | internal |
| Signing Key Configuration (config/settings.py) | source-controlled configuration file holding the shared HS256 JWT signing key | source repository / build configuration (internal) |
| Internal Cluster Services | other services in the Kubernetes cluster called by the Partner API | internal cluster |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Partner System | Partner API (v2) | bearer JWT, static API key, shipment create payloads, free-text search filter strings | HTTPS | yes | yes |
| Partner API (v2) | Partner Database | SQL statements built from partner filter strings, shipment records, API key hashes (read and written) | SQL over TCP | yes | unknown |
| Signing Key Configuration (config/settings.py) | Partner API (v2) | HS256 JWT signing key | file read at configuration/startup time | yes | no |
| Partner API (v2) | Internal Cluster Services | shipment queries/results, forwarded partner tokens and internal requests | HTTP | yes | no |
| Internal Cluster Services | Partner API (v2) | internal responses carrying shipment data | HTTP | yes | no |

```mermaid
flowchart LR
  subgraph z0["internet / third-party"]
    n0["Partner System"]
  end
  subgraph z1["DMZ internet-facing"]
    n1["Partner API v2"]
  end
  subgraph z2["internal"]
    n2["Partner Database"]
  end
  subgraph z3["source repository / build configuration internal"]
    n3["Signing Key Configuration config/settings.py"]
  end
  subgraph z4["internal cluster"]
    n4["Internal Cluster Services"]
  end
  n0 -->|"bearer JWT, static API key, shipment create payloads, free-t (HTTPS)"| n1
  n1 -.->|"SQL statements built from partner filter strings, shipment r (SQL over TCP)"| n2
  n3 -.->|"HS256 JWT signing key (file read at configuration/startup time)"| n1
  n1 -.->|"shipment queries/results, forwarded partner tokens and inter (HTTP)"| n4
  n4 -.->|"internal responses carrying shipment data (HTTP)"| n1
```

**Trust boundaries:** Internet | DMZ (Partner System to Partner API (v2) edge); DMZ | internal network (Partner API (v2) to Partner Database and Internal Cluster Services); Source repository / CI pipeline | runtime environments (shared signing key in config/settings.py); Partner organisation | our organisation (third-party to internal)

## Assumptions
- The static API key is assumed to be usable as an authentication credential for partner calls (alone or to obtain a JWT); the design does not state how it relates to the bearer token, it only says 'Partners also get a static API key.'
- No audit logging, monitoring or alerting is described anywhere in the design, so the Repudiation threats (T13, T16) assume no trustworthy per-request attribution exists.
- Encryption of the Partner API (v2) -&gt; Partner Database connection is not stated (recorded as 'unknown'); no separate eavesdropping threat is raised for that flow, but T01, T06, T10 and T14 cover attacks on the data it carries.
- Rate limiting, WAF, quotas or edge protection are not described; DoS likelihood is scored on that basis.
- Token issuance is assumed to be implemented inside Partner API (v2); the design mentions no separate identity provider or authorisation server.
- Partner System is an external entity, so only Spoofing and Repudiation apply to it. Spoofing of a partner is modelled on the credential forgery/replay threats (T02, T05, T09) instead of being duplicated on the external entity.
- Partner Database is a datastore, so only Tampering, Information Disclosure and Denial of Service apply; Repudiation, Elevation of Privilege and Spoofing are not applicable to it.
- Signing Key Configuration is a datastore holding a secret, so only Tampering, Information Disclosure and Denial of Service apply. Loss of the key file causes signature verification to fail closed (401), so no separate DoS threat is raised.
- For Internal Cluster Services the design says nothing about its logging, availability requirements or privileges over the API, so Repudiation, Denial of Service and Elevation of Privilege are not raised for it.
- 'It does not use cookies; every call carries a bearer token' is treated as accurate; session-fixation/cookie threats are therefore out of scope.
- No component in this design calls a language model or runs an AI agent, so owasp_llm and owasp_asi are empty on every threat.
- No threat identified for Partner System -&gt; Partner API (v2) (Information Disclosure): This leg is served over HTTPS, so the bearer token, static API key and shipment payloads are encrypted in transit and cannot be read by a network eavesdropper. \[design: "The API is served over HTTPS."\]
- Reason not accepted for Partner API (v2) -&gt; Internal Cluster Services (Denial of Service) (no sentence of the design backs it): The leg carries only the calls the API makes while serving an already authenticated partner request; load on it is the inbound flooding recorded against the Partner API (T15 and T20), and the design gives this leg no independent amplifier.
- Reason not accepted for Internal Cluster Services -&gt; Partner API (v2) (Denial of Service) (no sentence of the design backs it): The return leg carries one response per forwarded request; the design describes no fan-out, retry loop or unbounded response that a caller could exploit, so DoS pressure here is the inbound load already recorded against the Partner API.
- Reason not accepted for Partner API (v2) (Tampering) (no sentence of the design backs it): The service is cookie-less and every call must carry an explicit bearer token, so there is no ambient-authority (CSRF) path by which a third-party site could make a partner's browser tamper with shipments through the API.
- Reason not accepted for Internal Cluster Services (Tampering) (no sentence of the design backs it): The design gives these services no state or interface of their own beyond answering Partner API calls; the integrity exposure is the traffic they exchange, which is modelled on the return flow to the API (T23).
- Reason not accepted for Internal Cluster Services (Repudiation) (no sentence of the design backs it): These services take no action on their own behalf in this design; every request they handle originates from the Partner API, whose request handling is the action that would be disputed (T13).
- Reason not accepted for Internal Cluster Services (Information Disclosure) (no sentence of the design backs it): The element is described only as a callee that returns data to the API: the design gives it no store, log or directly reachable interface of its own, so the disclosure exposure is the modelled return flow (T24).
- Reason not accepted for Internal Cluster Services (Denial of Service) (no sentence of the design backs it): These services are reachable only through the Partner API, where service-level exhaustion is already recorded (T15); the design gives them no independently reachable entry point to be flooded directly.
- Reason not accepted for Internal Cluster Services (Elevation of Privilege) (no sentence of the design backs it): The design puts the only authorisation decision in the Partner API's token check and gives these services no privilege boundary of their own to cross, so no elevation threat attaches to the element itself.
- Reason not accepted for Signing Key Configuration (config/settings.py) (Denial of Service) (no sentence of the design backs it): The element is a static configuration file whose only role is to supply a constant to the API at startup; it runs no service and holds no capacity an attacker could exhaust.
- Reason not accepted for Signing Key Configuration (config/settings.py) -&gt; Partner API (v2) (Denial of Service) (no sentence of the design backs it): The key reaches the API through a local file read at configuration time rather than over a network service, so this path has no availability surface to attack.
- Reason not accepted for Partner System (Spoofing) (no sentence of the design backs it): The partner system is an external party whose identity is asserted solely by the credentials it presents to the API, so impersonation is a threat at the API boundary (T02/T05/Partner System -&gt; Partner API Spoofing) and not against the partner's own element.

## Checks by code
- Threat evidence found verbatim in the design: 25/25.
- STRIDE per element (Microsoft SDL, 2006): 23/35 applicable (element, category) cells have a threat, 1 more were explained away by the completeness pass.
  - without a threat: Partner System (external) - Spoofing; Partner API (v2) (process) - Tampering; Signing Key Configuration (config/settings.py) (datastore) - Denial of Service; Internal Cluster Services (process) - Tampering; Internal Cluster Services (process) - Repudiation; Internal Cluster Services (process) - Information Disclosure; Internal Cluster Services (process) - Denial of Service; Internal Cluster Services (process) - Elevation of Privilege; Signing Key Configuration (config/settings.py) -&gt; Partner API (v2) (flow) - Denial of Service; Partner API (v2) -&gt; Internal Cluster Services (flow) - Denial of Service; Internal Cluster Services -&gt; Partner API (v2) (flow) - Denial of Service
- Structural rules (Threagile-style): 9/10 met.
  - dos-risky-access-across-trust-boundary (CWE-400) on Partner API (v2) -&gt; Internal Cluster Services: expected a Denial of Service threat; an untrusted source reaches a process across a trust boundary
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 74/74.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Partner System | · | · | 1 | · | · | · | 1 |
| Partner API (v2) | 2 | · | 1 | 1 | 1 | 1 | 6 |
| Partner Database | · | 1 | · | 1 | 1 | · | 3 |
| Signing Key Configuration (config/settings.py) | · | 1 | · | 1 | · | · | 2 |
| Internal Cluster Services | 1 | · | · | · | · | · | 1 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | critical | Tampering | Partner System -&gt; Partner API (v2) | SQL injection through the partner filter string |
| T02 | 9 | critical | Spoofing | Partner API (v2) | JWT algorithm confusion allows forged tokens |
| T03 | 9 | critical | Tampering | Partner API (v2) -&gt; Partner Database | SQL injection through the search filter lets a partner rewrite shipment records |
| T04 | 9 | critical | Information Disclosure | Partner API (v2) -&gt; Partner Database | Injection lets a partner read other partners' shipments and the stored API key hashes |
| T05 | 6 | high | Information Disclosure | Signing Key Configuration (config/settings.py) | Production signing key readable from the shared repository |
| T06 | 9 | high | Elevation of Privilege | Partner API (v2) | Any valid token can read any shipment by id |
| T07 | 9 | high | Spoofing | Partner System -&gt; Partner API (v2) | Stolen non-expiring bearer token replayed indefinitely |
| T08 | 6 | high | Information Disclosure | Partner Database | Unsalted MD5 API key hashes allow offline key recovery |
| T09 | 6 | high | Information Disclosure | Partner API (v2) -&gt; Internal Cluster Services | Plaintext HTTP inside the cluster exposes tokens and shipment data |
| T10 | 6 | high | Tampering | Signing Key Configuration (config/settings.py) | Shared signing key can be replaced via a repository commit |
| T11 | 6 | high | Spoofing | Partner API (v2) | Static partner API keys never rotate or revoke |
| T12 | 6 | high | Denial of Service | Partner API (v2) -&gt; Partner Database | Partner-controlled SQL with no cost bound can exhaust the datastore |
| T13 | 6 | high | Tampering | Signing Key Configuration (config/settings.py) -&gt; Partner API (v2) | Signing key is delivered from one shared repository file, so a change anywhere changes production |
| T14 | 9 | high | Information Disclosure | Signing Key Configuration (config/settings.py) -&gt; Partner API (v2) | One key shared by all environments turns any copy into production token forgery |
| T15 | 6 | high | Tampering | Internal Cluster Services -&gt; Partner API (v2) | Internal responses can be altered on the cleartext cluster hop |
| T16 | 6 | high | Information Disclosure | Internal Cluster Services -&gt; Partner API (v2) | Shipment data crosses the cluster network in cleartext |
| T17 | 9 | high | Information Disclosure | Partner API (v2) | Any valid token can read any shipment by id |
| T18 | 6 | medium | Denial of Service | Partner Database | Resource-intensive filters exhaust the database |
| T19 | 4 | medium | Spoofing | Internal Cluster Services | Internal services can be impersonated over plaintext HTTP |
| T20 | 4 | medium | Tampering | Partner API (v2) -&gt; Internal Cluster Services | Internal HTTP traffic can be modified in transit |
| T21 | 4 | medium | Repudiation | Partner API (v2) | No per-request attribution for partner actions |
| T22 | 3 | medium | Tampering | Partner Database | API key hashes can be overwritten directly in the database |
| T23 | 4 | medium | Denial of Service | Partner API (v2) | Expensive search requests exhaust API worker and connection pools |
| T24 | 4 | medium | Repudiation | Partner System | Partner can deny creating a shipment |
| T25 | 6 | medium | Denial of Service | Partner System -&gt; Partner API (v2) | Non-expiring partner tokens allow indefinite request flooding |

### T01 - SQL injection through the partner filter string
**STRIDE:** Tampering · **Likelihood:** high · **Impact:** high · **Severity:** critical

A partner, or anyone holding a valid token, with the ability to supply the search filter can inject SQL syntax because the filter is formatted straight into the query, leading to reading, altering or deleting every shipment and API key hash in the Partner Database, negatively impacting shipment records and partner credentials.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Replace string formatting with parameterised statements or ORM bind parameters for every query in Partner API (v2); allow-list filter field names and operators against a fixed grammar; run the API's database account with least privilege (no DDL, no cross-schema reads); add SQLMap and query-shape tests to the sandbox CI pipeline and fail the build on any dynamic SQL concatenation of request data.

**References:** CWE-89, CAPEC-66, ASVS-1.2.4

### T02 - JWT algorithm confusion allows forged tokens
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** critical

An external attacker with the ability to craft a JWT header can name the algorithm itself, including 'none' or a weaker one, and have Partner API (v2) accept an unsigned or forged token, leading to impersonation of any partner and access to all shipment data, negatively impacting shipment records and partner identity.

> Design evidence: The API accepts whatever algorithm the token header names.

**Mitigation:** Pin verification in Partner API (v2) to a single fixed algorithm (jwt.decode(token, key, algorithms=\["HS256"\])) and reject tokens whose header alg differs or is 'none'; never read the algorithm from the token to choose the verifier; add negative integration tests that post alg=none and RS256 tokens and assert 401 before any partner-facing release.

**References:** CWE-347, CWE-757, CAPEC-115

### T03 - SQL injection through the search filter lets a partner rewrite shipment records
**STRIDE:** Tampering · **Likelihood:** high · **Impact:** high · **Severity:** critical

The partner's filter string is concatenated into the SQL text instead of being bound as a parameter, so a partner can close the intended predicate and append their own statements or sub-selects. That lets them insert, update or delete shipment rows and forge records other partners will then read.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Bind every partner-supplied value with parameterised queries/prepared statements, allow-list the filterable columns and operators and validate the filter against a strict grammar, and run the API's database principal with least privilege (no DDL, writes limited to the shipment paths it needs).

**References:** CWE-89, CWE-943, CAPEC-66, ASVS V5.3.4

### T04 - Injection lets a partner read other partners' shipments and the stored API key hashes
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** critical

The same formatted filter accepts UNION and boolean payloads, so a partner can select from any table the API's database account can see: other partners' shipment records and the stored API key hashes. MD5 hashes are fast to crack offline once exfiltrated, turning the disclosure into working partner credentials.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Parameterise all query input, replace MD5 with a salted memory-hard KDF (Argon2id/bcrypt) for API keys, give the API a least-privilege read/write account scoped to the shipment tables, and encrypt the SQL/TCP link to the database.

**References:** CWE-89, CWE-200, CWE-916, CWE-522

### T05 - Production signing key readable from the shared repository
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Any developer, contractor, CI job or attacker with read access to the main repository can read the single HS256 signing key that every environment shares, leading to forgery of tokens that production accepts, negatively impacting all shipment records and partner identities.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Delete the key from config/settings.py and the git history; load a distinct per-environment key at runtime from a secrets manager (Vault, AWS Secrets Manager or KMS-backed store) with restricted IAM; rotate the key now and on a schedule; add gitleaks/secret scanning as a pre-commit hook and a blocking CI gate.

**References:** CWE-798, CWE-522, CAPEC-37

### T06 - Any valid token can read any shipment by id
**STRIDE:** Elevation of Privilege · **Likelihood:** high · **Impact:** high · **Severity:** high

An authenticated partner with a valid token but no ownership of the record can enumerate shipment ids and read records belonging to other partners, leading to bulk disclosure of shipment and customer data across tenants, negatively impacting shipment records and partner-confidential data.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Derive the partner identity from the verified token and add a partner_id predicate to every shipment read/write in Partner API (v2); return 404 rather than 403 for foreign ids; add automated negative tests where partner A requests partner B's shipment id and expects no data, plus an authorisation matrix test in CI.

**References:** CWE-639, CWE-863, ASVS-8.3.1, CAPEC-122

### T07 - Stolen non-expiring bearer token replayed indefinitely
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An attacker who steals a bearer token from a partner host, a proxy log or the plaintext intra-cluster HTTP can replay it forever because tokens carry no expiry and there is no revocation, leading to long-term impersonation of that partner, negatively impacting all shipment data and operations the partner can reach.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Issue short-lived access tokens (15 minutes) with exp, iat and jti in Partner API (v2), maintain a jti deny-list plus a per-partner token-version counter checked on every call, and provide an explicit revocation endpoint and runbook for suspected token theft.

**References:** CWE-613, CWE-522, CAPEC-60

### T08 - Unsalted MD5 API key hashes allow offline key recovery
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who gains read access to the Partner Database (via T01, a backup leak or direct access) can brute-force the fast, unsalted MD5 hashes of partner API keys, leading to recovery of live credentials and full impersonation of those partners, negatively impacting shipment records and partner credentials.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Stop storing unsalted MD5: store API keys as a slow KDF (Argon2id/bcrypt/scrypt) or an HMAC-SHA-256 with a server-side pepper held in a secrets manager, plus a per-key random salt, compare in constant time, never redisplay the key after issuance, and re-issue all existing partner keys.

**References:** CWE-916, CWE-328, CWE-759, CAPEC-112

### T09 - Plaintext HTTP inside the cluster exposes tokens and shipment data
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A network-positioned attacker inside the cluster, or anyone able to run a packet capture on the cluster network, can read the plaintext HTTP traffic between Partner API (v2) and Internal Cluster Services, leading to disclosure of forwarded bearer tokens and shipment records, negatively impacting shipment data and partner credentials.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Terminate TLS on every intra-cluster listener and adopt a service mesh (e.g. Istio/Linkerd) with automatic mTLS and SPIFFE identities; remove plaintext HTTP ports, enforce with NetworkPolicy plus mesh AuthorizationPolicy, and stop forwarding raw partner bearer tokens to downstream services (use scoped, short-lived service tokens instead).

**References:** CWE-319, CWE-522, CAPEC-94, ASVS-12.1.1

### T10 - Shared signing key can be replaced via a repository commit
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A developer or insider with commit rights to the main repository can change the shared signing key in config/settings.py, leading to every environment, including production, trusting tokens that the attacker mints, negatively impacting all shipment data and partner identities.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Move the key out of source control entirely and inject it per environment from a secrets manager with deploy-time, least-privilege access; require CODEOWNERS review plus signed commits for security configuration paths; alert on any change to signing-key material and add a CI policy check that fails a build that introduces key-like literals.

**References:** CWE-345, CWE-522

### T11 - Static partner API keys never rotate or revoke
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who obtains a partner's static API key from a leaked client configuration, a database dump or a log can authenticate as that partner indefinitely because nothing in the design rotates or revokes it, leading to persistent unauthorised access, negatively impacting shipment records and partner identity.

> Design evidence: Partners also get a static API key.

**Mitigation:** Replace static keys with rotatable credentials: OAuth2 client credentials with short-lived access tokens, or mTLS client certificates issued per partner; support overlapping rotation windows and self-service rotation, bind keys to allowed source ranges, and alert on the same credential being used from different IPs or user agents.

**References:** CWE-798, CWE-522, CAPEC-21

### T12 - Partner-controlled SQL with no cost bound can exhaust the datastore
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** high · **Severity:** high

Because the partner supplies raw predicate text and the query has no stated cost, row or time bound, one partner can submit pathological filters, cartesian joins or sleep-style calls that pin connections and CPU in the shared database, degrading shipment search for every other partner.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Remove string-built SQL, enforce statement timeouts and maximum row counts, paginate results, apply per-partner query quotas and route search to a bounded read replica.

**References:** CWE-89, CWE-400, CWE-770

### T13 - Signing key is delivered from one shared repository file, so a change anywhere changes production
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

Every API instance loads its HS256 key from a single source-controlled file that all environments share. Anyone able to change that file, or the build that ships it (including from a low-trust development branch), changes the key the internet-facing production API signs and validates with, so tokens minted with the attacker's key are accepted as genuine.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Move the key out of source control into a secret manager or per-environment Kubernetes Secret injected at deploy time, generate an independent key per environment, restrict and review changes to the configuration path, and sign release artefacts.

**References:** CWE-798, CWE-345, CWE-522

### T14 - One key shared by all environments turns any copy into production token forgery
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** high

Because the identical HS256 key is loaded into every environment from the same repository file, reading it from a development checkout, a test cluster or a leaked build artefact is enough to mint tokens the production API accepts; combined with non-expiring tokens and no per-environment key, that access never lapses.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Use a unique key per environment sourced from a secret store outside version control, rotate on any suspected exposure, and prefer asymmetric signing (RS256/ES256) so verifiers hold no shared secret.

**References:** CWE-798, CWE-522, CWE-321

### T15 - Internal responses can be altered on the cleartext cluster hop
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

Internal services answer over plain HTTP, so any workload sharing the cluster network - a compromised or rogue pod, or an attacker who has moved laterally - can intercept and rewrite shipment data before the Partner API returns it to the partner, and the API has no integrity check to detect the modification.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Enforce mTLS between services (service mesh or in-process TLS), sign or checksum responses and verify them in the API, and apply network policies that restrict which pods may reach the API.

**References:** CWE-319, CWE-345, CWE-306

### T16 - Shipment data crosses the cluster network in cleartext
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Responses carrying shipment records travel over unencrypted HTTP inside the cluster, so any container able to observe pod traffic reads partners' shipment data without ever touching the database or authenticating.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Enable mTLS for all service-to-service traffic, segment the cluster with default-deny network policies, and encrypt sensitive shipment attributes at the field level.

**References:** CWE-319, CWE-311

### T17 - Any valid token can read any shipment by id
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** high

Authorisation stops at 'holds a valid token': the API never checks that the requested shipment belongs to the calling partner. A partner can walk sequential shipment ids and read every other partner's consignments, and because tokens never expire the harvest can continue indefinitely.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Add object-level authorisation that binds each shipment to the partner identity in the token, default-deny on unknown ids, use non-enumerable identifiers, and log and alert on sequential id enumeration.

**References:** CWE-639, CWE-284, CWE-863

### T18 - Resource-intensive filters exhaust the database
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

A partner with a valid token can submit heavy filter expressions that are formatted into SQL and executed, leading to CPU, lock and connection exhaustion on the Partner Database and denial of shipment search for every partner, negatively impacting shipment query availability.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Parse filters into an allow-listed expression grammar instead of raw SQL text, cap result size and complexity, set per-statement timeouts and a connection-pool limit for the Partner API's database role, enable the database resource governor, and apply per-partner rate limits at the edge.

**References:** CWE-400, CWE-770, CAPEC-125

### T19 - Internal services can be impersonated over plaintext HTTP
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker with a foothold in the cluster network can answer calls on behalf of an Internal Cluster Service because service-to-service calls are plain HTTP with no stated mutual authentication, leading to interception and forged responses to shipment requests, negatively impacting shipment data.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Give every workload a cryptographic identity (SPIFFE/SPIRE via a service mesh or mTLS with short-lived certificates) and require the Partner API (v2) to verify the caller's identity on every internal call; deny unauthenticated connections with mesh AuthorizationPolicy and NetworkPolicy default-deny.

**References:** CWE-290, CWE-319, CAPEC-94

### T20 - Internal HTTP traffic can be modified in transit
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A network-positioned attacker in the cluster can modify plaintext HTTP requests and responses between Partner API (v2) and Internal Cluster Services, leading to altered shipment data and forged internal replies, negatively impacting shipment integrity.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Move all intra-cluster calls to mTLS through a service mesh, enforce integrity on message bodies with a signature or HMAC where data crosses process boundaries, and monitor for unexpected internal endpoints or response shapes.

**References:** CWE-319, CWE-345, CAPEC-94

### T21 - No per-request attribution for partner actions
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner operator whose token was used can deny that a shipment change was theirs because non-expiring tokens are not bound to a session, jti or operator and the design describes no audit trail, leading to unattributable shipment modifications, negatively impacting shipment records and dispute handling.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Emit a structured, append-only audit record for every state change in Partner API (v2) containing partner_id, jti, endpoint, shipment id, source IP, timestamp and a request-body hash, ship it to write-once storage with restricted delete rights, and make the jti traceable to a specific token issuance event.

**References:** CWE-778, CWE-613

### T22 - API key hashes can be overwritten directly in the database
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious database administrator or an attacker with write access to the Partner Database can replace a partner's MD5 API key hash with the hash of a key they control, leading to impersonation of that partner without touching the API, negatively impacting shipment records and partner identity.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Move credential material out of the general data schema into a secrets store or HSM, restrict write access to the Partner Database with least-privilege roles and no standing DBA write path, route all key changes through the API with dual approval, and enable database audit logging with alerting on out-of-band changes to the key table.

**References:** CWE-345, CWE-522, CAPEC-122

### T23 - Expensive search requests exhaust API worker and connection pools
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner with a valid token can issue many searches whose SQL is built from their filter string, leading to exhaustion of request workers and database connection pools in Partner API (v2) and denial of service for other partners, negatively impacting shipment query availability.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Enforce per-partner quotas and concurrency limits at the API gateway, add request timeouts, a bounded worker pool and a circuit breaker in front of the database, cap page size and query cost per request, and autoscale with budget alarms so a flood cannot silently run up cost.

**References:** CWE-770, CWE-400, CAPEC-125

### T24 - Partner can deny creating a shipment
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner organisation with a valid token can deny having submitted a shipment creation because the design describes no signed request or non-repudiation receipt, leading to disputed shipments and billing, negatively impacting shipment records and financial reconciliation.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Require partners to sign create/update requests (HMAC-SHA-256 over body, timestamp and nonce with a per-partner secret) or return a signed, immutable acknowledgement id for every accepted shipment, retain both in the audit log, and reject unsigned create calls.

**References:** CWE-778

### T25 - Non-expiring partner tokens allow indefinite request flooding
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

A token that never expires can be replayed forever, so one leaked or malicious partner credential can drive continuous search and create traffic over this flow with no point at which the service stops honouring it, exhausting the API and the database behind it.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Issue short-lived access tokens with refresh, enforce per-partner rate limits and concurrency quotas at the edge, and support revocation and key rotation so an abusive credential can be cut off.

**References:** CWE-613, CWE-770, CWE-799

## Catalog gaps (OWASP pytm threat library)
4 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| DE04 | Audit Log Manipulation | High | Datastore | 268, 93 |
