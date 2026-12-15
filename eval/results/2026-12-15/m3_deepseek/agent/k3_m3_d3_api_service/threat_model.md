# Threat model (STRIDE) - d3_api_service.md

## System summary
A REST Partner API (v2) lets partner systems create and query shipments using HS256-signed tokens plus a static API key. The design is security-poor by construction: token verification trusts the algorithm named in the token header, tokens never expire, the HS256 signing key is a shared constant committed in config/settings.py for all environments, API keys are stored as unsalted MD5 hashes, shipment search formats partner filter strings into SQL, per-shipment authorization is absent, and cluster services talk plaintext HTTP. The 16-line document is silent on rate limiting, audit logging, key rotation, service identity and data-at-rest encryption; there are no LLM or agentic components.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Partner System | third-party partner client system | third-party / internet |
| Partner API | REST API service (token auth, API key, shipment endpoints, SQL search) | DMZ |
| Shipment Database | relational database storing shipments and MD5 API key hashes | internal |
| Internal Cluster Service | downstream service called over plaintext HTTP inside the cluster | internal cluster |
| Application Logs | application and audit log store (not described in design) | internal |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Partner System | Partner API | bearer token, static API key, shipment filters and shipment payloads | HTTPS | yes | yes |
| Partner API | Shipment Database | dynamically formatted SQL, shipment records, API key MD5 hashes | SQL over network | yes | unknown |
| Partner API | Internal Cluster Service | shipment requests, caller context, tokens | HTTP | yes | no |
| Partner API | Application Logs | request metadata, tokens and API keys, SQL filters, shipment ids | log write (unknown) | no | unknown |
| Internal Cluster Service | Partner API | service responses, shipment details, error text | HTTP | yes | no |

```mermaid
flowchart LR
  subgraph z0["third-party / internet"]
    n0["Partner System"]
  end
  subgraph z1["DMZ"]
    n1["Partner API"]
  end
  subgraph z2["internal"]
    n2["Shipment Database"]
    n4["Application Logs"]
  end
  subgraph z3["internal cluster"]
    n3["Internal Cluster Service"]
  end
  n0 -->|"bearer token, static API key, shipment filters and shipment  (HTTPS)"| n1
  n1 -.->|"dynamically formatted SQL, shipment records, API key MD5 has (SQL over network)"| n2
  n1 -.->|"shipment requests, caller context, tokens (HTTP)"| n3
  n1 -.->|"request metadata, tokens and API keys, SQL filters, shipment (log write unknown)"| n4
  n3 -.->|"service responses, shipment details, error text (HTTP)"| n1
```

**Trust boundaries:** internet | DMZ (Partner System to Partner API); DMZ | internal database tier (Partner API to Shipment Database); DMZ | internal cluster (Partner API to Internal Cluster Service, plaintext HTTP); environment boundary (signing key in config/settings.py shared across all environments); partner tenant | partner tenant (per-shipment ownership not enforced)

## Assumptions
- The design never mentions rate limiting, WAF, quotas or mTLS, so the Partner API is assumed directly internet-reachable without throttling.
- Encryption at rest for the Shipment Database and TLS on the API-to-database link are not stated, so that flow is scored as unknown.
- Application Logs are assumed to exist as default application logging although the design describes no audit trail or log controls.
- No LLM, vector store or AI agent appears in the design, so OWASP LLM/ASI fields stay empty and those categories are out of scope.
- Repudiation threats assume the API records no per-request caller identity beyond the shared static API key, since the design indicates nothing else.
- The Internal Cluster Service is an external element, so only S and R (plus the flows it carries) are modelled against it; T, I, D and E attacks on its own internals are outside our control.
- Partner systems are treated as honest-but-compromisable third parties; provider-side cloud staff are out of scope per shared responsibility.
- Reason not accepted for Partner System -&gt; Partner API (Tampering) (no sentence of the design backs it): This hop is TLS-protected, so an on-path attacker cannot modify the bearer token, API key or shipment payload before the API processes it; request-integrity loss is not a gap in this design.
- Reason not accepted for Partner System -&gt; Partner API (Information Disclosure) (no sentence of the design backs it): The credentials and shipment payloads on this hop travel inside TLS, so passive interception of the partner-to-API traffic does not disclose them.

## Checks by code
- Threat evidence found verbatim in the design: 30/30.
- STRIDE per element (Microsoft SDL, 2006): 27/29 applicable (element, category) cells have a threat.
  - without a threat: Partner System -&gt; Partner API (flow) - Tampering; Partner System -&gt; Partner API (flow) - Information Disclosure
- Structural rules (Threagile-style): 10/10 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 94/94.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Partner System | 1 | · | 1 | · | · | · | 2 |
| Partner API | 2 | 1 | 1 | 2 | 1 | 1 | 8 |
| Shipment Database | · | 1 | · | 1 | 1 | · | 3 |
| Internal Cluster Service | 1 | · | 1 | · | · | · | 2 |
| Application Logs | · | 1 | 1 | 1 | 1 | · | 4 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | critical | Tampering | Partner API | SQL injection through shipment filter string |
| T02 | 9 | critical | Spoofing | Partner API | Token forgery via attacker-chosen signing algorithm |
| T03 | 9 | critical | Spoofing | Partner API | Production token forgery using the shared committed signing key |
| T04 | 9 | high | Information Disclosure | Partner API | Broken object-level authorization on shipment reads |
| T05 | 9 | high | Spoofing | Partner System | Permanent replay of stolen non-expiring bearer tokens |
| T06 | 6 | high | Information Disclosure | Shipment Database | Offline cracking of unsalted MD5 API key hashes |
| T07 | 6 | high | Spoofing | Partner API -&gt; Internal Cluster Service | Unauthenticated spoofing of cluster service calls |
| T08 | 6 | high | Information Disclosure | Partner API -&gt; Internal Cluster Service | Plaintext cluster traffic intercepted between services |
| T09 | 6 | high | Denial of Service | Partner API | Resource exhaustion via unthrottled expensive shipment searches |
| T10 | 6 | high | Elevation of Privilege | Partner API | Indefinite token validity prevents revoking a rogue partner |
| T11 | 6 | high | Denial of Service | Partner System -&gt; Partner API | Volumetric flooding of the public partner endpoint |
| T12 | 6 | high | Tampering | Partner API -&gt; Shipment Database | API key hash on the database write path can be swapped for an attacker-known key |
| T13 | 6 | high | Denial of Service | Partner API -&gt; Shipment Database | Partner-crafted search filters exhaust the shared shipment database |
| T14 | 6 | high | Tampering | Partner API -&gt; Internal Cluster Service | Plaintext internal HTTP lets an on-path workload rewrite shipment requests and caller context |
| T15 | 6 | high | Information Disclosure | Internal Cluster Service -&gt; Partner API | Shipment details and error text readable on the plaintext response path |
| T16 | 6 | high | Spoofing | Internal Cluster Service | Any cluster workload can impersonate the Internal Cluster Service to the API |
| T17 | 4 | medium | Repudiation | Partner API | Actions cannot be attributed due to shared static API key |
| T18 | 6 | medium | Tampering | Shipment Database | Over-scoped database account permits mass shipment modification |
| T19 | 4 | medium | Information Disclosure | Application Logs | Bearer tokens and search filters written to application logs |
| T20 | 4 | medium | Tampering | Application Logs | Audit log tampering or injection by log writers |
| T21 | 4 | medium | Denial of Service | Shipment Database | Database connection pool exhaustion from the public API |
| T22 | 2 | medium | Denial of Service | Application Logs | Log storage exhaustion through high-volume rejected requests |
| T23 | 4 | medium | Repudiation | Partner System | Partner denies creating a shipment after dispatch |
| T24 | 3 | medium | Information Disclosure | Partner API -&gt; Shipment Database | Database traffic and key hashes exposed in transit |
| T25 | 4 | medium | Denial of Service | Internal Cluster Service -&gt; Partner API | Stalled or spoofed internal responses tie up API workers without timeout |
| T26 | 4 | medium | Repudiation | Application Logs | Shared static key and non-expiring tokens leave audit records unable to attribute actions |
| T27 | 2 | low | Information Disclosure | Partner API | Verbose SQL errors disclose schema to callers |
| T28 | 2 | low | Denial of Service | Partner API -&gt; Internal Cluster Service | Retry storms amplified by unthrottled cluster calls |
| T29 | 2 | low | Tampering | Internal Cluster Service -&gt; Partner API | Tampered downstream responses accepted by the API |
| T30 | 2 | low | Repudiation | Internal Cluster Service | Downstream service can deny processing a shipment operation |

### T01 - SQL injection through shipment filter string
**STRIDE:** Tampering · **Likelihood:** high · **Impact:** high · **Severity:** critical

An unauthorized external user with a valid token and a crafted filter value can inject SQL through the dynamically formatted search query, which leads to reading or altering every shipment record, negatively impacting Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Replace string formatting with parameterized statements or an ORM query builder in the shipment search path, allow-list filter field names and operators, and give the API a database account limited to the tables and verbs it needs.

**References:** CWE-89, CAPEC-66, ASVS-1.2.4

### T02 - Token forgery via attacker-chosen signing algorithm
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** critical

An unauthorized external user without credentials can present a token whose header names an algorithm other than HS256 and be accepted as any partner, which leads to full authorized API access, negatively impacting shipment records.

> Design evidence: The API accepts whatever algorithm the token header names.

**Mitigation:** Pin verification to HS256, explicitly reject an algorithm of 'none' and any asymmetric algorithm, and use a maintained token library with a fixed algorithms allow-list in the Partner API authentication middleware.

**References:** CWE-347, CWE-327, CAPEC-475, ASVS-9.1.2

### T03 - Production token forgery using the shared committed signing key
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** critical

A malicious internal actor or an attacker with repository read access can sign arbitrary tokens with the shared HS256 key taken from source control, which leads to impersonating any partner in any environment, negatively impacting all shipment data.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Move the signing key into a secrets manager injected at runtime, use a distinct key per environment with rotation and key ids, purge the key from source control and history, and rotate the current key immediately.

**References:** CWE-321, CWE-522, CAPEC-475, ASVS-13.3.1

### T04 - Broken object-level authorization on shipment reads
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** high

Any authenticated partner with a valid token can request shipment ids belonging to other partners, which leads to cross-tenant disclosure of shipment and consignee data, negatively impacting Shipment Database.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Scope the shipment lookup query to the token subject (WHERE partner_id = subject), deny by default in authorization middleware, and add regression tests asserting cross-tenant id access returns 404.

**References:** CWE-639, CAPEC-180, ASVS-8.3.1

### T05 - Permanent replay of stolen non-expiring bearer tokens
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

A compromised partner system or an attacker who obtains a partner token from client logs can replay it indefinitely, which leads to permanent unauthorized access to partner shipment functions, negatively impacting shipment data.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Issue short-lived tokens with a server-enforced exp claim, add per-partner refresh credentials and a revocation list, and require partners to keep tokens in a secret store rather than application logs.

**References:** CWE-613, CWE-522, ASVS-9.2.1

### T06 - Offline cracking of unsalted MD5 API key hashes
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with read access to the database, a backup, or a SQL injection foothold can crack the stored MD5 API key hashes, which leads to recovery of partner API keys and impersonation of those partners, negatively impacting partner credentials.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Store API keys via Argon2id/bcrypt or as keyed HMAC-SHA-256 with a pepper in a secrets manager, enforce high-entropy key generation, never log keys, and rotate all keys after the migration.

**References:** CWE-328, CWE-916, ASVS-11.3.1

### T07 - Unauthenticated spoofing of cluster service calls
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor with any pod or node position inside the cluster can call the downstream service directly over plaintext HTTP with no service identity, which leads to forged shipment operations that bypass the API's controls, negatively impacting Internal Cluster Service.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require mutually authenticated service identity (mTLS with per-service certificates or signed service tokens) on all cluster endpoints and apply network policies so only the Partner API can reach the downstream service.

**References:** CWE-306, CWE-319, CAPEC-94, ASVS-9.1.1

### T08 - Plaintext cluster traffic intercepted between services
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who has compromised a pod or cluster node can passively sniff the unencrypted intra-cluster traffic, which leads to disclosure of shipment requests and caller context, negatively impacting shipment records.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Move all intra-cluster calls to TLS via a service mesh or mTLS sidecars, disable plaintext ports, and propagate caller-scoped tokens instead of shared credentials in headers.

**References:** CWE-319, CAPEC-94, ASVS-12.1.1

### T09 - Resource exhaustion via unthrottled expensive shipment searches
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** high

An unauthorized external user holding a token can issue many broad unbounded filter searches, which leads to database CPU and connection exhaustion and API unresponsiveness for all partners, negatively impacting shipment search availability.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Apply per-partner rate limits and quotas at ingress, cap result set size and query cost (mandatory row limits, statement timeouts, indexed filter allow-list), and add circuit breakers toward the Shipment Database.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-2.4.1

### T10 - Indefinite token validity prevents revoking a rogue partner
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor or a partner whose contract is terminated can keep using a still-valid non-expiring token, which leads to continued privileged API access after deauthorization, negatively impacting shipment records.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Add expiry plus a server-side revocation list keyed on partner and token id, expose an admin revocation endpoint, and check revocation for every mutating request.

**References:** CWE-613, CWE-863, ASVS-8.2.2

### T11 - Volumetric flooding of the public partner endpoint
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** high

An unauthorized external user can flood the public HTTPS create/query endpoints with high-volume requests without any throttle, which leads to degraded response times and unavailable shipment operations for legitimate partners, negatively impacting Partner API.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Enforce per-IP and per-credential rate limits and request size caps at the ingress or API gateway, add WAF managed rules for volumetric patterns, and autoscale with graceful load shedding.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-2.4.1

### T12 - API key hash on the database write path can be swapped for an attacker-known key
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

This flow carries the SQL statements the API builds from partner filter text together with the API key hash column. Because keys are kept as unsalted MD5 digests, an attacker who gets a write into that column (through the formatted search statement) can replace a partner's hash with the hash of a key they already know, minting a durable API credential that survives restarts, and the substitution is indistinguishable from a normal key rotation because MD5 gives no integrity assurance.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Parameterise every statement on this flow, restrict the API's database account to the columns each endpoint needs (read-only for search, no UPDATE on the key table), and replace unsalted MD5 with a salted, slow hash (bcrypt/scrypt/Argon2) so a substituted digest cannot be pre-computed and hash changes are detectable.

**References:** CWE-89, CWE-345, CWE-916

### T13 - Partner-crafted search filters exhaust the shared shipment database
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** high

Every search crosses this flow as a hand-built SQL string and no query cost limit, row cap or timeout is described, so a partner can send a filter that forces full scans, cartesian joins or long-held locks. Because all partners share the one shipment database, a single expensive search stalls writes and reads for everyone, and the token never expiring means no session can be cut short to stop it.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Replace string formatting with parameterised queries over an allow-listed filter model, set statement timeouts and row limits on the search connection, and rate-limit or quota search calls per API key.

**References:** CWE-89, CWE-400, CWE-770

### T14 - Plaintext internal HTTP lets an on-path workload rewrite shipment requests and caller context
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

Shipment requests, caller context and tokens leave the API over unencrypted HTTP inside the cluster, with no message signature described. Anything that can observe the cluster segment can alter the shipment being submitted, the shipment id, or the caller context before the downstream service acts on it, and the downstream service has no way to tell the modified request from the original.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Use TLS with mutual authentication (or a service mesh with mTLS) for all intra-cluster calls, and sign or otherwise integrity-protect the caller context so a modified request is rejected.

**References:** CWE-319, CWE-345

### T15 - Shipment details and error text readable on the plaintext response path
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Responses coming back from the cluster service carry shipment details and error text over unencrypted HTTP, so any workload or tap on the cluster network reads shipment contents without touching the database or presenting a token. The error text additionally discloses internal service structure and stack details that make a later attack on the cluster easier.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Enable mTLS for the response path, return only the shipment fields the caller needs, and replace internal error text with opaque correlation ids logged server-side.

**References:** CWE-319, CWE-209

### T16 - Any cluster workload can impersonate the Internal Cluster Service to the API
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

The cluster service is reached over plaintext HTTP and the design describes no authentication of the responder, so a compromised or rogue workload in the cluster can answer the API's shipment calls in its place. A spoofed responder returns forged shipment records to partners and collects the caller context and tokens that the API attaches to every call.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Authenticate both ends of every intra-cluster call (mTLS with per-service certificates, or signed service tokens with short lifetimes) and pin the expected service identity in the API's client configuration.

**References:** CWE-306, CWE-319, CWE-290

### T17 - Actions cannot be attributed due to shared static API key
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An authorized partner who performs a shipment action with the shared static API key can later deny it, which leads to disputes that cannot be resolved from evidence, negatively impacting Application Logs and shipment records.

> Design evidence: Partners also get a static API key.

**Mitigation:** Issue per-partner, per-client credential identifiers, log token subject, key id, source IP and correlation id for every create and query into an append-only audit trail, and expose that trail to partners.

**References:** CWE-778, CWE-284, ASVS-16.4.1

### T18 - Over-scoped database account permits mass shipment modification
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** medium

An attacker who gains write access through an injection or a stolen over-scoped credential can alter or delete shipment rows with no integrity check, which leads to falsified shipment records, negatively impacting Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Restrict the API's database role to the needed tables and statements, add integrity constraints and audit triggers on shipment tables, and keep point-in-time backups with restore drills.

**References:** CWE-250, CWE-732, ASVS-8.2.1

### T19 - Bearer tokens and search filters written to application logs
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker with log read access can harvest bearer tokens, API keys and filter payloads captured by default request logging, which leads to reusable credentials and shipment data exposure, negatively impacting shipment records.

> Design evidence: It does not use cookies; every call carries a bearer token.

**Mitigation:** Add a logging filter in the Partner API that masks Authorization and API key headers and query bodies, restrict log access by role, and store logs encrypted with defined retention.

**References:** CWE-532, CWE-312, ASVS-16.2.5

### T20 - Audit log tampering or injection by log writers
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious internal actor or a caller injecting newlines into a logged filter string can forge or delete audit entries, which leads to loss of trustworthy evidence for shipment operations, negatively impacting Application Logs.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Encode untrusted values before logging, write audit events to append-only or WORM storage with hash chaining, and restrict deletion to a break-glass role whose actions are themselves audited.

**References:** CWE-117, CWE-778, ASVS-16.4.2

### T21 - Database connection pool exhaustion from the public API
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthorized external user can hold many concurrent API requests that each consume a database connection, which leads to connection pool exhaustion and failure of all shipment reads and writes, negatively impacting Shipment Database.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Bound the connection pool with per-partner concurrency limits, set statement timeouts, and front the API with throttling and health-based load shedding.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-2.4.1

### T22 - Log storage exhaustion through high-volume rejected requests
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** low · **Severity:** medium

An unauthorized external user can flood the API with rejected authentication attempts so that verbose logging fills the log store, which leads to dropped audit records and inflated storage cost, negatively impacting Application Logs.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Rate-limit and cap log volume per caller, sample or aggregate repeated rejection events, and set retention and volume alerts on the log store.

**References:** CWE-779, CWE-400, ASVS-16.4.3

### T23 - Partner denies creating a shipment after dispatch
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner user whose integration created a shipment can claim the request never originated from them, which leads to disputed dispatch and liability claims that cannot be refuted, negatively impacting shipment records.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Record signed, timestamped create events per partner with credential id and request hash in an append-only audit store, and return a receipt reference partners are held to.

**References:** CWE-778, CWE-345, ASVS-16.4.1

### T24 - Database traffic and key hashes exposed in transit
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with a network position in the database tier can read the unencrypted SQL traffic carrying shipment records and API key hashes, which leads to bulk data disclosure, negatively impacting Shipment Database.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Require TLS with certificate verification on the API-to-database connection string, restrict database network access to the API's security group or namespace, and enable encryption at rest on the database volume and backups.

**References:** CWE-319, CWE-311, ASVS-12.1.1

### T25 - Stalled or spoofed internal responses tie up API workers without timeout
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The response path is unauthenticated plaintext HTTP and the design states no timeout, retry cap or circuit breaker. A workload that answers in place of the cluster service can hold each response open indefinitely or return oversized bodies, so the API consumes its worker pool and connection pool on calls that never complete and stops serving partners.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Set aggressive connect/read timeouts, bound response sizes, add a circuit breaker and bulkhead per downstream endpoint, and authenticate the responder so a rogue workload cannot be answered by mistake.

**References:** CWE-400, CWE-770

### T26 - Shared static key and non-expiring tokens leave audit records unable to attribute actions
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The only caller identity the design carries into the log store is a static API key plus a bearer token that never expires, and the design describes no per-operator identity or audit record of who created or read a shipment. Because partner staff share one long-lived key, a partner can deny having created or read a shipment and the log entries cannot tie the action to a person or even to a single session.

> Design evidence: Partners also get a static API key.

**Mitigation:** Bind every request to a named, expiring credential, record an audit entry for each shipment read and write with the credential id and request id, and store the audit records append-only with integrity protection (hash chaining or WORM storage).

**References:** CWE-778, CWE-613, CWE-345

### T27 - Verbose SQL errors disclose schema to callers
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** low

An unauthorized external user submitting malformed filters can provoke database error messages returned to the client, which leads to disclosure of table and column structure that eases SQL injection, negatively impacting Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Return generic error envelopes from the Partner API, log details server-side only, and disable verbose database errors outside development.

**References:** CWE-209, CWE-200, ASVS-14.3.2

### T28 - Retry storms amplified by unthrottled cluster calls
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A compromised caller or misbehaving component can send uncontrolled retries over plaintext HTTP with no circuit breaker, which leads to cascading saturation of the downstream service, negatively impacting Internal Cluster Service.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Configure bounded retries with exponential backoff and jitter, circuit breakers, request timeouts and per-caller concurrency limits in the Partner API client for the downstream service.

**References:** CWE-400, CWE-770, CAPEC-125, ASVS-2.4.1

### T29 - Tampered downstream responses accepted by the API
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A malicious internal actor controlling the downstream service can return tampered shipment data over unauthenticated plaintext HTTP, which leads to false shipment status and mis-routed consignments presented to partners, negatively impacting Partner API.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Mutually authenticate the downstream service (mTLS or signed responses) before trusting its payload, validate response schemas in the Partner API, and only surface fields the partner contract allows.

**References:** CWE-345, CWE-319, ASVS-9.1.1

### T30 - Downstream service can deny processing a shipment operation
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** low

A malicious internal actor operating the downstream service can deny ever receiving a shipment operation because plaintext HTTP calls carry no authenticated caller identity or signed receipt, which leads to unassignable operational failures, negatively impacting Application Logs and shipment records.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Authenticate every intra-cluster call (mTLS service identity with caller id in an mTLS-sanitised header), have the downstream service write an append-only receipt with caller id and request hash, and reconcile API-side and service-side records.

**References:** CWE-778, CWE-306, ASVS-16.4.1

## Catalog gaps (OWASP pytm threat library)
46 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC03 | Subverting Environment Variable Values | Very High | Process, Lambda | 13 |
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
| AC12 | Privilege Escalation | High | Process | 233 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| AC19 | Reusing Session IDs (aka Session Replay) - ServerSide | High | Server | 60 |
| AC20 | Reusing Session IDs (aka Session Replay) - ClientSide | High | Process | 60 |
| AC23 | Credentials Disclosure | High | Dataflow | - |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |

*21 more in the JSON report.*
