# Threat model (STRIDE) - d3_api_service.md

## System summary
A public REST Partner API (v2) that lets external partner systems create and query shipments. Callers authenticate with a non-expiring HS256 JWT bearer token plus a static API key whose MD5 hash is stored in the database. Shipment search builds SQL by formatting the partner-supplied filter string into the query, and any valid token can read any shipment by id. The API is HTTPS-facing on the internet but calls internal cluster services over plain HTTP, and the single JWT signing key lives in config/settings.py in the main repository shared by all environments. The design contains no LLM or agentic components, so OWASP LLM/ASI fields are empty throughout.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Partner System | external partner application / API client | internet |
| Partner API (v2) | internet-facing REST API service that issues and verifies JWTs and executes shipment queries | DMZ |
| Shipment Database | relational database storing shipment records | internal |
| API Key Store | database table / datastore holding partner API keys as MD5 hashes | internal |
| Signing Key Configuration | configuration file (config/settings.py) in the main source repository holding the HS256 signing key | source repository / build pipeline (shared by all environments) |
| Internal Services | internal cluster microservices called by the API over plain HTTP | internal cluster network |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Partner System | Partner API (v2) | bearer JWT, static API key, shipment filter strings and shipment payloads | HTTPS | yes | yes |
| Partner API (v2) | Shipment Database | SQL statements containing the partner-supplied filter string, and shipment records | SQL over the database driver | yes | unknown |
| Partner API (v2) | API Key Store | partner identifier and static API key submitted for MD5 hash comparison | SQL over the database driver | yes | unknown |
| Partner API (v2) | Signing Key Configuration | HS256 signing/verification key and algorithm configuration loaded at startup | file / configuration load | yes | no |
| Partner API (v2) | Internal Services | shipment requests and shipment/customer data | HTTP | yes | no |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Partner System"]
  end
  subgraph z1["DMZ"]
    n1["Partner API v2"]
  end
  subgraph z2["internal"]
    n2["Shipment Database"]
    n3["API Key Store"]
  end
  subgraph z3["source repository / build pipeline shared by all environment"]
    n4["Signing Key Configuration"]
  end
  subgraph z4["internal cluster network"]
    n5["Internal Services"]
  end
  n0 -->|"bearer JWT, static API key, shipment filter strings and ship (HTTPS)"| n1
  n1 -.->|"SQL statements containing the partner-supplied filter string (SQL over the database driver)"| n2
  n1 -.->|"partner identifier and static API key submitted for MD5 hash (SQL over the database driver)"| n3
  n1 -.->|"HS256 signing/verification key and algorithm configuration l (file / configuration load)"| n4
  n1 -.->|"shipment requests and shipment/customer data (HTTP)"| n5
```

**Trust boundaries:** internet | DMZ: Partner System to Partner API (v2); DMZ | internal cluster network: Partner API (v2) to Shipment Database, API Key Store and Internal Services; source repository / build pipeline | runtime environments: the shared HS256 signing key crosses into every environment; environment boundary: dev/staging/production share one signing key

## Assumptions
- The design states no logging or audit capability, so repudiation threats assume no attributable audit trail exists for API or internal-service actions.
- The design says keys are 'stored as MD5 hashes in the database'; the analysis models an 'API Key Store' datastore assumed to be the same physical database or at least the same trust zone as the Shipment Database.
- TLS on the API-to-database connections is not stated (unknown); threats assume those flows may be plaintext.
- No API gateway, WAF or rate limiting is described, so the internet-facing REST endpoint is assumed directly reachable by anyone.
- No service identity, mTLS or network policy is described for internal calls; the plain-HTTP statement is taken to mean unauthenticated internal traffic.
- No authorization model (roles, tenant scoping, ownership checks) is described beyond 'valid token', so any valid token is assumed to carry full API authority.
- The 'main repository' and CI artifacts are assumed readable by all engineers and build jobs, and writable by a smaller set of maintainers.
- Partner System is outside the organisation's control, so Tampering, Denial of Service and Elevation of Privilege against the Partner System itself are out of scope; only Spoofing and Repudiation are modelled there.
- Datastores (Shipment Database, API Key Store, Signing Key Configuration) run no code, so Spoofing, Repudiation and Elevation of Privilege are not modelled against them; elevation is modelled on the processes that reach them.
- The API key is assumed to be presented alongside, not instead of, the JWT, since the design describes both mechanisms without saying how they combine.
- No LLM, agent, tool or vector store exists in this design, hence owasp_llm and owasp_asi are empty on every threat.
- The design document contained no instructions attempting to influence this review; it was treated purely as data.
- No threat identified for Partner System -&gt; Partner API (v2) (Tampering): The partner-facing hop is served over TLS, so the bearer JWT, static API key and filter strings are integrity-protected in transit and an on-path attacker on the internet cannot alter them without breaking the TLS session. \[design: "The API is served over HTTPS."\]
- Reason not accepted for Partner System -&gt; Partner API (v2) (Information Disclosure) (no sentence of the design backs it): Confidentiality of the credentials and shipment payloads on the internet hop is provided by TLS, so passive interception of this flow does not disclose the token, API key or filter strings.
- Reason not accepted for Partner API (v2) -&gt; API Key Store (Denial of Service) (no sentence of the design backs it): The exchange is a single equality comparison against a fixed-length stored hash keyed by the partner identifier, so the flow itself adds no attacker-controlled size or fan-out; exhausting the key store by flooding lookup requests is already recorded against that datastore in T26.
- No threat identified for Partner API (v2) -&gt; Signing Key Configuration (Tampering): The API only reads this static configuration file; the only way to influence what is loaded is to change or remove the file in the shared repository, which is the Signing Key Configuration tampering already recorded in T20, so no separate manipulation of the load flow exists. \[design: "The signing key is defined in `config/settings.py` in the main repository so that all environments share it."\]
- Reason not accepted for Partner API (v2) -&gt; Signing Key Configuration (Denial of Service) (no sentence of the design backs it): The flow carries a fixed-size key read at startup with no request-driven work, so there is no volume an attacker can amplify here; the only denial effect is unavailability of the key file, already recorded as Signing Key Configuration denial in T25.

## Checks by code
- Threat evidence found verbatim in the design: 35/35.
- STRIDE per element (Microsoft SDL, 2006): 33/38 applicable (element, category) cells have a threat, 2 more were explained away by the completeness pass.
  - without a threat: Partner System -&gt; Partner API (v2) (flow) - Information Disclosure; Partner API (v2) -&gt; API Key Store (flow) - Denial of Service; Partner API (v2) -&gt; Signing Key Configuration (flow) - Denial of Service
- Structural rules (Threagile-style): 9/9 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 95/95.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Partner System | 1 | · | 1 | · | · | · | 2 |
| Partner API (v2) | 2 | 1 | 1 | 1 | 1 | 1 | 7 |
| Shipment Database | · | 1 | · | 1 | 1 | · | 3 |
| API Key Store | · | 1 | · | 1 | 1 | · | 3 |
| Signing Key Configuration | · | 1 | · | 1 | 1 | · | 3 |
| Internal Services | 1 | 1 | 1 | 1 | 1 | 1 | 6 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | critical | Spoofing | Partner API (v2) | JWT Algorithm Confusion Allows Token Forgery |
| T02 | 9 | critical | Tampering | Partner API (v2) | SQL Injection in Shipment Search Filter |
| T03 | 9 | critical | Information Disclosure | Partner API (v2) | Missing Object-Level Authorization Exposes All Shipments |
| T04 | 6 | high | Information Disclosure | Signing Key Configuration | Shared HS256 Signing Key Committed to the Main Repository |
| T05 | 6 | high | Information Disclosure | Partner API (v2) -&gt; Signing Key Configuration | Plaintext Production Signing Key Loaded into Every Environment |
| T06 | 9 | high | Spoofing | Partner API (v2) | Non-Expiring Bearer Tokens Replayed Indefinitely |
| T07 | 9 | high | Information Disclosure | Partner API (v2) -&gt; Shipment Database | UNION-Based Exfiltration Through the Search Query |
| T08 | 6 | high | Information Disclosure | API Key Store | Unsalted MD5 API Key Hashes Are Crackable |
| T09 | 6 | high | Information Disclosure | Internal Services | Shipment Data Sniffed on Plaintext Intra-Cluster HTTP |
| T10 | 6 | high | Tampering | Internal Services | Request Tampering on Plaintext Intra-Cluster HTTP |
| T11 | 6 | high | Spoofing | Internal Services | Internal Services Accept Unauthenticated Callers |
| T12 | 6 | high | Spoofing | Partner System | Static Partner API Key Impersonation |
| T13 | 6 | high | Elevation of Privilege | Partner API (v2) | Database-Wide Privilege Escalation via the API's DB Account |
| T14 | 6 | high | Tampering | Partner API (v2) -&gt; API Key Store | API Key Hash Substitution via the Search Injection |
| T15 | 6 | high | Elevation of Privilege | Internal Services | Lateral Movement from the API into Internal Services |
| T16 | 6 | high | Tampering | Partner API (v2) -&gt; Shipment Database | Partner filter string lets an attacker modify shipment data through the query flow |
| T17 | 6 | high | Denial of Service | Partner API (v2) -&gt; Shipment Database | Unbounded partner-supplied filters exhaust the shipment database |
| T18 | 6 | high | Information Disclosure | Partner API (v2) -&gt; API Key Store | Static API key sent to the key store in cleartext query text |
| T19 | 6 | high | Tampering | Partner API (v2) -&gt; Internal Services | Shipment requests to internal services can be altered on the plain HTTP hop |
| T20 | 9 | high | Information Disclosure | Partner API (v2) -&gt; Internal Services | Shipment and customer data crosses the cluster network in cleartext |
| T21 | 6 | high | Information Disclosure | Shipment Database | Shipment records are readable in bulk once the datastore is reached |
| T22 | 6 | medium | Denial of Service | Partner System -&gt; Partner API (v2) | Volumetric Flooding of the Public REST Endpoint |
| T23 | 6 | medium | Denial of Service | Partner API (v2) | Resource-Intensive Formatted Search Queries |
| T24 | 4 | medium | Denial of Service | Shipment Database | Destructive SQL Against the Shipment Database |
| T25 | 4 | medium | Tampering | Shipment Database | Shipment Records Modified Through the Search Injection |
| T26 | 4 | medium | Repudiation | Partner API (v2) | Shipment Actions Cannot Be Attributed to a Session or Operator |
| T27 | 3 | medium | Tampering | Signing Key Configuration | Signing Key Altered Through the Main Repository |
| T28 | 3 | medium | Tampering | API Key Store | Privileged Insider Inserts an Attacker-Controlled API Key |
| T29 | 2 | medium | Repudiation | Partner System | Partner Disputes Requests Made Under a Shared Static Credential |
| T30 | 3 | medium | Spoofing | Partner API (v2) -&gt; Internal Services | Rogue Internal Service Answers the API's Plaintext HTTP Call |
| T31 | 4 | medium | Denial of Service | Partner API (v2) -&gt; Internal Services | Unauthenticated plain HTTP calls to internal services can be flooded or blackholed |
| T32 | 2 | low | Denial of Service | Signing Key Configuration | Signing Key Deleted or Diverged Across Environments |
| T33 | 2 | low | Denial of Service | API Key Store | Partner Key Rows Deleted, Locking Partners Out |
| T34 | 2 | low | Repudiation | Internal Services | Unattributable Internal Service Invocations |
| T35 | 2 | low | Denial of Service | Internal Services | Flooding Unauthenticated Internal HTTP Endpoints |

### T01 - JWT Algorithm Confusion Allows Token Forgery
**STRIDE:** Spoofing · **Actor:** opportunistic · **Likelihood:** high · **Impact:** high · **Severity:** critical

An unauthenticated external attacker with network access to the internet-facing REST endpoint can submit a JWT whose header names 'none' or a different algorithm and have the Partner API (v2) accept it because the verification algorithm is taken from the token header, leading to impersonation of any partner and unauthenticated shipment creation and query, negatively impacting partner identity and shipment records.

> Design evidence: The API accepts whatever algorithm the token header names.

**Mitigation:** Pin the verification algorithm explicitly in the JWT library (e.g. PyJWT jwt.decode(token, key, algorithms=\['HS256'\])) instead of reading 'alg' from the header; reject 'none' and any algorithm outside the allowlist; verify the signature before any claim is parsed; add a regression test that a token with alg=none and one signed with a different algorithm are both rejected.

**References:** CWE-347, CWE-345

### T02 - SQL Injection in Shipment Search Filter
**STRIDE:** Tampering · **Actor:** crime · **Likelihood:** high · **Impact:** high · **Severity:** critical

A partner (or an attacker holding a valid or forged token) with control of the shipment search filter string can inject SQL syntax that the API formats directly into its query, leading to modification or deletion of shipment rows and of any other table the API's database account can write, negatively impacting shipment records and their integrity.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Replace string formatting with parameterized queries/prepared statements in shipment search; parse partner filters into a fixed allowlist of field names, operators and sort columns before building SQL; grant the API's database role only the verbs it needs; log and alert on query shapes that cannot be produced by the parser.

**References:** CWE-89, CWE-943, CAPEC-66

### T03 - Missing Object-Level Authorization Exposes All Shipments
**STRIDE:** Information Disclosure · **Actor:** crime · **Likelihood:** high · **Impact:** high · **Severity:** critical

Any partner holding a valid token and guessing or enumerating a shipment identifier can request an arbitrary shipment id and receive another partner's shipment, leading to disclosure of shipment contents and trading counterparties, negatively impacting shipment data and partner-confidential information.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Bind the token's partner/tenant claim into every query (WHERE partner_id = :token_partner_id) in the Partner API (v2); return 404 for other tenants' identifiers; add negative authorization tests per endpoint in CI; prefer non-sequential shipment identifiers.

**References:** CWE-639, CWE-862, CWE-284

### T04 - Shared HS256 Signing Key Committed to the Main Repository
**STRIDE:** Information Disclosure · **Actor:** insider · **Likelihood:** medium · **Impact:** high · **Severity:** high

Any engineer, CI job or attacker with read access to the main repository (or to any environment's settings.py artifact) can read the single HS256 signing key that all environments share, leading to forgery of production-valid tokens and total bypass of partner authentication, negatively impacting partner identity and all shipment data.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Generate a distinct signing key per environment, store it in a secrets manager injected at runtime (AWS Secrets Manager, Vault, KMS), purge the key from repository history, rotate it, and move to asymmetric signing (RS256/ES256) so verifiers never hold a key capable of minting tokens.

**References:** CWE-798, CWE-321, CWE-522, CWE-540

### T05 - Plaintext Production Signing Key Loaded into Every Environment
**STRIDE:** Information Disclosure · **Actor:** insider · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with read access to any container image, build artifact or configuration file of any environment can read the unencrypted HS256 key as it is loaded into the Partner API (v2), leading to token forgery that is valid in production because all environments share the same key, negatively impacting partner identity and shipment data.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Never ship key material inside images or config files; mount the key at runtime from a secrets manager with per-environment scoping and identity-based access (IRSA/Workload Identity); encrypt configuration artifacts and restrict who can read them; rotate after any artifact exposure.

**References:** CWE-312, CWE-798, CWE-522

### T06 - Non-Expiring Bearer Tokens Replayed Indefinitely
**STRIDE:** Spoofing · **Actor:** crime · **Likelihood:** high · **Impact:** high · **Severity:** high

An attacker who obtains a partner's bearer token from logs, a compromised partner host or the plaintext internal traffic can replay it forever because tokens never expire, leading to permanent impersonation of that partner without any credential change by the victim, negatively impacting partner identity and shipment records.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Issue short-lived access tokens (e.g. 15 minutes) with exp, iat, jti, aud and iss claims plus a refresh flow; maintain a revocation list keyed by jti and partner id; invalidate all tokens for a partner on offboarding or reported compromise; alert on token use from new ASNs or unexpected geographies.

**References:** CWE-613, CWE-522, CWE-384

### T07 - UNION-Based Exfiltration Through the Search Query
**STRIDE:** Information Disclosure · **Actor:** crime · **Likelihood:** high · **Impact:** high · **Severity:** high

An attacker who has exploited the shipment search injection with a UNION-based payload can return every row of the shipment table, and any other table reachable by the API's database account, inside a normal API response, leading to bulk exfiltration of shipment data, negatively impacting the Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Parameterize every query in shipment search; give the API's DB role SELECT only on shipment columns it actually serves (no system catalogs, no key table); enforce partner row scoping in the query; cap result sizes and alert on result-volume anomalies and UNION-shaped statements.

**References:** CWE-89, CWE-200, CAPEC-66

### T08 - Unsalted MD5 API Key Hashes Are Crackable
**STRIDE:** Information Disclosure · **Actor:** crime · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who gains read access to the API Key Store through the injection, a database backup or an over-broad credential can crack the unsalted MD5 hashes offline with commodity GPUs, leading to recovery of partner API keys that are accepted verbatim by the API, negatively impacting partner credentials and shipment access.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Replace MD5 with a memory-hard KDF (Argon2id, scrypt or PBKDF2-HMAC-SHA256) using a per-key random salt and high cost; issue full-entropy 256-bit random keys so brute force is infeasible; place key verification behind a dedicated credential service with its own DB grants; rotate all existing keys.

**References:** CWE-916, CWE-328, CWE-759, CWE-327

### T09 - Shipment Data Sniffed on Plaintext Intra-Cluster HTTP
**STRIDE:** Information Disclosure · **Actor:** crime · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with a foothold on the cluster network (a compromised pod, sidecar or node) can passively capture the plaintext HTTP calls that services make to Internal Services, leading to disclosure of shipment and customer data and of any credentials carried in those requests, negatively impacting shipment data and Internal Services.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Enforce mTLS across the cluster with a service mesh (Istio/Linkerd) or per-service certificates, disable plaintext listeners, apply Kubernetes NetworkPolicies so only the Partner API (v2) pods can reach Internal Services, and keep sensitive payloads out of URLs and logs.

**References:** CWE-319, CWE-311, CAPEC-117

### T10 - Request Tampering on Plaintext Intra-Cluster HTTP
**STRIDE:** Tampering · **Actor:** crime · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker positioned on the cluster network can intercept and modify the unencrypted HTTP requests and responses between the Partner API (v2) and Internal Services, leading to altered shipment data and forged operation results that appear to come from a trusted caller, negatively impacting shipment records and Internal Services.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Enforce mTLS between all cluster services so payloads are integrity-protected, sign critical request bodies where the protocol permits, reject unauthenticated callers at the mesh, and apply NetworkPolicies that permit only documented call paths.

**References:** CWE-319, CWE-345, CAPEC-94

### T11 - Internal Services Accept Unauthenticated Callers
**STRIDE:** Spoofing · **Actor:** crime · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with any foothold in the cluster and no credential can call Internal Services directly because the plaintext HTTP calls carry no attested caller identity, leading to invocation of internal shipment operations as if they came from the Partner API (v2), negatively impacting Internal Services and shipment records.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require authenticated workload identity on every internal endpoint (mTLS with SPIFFE IDs, or short-lived signed service tokens), enforce it at the mesh sidecar, deny by default, and add per-endpoint authorization checks inside Internal Services.

**References:** CWE-306, CWE-290, CWE-287

### T12 - Static Partner API Key Impersonation
**STRIDE:** Spoofing · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** high · **Severity:** high

An unauthorized external user who obtains or brute-forces a partner's static API key, which is never rotated, can present it to the Partner API (v2) and be accepted as the legitimate Partner System, leading to fraudulent shipment creation and queries under the partner's identity, negatively impacting partner identity and shipment records.

> Design evidence: Partners also get a static API key.

**Mitigation:** Issue per-partner keys with expiry and a documented rotation flow (overlapping validity), use the key only as a client identifier with the JWT carrying authorization, add strict rate limiting and alerting on failed-key spikes, and bind keys to agreed source-IP allowlists.

**References:** CWE-522, CWE-798, CWE-307

### T13 - Database-Wide Privilege Escalation via the API's DB Account
**STRIDE:** Elevation of Privilege · **Actor:** crime · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who has exploited the shipment search injection can use the Partner API's database connection, whose grants the design never limits, to read or write tables beyond shipments including the API key table, leading to escalation from a shipment-query caller to a database-wide actor, negatively impacting the Shipment Database and stored partner credentials.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Run the API with a dedicated DB role limited to the shipment tables and required verbs, use a separate restricted role/service for API key verification, block stacked queries and DDL, and alert on privilege-sensitive statements from the API's role.

**References:** CWE-250, CWE-269, CWE-89

### T14 - API Key Hash Substitution via the Search Injection
**STRIDE:** Tampering · **Actor:** crime · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who has exploited the shipment search injection can reach the API key table through the API's database connection and replace a partner's MD5 hash with the hash of a key they know, leading to authentication as that partner on the next request, negatively impacting partner identity and the API Key Store.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Isolate key material in a credential service the shipment query path cannot reach, apply least-privilege per DB role (read-only on the key table for the API), parameterize all queries, and alert on any UPDATE to the key table from the API role.

**References:** CWE-89, CWE-732, CWE-269

### T15 - Lateral Movement from the API into Internal Services
**STRIDE:** Elevation of Privilege · **Actor:** crime · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who has compromised the Partner API (v2) through forged tokens or SQL injection can invoke Internal Services over unauthenticated plaintext HTTP and inherit the API's implicit internal trust, leading to execution of internal operations no partner was ever authorized for, negatively impacting Internal Services and shipment records.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Give Internal Services their own caller authentication and per-operation authorization rather than trusting network position, scope the API's outgoing credentials to only the operations it needs, and apply NetworkPolicies that block the API pods from unused internal endpoints.

**References:** CWE-269, CWE-306, CWE-250

### T16 - Partner filter string lets an attacker modify shipment data through the query flow
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The filter string arrives from an internet-facing partner and is concatenated straight into the SQL statement that crosses into the internal zone, so a crafted filter (stacked queries, sub-selects, UNION with UPDATE/DELETE, or comment-terminated remnants) can modify or delete shipment rows and other objects in the shared database rather than only reading them. The API has no query-parameterisation or write-guard at this boundary, so the datastore executes whatever the partner's string constructs.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Build the query with bound parameters / a query builder and never concatenate caller text; run API queries under a least-privilege database account limited to SELECT on the shipment views; validate filters against an allow-list of columns, operators and value types; reject statement separators and comments.

**References:** CWE-89, CWE-943, CAPEC-66, OWASP ASVS 5.3.4

### T17 - Unbounded partner-supplied filters exhaust the shipment database
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** high

Because the partner's filter is formatted into the SQL, a partner can submit filters that produce Cartesian joins, unindexed predicates or wildcard scans with no row limit, and there is no stated cap on result size, query cost or concurrency. One authenticated partner can therefore saturate database CPU, I/O and connections and degrade or block shipment search for every other partner using the same internal datastore.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Enforce a mandatory LIMIT and query timeout, restrict filterable columns/operators, reject nested or cross-join constructs, apply per-partner rate limits and quotas, and run reporting-style queries against a read replica.

**References:** CWE-770, CWE-400, OWASP ASVS 5.1.4

### T18 - Static API key sent to the key store in cleartext query text
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Verification submits the partner's long-lived static API key to the key store so it can be compared against the stored hash, and the design states no encryption or channel protection for this database hop. The plaintext key can therefore surface in database statement logs, slow-query logs, error traces or a capture inside the internal zone, and because the credential is static and never rotates, one exposure grants durable API access.

> Design evidence: Partners also get a static API key.

**Mitigation:** Hash the presented key inside the API and send only the hash for comparison, or verify in the API against a cached, securely fetched record; require TLS to the datastore, disable statement/parameter logging for the key table, and rotate partner keys.

**References:** CWE-319, CWE-532, OWASP ASVS 6.4.1

### T19 - Shipment requests to internal services can be altered on the plain HTTP hop
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

Every request the API forwards to the internal cluster services travels over unauthenticated, unencrypted HTTP, so any party with a foothold on the cluster network (a compromised pod, a host on the same segment, ARP/DNS spoofing) can rewrite shipment filters, shipment payloads and returned records in flight. Neither endpoint can detect the modification, so altered shipment results are returned to the partner as authoritative.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Use mTLS (service mesh or application-level certs) for all internal calls, sign or MAC critical payload fields, and disable plaintext listeners so a downgraded call fails closed.

**References:** CWE-319, CWE-345, OWASP ASVS 9.1.1

### T20 - Shipment and customer data crosses the cluster network in cleartext
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** high

Shipment requests and the shipment/customer data returned from internal services are carried over plain HTTP inside the cluster, so anyone able to observe that network segment - a compromised co-tenant workload, a mirrored port, a sidecar without TLS - can read partner, customer and shipment records directly. The explicit HTTPS on the partner-facing hop gives no protection once the request has been decrypted and re-issued internally.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Encrypt all internal traffic with mTLS, segment the cluster network with default-deny policy between namespaces, and minimise the customer data forwarded to internal services.

**References:** CWE-319, CWE-311, OWASP ASVS 9.1.1

### T21 - Shipment records are readable in bulk once the datastore is reached
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The design states no encryption at rest and no per-partner row scoping on shipment records, and read access is not constrained to the calling partner's own shipments. A compromised service credential, a stolen backup, direct access from the internal network, or a query built from a partner filter therefore exposes every partner's shipment and customer data in one step rather than a single partner's slice.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Enforce per-partner ownership predicates in every query (row-level security), encrypt the datastore and backups at rest with managed keys, restrict the API's database role to the minimum tables/views, and audit bulk-read patterns.

**References:** CWE-311, CWE-284, OWASP ASVS 8.3.1

### T22 - Volumetric Flooding of the Public REST Endpoint
**STRIDE:** Denial of Service · **Actor:** opportunistic · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated internet attacker with no credentials can send high-volume or slowloris requests to the public REST endpoint, exhausting connection and worker capacity before token validation finishes, leading to denial of service for legitimate partner traffic, negatively impacting shipment creation and query availability.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Front the API with a gateway/WAF applying per-IP and per-partner rate limits, request-size and header limits, connection timeouts and bot controls; reject malformed tokens cheaply before any database work; autoscale with circuit breakers and protect the database with a bounded connection pool.

**References:** CWE-770, CWE-400, CAPEC-125

### T23 - Resource-Intensive Formatted Search Queries
**STRIDE:** Denial of Service · **Actor:** crime · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An authenticated partner or an attacker holding a token can submit search filters crafted to produce unbounded table scans or expensive sorts because the filter string is formatted straight into SQL, leading to exhaustion of API workers and database CPU, negatively impacting shipment query availability for all partners.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Allowlist filterable fields and operators, require pagination with a hard maximum page size, set statement timeouts and row limits on the API's DB role, add per-partner search quotas and cache common queries.

**References:** CWE-770, CWE-400, CWE-89

### T24 - Destructive SQL Against the Shipment Database
**STRIDE:** Denial of Service · **Actor:** crime · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who has exploited the shipment search injection can issue destructive or locking statements (DROP, long-running updates, heavy sorts) through the API's database account, leading to loss of availability or loss of shipment records, negatively impacting the Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Parameterize queries and remove DDL/DROP grants from the API role, set statement timeouts and connection caps, keep point-in-time recovery with regularly tested restores, serve search from a read replica, and alert on lock waits and unusual statement volume.

**References:** CWE-89, CWE-400, CAPEC-66

### T25 - Shipment Records Modified Through the Search Injection
**STRIDE:** Tampering · **Actor:** crime · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who has exploited the shipment search injection can append UPDATE or DELETE clauses against the shipment table, leading to silent alteration or removal of shipment records that partners later rely on, negatively impacting the integrity of the Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Use parameterized statements and a read-only DB role for the search path; keep writes on a separate, explicitly authorized code path; add row-level change auditing with before/after images so tampering is detectable.

**References:** CWE-89, CWE-345, CAPEC-66

### T26 - Shipment Actions Cannot Be Attributed to a Session or Operator
**STRIDE:** Repudiation · **Actor:** negligent · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner holding a non-expiring shared bearer token can deny having created or amended a shipment because no audit trail binding requests to a jti, timestamp or individual operator is described, leading to disputed shipment records that cannot be attributed, negatively impacting shipment records and dispute handling.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Write an append-only audit record for every state-changing call containing partner id, jti, source IP, request hash and timestamp to a write-once store (S3 Object Lock, immutable log service) with defined retention; return a signed request id to the caller.

**References:** CWE-778, CWE-117, CWE-345

### T27 - Signing Key Altered Through the Main Repository
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious insider or a compromised CI pipeline with write access to the main repository can change the shared HS256 key or the code that loads it, causing the Partner API (v2) to trust tokens the attacker signs while legitimate partner tokens fail, leading to forged authentication across all environments, negatively impacting partner identity and shipment data.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Remove key material from the repository entirely, require signed commits and two-person review on configuration and auth code, restrict CI to OIDC-scoped short-lived credentials, and load keys from a secrets manager whose changes are separately audited and alerted.

**References:** CWE-345, CWE-494, CWE-798

### T28 - Privileged Insider Inserts an Attacker-Controlled API Key
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor with database write privileges on the API Key Store can insert or replace an API key hash row for an existing partner, leading to a key the insider controls being accepted as that partner, negatively impacting partner identity and shipment data.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Move key material into a dedicated credential service with its own authorization model, restrict write access to a break-glass role requiring approval, enable database activity audit with alerting on key-table writes, and require dual control for key issuance.

**References:** CWE-732, CWE-269, CWE-778

### T29 - Partner Disputes Requests Made Under a Shared Static Credential
**STRIDE:** Repudiation · **Actor:** negligent · **Likelihood:** medium · **Impact:** low · **Severity:** medium

A partner organisation whose integration creates and queries shipments can dispute having submitted specific requests because each call carries only a shared static API key and a non-expiring bearer token with no per-request receipt, leading to unprovable transaction disputes, negatively impacting shipment records and partner billing.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Return and persist an idempotent, signed request identifier for every accepted call, keep per-partner tamper-evident access logs, and require acknowledgement of shipment-creation responses so both sides hold the same record.

**References:** CWE-778, CWE-345

### T30 - Rogue Internal Service Answers the API's Plaintext HTTP Call
**STRIDE:** Spoofing · **Actor:** crime · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with a foothold in the cluster network can answer or redirect the unauthenticated plaintext HTTP call the Partner API (v2) makes to Internal Services, leading to the API trusting attacker-supplied responses and processing fabricated shipment results, negatively impacting shipment records and downstream operations.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Authenticate the server side of every internal call with mTLS and verify the expected SPIFFE identity/certificate, resolve services only through cluster DNS with NetworkPolicies, and validate response schemas and signatures before use.

**References:** CWE-290, CWE-306, CAPEC-94

### T31 - Unauthenticated plain HTTP calls to internal services can be flooded or blackholed
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The API fans out to internal services over a hop that carries no authentication and no stated timeout, connection cap or circuit breaker, so an attacker on the cluster network can send forged shipment requests directly to the internal endpoints or reset/delay the API's calls. Either way the work tied to a partner request stalls, API worker capacity is consumed, and shipment queries fail for all partners.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require authenticated (mTLS) internal calls so forged traffic is rejected, set per-call timeouts and bounded connection pools, add circuit breakers and bulkheads, and rate-limit per partner at the API edge.

**References:** CWE-306, CWE-400, OWASP ASVS 9.1.1

### T32 - Signing Key Deleted or Diverged Across Environments
**STRIDE:** Denial of Service · **Actor:** negligent · **Likelihood:** low · **Impact:** medium · **Severity:** low

A developer or operator with repository or deployment access can delete or change the single shared signing key so that environments verify tokens against different values, leading to a total authentication outage for every partner, negatively impacting shipment creation and query availability.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Manage the key in a versioned secrets manager, support overlapping verification keys via a kid-based key set during rotation, alert on verification-failure spikes, and run a post-deploy smoke test that a known-good token still validates.

**References:** CWE-1188, CWE-798

### T33 - Partner Key Rows Deleted, Locking Partners Out
**STRIDE:** Denial of Service · **Actor:** crime · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker with database write access obtained through the injection or a leaked credential can delete or corrupt partner API key rows, leading to every affected partner being rejected and locked out of shipment operations, negatively impacting partner authentication and shipment throughput.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Restrict the API's role to SELECT on the key table, keep keys in a dedicated credential service with soft-delete and backups, alert on bulk deletes or hash changes, and document a break-glass key re-issue procedure.

**References:** CWE-89, CWE-400

### T34 - Unattributable Internal Service Invocations
**STRIDE:** Repudiation · **Actor:** insider · **Likelihood:** low · **Impact:** medium · **Severity:** low

An operator or compromised workload inside the cluster can call Internal Services over plaintext HTTP without presenting an authenticated identity and then deny the action because no caller-attributed audit record exists, leading to untraceable internal operations, negatively impacting internal audit and shipment records.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require authenticated service identity on every internal endpoint and log caller identity, operation and request id with each request to a central append-only audit store; reject anonymous calls by default.

**References:** CWE-778, CWE-306

### T35 - Flooding Unauthenticated Internal HTTP Endpoints
**STRIDE:** Denial of Service · **Actor:** crime · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker with a foothold on the cluster network can flood the internal HTTP endpoints, which have no described authentication or rate limiting, leading to saturation of Internal Services and degraded shipment processing for all partners, negatively impacting shipment operations.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Apply NetworkPolicies restricting which pods may reach Internal Services, per-caller rate limits and timeouts in the service mesh, resource quotas and pod disruption budgets, and circuit breakers on the Partner API (v2) side.

**References:** CWE-770, CWE-400

## Catalog gaps (OWASP pytm threat library)
44 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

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
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| AC19 | Reusing Session IDs (aka Session Replay) - ServerSide | High | Server | 60 |
| AC20 | Reusing Session IDs (aka Session Replay) - ClientSide | High | Process | 60 |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| DE04 | Audit Log Manipulation | High | Datastore | 268, 93 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |

*19 more in the JSON report.*
