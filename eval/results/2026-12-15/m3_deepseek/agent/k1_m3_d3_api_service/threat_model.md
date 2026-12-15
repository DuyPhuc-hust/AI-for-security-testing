# Threat model (STRIDE) - d3_api_service.md

## System summary
A partner-facing REST API (v2) lets third-party partner systems create and query shipments. Callers present a non-expiring HS256-signed bearer token (key committed to the main repository, shared by all environments, algorithm taken from the token header) plus a static API key stored as an MD5 hash. Shipment search interpolates the partner's filter string into SQL, object-level access control is absent, and internal cluster service calls use plain HTTP. No language model, agent, tool, memory or vector store exists, so no OWASP LLM/ASI mapping applies.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Partner Systems | external partner integration | internet |
| Partner API (v2) | REST API / web service | DMZ (internet-facing) |
| Signing Key Configuration (config/settings.py) | config file holding the token signing key | internal (source repository / runtime config) |
| Shipment Database | relational database | internal |
| Internal Cluster Services | downstream services in the cluster | internal network |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Partner Systems | Partner API (v2) | bearer token, static API key, shipment records and partner-supplied filter strings | HTTPS | yes | yes |
| Partner API (v2) | Partner Systems | shipment records and search results | HTTPS | yes | yes |
| Partner API (v2) | Shipment Database | SQL statements containing the partner filter string; shipment rows; API key hashes | SQL | yes | unknown |
| Shipment Database | Partner API (v2) | shipment rows and stored MD5 API key hashes | SQL | yes | unknown |
| Partner API (v2) | Internal Cluster Services | service calls carrying shipment data and caller context | HTTP | yes | no |
| Internal Cluster Services | Partner API (v2) | service responses | HTTP | yes | no |
| Signing Key Configuration (config/settings.py) | Partner API (v2) | HS256 signing key | file/config load | yes | unknown |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Partner Systems"]
  end
  subgraph z1["DMZ internet-facing"]
    n1["Partner API v2"]
  end
  subgraph z2["internal source repository / runtime config"]
    n2["Signing Key Configuration config/settings.py"]
  end
  subgraph z3["internal"]
    n3["Shipment Database"]
  end
  subgraph z4["internal network"]
    n4["Internal Cluster Services"]
  end
  n0 -->|"bearer token, static API key, shipment records and partner-s (HTTPS)"| n1
  n1 -->|"shipment records and search results (HTTPS)"| n0
  n1 -.->|"SQL statements containing the partner filter string shipment (SQL)"| n3
  n3 -.->|"shipment rows and stored MD5 API key hashes (SQL)"| n1
  n1 -.->|"service calls carrying shipment data and caller context (HTTP)"| n4
  n4 -.->|"service responses (HTTP)"| n1
  n2 -.->|"HS256 signing key (file/config load)"| n1
```

**Trust boundaries:** internet | DMZ (Partner API); Partner API (v2) | internal cluster services network; Partner API (v2) | Shipment Database; source repository / shared config | runtime of every environment (Partner API (v2))

## Assumptions
- No audit logging component is described, so per-request attribution of shipment writes is assumed to be absent.
- Rate limiting and request-size limits on the internet-facing API are not mentioned and are assumed absent.
- The main repository and its config are assumed readable by every developer and CI job with code access.
- Internal cluster traffic is assumed reachable by any workload on the cluster network (no mTLS or network policy stated).
- Shipment records are assumed to hold partner business and consignee personal data, making disclosure and tampering high impact.
- TLS on the API-to-database connection is unknown from the design and is assumed platform-configured.
- Legitimate partner integrations are treated as semi-trusted: an authorized partner abusing its access is in scope as a threat source.
- No LLM, agent, tool, MCP server, memory or vector store exists in this design, so no OWASP LLM/ASI category applies to any element.
- Spoofing and elevation scenarios against Shipment Database are not modelled separately as it has no authentication surface of its own; they require prior compromise of the API process or a network foothold (see T06, T07, T19).
- Repudiation against Internal Cluster Services is not modelled because no business decision is recorded there; the API is the system of record.
- Reason not accepted for Partner Systems -&gt; Partner API (v2) (Tampering) (no sentence of the design backs it): This flow is protected by TLS, so in-flight modification of the token, key or records is not possible on the wire; alteration of the partner-supplied filter is a separate issue modelled where the API builds SQL (T19).
- Reason not accepted for Partner Systems -&gt; Partner API (v2) (Information Disclosure) (no sentence of the design backs it): The credentials and shipment records on this flow travel inside TLS, so an eavesdropper on the internet path cannot read them.
- No threat identified for Partner API (v2) -&gt; Partner Systems (Tampering): The response flow is carried over TLS, so shipment records and search results cannot be modified in flight between the API and the partner. \[design: "The API is served over HTTPS."\]

## Checks by code
- Threat evidence found verbatim in the design: 41/41.
- STRIDE per element (Microsoft SDL, 2006): 38/41 applicable (element, category) cells have a threat, 1 more were explained away by the completeness pass.
  - without a threat: Partner Systems -&gt; Partner API (v2) (flow) - Tampering; Partner Systems -&gt; Partner API (v2) (flow) - Information Disclosure
- Structural rules (Threagile-style): 10/10 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 124/124.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Partner Systems | 1 | · | 1 | · | · | · | 2 |
| Partner API (v2) | 2 | 1 | 1 | 1 | 1 | 1 | 7 |
| Signing Key Configuration (config/settings.py) | · | 1 | · | 1 | 1 | · | 3 |
| Shipment Database | · | 1 | · | 1 | 1 | · | 3 |
| Internal Cluster Services | 1 | 1 | 1 | 1 | 1 | 1 | 6 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | critical | Tampering | Partner API (v2) | SQL Injection Through Partner Filter String in Shipment Search |
| T02 | 9 | critical | Spoofing | Partner API (v2) | Token Forgery via Attacker-Chosen Signing Algorithm |
| T03 | 9 | high | Information Disclosure | Partner API (v2) | Missing Object-Level Authorization on Shipment Reads |
| T04 | 6 | high | Information Disclosure | Signing Key Configuration (config/settings.py) | HS256 Signing Key Committed to the Shared Repository |
| T05 | 9 | high | Spoofing | Partner API (v2) | Non-Expiring Bearer Tokens Enable Indefinite Replay |
| T06 | 6 | high | Information Disclosure | Partner API (v2) -&gt; Internal Cluster Services | Plaintext HTTP Between Services Leaks Tokens and Shipment Data |
| T07 | 9 | high | Tampering | Shipment Database | Injected SQL Alters or Deletes Stored Shipment Records |
| T08 | 6 | high | Information Disclosure | Shipment Database | Offline Recovery of Static API Keys from MD5 Hashes |
| T09 | 9 | high | Information Disclosure | Partner API (v2) -&gt; Shipment Database | Formatted SQL on the database flow leaks schema and other partners' rows |
| T10 | 6 | high | Information Disclosure | Shipment Database -&gt; Partner API (v2) | Unsalted MD5 API key hashes on the return flow are trivially cracked |
| T11 | 6 | high | Tampering | Partner API (v2) -&gt; Internal Cluster Services | Plaintext intra-cluster calls let a network peer alter shipment data and caller context |
| T12 | 6 | high | Information Disclosure | Internal Cluster Services -&gt; Partner API (v2) | Shipment data returned over plaintext HTTP is readable on the internal network |
| T13 | 6 | high | Tampering | Signing Key Configuration (config/settings.py) -&gt; Partner API (v2) | Signing key substituted at load time is accepted without integrity verification |
| T14 | 9 | high | Information Disclosure | Signing Key Configuration (config/settings.py) -&gt; Partner API (v2) | One shared signing key is materialised in every environment from the repository |
| T15 | 6 | high | Tampering | Internal Cluster Services | Unauthenticated internal endpoints accept shipment mutations from any pod |
| T16 | 6 | high | Information Disclosure | Internal Cluster Services | Downstream services answer shipment queries from anything on the cluster network |
| T17 | 6 | high | Elevation of Privilege | Internal Cluster Services | Client-supplied caller context lets a pod assert an elevated identity downstream |
| T18 | 6 | high | Tampering | Signing Key Configuration (config/settings.py) | Shared HS256 key in the main repository is writable by anyone with commit access |
| T19 | 6 | high | Spoofing | Partner Systems | Nothing binds a request to a specific partner system beyond a shared static key |
| T20 | 6 | medium | Spoofing | Internal Cluster Services | Rogue Workload Impersonates an Internal Cluster Service |
| T21 | 3 | medium | Tampering | Internal Cluster Services -&gt; Partner API (v2) | Response Tampering on Internal HTTP Service Calls |
| T22 | 6 | medium | Information Disclosure | Partner API (v2) -&gt; Partner Systems | Over-Broad Shipment Records Returned to Partner Systems |
| T23 | 4 | medium | Tampering | Shipment Database -&gt; Partner API (v2) | Attacker-Injected Rows Read Back and Served to Partners |
| T24 | 4 | medium | Repudiation | Partner Systems | Partner Denies Submitting Shipment Changes Under a Shared Key |
| T25 | 6 | medium | Denial of Service | Partner API (v2) | Unauthenticated Request Flood Against the Internet-Facing API |
| T26 | 4 | medium | Denial of Service | Shipment Database | Expensive Formatted Search Queries Exhaust the Database |
| T27 | 6 | medium | Elevation of Privilege | Partner API (v2) | Forged Tokens Grant Privileges Beyond the Caller's Partner Scope |
| T28 | 6 | medium | Spoofing | Signing Key Configuration (config/settings.py) -&gt; Partner API (v2) | Tokens Minted in a Non-Production Environment Accepted in Production |
| T29 | 4 | medium | Spoofing | Partner Systems -&gt; Partner API (v2) | Partner Impersonation Using a Recovered Static API Key |
| T30 | 4 | medium | Denial of Service | Partner Systems -&gt; Partner API (v2) | Non-expiring partner token allows indefinite request flooding on the inbound flow |
| T31 | 4 | medium | Denial of Service | Partner API (v2) -&gt; Partner Systems | Unbounded shipment reads on the response flow exhaust API workers and bandwidth |
| T32 | 4 | medium | Denial of Service | Partner API (v2) -&gt; Shipment Database | Expensive pasted filters saturate the shared shipment database |
| T33 | 4 | medium | Denial of Service | Shipment Database -&gt; Partner API (v2) | Unbounded result sets returned from the database exhaust API memory |
| T34 | 4 | medium | Denial of Service | Partner API (v2) -&gt; Internal Cluster Services | No timeout or bulkhead on downstream calls lets one slow service stall the API |
| T35 | 4 | medium | Denial of Service | Internal Cluster Services -&gt; Partner API (v2) | Any cluster host can flood the API with downstream responses |
| T36 | 4 | medium | Repudiation | Partner API (v2) | Shared static API key leaves shipment changes unattributable to a caller |
| T37 | 4 | medium | Repudiation | Internal Cluster Services | Internal calls carry no service identity, so state changes cannot be attributed |
| T38 | 4 | medium | Denial of Service | Internal Cluster Services | No admission control on the downstream services |
| T39 | 3 | medium | Denial of Service | Signing Key Configuration (config/settings.py) | Single key file is a shared point of failure for token verification in every environment |
| T40 | 3 | low | Tampering | Partner API (v2) -&gt; Shipment Database | In-Transit SQL and Result Tampering on the Database Connection |
| T41 | 2 | low | Denial of Service | Signing Key Configuration (config/settings.py) -&gt; Partner API (v2) | A failed or delayed key load leaves the API unable to verify any token |

### T01 - SQL Injection Through Partner Filter String in Shipment Search
**STRIDE:** Tampering · **Likelihood:** high · **Impact:** high · **Severity:** critical

An authorized partner, holding a valid bearer token, can embed SQL syntax in the shipment search filter string, which leads to arbitrary modification of shipment rows, negatively impacting Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Replace string formatting with parameterized queries for every shipment search, allow-list sortable/filterable columns, and reject filter values containing SQL metacharacters at the API boundary.

**References:** CWE-89, CWE-943, CAPEC-66, ASVS-1.2.4

### T02 - Token Forgery via Attacker-Chosen Signing Algorithm
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** critical

An unauthenticated external attacker, able to reach the API, can present a token whose header names an algorithm such as none, which leads to impersonation of any partner, negatively impacting shipment data and partner integrations.

> Design evidence: The API accepts whatever algorithm the token header names.

**Mitigation:** Hard-code HS256 as the only accepted algorithm during verification (ignore the header alg), reject none/unknown algorithms before signature checks, and add negative tests for algorithm-confusion tokens.

**References:** CWE-347, CWE-345, CWE-757, CAPEC-21, ASVS-9.1.1

### T03 - Missing Object-Level Authorization on Shipment Reads
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** high

Any partner, holding a valid token and a guessable or leaked shipment id, can read shipments belonging to other partners, which leads to mass disclosure of cross-tenant shipment data, negatively impacting Partner API (v2).

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Enforce per-partner ownership checks on every shipment read (compare the token's partner claim with the shipment owner), use non-guessable identifiers, and return 404 rather than 403 to prevent id enumeration.

**References:** CWE-639, CWE-862, CWE-566, CAPEC-22, ASVS-8.2.3, ASVS-8.3.1

### T04 - HS256 Signing Key Committed to the Shared Repository
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An insider or attacker with read access to the main repository can read the HS256 signing key, which leads to forging valid tokens for every environment, negatively impacting Partner API (v2).

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Remove the key from source control, load it at runtime from a secrets manager with a distinct key per environment, rotate the key now, and enable secret scanning with history purge in the repository pipeline.

**References:** CWE-798, CWE-321, CWE-522, CAPEC-37, ASVS-13.3.1

### T05 - Non-Expiring Bearer Tokens Enable Indefinite Replay
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An attacker who obtains a bearer token from partner logs, a proxy or a leaked credential store can replay it indefinitely, which leads to persistent impersonation of that partner, negatively impacting Partner API (v2).

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Issue short-lived tokens (15-60 minutes) via a client-credentials flow, validate exp/iat/jti, and support per-partner key rotation and revocation so a stolen token can be invalidated.

**References:** CWE-613, CWE-384, CAPEC-60, ASVS-9.1.2

### T06 - Plaintext HTTP Between Services Leaks Tokens and Shipment Data
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious or compromised workload with a foothold on the cluster network can passively sniff traffic from the API to internal services, which leads to disclosure of bearer tokens and shipment payloads, negatively impacting shipment data and partner credentials.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Switch inter-service calls to HTTPS with mTLS using short-lived workload certificates, add NetworkPolicy restricting which workloads may call which service, and stop forwarding the partner bearer token to internal services.

**References:** CWE-319, CWE-523, CAPEC-94, ASVS-12.1.1

### T07 - Injected SQL Alters or Deletes Stored Shipment Records
**STRIDE:** Tampering · **Likelihood:** high · **Impact:** high · **Severity:** high

An authorized partner, using the injected filter syntax from T01, can append modifying SQL, which leads to silent alteration or deletion of persisted shipment rows and falsified delivery state, negatively impacting Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Give the API a least-privilege database role with only SELECT on shipment tables, disable stacked queries in the driver, and keep append-only history tables for every shipment state transition.

**References:** CWE-89, CWE-250, CAPEC-66, ASVS-8.2.1

### T08 - Offline Recovery of Static API Keys from MD5 Hashes
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who reaches the stored hashes, via T01 injection or a backup leak, can crack or rainbow-table the static API key hashes offline, which leads to recovery of long-lived partner API keys, negatively impacting Partner Systems credentials.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Store API keys under a slow salted KDF (Argon2id or bcrypt) with a server-side pepper, rotate all existing keys, and enforce high-entropy key values.

**References:** CWE-916, CWE-328, CWE-759, CAPEC-49, ASVS-11.4.2

### T09 - Formatted SQL on the database flow leaks schema and other partners' rows
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** high

The flow carries SQL text assembled by pasting the partner's filter into the statement; a crafted filter or an error-triggering string makes the database return schema details and rows outside the partner's scope, and those results travel back to the caller over the same unparameterised path.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Use parameterised queries / an ORM query builder with an allow-list of filterable fields, a least-privilege database account, and generic error responses.

**References:** CWE-89, CWE-209, OWASP ASVS V5.3

### T10 - Unsalted MD5 API key hashes on the return flow are trivially cracked
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The return flow carries the stored MD5 hashes of partner API keys; MD5 is fast and unsalted, so anyone who captures, logs or otherwise observes this flow can recover the plaintext static keys offline and then authenticate as the partner.

> Design evidence: Keys are stored as MD5 hashes in the database.

**Mitigation:** Hash API keys with a slow salted KDF (bcrypt/scrypt/Argon2id), compare in constant time, and never return key material to the API process in bulk.

**References:** CWE-916, CWE-319, CWE-522

### T11 - Plaintext intra-cluster calls let a network peer alter shipment data and caller context
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

Shipment data and caller context cross the internal trust boundary over unencrypted HTTP, so any host on the internal network, or a compromised pod, can rewrite the request in flight or replay it, and the downstream service has no integrity check to notice the change.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Use mTLS between services, sign request payloads, and reject replayed or modified calls via nonces and message authentication.

**References:** CWE-319, CWE-353, OWASP ASVS V9.1

### T12 - Shipment data returned over plaintext HTTP is readable on the internal network
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Service responses carrying shipment records travel over unencrypted HTTP, so any host able to sniff the cluster network, including a compromised neighbouring pod, can read partner shipment data as it moves back to the API.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Encrypt intra-cluster traffic (mTLS or a service mesh) and avoid returning more shipment fields than the caller needs.

**References:** CWE-319

### T13 - Signing key substituted at load time is accepted without integrity verification
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The key reaches the API by a plain config load from settings.py with no seal, checksum or secret-store reference, so anyone able to write the deployed configuration, or the image that contains it, installs their own HS256 key and every token they mint verifies successfully.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Load keys from a managed secret store at runtime, sign the configuration, and fail closed if the key does not match an expected fingerprint.

**References:** CWE-345, CWE-494, CWE-522

### T14 - One shared signing key is materialised in every environment from the repository
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** high · **Severity:** high

The same key is delivered to every deployment out of a file kept in the main repository, so a leak anywhere along this flow, whether through repository read access, a build artefact, a container image or the running process, yields the key that is also valid in production.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Generate a distinct key per environment in a secret manager, keep it out of source control, and rotate on any suspected exposure.

**References:** CWE-321, CWE-522, OWASP ASVS V6.1

### T15 - Unauthenticated internal endpoints accept shipment mutations from any pod
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The downstream services take shipment data and caller context straight from the request with no authentication or authorisation, so any process in the cluster can call them directly and create, modify or delete shipment state without passing the partner API's checks.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require authenticated service identity (mTLS with per-service authorisation) on every downstream endpoint and validate state transitions server-side.

**References:** CWE-306, CWE-862

### T16 - Downstream services answer shipment queries from anything on the cluster network
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The downstream services serve shipment data over unauthenticated plain HTTP, so a compromised pod, or any host that can reach the internal network, can query them directly for shipment records and bypass the token check that the partner API applies.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Authenticate and authorise every downstream request, restrict it to the caller's scope, encrypt the channel, and apply network policies limiting which workloads can reach the services.

**References:** CWE-306, CWE-319

### T17 - Client-supplied caller context lets a pod assert an elevated identity downstream
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

Caller context is carried as ordinary request data over unauthenticated HTTP, so a compromised pod can place any partner or internal identity in that context and have downstream services act with that identity's privileges against shipment data.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Derive caller identity from a verified service credential, not from request fields; enforce authorisation on every downstream call and validate the identity chain end to end.

**References:** CWE-306, CWE-269, CWE-639

### T18 - Shared HS256 key in the main repository is writable by anyone with commit access
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The key lives in config/settings.py in the main repository and is shared by every environment, so a developer, a compromised CI job or a malicious pull request can replace it and silently swap the token trust anchor everywhere, with no per-environment key to bound the damage.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Move keys to a per-environment secret manager with restricted write access, protect key changes with code owners and audit, and support key rotation with key ids.

**References:** CWE-345, CWE-522

### T19 - Nothing binds a request to a specific partner system beyond a shared static key
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

Partners authenticate with a static shareable API key and a bearer token, with no client certificate, request signature or source restriction, so whoever holds a partner's key can act as that partner system from anywhere and the API cannot distinguish them from the real integration.

> Design evidence: Partners also get a static API key.

**Mitigation:** Issue per-integration credentials, add client certificates or request signing bound to a key, allow-list source ranges where feasible, and support prompt revocation of a single integration.

**References:** CWE-287, CWE-522, OWASP ASVS V2.10

### T20 - Rogue Workload Impersonates an Internal Cluster Service
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** medium

A malicious or compromised workload on the cluster network can answer on the internal service port in place of the real service, which leads to forged shipment data reaching the API, negatively impacting Partner API (v2) responses.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require mTLS or signed service tokens for every internal call so the caller verifies the server identity, register services through a single discovery mechanism with DNS pinning, and validate response schemas.

**References:** CWE-306, CWE-290, CAPEC-616, ASVS-12.1.1

### T21 - Response Tampering on Internal HTTP Service Calls
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious or compromised workload on the cluster network can intercept and rewrite the plaintext responses of internal services, which leads to falsified shipment status being returned to partners, negatively impacting shipment data.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Mandate mTLS with integrity-protected responses on every internal call, validate downstream response schemas and field ranges before relaying them, and segment the network so only the API's egress path reaches these services.

**References:** CWE-345, CWE-319, CAPEC-94, ASVS-12.1.1

### T22 - Over-Broad Shipment Records Returned to Partner Systems
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** medium

An authorized partner, calling a shipment query, can receive complete shipment records including other tenants' and internal-only fields because no field or tenant filtering is applied, which leads to unnecessary disclosure of shipment data, negatively impacting Partner Systems and their consignees.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Return explicit response DTOs limited to the fields the calling partner owns, drop internal columns at the serializer, and add contract tests asserting no cross-tenant or internal field appears in API responses.

**References:** CWE-213, CWE-639, CWE-200, ASVS-8.2.3

### T23 - Attacker-Injected Rows Read Back and Served to Partners
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who injected rows via T01 can store crafted values in shipment fields, which leads to untrusted stored payloads being read back and delivered to partners, negatively impacting Partner Systems and their downstream systems.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Treat all database reads as untrusted: encode output per transport (JSON escaping), validate stored field formats and lengths before returning them, and add checksummed immutable columns so externally injected rows are detectable.

**References:** CWE-502, CWE-116, CAPEC-253

### T24 - Partner Denies Submitting Shipment Changes Under a Shared Key
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A partner, holding a static API key shared by its integration, can deny having submitted a shipment creation or update request because no per-request evidence ties the call to a specific operator, which leads to unresolvable shipment disputes, negatively impacting shipment records.

> Design evidence: Partners also get a static API key.

**Mitigation:** Require request signing or per-call token exchange carrying a per-integration and per-operator subject, log that subject with every shipment mutation, and return a signed receipt the partner must retain.

**References:** CWE-778, CWE-223, ASVS-15.1.1

### T25 - Unauthenticated Request Flood Against the Internet-Facing API
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated external attacker can flood the public REST endpoints with cheap requests, which leads to partner integrations being unable to create or query shipments, negatively impacting Partner API (v2) availability.

> Design evidence: A REST API lets partner systems create and query shipments.

**Mitigation:** Apply per-partner and per-IP rate and connection limits at the edge, reject unauthenticated requests before body parsing, cap request size and pagination, and alarm on latency and error-budget burn.

**References:** CWE-770, CWE-799, CAPEC-125, ASVS-2.4.1

### T26 - Expensive Formatted Search Queries Exhaust the Database
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An authorized partner, submitting crafted filter strings, can force unbounded or full-table-scan queries, which leads to database CPU and connection-pool exhaustion, negatively impacting Shipment Database.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Use parameterized queries over an allow-listed filter set, enforce mandatory pagination with a hard row cap, set statement timeouts and a separate connection pool for search, and alert on query cost.

**References:** CWE-770, CWE-400, CAPEC-130

### T27 - Forged Tokens Grant Privileges Beyond the Caller's Partner Scope
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** medium

An attacker who forges a token after obtaining the shared signing key from T04 can set arbitrary partner and role claims, which leads to acting beyond their authorized scope, negatively impacting shipment data and all partner tenants.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Validate issuer, audience and required scope claims on every request in addition to the signature, derive tenant identity only from the verified token, and enforce authorization in one shared middleware for all shipment routes.

**References:** CWE-269, CWE-863, CWE-347, CAPEC-21, ASVS-8.3.1

### T28 - Tokens Minted in a Non-Production Environment Accepted in Production
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** medium

A developer or CI job with repository access can mint a token using a test or staging copy of the shared key, which leads to authentication in production as any partner, negatively impacting Partner API (v2).

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Generate an independent signing key per environment in a secrets manager, enforce an environment-specific issuer/audience in the verifier, and fail startup if production and non-production keys match.

**References:** CWE-1188, CWE-321, CWE-798, ASVS-13.3.1

### T29 - Partner Impersonation Using a Recovered Static API Key
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who recovered a partner's static API key from cracked hashes in T08 can call the API as that partner, which leads to unauthorized shipment creation and queries under the victim's identity, negatively impacting Partner Systems integrations.

> Design evidence: Partners also get a static API key.

**Mitigation:** Exchange static keys for short-lived tokens, support key rotation with overlap and partner-initiated revocation, and alert on per-key volume or source-IP anomalies.

**References:** CWE-798, CWE-522, CAPEC-22, ASVS-9.1.3

### T30 - Non-expiring partner token allows indefinite request flooding on the inbound flow
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The inbound flow carries a bearer token that is never expired and no per-credential rate limit is described, so a leaked or stolen token lets an attacker drive unbounded request volume at the DMZ API for as long as they like; the only remedy is rotating the partner's static API key.

> Design evidence: To keep partner integration simple, tokens do not expire.

**Mitigation:** Give tokens a short lifetime with refresh, and apply per-partner rate limits, request-size caps and concurrency quotas at the edge.

**References:** CWE-770, CWE-613, OWASP ASVS V2.2

### T31 - Unbounded shipment reads on the response flow exhaust API workers and bandwidth
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Any caller with a valid token may read any shipment by id, and no result-size cap, pagination limit or concurrency limit is placed on the response flow, so a partner or a holder of a leaked token can pull full shipment records continuously and saturate the API's worker pool and egress for everyone else.

> Design evidence: Any caller with a valid token can read any shipment by id.

**Mitigation:** Enforce pagination and maximum page size, per-partner response quotas, and timeouts on response writes.

**References:** CWE-770, CWE-400

### T32 - Expensive pasted filters saturate the shared shipment database
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Because partner filters are concatenated into SQL, a partner can submit filters that force full-table scans, large sorts or long-running joins; with no statement timeout or per-partner query quota on this flow, one request stream starves the database for every partner and the API.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Apply database statement timeouts, bound the allowed filter grammar, add indexes and per-partner query budgets.

**References:** CWE-400, CWE-770

### T33 - Unbounded result sets returned from the database exhaust API memory
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A filter that matches the entire shipments table makes the database stream every row back over this flow; with no row cap, cursor or streaming limit, the API buffers the result set in memory and is killed, taking the endpoint down for all partners.

> Design evidence: Shipment search builds its SQL by formatting the partner's filter string into the query, which lets partners use flexible filters.

**Mitigation:** Apply LIMIT/keyset pagination on every shipment query, stream rows to the client, and cap memory per request.

**References:** CWE-400

### T34 - No timeout or bulkhead on downstream calls lets one slow service stall the API
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The API makes synchronous downstream calls over plain HTTP with no stated timeout, retry budget or circuit breaker, so a hung, overloaded or hostile internal service holds API worker threads until the pool is exhausted and the partner endpoint becomes unavailable.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Set aggressive connect/read timeouts, bounded retries with backoff, circuit breakers and per-downstream concurrency limits.

**References:** CWE-400, CWE-1088

### T35 - Any cluster host can flood the API with downstream responses
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The response path is unauthenticated plaintext HTTP, so any pod or host on the internal network can push high-rate or oversized responses at the API, exhausting its memory and CPU before legitimate partner requests are served.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Authenticate service-to-service traffic, cap response sizes, and rate limit internal ingress to the API.

**References:** CWE-400, CWE-306

### T36 - Shared static API key leaves shipment changes unattributable to a caller
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Partner calls are authenticated only by a static API key issued to the partner organisation plus a bearer token, so an action cannot be tied to a person or integration; a partner can deny creating or changing a shipment and the API has no per-caller, tamper-evident record to contradict them.

> Design evidence: Partners also get a static API key.

**Mitigation:** Issue per-integration credentials, record an append-only audit log with caller identity, request id, payload hash and timestamp, and sign or ship it to a separate store.

**References:** CWE-778, CWE-345

### T37 - Internal calls carry no service identity, so state changes cannot be attributed
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Because services call each other over plain HTTP without an authenticated calling identity, a downstream change cannot be tied to the service that requested it, and a compromised or misbehaving service can deny having issued a request that altered shipment data.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Authenticate service callers, propagate a verified caller identity plus correlation id, and log every mutation in an append-only audit trail.

**References:** CWE-778, CWE-306

### T38 - No admission control on the downstream services
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The downstream services accept unauthenticated plain HTTP calls from anything in the cluster with no rate limit or per-caller quota described, so a single misbehaving or compromised pod can saturate them and take the shipment path down for every partner.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Add per-caller quotas and connection limits at the service and mesh layer, resource limits per workload, and load shedding when saturated.

**References:** CWE-770, CWE-400

### T39 - Single key file is a shared point of failure for token verification in every environment
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** high · **Severity:** medium

Every environment reads the same key from the same source, so deleting, corrupting or force-rotating that one file, for example immediately after a suspected leak, stops all token verification in all environments at once and there is no key id or secondary key to fall back on.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Keep two published keys with key ids so verification survives rotation, store them per environment in a secret manager, and rehearse rotation.

**References:** CWE-522, CWE-613

### T40 - In-Transit SQL and Result Tampering on the Database Connection
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** low

An attacker positioned on the API-to-database path can rewrite SQL statements or returned rows in transit because the hop is unencrypted, which leads to altered shipment records, negatively impacting Shipment Database.

> Design evidence: Inside the cluster the services call each other over HTTP.

**Mitigation:** Require TLS with certificate verification on the database connection (sslmode=verify-full), place the database in a private subnet reachable only from the API, and use short-lived database credentials.

**References:** CWE-319, CWE-345, CAPEC-94, ASVS-12.1.1

### T41 - A failed or delayed key load leaves the API unable to verify any token
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

Token verification depends entirely on this single config-load path with no secondary key or key id; if the file is absent, unreadable or slow to materialise at start-up, the API cannot validate any partner token and the whole endpoint is down until the config is restored.

> Design evidence: The signing key is defined in `config/settings.py` in the main repository so that all environments share it.

**Mitigation:** Publish keys with key ids and keep a previous key valid during rollover, validate key presence at build time and monitor verification failures.

**References:** CWE-522, CWE-613

## Catalog gaps (OWASP pytm threat library)
40 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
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
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| DE04 | Audit Log Manipulation | High | Datastore | 268, 93 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |
| INP03 | Server Side Include (SSI) Injection | High | Server | 101 |
| INP09 | LDAP Injection | High | Server | 136 |
| INP11 | Relative Path Traversal | High | Server | 139 |

*15 more in the JSON report.*
