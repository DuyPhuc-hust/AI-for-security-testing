# Threat model (STRIDE) - d1_shop_monolith.md

## System summary
A Flask monolith ("Shopfront") serves the customer storefront and the admin area behind a load balancer. Customers register with email and password (bcrypt + per-user salt) and get a server-side session in an HttpOnly/Secure/SameSite=Lax cookie with a 30-minute idle timeout. Orders and profiles live in PostgreSQL accessed only through the SQLAlchemy ORM, with per-order ownership checks and an admin-role decorator on every /admin route. Browsers reach the load balancer over HTTPS; the monolith reaches PostgreSQL over plain TCP inside a private subnet and calls a third-party payment provider API. DB credentials and the payment API key come from environment variables. The design describes no audit logging, no CSRF tokens, no rate limiting and no protection for the app-to-DB link.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Customers | web browser user | internet |
| Administrators | staff user of the admin area | internet |
| Load Balancer | TLS-terminating load balancer | DMZ |
| Flask Monolith | web application (storefront + admin) | private subnet |
| PostgreSQL Database | database holding users, orders, profiles | private subnet |
| Payment Provider API | third-party payment API | third-party |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Customers | Load Balancer | credentials, session cookie, order and profile data | HTTPS | yes | yes |
| Load Balancer | Flask Monolith | HTTP requests incl. session cookie and login credentials | HTTP | yes | unknown |
| Flask Monolith | PostgreSQL Database | users, orders, profiles, password hashes, DB credentials | TCP (PostgreSQL wire protocol, plain) | no | no |
| Flask Monolith | Payment Provider API | payment API key, order amount, payment/cardholder data | HTTPS/API (not specified) | yes | unknown |
| Payment Provider API | Flask Monolith | payment authorisation results and transaction payloads | HTTPS/API (not specified) | yes | unknown |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Customers"]
    n1["Administrators"]
  end
  subgraph z1["DMZ"]
    n2["Load Balancer"]
  end
  subgraph z2["private subnet"]
    n3["Flask Monolith"]
    n4["PostgreSQL Database"]
  end
  subgraph z3["third-party"]
    n5["Payment Provider API"]
  end
  n0 -->|"credentials, session cookie, order and profile data (HTTPS)"| n2
  n2 -.->|"HTTP requests incl. session cookie and login credentials (HTTP)"| n3
  n3 -.->|"users, orders, profiles, password hashes, DB credentials (TCP PostgreSQL wire protocol, plain)"| n4
  n3 -.->|"payment API key, order amount, payment/cardholder data (HTTPS/API not specified)"| n5
  n5 -.->|"payment authorisation results and transaction payloads (HTTPS/API not specified)"| n3
```

**Trust boundaries:** internet | DMZ (load balancer); DMZ | private subnet (load balancer to Flask monolith); private subnet | third-party payment provider; application process | PostgreSQL database (data-access boundary); unauthenticated customer | admin role (privilege boundary)

## Assumptions
- The load balancer forwards requests to Flask over plain HTTP unless stated otherwise; the design is silent, so interception between them is treated as possible.
- TLS to the payment provider is neither confirmed nor pinned, so provider traffic confidentiality and authenticity are unknown.
- No HSTS header, TLS version policy or redirect enforcement is described for the HTTPS storefront.
- No WAF, rate limiting, request-size or connection limits are described on the load balancer or the application.
- No audit or application logging component is described anywhere, so its absence is treated as an omission rather than a deliberate control.
- No CSRF tokens or origin checks are described; only the SameSite=Lax cookie attribute is stated.
- No network policy isolating Flask from other hosts in the private subnet is described.
- How roles are assigned and whether profile updates are field-whitelisted is not described.
- Administrators are modelled as external users reaching the admin area through the same internet-facing load balancer.
- Session storage and the load balancer management plane are not named; both are treated as part of their host component.
- Load Balancer and Flask Monolith are customer-controlled; provider-side platform controls are out of scope.
- SQL injection is not modelled because the design states no handwritten SQL is used; PostgreSQL denial of service is covered via the monolith's unbounded query load.

## Checks by code
- Threat evidence found verbatim in the design: 35/35.
- STRIDE per element (Microsoft SDL, 2006): 33/33 applicable (element, category) cells have a threat.
- Structural rules (Threagile-style): 9/9 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 155/156.
  - not found (invented?): ASVS-2.5.1 (T34)

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Customers | 1 | · | 1 | · | · | · | 2 |
| Administrators | 1 | · | 1 | · | · | · | 2 |
| Load Balancer | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| Flask Monolith | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| PostgreSQL Database | · | 1 | · | 1 | 1 | · | 3 |
| Payment Provider API | 1 | · | 1 | · | · | · | 2 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Information Disclosure | Flask Monolith -&gt; PostgreSQL Database | Plaintext app-to-database link exposes customer PII and DB credentials |
| T02 | 6 | high | Information Disclosure | Flask Monolith -&gt; Payment Provider API | Cardholder data and payment API key exposed on provider call |
| T03 | 6 | high | Spoofing | Load Balancer -&gt; Flask Monolith | Session cookie interception between load balancer and app |
| T04 | 9 | high | Spoofing | Customers | Credential stuffing and throwaway accounts against password-only registration |
| T05 | 6 | high | Elevation of Privilege | Flask Monolith | Mass assignment of the admin role through profile updates |
| T06 | 6 | high | Information Disclosure | Flask Monolith | Secrets in process environment readable from the app host |
| T07 | 6 | high | Tampering | PostgreSQL Database | Direct database writes bypassing application authorization |
| T08 | 6 | high | Denial of Service | PostgreSQL Database | Connection and CPU exhaustion of the single PostgreSQL instance by unthrottled storefront queries |
| T09 | 6 | high | Spoofing | Administrators | Admin account impersonation through stolen or phished password-only credentials |
| T10 | 6 | medium | Denial of Service | Flask Monolith | bcrypt work factor exhausted by unthrottled login flood |
| T11 | 4 | medium | Spoofing | Flask Monolith | Session fixation via pre-set session id |
| T12 | 4 | medium | Tampering | Flask Monolith | Cross-site request forgery on state-changing GET requests |
| T13 | 4 | medium | Repudiation | Administrators | Admin actions without an audit trail |
| T14 | 6 | medium | Denial of Service | Load Balancer | Volumetric flood on the internet-facing load balancer |
| T15 | 3 | medium | Spoofing | Payment Provider API | Impersonated payment provider endpoint accepts payment data |
| T16 | 3 | medium | Tampering | Customers -&gt; Load Balancer | HTTPS downgrade or SSL-strip between browser and load balancer |
| T17 | 4 | medium | Tampering | Payment Provider API -&gt; Flask Monolith | Unverified provider authorisation response treated as payment confirmation |
| T18 | 4 | medium | Information Disclosure | Customers -&gt; Load Balancer | Stolen session cookie replayable for the full idle window |
| T19 | 4 | medium | Denial of Service | Customers -&gt; Load Balancer | Slow-request and oversized-request exhaustion at the edge |
| T20 | 4 | medium | Tampering | Load Balancer -&gt; Flask Monolith | Client-controlled proxy headers trusted from the backend hop |
| T21 | 4 | medium | Information Disclosure | Load Balancer -&gt; Flask Monolith | Response bodies with order and profile data readable on the backend hop |
| T22 | 2 | medium | Denial of Service | Load Balancer -&gt; Flask Monolith | Direct-to-application flood bypassing the load balancer |
| T23 | 3 | medium | Tampering | Flask Monolith -&gt; Payment Provider API | Outbound payment amount or payee rewritten in transit |
| T24 | 4 | medium | Denial of Service | Flask Monolith -&gt; Payment Provider API | Synchronous provider call ties up application workers |
| T25 | 3 | medium | Information Disclosure | Payment Provider API -&gt; Flask Monolith | Provider payment detail persisted and rendered on order pages |
| T26 | 4 | medium | Denial of Service | Payment Provider API -&gt; Flask Monolith | Duplicate retries and replayed callbacks exhaust provider quota |
| T27 | 3 | medium | Spoofing | Load Balancer | Storefront impersonation via DNS or certificate hijack |
| T28 | 3 | medium | Tampering | Load Balancer | Load balancer configuration changed to redirect or downgrade traffic |
| T29 | 4 | medium | Repudiation | Load Balancer | No edge request logging to attribute traffic |
| T30 | 4 | medium | Information Disclosure | Load Balancer | Sensitive data captured in edge access logs |
| T31 | 3 | medium | Elevation of Privilege | Load Balancer | Load balancer management plane reachable with weak authentication |
| T32 | 3 | medium | Information Disclosure | PostgreSQL Database | Stored customer data readable at rest and from backups |
| T33 | 4 | medium | Repudiation | Flask Monolith | No application audit logging of customer actions |
| T34 | 2 | low | Repudiation | Customers | Customer disputes account creation or credential change |
| T35 | 2 | low | Repudiation | Payment Provider API | Customer disputes an order with no non-repudiable record |

### T01 - Plaintext app-to-database link exposes customer PII and DB credentials
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with a foothold in the private subnet, given the plaintext database link, can sniff traffic and connection credentials, leading to disclosure of all customer PII and password hashes on the users, orders and profiles data.

> Design evidence: the application-to-database link is a plain TCP connection inside the private subnet

**Mitigation:** Require TLS on the PostgreSQL connection (sslmode=verify-full with a pinned CA) and give the app a least-privilege per-service DB role so a sniffed credential is narrow.

**References:** CWE-319, CWE-311, CAPEC-157, ASVS-12.1.1, ASVS-12.2.1

### T02 - Cardholder data and payment API key exposed on provider call
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker able to intercept the monolith's outbound call, with no TLS enforcement or certificate validation specified, can read the payment API key and payment payloads, leading to cardholder data disclosure and fraudulent charges on payment assets.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API

**Mitigation:** Enforce HTTPS with certificate validation for the provider client, keep the API key out of logs, and scope it to the minimum required operations.

**References:** CWE-319, CWE-295, CWE-522, CAPEC-94, ASVS-12.1.1

### T03 - Session cookie interception between load balancer and app
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker positioned in the private subnet, with the unspecified encryption of the load-balancer-to-app hop as prerequisite, can capture session ids and login credentials and replay them, leading to takeover of customer and admin sessions on storefront and admin assets.

> Design evidence: the session id travels in a cookie that is marked HttpOnly and Secure

**Mitigation:** Re-encrypt the hop with TLS or mTLS between load balancer and Flask, rotate the session id on login, and bind sessions to client characteristics.

**References:** CWE-319, CWE-522, CAPEC-102, ASVS-12.1.1, ASVS-7.2.1

### T04 - Credential stuffing and throwaway accounts against password-only registration
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An unauthenticated attacker, with only an email and password needed to register and no throttling described, can replay breached credential pairs at the login form, leading to impersonation of real customers and access to their orders and profiles.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Add email verification, breached-password screening, per-account and per-IP login throttling with lockout, and require MFA for admin accounts.

**References:** CWE-307, CWE-287, CAPEC-565, ASVS-6.2.1, ASVS-6.3.1

### T05 - Mass assignment of the admin role through profile updates
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

An authenticated customer, with a writable profile model and authorization derived only from the stored role, can submit extra fields such as a role attribute during profile update, leading to admin-area access and control of all orders on administrative assets.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Whitelist assignable profile fields explicitly, make the role column unwritable from request data, and test every admin route with a non-admin session in CI.

**References:** CWE-915, CWE-269, CAPEC-1, ASVS-8.2.1, ASVS-8.3.1

### T06 - Secrets in process environment readable from the app host
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who obtains code execution or a debug page dump on the app host, with DB credentials and the payment key sitting in plain environment variables, can read those secrets, leading to full database and payment-provider compromise on order and payment assets.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Fetch secrets at runtime from a secrets manager with short-lived per-instance credentials, disable Flask debug in production, and rotate the payment key on any host compromise.

**References:** CWE-526, CWE-522, CAPEC-37, ASVS-13.3.1, ASVS-14.2.1

### T07 - Direct database writes bypassing application authorization
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

An insider or attacker holding the shared application DB credential, which grants whole-table write access, can write directly to the orders and profiles tables, leading to altered prices, ownership and order state that never passes the application ownership check.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Use least-privilege per-service roles with no DDL rights, add an append-only order-event table enforced by triggers, and alert on price or ownership changes.

**References:** CWE-269, CWE-732, CAPEC-122, ASVS-8.3.1, ASVS-14.2.1

### T08 - Connection and CPU exhaustion of the single PostgreSQL instance by unthrottled storefront queries
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** high · **Severity:** high

All storefront and admin reads/writes go to one PostgreSQL database reached over a plain TCP link from the monolith, and the design states no query timeouts, statement timeouts, connection-pool caps, pagination limits or request rate limiting. An unauthenticated or low-privilege attacker can issue bursts of expensive requests (large order-history or profile views, repeated login attempts that each hit the users table) that saturate the database's connections and CPU, making the whole shop and the admin area unavailable to all users, including administrators who need to react.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Bound the SQLAlchemy engine pool (pool_size, max_overflow, pool_timeout, pool_recycle), set a server-side statement_timeout and idle_in_transaction_session_timeout, paginate all list endpoints, apply per-IP/per-session rate limits and query cost limits at the load balancer and in Flask, and alert on connection-slot and CPU saturation so the database cannot be driven to exhaustion by request volume.

**References:** CWE-400, CWE-770, CWE-1333, CAPEC-125

### T09 - Admin account impersonation through stolen or phished password-only credentials
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

The only gate on the admin area described in the design is a role check on the session, and administrators authenticate with the same email-and-password mechanism as customers, with no second factor, no step-up authentication and no re-authentication before sensitive admin actions. An attacker who phishes, reuses or credential-stuffs an administrator's password obtains a fully privileged admin session and can read all users, orders and profiles and change store data while appearing as that administrator.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Require phishing-resistant multi-factor authentication (WebAuthn/passkeys) for every account holding the admin role, enforce step-up re-authentication for privileged actions, use separate admin credentials from any customer identity, apply login rate limiting and anomaly detection on admin sessions, and support immediate session revocation for administrators.

**References:** CWE-287, CWE-308, CWE-522, CAPEC-98, CAPEC-560

### T10 - bcrypt work factor exhausted by unthrottled login flood
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated attacker, with no rate limit in front of the login and registration endpoints, can flood them so each request forces an expensive bcrypt hash, leading to CPU exhaustion and storefront unavailability for all customers.

> Design evidence: Passwords are hashed with bcrypt and a per-user salt before they are stored in the `users` table.

**Mitigation:** Rate-limit authentication and registration per IP and per account at the load balancer and in Flask (Flask-Limiter), and cap concurrent hashing workers.

**References:** CWE-400, CWE-770, CAPEC-125, ASVS-2.4.1

### T11 - Session fixation via pre-set session id
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who can make a victim authenticate with a session id the attacker already knows, with session-id rotation on login unmentioned, can ride the victim's authenticated session, leading to access to that customer's orders and profile.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie

**Mitigation:** Regenerate the session id on login and privilege change, invalidate server-side sessions on logout, and ignore client-supplied session identifiers.

**References:** CWE-384, CWE-613, CAPEC-61, ASVS-7.2.1, ASVS-7.3.1

### T12 - Cross-site request forgery on state-changing GET requests
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An external attacker who lures a signed-in customer to a hostile page, with SameSite=Lax still permitting top-level GET navigations and no CSRF token described, can trigger state-changing requests, leading to unauthorised order creation or profile changes.

> Design evidence: has a SameSite=Lax attribute

**Mitigation:** Require synchroniser anti-CSRF tokens on all state-changing routes, restrict state changes to POST/PUT/DELETE, and validate Origin and Referer.

**References:** CWE-352, CAPEC-62, ASVS-3.1.1

### T13 - Admin actions without an audit trail
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious or careless administrator, with legitimate admin role and no audit logging described, can alter orders or customer records and later deny it, leading to unprovable disputes and undetected insider abuse of order and profile integrity.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Write append-only, tamper-evident audit records for every admin action and login (actor, time, target, before/after) to a separate log store and alert on anomalies.

**References:** CWE-778, CWE-117, CAPEC-93, ASVS-16.1.1, ASVS-16.2.1

### T14 - Volumetric flood on the internet-facing load balancer
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated attacker, with the load balancer internet-facing and no protective controls described, can send HTTP and TLS-handshake floods, leading to storefront unavailability and cost spikes on the serving tier.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Front the load balancer with a managed DDoS and anti-bot layer, set connection and request-rate limits at the edge, and add autoscaling with budget alarms.

**References:** CWE-400, CAPEC-125, CAPEC-488, ASVS-2.4.1

### T15 - Impersonated payment provider endpoint accepts payment data
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can hijack name resolution or a proxy on the outbound path, with neither certificate pinning nor mutual authentication described, can present a fake payment endpoint to the monolith, leading to theft of payment data and forged successful authorisations.

> Design evidence: the application talks to PostgreSQL and to the payment provider's API

**Mitigation:** Validate the provider certificate against a pinned CA, verify signed provider responses, and reconcile order status against provider settlement reports.

**References:** CWE-295, CWE-346, CAPEC-612, ASVS-12.1.1

### T16 - HTTPS downgrade or SSL-strip between browser and load balancer
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A network attacker on the customer's path, with no HSTS, TLS-version policy or HTTP-to-HTTPS redirect described, can strip or downgrade HTTPS on the first request, leading to theft of credentials and session cookies and to altered order pages.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Serve HSTS with a long max-age and includeSubDomains, require TLS 1.2+ with modern cipher suites at the load balancer, and 301-redirect all plain HTTP before handling any credential.

**References:** CWE-319, CWE-523, CAPEC-102, ASVS-12.1.1, ASVS-12.2.1

### T17 - Unverified provider authorisation response treated as payment confirmation
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A compromised or malicious payment provider returning unverified authorisation payloads can make the monolith treat unpaid orders as settled, leading to goods shipped without payment and falsified order status on order and billing data.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API

**Mitigation:** Verify a signature or MAC on every provider response and callback, re-query settlement before fulfilment, and alert on amount or currency mismatches.

**References:** CWE-345, CWE-347, CAPEC-148, ASVS-2.2.1

### T18 - Stolen session cookie replayable for the full idle window
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who has stolen a session cookie, with only idle-based expiry and no device binding or revocation described, can replay it for the whole 30-minute idle window, leading to disclosure of the victim's order and profile data.

> Design evidence: Sessions expire after 30 minutes of inactivity.

**Mitigation:** Add absolute session lifetime and server-side revocation, bind sessions to a rotating client fingerprint, and let users terminate all sessions from their profile.

**References:** CWE-613, CWE-522, CAPEC-60, ASVS-7.3.1, ASVS-7.2.1

### T19 - Slow-request and oversized-request exhaustion at the edge
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthenticated attacker, with no request-size or connection limits described at the edge, can open many slow or oversized requests against the load balancer, leading to connection-table and worker exhaustion that denies the storefront to legitimate customers.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Set header/body size caps, client timeouts and per-IP concurrent-connection limits on the load balancer, and enable slowloris protections.

**References:** CWE-400, CWE-770, CAPEC-469, ASVS-2.4.1

### T20 - Client-controlled proxy headers trusted from the backend hop
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An external attacker, with the monolith behind a TLS-terminating proxy that must be relied on for client identity, can forge Host and X-Forwarded-For headers, leading to poisoned absolute links (password reset, redirects) and spoofed source addresses in records.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API

**Mitigation:** Have the load balancer overwrite (not append) Host and X-Forwarded-* headers, configure a fixed trusted-proxy list, and build all absolute URLs from a server-side constant.

**References:** CWE-644, CWE-20, CAPEC-274, ASVS-3.4.1

### T21 - Response bodies with order and profile data readable on the backend hop
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker with a position on the private subnet, given the unencrypted backend hop, can passively read full HTTP responses including other customers' order and profile bodies, leading to bulk PII disclosure even without replaying credentials.

> Design evidence: the application-to-database link is a plain TCP connection inside the private subnet

**Mitigation:** Encrypt the load-balancer-to-app hop with TLS, segment the subnet so only the load balancer can reach Flask, and minimise sensitive fields in responses.

**References:** CWE-319, CWE-311, CAPEC-158, ASVS-12.1.1

### T22 - Direct-to-application flood bypassing the load balancer
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker in the private subnet, with no network policy restricting direct access to the Flask listener described, can bypass the load balancer's controls and flood the app directly, leading to worker exhaustion and storefront outage without passing edge rate limits.

> Design evidence: A Flask monolith serves the storefront and the admin area.

**Mitigation:** Restrict the Flask security group to the load balancer only, require a shared secret or mTLS header from the proxy, and apply app-level rate limits independent of the edge.

**References:** CWE-770, CWE-923, CAPEC-125, ASVS-2.4.1, ASVS-12.1.1

### T23 - Outbound payment amount or payee rewritten in transit
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker able to modify the outbound request, with integrity of the provider call unspecified, can rewrite the amount or payee before authorisation, leading to underpayment or misdirected funds and corrupted order totals.

> Design evidence: the application talks to PostgreSQL and to the payment provider's API

**Mitigation:** Use HTTPS with certificate validation, compute the amount server-side from stored order data only, and verify the provider echo of amount and currency before marking paid.

**References:** CWE-345, CWE-472, CAPEC-148, ASVS-2.2.1

### T24 - Synchronous provider call ties up application workers
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who can make the provider slow or unavailable, with a synchronous provider call and no timeouts or circuit breaker described, can tie up all Flask workers waiting on the call, leading to storefront unavailability for all customers.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API

**Mitigation:** Set aggressive connect/read timeouts, an idempotency key per attempt, a circuit breaker and a bounded pool for provider calls, and queue checkout work asynchronously.

**References:** CWE-400, CWE-1088, CAPEC-125, ASVS-2.4.1

### T25 - Provider payment detail persisted and rendered on order pages
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker or insider who reads order records, with full provider responses persisted in the orders table and no tokenisation or field restriction described, can see card data returned to /orders/&lt;id&gt;, leading to cardholder data exposure through the storefront.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Store only the provider transaction reference and last-4 values, never full PAN or CVC, and mask payment fields in every order view and API response.

**References:** CWE-312, CWE-359, CAPEC-545, ASVS-14.2.1, ASVS-6.1.1

### T26 - Duplicate retries and replayed callbacks exhaust provider quota
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who replays provider callbacks or triggers repeated checkout retries, with no idempotency key or callback deduplication described, can exhaust the provider's rate quota, leading to failed payments and degraded checkout for all customers.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API

**Mitigation:** Key every provider call with a per-order idempotency token, deduplicate callbacks by provider event id, and cap retries with exponential backoff.

**References:** CWE-770, CWE-799, CAPEC-125, ASVS-2.4.1

### T27 - Storefront impersonation via DNS or certificate hijack
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who hijacks DNS or obtains a misissued certificate for the shopfront, with no HSTS, CAA or certificate-pinning mention, can impersonate the storefront endpoint, leading to credential and card capture from customers.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Publish CAA records, enable DNSSEC, use HSTS with preload, and monitor Certificate Transparency for certificates issued for the shopfront domain.

**References:** CWE-290, CWE-295, CAPEC-89, ASVS-12.1.1

### T28 - Load balancer configuration changed to redirect or downgrade traffic
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with access to the load balancer's management plane, whose change control and IaC management are not described, can re-point backends or disable TLS enforcement, leading to traffic interception and tampering of customer sessions.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Manage load balancer configuration as reviewed IaC with drift detection, require MFA and least privilege on the management plane, and alert on listener, TLS-policy or backend changes.

**References:** CWE-732, CWE-862, CAPEC-122, ASVS-8.3.1

### T29 - No edge request logging to attribute traffic
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker using the storefront, with no load balancer access-log or retention control described, can act and later deny it because traffic arriving through the edge leaves no attributable record, leading to failed incident reconstruction.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Enable load balancer access logs to a tamper-evident, retention-policy-controlled store with request id, source IP and authenticated user, and ship them to a SIEM.

**References:** CWE-778, CWE-223, CAPEC-93, ASVS-16.1.1

### T30 - Sensitive data captured in edge access logs
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An operator or attacker with log access, with no redaction described for URLs and headers, can read emails, order ids and session cookies captured in edge logs, leading to privacy breach and session takeover.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Redact query strings, cookies and Authorization headers before log write, restrict log access to a small role, and set short retention for raw edge logs.

**References:** CWE-532, CWE-312, CAPEC-545, ASVS-16.2.1, ASVS-14.2.1

### T31 - Load balancer management plane reachable with weak authentication
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who obtains management credentials, with no MFA or network restriction on the load balancer's control interface specified, can administer listeners and backends, leading to full control of storefront traffic and of the private subnet paths behind it.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Require MFA and least-privilege roles on the management plane, restrict it to an administrative network path, and log and alert on every configuration change.

**References:** CWE-306, CWE-269, CAPEC-560, ASVS-8.3.1, ASVS-2.2.1

### T32 - Stored customer data readable at rest and from backups
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with backup, replica or volume-level access, with no encryption at rest mentioned for the profiles and orders tables, can read stored customer PII and email addresses, leading to a bulk privacy breach from offline data.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Enable storage-level encryption for volumes and backups, restrict backup access to a dedicated role, and consider column encryption for profile PII.

**References:** CWE-311, CWE-312, CAPEC-545, ASVS-14.2.1, ASVS-12.2.1

### T33 - No application audit logging of customer actions
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A customer or insider, with no application audit trail described for order placement, login or profile changes, can perform those actions and later deny them, leading to unprovable fraud claims and failed investigations of account misuse.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Emit structured audit events for login, session termination, order placement and profile changes to an append-only store with user id, IP and request id, and retain them per policy.

**References:** CWE-778, CWE-223, CAPEC-93, ASVS-16.1.1

### T34 - Customer disputes account creation or credential change
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** low · **Severity:** low

A registered customer, with registration requiring only an unverified email and no audit trail of signup or password change, can later deny having created an account or changed credentials, leading to disputed account ownership and unrecoverable investigation of misuse.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Verify email ownership at signup, record signup, password change and email change events with timestamps and source IP, and notify the user by email on each of those events.

**References:** CWE-778, CWE-620, CAPEC-93, ASVS-16.1.1, ASVS-2.5.1

### T35 - Customer disputes an order with no non-repudiable record
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** low · **Severity:** low

A customer, with a legitimate account and no non-repudiable proof of order placement described, can dispute an order or payment they did authorise, leading to chargebacks and disputed financial records on order and billing data.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Store immutable order-confirmation events with timestamp, session id and provider transaction reference, and send a per-order confirmation email as corroborating evidence.

**References:** CWE-778, CAPEC-93, ASVS-16.1.1

## Catalog gaps (OWASP pytm threat library)
16 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| HA01 | Path Traversal | Very High | Server | 126 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| INP08 | Format String Injection | High | Lambda, Process, Server | 135 |
| INP11 | Relative Path Traversal | High | Server | 139 |
| INP16 | PHP Remote File Inclusion | High | Server | 193 |
| INP28 | XSS Targeting URI Placeholders | High | Server, Process | 244 |
| INP34 | SOAP Array Overflow | High | Server | 256 |
| SC03 | Embedding Scripts within Scripts | High | Server | 19 |
| SC04 | XSS Using Alternate Syntax | High | Server | 199 |
| SC05 | Removing Important Client Functionality | High | Server | - |
