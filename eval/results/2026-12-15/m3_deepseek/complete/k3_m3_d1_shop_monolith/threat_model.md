# Threat model (STRIDE) - d1_shop_monolith.md

## System summary
Shopfront is a single Flask monolith that serves both the customer storefront and the admin area behind an HTTPS-terminating load balancer. Customers authenticate with email and password (bcrypt + per-user salt, server-side session cookie marked HttpOnly/Secure/SameSite=Lax, 30-minute idle expiry). Orders and profiles live in PostgreSQL, reached over a plain TCP connection from the application subnet. The monolith also calls a third-party payment provider API. Database credentials and the payment API key are supplied as environment variables at deploy time. The design states parameterised ORM access, a per-request order-ownership check and a per-route admin decorator, but says nothing about edge protections (WAF, rate limiting, HSTS/TLS policy), secret management, backend-hop encryption, audit logging, database encryption at rest, or least-privilege database roles.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Customer Browser | web browser used by shoppers and admins | internet |
| Load Balancer | TLS-terminating load balancer | DMZ |
| Flask Monolith | web application (storefront and admin area in one process) | private application subnet |
| PostgreSQL | relational database holding users, orders and profiles | private data subnet |
| Payment Provider API | third-party payment processing service | third-party |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Customer Browser | Load Balancer | Email and password at login/registration, session cookie, order and profile form data | HTTPS | yes | yes |
| Load Balancer | Flask Monolith | HTTP requests including the session Cookie header and submitted credentials | HTTP (backend protocol not stated in the design) | yes | unknown |
| Flask Monolith | Load Balancer | HTML responses and Set-Cookie with the session id | HTTP (backend protocol not stated in the design) | yes | unknown |
| Flask Monolith | PostgreSQL | SQL queries and result sets: users, bcrypt password hashes, orders, profiles | PostgreSQL wire protocol over plain TCP | yes | no |
| Flask Monolith | Payment Provider API | Payment API key, order amount, customer payment details | HTTPS (not stated in the design) | yes | unknown |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Customer Browser"]
  end
  subgraph z1["DMZ"]
    n1["Load Balancer"]
  end
  subgraph z2["private application subnet"]
    n2["Flask Monolith"]
  end
  subgraph z3["private data subnet"]
    n3["PostgreSQL"]
  end
  subgraph z4["third-party"]
    n4["Payment Provider API"]
  end
  n0 -->|"Email and password at login/registration, session cookie, or (HTTPS)"| n1
  n1 -.->|"HTTP requests including the session Cookie header and submit (HTTP backend protocol not stated in the design)"| n2
  n2 -.->|"HTML responses and Set-Cookie with the session id (HTTP backend protocol not stated in the design)"| n1
  n2 -.->|"SQL queries and result sets: users, bcrypt password hashes,  (PostgreSQL wire protocol over plain TCP)"| n3
  n2 -.->|"Payment API key, order amount, customer payment details (HTTPS not stated in the design)"| n4
```

**Trust boundaries:** internet | DMZ (browser to load balancer); DMZ | private application subnet (load balancer to Flask monolith); application tier | data tier (Flask monolith to PostgreSQL); internal | third-party (Flask monolith to payment provider); unauthenticated visitor | authenticated customer; authenticated customer | administrator (admin role)

## Assumptions
- The protocol of the load balancer to Flask monolith hop is not stated; it is assumed to be plain HTTP inside the private subnet.
- The payment provider integration is assumed to be HTTP-based; the design does not state TLS, certificate validation or response signing.
- Server-side session storage is not named; it is assumed to live in the monolith process or a cache inside the same trust zone.
- No WAF, CDN, rate limiting, account lockout, MFA or CAPTCHA is described, so these controls are assumed absent.
- Encryption at rest, backup encryption and backup access control for PostgreSQL are not described and are assumed absent.
- The database role used by the application is assumed to have broad DML rights over all storefront tables; no per-table least privilege is described.
- Registration and profile updates are assumed to bind request data onto the user model; the design does not describe a field allow-list.
- Order totals are assumed to be recomputed server-side, so no threat is raised for client-side price tampering.
- No threat is raised for SQL injection or for IDOR on `/orders/<id>`: the design states ORM-only access and a per-request ownership check, and contradicting a stated control would be speculative.
- No CSRF threat is raised because a server-side session with SameSite=Lax is stated; Lax does not cover state-changing GET endpoints, which is left as a residual engineering note.
- Repudiation at the Load Balancer is not modelled: the design describes no logging or identity configuration for it, and access logging is infrastructure configuration.
- Information disclosure and elevation of privilege at the Load Balancer are covered by the Load Balancer -&gt; Flask Monolith flow threat and by cloud-account configuration controls outside this design.
- Repudiation at the Payment Provider API is not modelled: settlement and dispute records are provider-side and outside the customer's control.
- Tampering of the Payment Provider API's internals is out of scope (third-party responsibility); only the trust placed in its responses is modelled.
- One monolith process serves both the storefront and the admin area, so application-level compromise of the storefront is assumed to reach admin functionality.
- PostgreSQL is assumed to run in a separate data subnet reachable only from the application subnet.
- The deploy-time secret injection mechanism (CI/CD, orchestrator or secret store) is not described and is treated as an external dependency rather than a modelled component.
- Reason not accepted for Customer Browser -&gt; Load Balancer (Tampering) (no sentence of the design backs it): The public hop is TLS-protected, so submitted credentials, the session cookie and order or profile form data cannot be altered in transit by anyone between the browser and the load balancer.
- No threat identified for Customer Browser -&gt; Load Balancer (Information Disclosure): Credentials, the session cookie and form data on this hop are carried over TLS, so an observer on the network between the customer and the load balancer cannot read them. \[design: "Browsers reach the load balancer over HTTPS."\]
- Reason not accepted for Customer Browser -&gt; Load Balancer (Denial of Service) (no sentence of the design backs it): A request flood arriving on this path is exhaustion of the TLS load balancer itself, already modelled as T07; the path holds no state or resource of its own that a separate flow-level threat could consume.
- Reason not accepted for Load Balancer -&gt; Flask Monolith (Denial of Service) (no sentence of the design backs it): This hop only carries what the load balancer forwards, so a traffic flood here is the same attack already modelled at the load balancer (T07) and at the monolith (T06); there is no separate flow-level resource to exhaust.
- Reason not accepted for Flask Monolith -&gt; Load Balancer (Tampering) (no sentence of the design backs it): The only integrity-sensitive value on this response path is the session id in Set-Cookie, and because the session is held server-side and the cookie is marked HttpOnly, Secure and SameSite=Lax, rewriting the response in transit does not yield a session id the server will accept for another user.
- Reason not accepted for Flask Monolith -&gt; Load Balancer (Denial of Service) (no sentence of the design backs it): This response path adds no resource its sender can exhaust: the request has already been served by the monolith and the load balancer holds no queue the design exposes, so the exhaustion cases are already T06 and T07.
- Reason not accepted for Flask Monolith -&gt; PostgreSQL (Denial of Service) (no sentence of the design backs it): Query load on this link originates only from the monolith and exhaustion of the database is already modelled as T18; the plain TCP link has no independent resource for a separate flow-level threat.
- No threat identified for Load Balancer (Spoofing): The load balancer is the TLS server endpoint for the shop, so a rogue host cannot impersonate it to a browser without a certificate the browser accepts; no other party is authenticated by identity at this element. \[design: "Browsers reach the load balancer over HTTPS."\]
- Reason not accepted for Load Balancer (Repudiation) (no sentence of the design backs it): The load balancer only terminates TLS and forwards HTTP; every action a party could later deny (login, order placement, admin change) is performed and checked in the monolith, so there is no attributable action at this element.
- Reason not accepted for Load Balancer (Information Disclosure) (no sentence of the design backs it): The load balancer terminates TLS and forwards requests without persisting anything; the design places all user, order and profile records in PostgreSQL behind the monolith, so there is no data store at this element to disclose.
- Reason not accepted for Load Balancer (Elevation of Privilege) (no sentence of the design backs it): The load balancer executes no application logic and makes no authorisation decision, so there is no privilege boundary at this element to cross - the only role boundary in the design is enforced inside the monolith.
- Reason not accepted for Payment Provider API (Repudiation) (no sentence of the design backs it): The payment provider is an external service the monolith calls and which settles and records each transaction in its own system of record, so no action is taken at this element that the shop would itself have to attest.

## Checks by code
- Threat evidence found verbatim in the design: 25/25.
- STRIDE per element (Microsoft SDL, 2006): 22/34 applicable (element, category) cells have a threat, 2 more were explained away by the completeness pass.
  - without a threat: Load Balancer (process) - Repudiation; Load Balancer (process) - Information Disclosure; Load Balancer (process) - Elevation of Privilege; Payment Provider API (external) - Repudiation; Customer Browser -&gt; Load Balancer (flow) - Tampering; Customer Browser -&gt; Load Balancer (flow) - Denial of Service; Load Balancer -&gt; Flask Monolith (flow) - Denial of Service; Flask Monolith -&gt; Load Balancer (flow) - Tampering; Flask Monolith -&gt; Load Balancer (flow) - Denial of Service; Flask Monolith -&gt; PostgreSQL (flow) - Denial of Service
- Structural rules (Threagile-style): 7/8 met.
  - missing-authentication (CWE-306) on Customer Browser -&gt; Load Balancer: expected a Spoofing or Elevation of Privilege threat; who is calling must be established where an untrusted source reaches a process
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 70/70.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Customer Browser | 1 | · | 1 | · | · | · | 2 |
| Load Balancer | · | 1 | · | · | 1 | · | 2 |
| Flask Monolith | 2 | 1 | 1 | 2 | 1 | 2 | 9 |
| PostgreSQL | · | 1 | · | 1 | 1 | · | 3 |
| Payment Provider API | 1 | · | · | · | · | · | 1 |

**Still unaddressed after the completeness pass:** Customer Browser -&gt; Load Balancer

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | high | Spoofing | Flask Monolith | Credential stuffing against password-only customer login |
| T02 | 6 | high | Elevation of Privilege | Flask Monolith | Admin authorization bypass when a route lacks the decorator |
| T03 | 6 | high | Information Disclosure | Flask Monolith -&gt; PostgreSQL | Eavesdropping on plaintext SQL traffic to PostgreSQL |
| T04 | 6 | high | Information Disclosure | Flask Monolith -&gt; Payment Provider API | Unspecified protection on the outbound payment provider link |
| T05 | 6 | high | Information Disclosure | Flask Monolith | Database and payment secrets leaked from environment variables |
| T06 | 6 | high | Information Disclosure | Flask Monolith -&gt; Load Balancer | Session id in Set-Cookie exposed on the backend hop |
| T07 | 6 | high | Tampering | Load Balancer -&gt; Flask Monolith | Requests modifiable on the load balancer-to-application hop |
| T08 | 6 | medium | Denial of Service | Flask Monolith | CPU exhaustion from bcrypt work on unauthenticated auth endpoints |
| T09 | 6 | medium | Denial of Service | Load Balancer | Volumetric and slow-connection flooding of the public endpoint |
| T10 | 6 | medium | Spoofing | Customer Browser | Phishing clone of the storefront harvesting credentials |
| T11 | 3 | medium | Tampering | Flask Monolith -&gt; PostgreSQL | In-transit modification of order and profile writes |
| T12 | 3 | medium | Spoofing | Flask Monolith | Session fixation because the session id is not rotated at login |
| T13 | 3 | medium | Information Disclosure | Load Balancer -&gt; Flask Monolith | Session cookie exposed on the unstated backend hop |
| T14 | 3 | medium | Elevation of Privilege | Flask Monolith | Self-assigned admin role through registration or profile binding |
| T15 | 3 | medium | Information Disclosure | PostgreSQL | Unencrypted customer data at rest and in backups |
| T16 | 3 | medium | Tampering | PostgreSQL | Direct modification of orders and password hashes through database access |
| T17 | 3 | medium | Spoofing | Payment Provider API | Forged payment authorisation accepted by the monolith |
| T18 | 3 | medium | Tampering | Load Balancer | Deprecated TLS protocol or cipher negotiable at the edge |
| T19 | 4 | medium | Repudiation | Flask Monolith | Admin actions not attributable without an audit trail |
| T20 | 4 | medium | Denial of Service | PostgreSQL | Database connection pool exhaustion from cheap requests |
| T21 | 3 | medium | Tampering | Flask Monolith | Deploy-time environment variables repointed at attacker infrastructure |
| T22 | 3 | medium | Tampering | Flask Monolith -&gt; Payment Provider API | Payment amount and API key modifiable on the provider call |
| T23 | 4 | medium | Denial of Service | Flask Monolith -&gt; Payment Provider API | Unbounded checkout attempts exhaust the merchant's payment-provider quota |
| T24 | 2 | low | Repudiation | Customer Browser | Customer denies an order placed in a shared or idle session |
| T25 | 3 | low | Information Disclosure | Flask Monolith | Account enumeration through differing registration and login responses |

### T01 - Credential stuffing against password-only customer login
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An external threat actor, with email/password pairs leaked from other breaches and no rate limiting, lockout or MFA in front of the login form, can replay those credentials against the login endpoint, which leads to account takeover of customer accounts and access to their order history and stored profiles, negatively impacting Flask Monolith.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Add per-IP and per-account rate limiting with exponential backoff and temporary lockout on /login and /register, reject passwords found in a breached-password list, require WebAuthn/TOTP MFA for any account holding the admin role, and alert on distributed low-and-slow authentication failures.

**References:** CWE-307, CWE-521, CAPEC-600

### T02 - Admin authorization bypass when a route lacks the decorator
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious customer, holding a valid account and relying on admin authorization being enforced only by a decorator that must be present on every route, can call an admin route that was added or refactored without the decorator, which leads to full administrative control over products, orders and customer profiles, negatively impacting Flask Monolith.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Enforce the admin check in a Flask blueprint-level before_request hook so every /admin route inherits it by default, add a CI test that walks url_map and fails if any /admin rule lacks the check, and re-read the role from the database on each request instead of trusting a role cached in the session.

**References:** CWE-862, CWE-285, CAPEC-1, ASVS-8.3.1

### T03 - Eavesdropping on plaintext SQL traffic to PostgreSQL
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A threat actor with a foothold on any host in the private subnet, able to sniff the plain-TCP application-to-database link, can capture SQLAlchemy traffic in clear text, which leads to disclosure of bcrypt password hashes, customer profiles and complete order history, negatively impacting PostgreSQL.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Require PostgreSQL TLS with a private-CA server certificate and sslmode=verify-full in the SQLAlchemy connect_args, reject non-TLS connections with a hostssl-only pg_hba.conf rule, and restrict the database port to the monolith's security group or network policy.

**References:** CWE-319, CWE-311, CAPEC-157

### T04 - Unspecified protection on the outbound payment provider link
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A threat actor positioned between the private subnet and the payment provider, while the design states HTTPS only for browsers and is silent on the payment link, can intercept the outbound payment call, which leads to capture of the payment API key and customer payment data, negatively impacting Payment Provider API.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Pin the provider base URL to an HTTPS endpoint, build the HTTP client with certificate verification and CA pinning enabled, assert in configuration tests that no plain-HTTP fallback exists, and send card data only through the provider's tokenisation endpoint so the monolith never holds PANs.

**References:** CWE-319, CWE-311, CAPEC-94

### T05 - Database and payment secrets leaked from environment variables
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An external threat actor able to trigger a stack trace, reach a debug endpoint or read a container spec, with the database password and payment API key present in the process environment, can recover those values, which leads to unrestricted database access and charges against the merchant's payment account, negatively impacting Flask Monolith.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Fetch both secrets at runtime from a secret manager through a short-lived workload identity (Vault agent, AWS Secrets Manager or the Kubernetes CSI driver), give the application a database role limited to its own schema, issue the payment key with the narrowest scope the provider allows and rotate it, run with Flask debug off and a generic 500 handler, and scrub environment dumps from logs and error reporting.

**References:** CWE-526, CWE-532, CWE-215

### T06 - Session id in Set-Cookie exposed on the backend hop
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The monolith returns Set-Cookie carrying the server-side session id through the load balancer, but the design states TLS only for the browser-to-load-balancer hop and never states the protocol or encryption of the load balancer-to-application hop. An attacker with a foothold in the DMZ or the application subnet (or on a mirror port) can capture session ids for every user and admin passing through and replay them for the 30-minute session lifetime.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Use HTTPS (or a mutually authenticated tunnel) on the load balancer-to-application hop, keep that segment isolated, and rotate the session id on login and privilege change so a captured id has a short, single-purpose life.

**References:** CWE-319, CWE-522, CWE-384

### T07 - Requests modifiable on the load balancer-to-application hop
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The load balancer forwards the session Cookie header, submitted credentials and all order and profile form fields to the monolith over a backend protocol the design never states, while explicitly calling out only the database link as plain TCP. Without protection on that hop, anyone positioned in the DMZ or application subnet can rewrite cookies, credentials or business values (another user's email, an order id, quantities) before the application's server-side ownership and role checks see them.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Encrypt and integrity-protect the load balancer-to-application hop, reject requests that do not arrive from the load balancer, and re-derive every business value (user, order id, price, quantity) server-side rather than trusting the submitted form.

**References:** CWE-319, CWE-345, CWE-472

### T08 - CPU exhaustion from bcrypt work on unauthenticated auth endpoints
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated external threat actor, able to post arbitrary credentials to the login and registration endpoints with no stated rate limit, can force the monolith to run an expensive bcrypt hash for every request, which leads to worker and CPU exhaustion and storefront unavailability, negatively impacting Flask Monolith.

> Design evidence: Passwords are hashed with bcrypt and a per-user salt before they are stored in the `users` table.

**Mitigation:** Rate-limit /login and /register per IP and per account at the load balancer and in Flask, run bcrypt behind a bounded worker pool or queue with a queue-depth cap, return quickly for unknown accounts without hashing, and alarm on worker CPU and p95 login latency with an autoscaling ceiling.

**References:** CWE-770, CWE-400, CAPEC-125

### T09 - Volumetric and slow-connection flooding of the public endpoint
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated external threat actor, with the public HTTPS endpoint and no stated WAF, rate limit or connection cap, can flood the load balancer with high-volume or slow connections, which leads to the storefront being unreachable for real customers, negatively impacting Load Balancer.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Front the load balancer with a CDN/WAF offering managed L3/L7 DDoS protection, per-IP rate limits and strict header/body/idle timeouts, and set autoscaling with a maximum instance cap plus billing alarms so a flood cannot scale cost without bound.

**References:** CWE-770, CWE-400, CAPEC-125, CAPEC-469

### T10 - Phishing clone of the storefront harvesting credentials
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An external threat actor, who registers a lookalike domain and copies the login page, can lure customers into submitting their email and password, which leads to the attacker holding valid credentials for the real shop, negatively impacting Customer Browser.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Publish HSTS preload and DMARC/DKIM/SPF for the shop domain, defensively register lookalike domains, and add phishing-resistant WebAuthn/passkey authentication so a phished password alone cannot authenticate.

**References:** CWE-290, CAPEC-98

### T11 - In-transit modification of order and profile writes
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A threat actor with a network position on the plaintext application-to-database path, able to inject packets inside the private subnet, can alter INSERT/UPDATE statements in flight, which leads to manipulated order totals and corrupted user records, negatively impacting PostgreSQL.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Terminate TLS on the PostgreSQL listener and force sslmode=verify-full from the monolith so injected packets fail integrity checks, and reconcile order totals against line items in a nightly integrity job that alerts on drift.

**References:** CWE-345, CWE-319, CAPEC-94

### T12 - Session fixation because the session id is not rotated at login
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An external threat actor, able to plant a session identifier in a victim's browser before sign-in, can rely on the monolith keeping the same server-side session after authentication, which leads to riding the victim's authenticated session, negatively impacting Flask Monolith.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Regenerate the session identifier server-side on every privilege change (login, logout, password change, role change) and invalidate the previous id, and require step-up re-authentication before sensitive actions such as checkout or email change.

**References:** CWE-384, CWE-613, CAPEC-61

### T13 - Session cookie exposed on the unstated backend hop
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

A threat actor with a foothold in the DMZ or on the application subnet, where HTTPS is stated only up to the load balancer, can capture the Cookie header on the load balancer-to-monolith hop, which leads to hijacking any active customer or administrator session, negatively impacting Flask Monolith.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Re-encrypt the backend hop (HTTPS listener or mTLS between the load balancer and Flask) and give the session cookie a __Host- prefix with Secure so it can never be sent over a non-TLS channel even if the hop is downgraded.

**References:** CWE-319, CWE-614, CAPEC-157

### T14 - Self-assigned admin role through registration or profile binding
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious customer, able to submit the registration or profile form and relying on request data being bound onto the user model, can add a role or is_admin field to the payload, which leads to the account being stored with the admin role and access to /admin, negatively impacting Flask Monolith.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Bind only an explicit allow-list of fields from registration and profile forms instead of the ORM model, set the role server-side to a fixed customer value on creation, reject any client-supplied role or privilege field, and add a regression test that a crafted POST cannot change the role.

**References:** CWE-915, CWE-269, CAPEC-122, ASVS-8.3.1

### T15 - Unencrypted customer data at rest and in backups
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor or anyone holding a database backup or volume snapshot, with no encryption at rest described for PostgreSQL, can read the users, orders and profiles tables directly, which leads to bulk disclosure of customer PII and password hashes, negatively impacting PostgreSQL.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Enable storage-level encryption (RDS/EBS encryption with KMS) and encrypted backups, restrict snapshot restore permissions to a break-glass role with alerting, and keep the database in a subnet whose security group admits only the monolith.

**References:** CWE-311, CWE-312

### T16 - Direct modification of orders and password hashes through database access
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor or an attacker who has obtained the database credentials from the environment, with write access to the storefront schema, can update order totals, refund flags or users.password_hash rows directly, which leads to fraudulent orders and account takeover that bypass every application check, negatively impacting PostgreSQL.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Grant the application a least-privilege database role with no DDL and no update rights on the role/audit columns, write audit rows with a separate role, enable pgaudit and ship logs off-host, and run a nightly reconciliation that recomputes order totals from line items and flags changed password hashes.

**References:** CWE-269, CWE-732, CWE-778

### T17 - Forged payment authorisation accepted by the monolith
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

A threat actor able to intercept or redirect the outbound payment call, with no TLS verification or response signature stated for the provider integration, can return a forged authorisation response, which leads to orders being marked paid without funds moving, negatively impacting Flask Monolith.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Enable TLS certificate verification and pinning on the payment HTTP client, verify a signed provider response or webhook (HMAC with a shared key or the provider's public key) before marking an order paid, and reconcile captured payments against the provider's settlement report daily.

**References:** CWE-295, CWE-345, CAPEC-94

### T18 - Deprecated TLS protocol or cipher negotiable at the edge
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An on-path external threat actor, with the load balancer's TLS protocol and cipher policy left unstated, can negotiate a deprecated protocol or cipher, which leads to readable or modifiable traffic between browser and edge, negatively impacting Load Balancer.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Pin the listener to TLS 1.2+ with a modern cipher suite, disable renegotiation and TLS compression, serve HSTS with a long max-age and includeSubDomains, and add a configuration test that asserts the security policy on every deploy.

**References:** CWE-327, CWE-326

### T19 - Admin actions not attributable without an audit trail
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious internal actor holding the admin role, with no append-only audit trail for admin actions described, can change prices, refund orders or edit customer profiles and later deny it, which leads to unprovable disputes and financial loss, negatively impacting Flask Monolith.

> Design evidence: A Flask monolith serves the storefront and the admin area.

**Mitigation:** Write an append-only audit record (separate table or log sink with write-once credentials the app role cannot delete) for every admin action and every authentication and role change, capturing actor id, timestamp, request id and before/after values, and ship it off-host in real time.

**References:** CWE-778, CWE-223

### T20 - Database connection pool exhaustion from cheap requests
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthenticated external threat actor, able to drive cheap storefront requests that each take a SQLAlchemy connection, can exhaust the application pool and PostgreSQL max_connections, which leads to the whole site failing on database timeouts, negatively impacting PostgreSQL.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Bound the SQLAlchemy pool (pool_size, max_overflow, pool_timeout) well below PostgreSQL max_connections, set statement_timeout and lock_timeout per role, put pgbouncer in transaction mode in front, and rate-limit the unauthenticated endpoints that touch the database.

**References:** CWE-770, CWE-400, CAPEC-125

### T21 - Deploy-time environment variables repointed at attacker infrastructure
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A threat actor with write access to the deployment configuration, which supplies the database credentials and payment API key as environment variables, can repoint them at an attacker-controlled database endpoint or key, which leads to bulk exfiltration of orders and profiles on the next request, negatively impacting Flask Monolith.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Store connection details and secrets in a version-controlled, peer-reviewed secret manager rather than free-form environment variables, require signed deploys with two-person approval for production configuration changes, and alert on drift between the deployed configuration and the declared baseline.

**References:** CWE-526, CWE-15

### T22 - Payment amount and API key modifiable on the provider call
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

The monolith sends the payment API key, the order amount and the customer's payment details to the third-party provider, but the design never states that this call is made over TLS with certificate validation or that the provider's answer is authenticated. An on-path attacker, or a compromised network path, can alter the amount or the referenced order before the provider processes it, or replay a captured request.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Mandate TLS with certificate validation (and pinning where the provider supports it) for provider calls, recompute the amount from the stored order at the provider interface, and verify the provider's responses and callbacks cryptographically.

**References:** CWE-319, CWE-345, CWE-472

### T23 - Unbounded checkout attempts exhaust the merchant's payment-provider quota
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Nothing in the design limits how often a user can drive the checkout path that calls the payment provider. An attacker can loop order creation to burn the merchant's provider quota or trigger provider-side rate limiting and account throttling, so genuine customers cannot pay for as long as the flood continues, long after the monolith itself has recovered.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Apply per-user and per-IP rate limits and idempotency keys on checkout, queue outbound payment calls with backoff, and alert on provider error and throttle rates.

**References:** CWE-770, CWE-799

### T24 - Customer denies an order placed in a shared or idle session
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** low · **Severity:** low

A legitimate customer, using a shared browser where the session stays valid for 30 minutes of inactivity and no re-authentication is required at checkout, can place an order and later deny having placed it, which leads to chargebacks and disputed orders, negatively impacting Flask Monolith.

> Design evidence: Sessions expire after 30 minutes of inactivity.

**Mitigation:** Require password or WebAuthn re-entry before checkout and before any email or password change, send a signed order confirmation email recording the session id and request metadata, and log order creation with actor, IP and timestamp to the append-only audit store.

**References:** CWE-778, CWE-613

### T25 - Account enumeration through differing registration and login responses
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** low · **Severity:** low

An unauthenticated external threat actor, with distinct responses for known and unknown email addresses at registration and login, can enumerate which customers hold accounts, which leads to a target list for credential stuffing and phishing, negatively impacting Flask Monolith.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Return identical responses and comparable timing for known and unknown accounts on registration, login and password reset, perform the bcrypt comparison against a dummy hash when the account does not exist, and rate-limit these endpoints per IP.

**References:** CWE-204, CWE-203

## Catalog gaps (OWASP pytm threat library)
48 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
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
| AA04 | Exploiting Trust in Client | High | Server | 22 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| AC19 | Reusing Session IDs (aka Session Replay) - ServerSide | High | Server | 60 |
| AC20 | Reusing Session IDs (aka Session Replay) - ClientSide | High | Process | 60 |
| AC23 | Credentials Disclosure | High | Dataflow | - |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| DE04 | Audit Log Manipulation | High | Datastore | 268, 93 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |

*23 more in the JSON report.*
