# Threat model (STRIDE) - d1_shop_monolith.md

## System summary
Shopfront is a Flask monolith serving a customer storefront and an admin area, reached through a load balancer over HTTPS. Customers register with email and password (bcrypt-hashed in the `users` table), get server-side sessions in HttpOnly/Secure/SameSite=Lax cookies with 30-minute idle expiry, and order ownership is checked server-side. Orders and profiles live in PostgreSQL accessed via SQLAlchemy ORM over a plain TCP link inside the private subnet; the monolith also calls the payment provider's API. Database credentials and the payment API key come from environment variables injected at deploy time.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Customer | browser user | internet |
| Admin user | privileged browser user | internet |
| Load balancer | TLS-terminating reverse proxy / load balancer | DMZ |
| Shopfront Flask monolith | web application (storefront + admin) | private subnet |
| PostgreSQL | relational database (users, profiles, orders) | private subnet |
| Server-side session store | server-side session data store | private subnet |
| Deployment secret configuration | environment-injected secrets (DB credentials, payment API key) | deployment plane |
| Payment provider API | third-party payment service | third-party |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Customer | Load balancer | credentials, session cookie, profile and order data | HTTPS | yes | yes |
| Admin user | Load balancer | admin credentials, admin session cookie, admin actions | HTTPS | yes | yes |
| Load balancer | Shopfront Flask monolith | session cookie and requests with user-supplied parameters | HTTP (scheme behind the load balancer not stated) | yes | unknown |
| Shopfront Flask monolith | PostgreSQL | credentials hash, profiles, orders, payment-related order data | plain TCP | yes | no |
| Shopfront Flask monolith | Server-side session store | session id and session state | not stated | no | unknown |
| Shopfront Flask monolith | Payment provider API | payment API key, order and payment data | HTTP API (encryption not stated) | yes | unknown |
| Payment provider API | Shopfront Flask monolith | payment results and provider responses | HTTP API response | yes | unknown |
| Deployment secret configuration | Shopfront Flask monolith | database credentials, payment API key | environment variables | yes | unknown |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Customer"]
    n1["Admin user"]
  end
  subgraph z1["DMZ"]
    n2["Load balancer"]
  end
  subgraph z2["private subnet"]
    n3["Shopfront Flask monolith"]
    n4["PostgreSQL"]
    n5["Server-side session store"]
  end
  subgraph z3["deployment plane"]
    n6["Deployment secret configuration"]
  end
  subgraph z4["third-party"]
    n7["Payment provider API"]
  end
  n0 -->|"credentials, session cookie, profile and order data (HTTPS)"| n2
  n1 -->|"admin credentials, admin session cookie, admin actions (HTTPS)"| n2
  n2 -.->|"session cookie and requests with user-supplied parameters (HTTP scheme behind the load balancer not stated)"| n3
  n3 -.->|"credentials hash, profiles, orders, payment-related order da (plain TCP)"| n4
  n3 -.->|"session id and session state (not stated)"| n5
  n3 -.->|"payment API key, order and payment data (HTTP API encryption not stated)"| n7
  n7 -.->|"payment results and provider responses (HTTP API response)"| n3
  n6 -.->|"database credentials, payment API key (environment variables)"| n3
```

**Trust boundaries:** internet | DMZ (load balancer); DMZ | private subnet (load balancer to Flask monolith); private subnet application host | PostgreSQL private subnet; internal | third-party (payment provider API); deployment/administration plane | application runtime (environment-injected secrets); unauthenticated users | authenticated users | admin role

## Assumptions
- No WAF, rate limiting, lockout, MFA or CAPTCHA is described for login/registration, so automated credential attacks are assumed unimplemented.
- The design never states that the load-balancer-to-monolith hop uses HTTPS, nor that the payment provider API is called over verified TLS, so both are treated as unknown.
- Session id rotation on login/role change and CSRF tokens are not mentioned; SameSite=Lax is the only CSRF control stated.
- Session data is assumed stored server-side without stated encryption; the store's protocol is not given, so that flow is internal and encryption-unknown.
- PostgreSQL at-rest encryption, backups and audit logging are not described, so they are treated as absent controls.
- Secret rotation, a secrets manager and least-privilege DB grants are not described; environment variables are the only stated mechanism.
- The load balancer is assumed customer-configured; provider-side infrastructure, hypervisor and platform patching are out of scope, and no spoofing/elevation threat is raised for platform internals.
- Payment provider inbound callbacks/webhooks are not described; the only modelled inbound provider interaction is the response to the monolith's outbound call.
- Categories not raised: Spoofing and Elevation of Privilege on Load balancer, PostgreSQL, Server-side session store and Deployment secret configuration (datastores face only T/I/D; the LB is a stateless TLS pass-through); Repudiation on PostgreSQL and session store (no log function stated); Denial of Service on the external Customer, Admin user and Payment provider API entities (outside our control).
- Every `/orders/<id>` request is stated to check order ownership server-side, so IDOR on order ids is treated as controlled and not reported.
- No threat identified for Customer -&gt; Load balancer (Information Disclosure): The design states that browsers reach the load balancer over HTTPS, so credentials, session cookies and profile or order data are encrypted in transit on this hop. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Customer -&gt; Load balancer (Denial of Service): Customer traffic reaches the same HTTPS load balancer whose denial-of-service threat is already modeled as T14; the design describes no separate customer-facing listener or rate-limit control to threaten independently. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Admin user -&gt; Load balancer (Tampering): The browser-to-load-balancer path is HTTPS, which provides integrity for admin credentials, cookies and admin actions in transit. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Admin user -&gt; Load balancer (Information Disclosure): The browser-to-load-balancer path is HTTPS, so admin credentials and session cookies are encrypted in transit. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Admin user -&gt; Load balancer (Denial of Service): Admin traffic uses the same HTTPS load-balancer entry point whose denial-of-service threat is already modeled as T14; the design states no separate admin listener. \[design: "Browsers reach the load balancer over HTTPS."\]
- Reason not accepted for Load balancer -&gt; Shopfront Flask monolith (Denial of Service) (no sentence of the design backs it): Forwarded traffic volume is the application-level denial-of-service threat already modeled as T13 at the monolith; the design states no separate load-balancer-to-application queue or service.
- Reason not accepted for Shopfront Flask monolith -&gt; PostgreSQL (Denial of Service) (no sentence of the design backs it): PostgreSQL availability is already modeled as T23; the plain TCP link adds no separate denial-of-service element beyond database connection exhaustion covered there.
- Reason not accepted for Deployment secret configuration -&gt; Shopfront Flask monolith (Tampering) (no sentence of the design backs it): Tampering with secret configuration is already modeled as T19; the design injects the secrets as environment variables at deploy time rather than sending them over a network protocol.
- Reason not accepted for Deployment secret configuration -&gt; Shopfront Flask monolith (Denial of Service) (no sentence of the design backs it): This path is deploy-time environment-variable injection, not a runtime service that can be independently flooded; loss of secrets is an availability consequence of the tampering already modeled as T19.
- No threat identified for Load balancer (Spoofing): Browsers reach the load balancer over HTTPS, so the load-balancer endpoint is authenticated by TLS and there is no unauthenticated load-balancer identity to spoof. \[design: "Browsers reach the load balancer over HTTPS."\]
- Reason not accepted for Load balancer (Repudiation) (no sentence of the design backs it): The load balancer only forwards traffic, while the user-facing storefront and admin actions are served by the monolith whose repudiation threat is T15; the load balancer has no user action to deny.
- Reason not accepted for Deployment secret configuration (Denial of Service) (no sentence of the design backs it): The deployment secret configuration is injected at deploy time, not a runtime service that can be independently flooded; availability loss from missing secrets is a tampering consequence already modeled as T19.

## Checks by code
- Threat evidence found verbatim in the design: 38/38.
- STRIDE per element (Microsoft SDL, 2006): 36/48 applicable (element, category) cells have a threat, 6 more were explained away by the completeness pass.
  - without a threat: Load balancer (process) - Repudiation; Deployment secret configuration (datastore) - Denial of Service; Load balancer -&gt; Shopfront Flask monolith (flow) - Denial of Service; Shopfront Flask monolith -&gt; PostgreSQL (flow) - Denial of Service; Deployment secret configuration -&gt; Shopfront Flask monolith (flow) - Tampering; Deployment secret configuration -&gt; Shopfront Flask monolith (flow) - Denial of Service
- Structural rules (Threagile-style): 14/14 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 129/130.
  - not found (invented?): CWE-840 (T08)

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Customer | 1 | · | 1 | · | · | · | 2 |
| Admin user | 1 | · | 1 | · | · | · | 2 |
| Load balancer | · | 1 | · | 1 | 1 | 1 | 4 |
| Shopfront Flask monolith | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| PostgreSQL | · | 1 | · | 1 | 1 | · | 3 |
| Server-side session store | 1 | 1 | · | 1 | 1 | · | 4 |
| Deployment secret configuration | · | 1 | · | 1 | · | · | 2 |
| Payment provider API | 1 | · | 1 | · | · | · | 2 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | critical | Spoofing | Shopfront Flask monolith | Credential stuffing and brute force against the customer login |
| T02 | 9 | critical | Spoofing | Admin user -&gt; Load balancer | Brute force or credential reuse against the exposed admin login |
| T03 | 6 | high | Information Disclosure | Shopfront Flask monolith -&gt; PostgreSQL | Eavesdropping on the plaintext application-to-database link |
| T04 | 6 | high | Elevation of Privilege | Shopfront Flask monolith | Role escalation to admin through unvalidated profile or registration fields |
| T05 | 6 | high | Information Disclosure | Shopfront Flask monolith | Payment API key and database credentials exposed from environment variables |
| T06 | 6 | high | Spoofing | Payment provider API | Forged payment confirmations accepted from an unverified payment provider endpoint |
| T07 | 6 | high | Information Disclosure | Deployment secret configuration -&gt; Shopfront Flask monolith | Plaintext secret capture while credentials are injected into the runtime |
| T08 | 6 | high | Tampering | Shopfront Flask monolith | Client-side tampering with order price or quantity at checkout |
| T09 | 6 | high | Tampering | Load balancer -&gt; Shopfront Flask monolith | Cleartext backend hop allows request alteration |
| T10 | 6 | high | Tampering | Shopfront Flask monolith -&gt; Payment provider API | Payment request tampering on unstated encrypted API path |
| T11 | 6 | high | Information Disclosure | Payment provider API -&gt; Shopfront Flask monolith | Payment responses exposed on unstated encrypted return path |
| T12 | 3 | high | Tampering | Load balancer | Load balancer configuration or traffic can be tampered with |
| T13 | 6 | high | Information Disclosure | Load balancer | TLS termination exposes plaintext customer data at the load balancer |
| T14 | 3 | high | Elevation of Privilege | Load balancer | Load balancer compromise grants private-subnet reach |
| T15 | 6 | high | Tampering | Server-side session store | Session state tampering enables privilege changes |
| T16 | 6 | high | Denial of Service | Server-side session store | Session store outage or exhaustion invalidates all sessions |
| T17 | 6 | high | Information Disclosure | Deployment secret configuration | Secrets exposed through environment variables |
| T18 | 9 | high | Spoofing | Customer | Customer account takeover through password-only authentication |
| T19 | 6 | high | Repudiation | Admin user | Admin actions lack an audit trail |
| T20 | 4 | medium | Information Disclosure | Load balancer -&gt; Shopfront Flask monolith | Capture of session cookies on the unencrypted load-balancer-to-application hop |
| T21 | 4 | medium | Spoofing | Server-side session store | Session fixation because the session id is not rotated at login |
| T22 | 3 | medium | Tampering | Shopfront Flask monolith -&gt; PostgreSQL | Alteration of database records over the plaintext SQL link |
| T23 | 4 | medium | Information Disclosure | Shopfront Flask monolith -&gt; Payment provider API | Payment data and API key sent to the payment provider without stated transport protection |
| T24 | 6 | medium | Denial of Service | Shopfront Flask monolith | Login endpoint used for bcrypt-driven resource exhaustion |
| T25 | 6 | medium | Denial of Service | Load balancer | Denial of service against the public load balancer |
| T26 | 4 | medium | Repudiation | Shopfront Flask monolith | Admin actions not attributable because no audit trail is described |
| T27 | 3 | medium | Information Disclosure | Server-side session store | Session records readable by an insider enabling impersonation |
| T28 | 4 | medium | Information Disclosure | PostgreSQL | Database contents and backups readable at rest |
| T29 | 4 | medium | Spoofing | Admin user | Admin credential phishing bypasses password and role checks |
| T30 | 3 | medium | Tampering | Deployment secret configuration | Payment API key or database credentials altered in the deployment configuration |
| T31 | 4 | medium | Tampering | Payment provider API -&gt; Shopfront Flask monolith | Replayed payment provider response accepted as a new authorisation |
| T32 | 4 | medium | Denial of Service | Shopfront Flask monolith -&gt; Payment provider API | Payment provider dependency exhausts checkout workers |
| T33 | 4 | medium | Denial of Service | Payment provider API -&gt; Shopfront Flask monolith | Slow payment provider responses exhaust request handling |
| T34 | 2 | medium | Repudiation | Payment provider API | Payment provider can deny a transaction result |
| T35 | 2 | low | Tampering | Customer -&gt; Load balancer | Cross-site request forgery through top-level GET navigation |
| T36 | 2 | low | Tampering | PostgreSQL | Insider tampering with orders and profiles via direct database access |
| T37 | 2 | low | Denial of Service | PostgreSQL | Connection or disk exhaustion against PostgreSQL |
| T38 | 2 | low | Repudiation | Customer | Customer denies placing an order |

### T01 - Credential stuffing and brute force against the customer login
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** critical

An unauthenticated internet attacker with a credential list and no lockout, rate limit or MFA in the design can submit unlimited login attempts against customer accounts, leading to account takeover and access to those customers' profiles and orders held in PostgreSQL.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Add per-account and per-IP throttling with exponential backoff on login and registration, lockout after N failures, breached-password screening, and optional TOTP MFA for customers.

**References:** CWE-307, CWE-521, CAPEC-49, ASVS-2.2.1

### T02 - Brute force or credential reuse against the exposed admin login
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** critical

An external attacker with no lockout, rate limit or MFA gate on the admin sign-in path can brute force or reuse leaked admin credentials against the exposed admin area, leading to full control of orders, profiles and pricing on the storefront.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Require phishing-resistant MFA (WebAuthn) for admin sign-in, restrict admin access by network policy or VPN, throttle and lock admin accounts, and alert on failed admin logins.

**References:** CWE-307, CWE-308, CAPEC-49, CAPEC-98, ASVS-2.2.1

### T03 - Eavesdropping on the plaintext application-to-database link
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A network attacker able to sniff the private subnet with the plain TCP database session can read password hashes, profiles, orders and payment-related order data, leading to mass disclosure of customer PII and credential material stored in PostgreSQL.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Enforce TLS on the SQLAlchemy connection string with server certificate verification (sslmode=verify-full), or place the monolith and database in one isolated security group with mesh mTLS, and alert on plaintext connections.

**References:** CWE-319, CWE-311, CAPEC-94, ASVS-6.2.1

### T04 - Role escalation to admin through unvalidated profile or registration fields
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A registered customer with a valid session can submit extra fields such as role=admin to profile or registration routes if ORM objects are populated from request data, leading to full administrative access over orders, profiles and admin pages.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Whitelist assignable fields explicitly, never bind request form/JSON into ORM models, keep roles in an admin-managed table changed only through an audited workflow, and assert role is never self-assignable.

**References:** CWE-915, CWE-269, CAPEC-1, ASVS-4.1.1

### T05 - Payment API key and database credentials exposed from environment variables
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who gains code execution, a Flask debug traceback or process-environment access on the app host can read the environment variables holding the payment key and DB credentials, leading to impersonation of the shop at the payment provider and full database access.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Fetch secrets from a managed secrets manager using a scoped workload identity, disable debug mode and exception dumps in production, scrub the environment from error reports, and use least-privilege database users with automatic key rotation.

**References:** CWE-522, CWE-214, CWE-532, CAPEC-37, ASVS-6.4.1

### T06 - Forged payment confirmations accepted from an unverified payment provider endpoint
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who controls DNS, a proxy or a compromised provider endpoint, with no stated signature verification of payment responses, can return a forged 'paid' result that the monolith accepts, leading to unshipped goods or falsely settled orders recorded in PostgreSQL.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Verify provider TLS certificates and hostnames, validate the provider's signed transaction reference and amount server-side, reconcile every order against the provider's settlement report before fulfilment, and reject unsigned responses.

**References:** CWE-345, CWE-295, CAPEC-89, ASVS-6.2.1

### T07 - Plaintext secret capture while credentials are injected into the runtime
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An internal actor or co-tenant process on the deployment plane with read access to injected environment variables can capture the plaintext database credentials and payment API key as they are injected, leading to direct database access and fraudulent payment calls outside the monolith's controls.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Inject short-lived secrets at runtime from a vault via workload identity instead of plain environment blocks, restrict deployment-plane read access, and rotate any secret exposed in process metadata.

**References:** CWE-522, CWE-526, CAPEC-37, ASVS-6.4.1

### T08 - Client-side tampering with order price or quantity at checkout
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A customer with a valid session and control of the checkout request can alter price, quantity or total fields if the monolith persists client-supplied amounts, leading to underpayment and corrupted order records in PostgreSQL.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Recalculate prices, discounts and totals server-side from the catalogue at order creation, accept only product ids and quantities from the client, and compare the server total with the provider's authorised amount before fulfilment.

**References:** CWE-472, CWE-840, CAPEC-10, ASVS-4.1.1

### T09 - Cleartext backend hop allows request alteration
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

TLS terminates at the load balancer and the design does not state that the load-balancer-to-monolith hop is encrypted; an attacker with access to that path could modify user-supplied parameters or the session cookie before the monolith processes it.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Encrypt the load-balancer-to-application hop with TLS or mTLS, validate forwarded-header integrity, and enforce network policy limiting who can reach the monolith.

**References:** CWE-319, CWE-345, CAPEC-94

### T10 - Payment request tampering on unstated encrypted API path
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The application sends the payment API key, order data and payment data to the provider over an API whose encryption is not stated; an on-path attacker could alter amounts, order references or payment status in transit.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Require TLS with certificate validation for all payment API calls, sign sensitive payment requests, and verify signed provider responses.

**References:** CWE-319, CWE-345

### T11 - Payment responses exposed on unstated encrypted return path
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Payment results and provider responses return over an API whose encryption is not stated; an attacker on that path could read payment status, order references or other payment-related data.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Require TLS with certificate validation for provider responses, minimize sensitive data in responses, and avoid logging payment payloads.

**References:** CWE-319, CWE-311

### T12 - Load balancer configuration or traffic can be tampered with
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** high

The load balancer terminates TLS and forwards requests, but the design states no configuration integrity, least-privilege administration or mutual authentication to the monolith; a compromised or misconfigured load balancer can redirect or alter traffic.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Use immutable infrastructure and signed configuration, restrict administrative access, and authenticate the load balancer to the monolith with mTLS.

**References:** CWE-345, CWE-494, CWE-269

### T13 - TLS termination exposes plaintext customer data at the load balancer
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The load balancer terminates HTTPS, so credentials, session cookies and profile or order data exist in plaintext in its memory; the design states no prohibition on payload logging, no memory protection and no core-dump restriction.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Disable payload logging and core dumps, harden and isolate the load balancer, restrict memory access, and minimize the plaintext data handled at TLS termination.

**References:** CWE-311, CWE-316, CWE-532

### T14 - Load balancer compromise grants private-subnet reach
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** high

An attacker who compromises the load balancer gains a trusted position from which to reach the monolith and, because the database link is plain TCP inside the private subnet, potentially observe or attack internal traffic.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Segment the load balancer from the application subnet, apply least-privilege egress rules, and require authenticated encrypted connections to internal services.

**References:** CWE-269, CWE-284

### T15 - Session state tampering enables privilege changes
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A signed-in user's server-side session is stored and retrieved by the monolith; if an attacker can modify session state such as the user id or role in the store, the application may accept escalated privileges.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Integrity-protect session records, enforce strict access control on the session store, and re-check authorization from trusted server-side data on each request.

**References:** CWE-345, CWE-565

### T16 - Session store outage or exhaustion invalidates all sessions
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** high · **Severity:** high

Because every signed-in user depends on the server-side session store, exhausting or taking down that store can force logouts and block authenticated storefront and admin use.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Provide redundant or highly available session storage, enforce resource limits, and design graceful degradation for session-store outages.

**References:** CWE-400, CWE-770

### T17 - Secrets exposed through environment variables
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Database credentials and the payment API key are read from environment variables injected at deploy time; environment variables can be exposed through process inspection, crash dumps or deployment tooling, giving an attacker direct access to the database and payment API.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Use a dedicated secret manager with short-lived credentials, restrict process and deployment access, disable crash dumps, and avoid exposing secrets in environment variables where possible.

**References:** CWE-526, CWE-312

### T18 - Customer account takeover through password-only authentication
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

Customers register with an email and a password; without MFA, lockout or breached-password checks stated, an attacker can use credential stuffing or password reuse to impersonate a customer.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Offer MFA, apply rate limiting and account lockout, screen passwords against breach lists, and detect anomalous login patterns.

**References:** CWE-307, CWE-522, CWE-287

### T19 - Admin actions lack an audit trail
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** high · **Severity:** high

Admin routes are protected by a role decorator, but the design states no audit logging of admin actions; an admin can deny having made a change and the organization cannot reconstruct who did what.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Write append-only, tamper-evident audit logs for all admin actions with actor identity, timestamp and changed resource.

**References:** CWE-778, CWE-117

### T20 - Capture of session cookies on the unencrypted load-balancer-to-application hop
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A network attacker with a position between the load balancer and the monolith can sniff backend requests because the hop behind the load balancer is not stated as TLS, leading to theft of session cookies and takeover of customer and admin sessions.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Re-encrypt backend traffic (HTTPS from the load balancer to the monolith) or terminate TLS at the application, and mark the session cookie __Host- prefixed with HttpOnly, Secure and SameSite.

**References:** CWE-319, CWE-522, CAPEC-102, ASVS-6.2.1

### T21 - Session fixation because the session id is not rotated at login
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who plants a known session id in a victim's browser before login, with no stated rotation of the server-side session at authentication or role change, can reuse that id afterwards, leading to impersonation of customer or admin sessions.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Regenerate the session id on login, password change and privilege change, delete the old record, and enforce idle and absolute expiry server-side on every lookup.

**References:** CWE-384, CWE-613, CAPEC-61, ASVS-3.2.1

### T22 - Alteration of database records over the plaintext SQL link
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A network attacker on the plain TCP database path with no integrity protection can inject or rewrite SQL session traffic, leading to falsified order status, changed prices or persistent tampering with profiles and orders in PostgreSQL.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Require TLS on the database connection with certificate verification, restrict the database port to the application security group, and monitor for unexpected database peers.

**References:** CWE-345, CWE-319, CAPEC-94, ASVS-6.2.1

### T23 - Payment data and API key sent to the payment provider without stated transport protection
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker on the path to the third-party endpoint, where HTTPS and certificate validation for the payment call are not stated, can intercept the payment API key and order payment data, leading to fraudulent charges and disclosure of customer payment details.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Call the provider only over HTTPS with certificate and hostname verification in the HTTP client, pin the provider host, and use provider-hosted tokenisation instead of sending raw card data.

**References:** CWE-295, CWE-319, CAPEC-94, ASVS-6.2.1

### T24 - Login endpoint used for bcrypt-driven resource exhaustion
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated attacker who submits a high volume of login and registration requests with no stated concurrency limit can force many bcrypt verifications per second, leading to CPU saturation of the monolith and storefront unavailability for all customers.

> Design evidence: Passwords are hashed with bcrypt and a per-user salt before they are stored in the `users` table.

**Mitigation:** Cap bcrypt cost at a measured value, apply request rate limits and 429 shedding at the load balancer, and run password verification in bounded worker processes with queue limits.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-2.2.1

### T25 - Denial of service against the public load balancer
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An external attacker on the internet with no WAF, connection limit or traffic shaping described in front of the load balancer can flood it with requests, leading to the storefront and admin area being unavailable to customers.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Front the load balancer with a managed DDoS/WAF service and per-IP rate limits, set connection and request-size limits on the listener, and configure health-check failover across zones.

**References:** CWE-770, CWE-400, CAPEC-125, CAPEC-469, ASVS-13.1.1

### T26 - Admin actions not attributable because no audit trail is described
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious or careless admin with a valid admin session can change orders, profiles or pricing and later deny it because the design describes only a role decorator and no immutable audit log of admin actions, leading to unprovable disputes over orders and customer data.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Emit an append-only audit record for every admin route (actor id, route, target object, before/after values, source IP) to a write-once store with separate credentials, and alert on anomalous admin activity.

**References:** CWE-778, CWE-117, CAPEC-93, ASVS-16.3.3

### T27 - Session records readable by an insider enabling impersonation
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An internal actor or compromised host process with access to the server-side session data, where no encryption or access restriction is stated, can read active session identifiers, leading to impersonation of customer and admin sessions.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Store only hashed, high-entropy session ids, restrict store access to the application identity, encrypt session data at rest, and invalidate sessions on logout and on idle expiry.

**References:** CWE-311, CWE-522, CAPEC-593, ASVS-3.2.1

### T28 - Database contents and backups readable at rest
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who obtains a volume snapshot, backup file or read-only credential, with no encryption at rest or restore-access control described, can copy password hashes, profiles and orders, leading to offline cracking and mass PII disclosure.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Enable storage and backup encryption with customer-managed keys, restrict snapshot restore to a break-glass role, and give the monolith a least-privilege user without DDL or backup rights.

**References:** CWE-311, CWE-916, CAPEC-497, ASVS-6.1.1

### T29 - Admin credential phishing bypasses password and role checks
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An external attacker who lures an admin to a cloned admin sign-in page can steal the admin's email and password, leading to full administrative control of the storefront because no phishing-resistant factor is stated for the admin role.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Require WebAuthn/passkey MFA for admin accounts, restrict `/admin` to a management network, and alert on new-device or new-ASN admin logins.

**References:** CWE-308, CWE-287, CAPEC-98, ASVS-2.4.1

### T30 - Payment API key or database credentials altered in the deployment configuration
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A privileged internal actor or a compromised CI pipeline that can change injected environment variables can point the payment API key or DB credentials at attacker-controlled values, leading to diversion of payments and exposure of customer data.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Store secrets in a secrets manager with signed, reviewed deployments, restrict who may change deployment variables, and alert on secret-value or provider-endpoint changes.

**References:** CWE-522, CWE-345, CAPEC-639, ASVS-6.4.1

### T31 - Replayed payment provider response accepted as a new authorisation
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who can capture or replay a genuine provider response, with no stated replay protection or message signing on the inbound payment result, can have the monolith re-apply an old authorisation, leading to duplicate fulfilment and mismatched settled orders in PostgreSQL.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Process each provider transaction reference exactly once with an idempotency key, verify signed webhook/response payloads against the provider's public key, reject responses with stale timestamps or nonces, and reconcile against settlement reports.

**References:** CWE-294, CWE-345, CAPEC-60, ASVS-6.2.1

### T32 - Payment provider dependency exhausts checkout workers
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The monolith calls the payment provider API on the checkout path and the design states no timeout, retry cap or circuit breaker; an outage or rate-limit response can consume application workers and make checkout unavailable.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Set strict connect and read timeouts, use circuit breakers and bounded retries, and decouple payment confirmation from the synchronous request path.

**References:** CWE-400, CWE-770

### T33 - Slow payment provider responses exhaust request handling
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The return path from the payment provider is consumed by the monolith without stated response-size or time limits; slow or oversized provider responses could tie up application workers and block checkout for other users.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Enforce response-size limits, read timeouts and circuit breakers for provider responses, and isolate payment processing from request workers.

**References:** CWE-400, CWE-770

### T34 - Payment provider can deny a transaction result
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** medium

The application relies on payment provider responses but the design states no signed receipts, nonces or idempotency keys; the provider or an intermediary can later dispute what result was returned.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Verify signed provider receipts or webhooks, use idempotency keys, and reconcile payment records independently.

**References:** CWE-345, CWE-778

### T35 - Cross-site request forgery through top-level GET navigation
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker who hosts a page that triggers a top-level GET navigation to a state-changing storefront route can have the victim's SameSite=Lax cookie sent along, leading to unauthorised changes to the victim's profile or orders because no anti-CSRF token is described.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Use per-request synchroniser CSRF tokens on all state-changing forms, allow state changes only on POST/PUT/DELETE, and reject state-changing GET handlers.

**References:** CWE-352, CAPEC-62, ASVS-3.5.1

### T36 - Insider tampering with orders and profiles via direct database access
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A malicious internal actor holding database credentials taken from the environment can update order totals, statuses or profiles directly, bypassing the monolith's ownership check, leading to financial loss and corrupted customer records.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Grant the application role only required DML rights, keep human and application credentials separate, enable pgaudit on the users and orders tables, and reconcile order totals with provider reports daily.

**References:** CWE-269, CWE-778, CAPEC-563, ASVS-4.1.1

### T37 - Connection or disk exhaustion against PostgreSQL
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker who drives the unauthenticated storefront into opening many database sessions, with no pooling limit stated, can exhaust PostgreSQL connection slots or fill its disk, leading to storefront outage for all users.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Bound the SQLAlchemy pool (pool_size, max_overflow, timeouts) behind a connection proxy, set statement and request timeouts, and alert on connection and disk thresholds.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-13.1.1

### T38 - Customer denies placing an order
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** low · **Severity:** low

A customer with a valid session can place or cancel an order and later deny it because the design describes no attributable order history or confirmation record, leading to disputed charges and chargebacks against the shop.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Record an immutable order event trail (session id, timestamp, IP, itemised total, provider transaction reference) retained per financial-record policy, and email a signed confirmation.

**References:** CWE-778, CWE-117, CAPEC-93, ASVS-16.3.3

## Catalog gaps (OWASP pytm threat library)
21 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC06 | Using Malicious Files | Very High | Server | 17 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP05 | Command Line Execution through SQL Injection | Very High | Server | 108 |
| INP06 | SQL Injection through SOAP Parameter Tampering | Very High | Server | 110 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AA03 | Exploitation of Trusted Credentials | High | Server | 21 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| INP03 | Server Side Include (SSI) Injection | High | Server | 101 |
| INP04 | HTTP Request Splitting | High | Server | 105 |
| INP08 | Format String Injection | High | Lambda, Process, Server | 135 |
| INP09 | LDAP Injection | High | Server | 136 |
| INP11 | Relative Path Traversal | High | Server | 139 |
| INP16 | PHP Remote File Inclusion | High | Server | 193 |
| INP28 | XSS Targeting URI Placeholders | High | Server, Process | 244 |
| INP34 | SOAP Array Overflow | High | Server | 256 |
| INP37 | HTTP Request Smuggling | High | Server | 33 |
| SC04 | XSS Using Alternate Syntax | High | Server | 199 |
| SC05 | Removing Important Client Functionality | High | Server | - |
