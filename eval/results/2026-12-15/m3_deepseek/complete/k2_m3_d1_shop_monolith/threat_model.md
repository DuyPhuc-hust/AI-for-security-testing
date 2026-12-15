# Threat model (STRIDE) - d1_shop_monolith.md

## System summary
Shopfront is a Flask monolith that serves both the customer storefront and the admin area from the same application. Customers register with email and password (bcrypt + per-user salt) and get server-side sessions carried in HttpOnly/Secure/SameSite=Lax cookies with a 30-minute idle timeout. Orders and profiles live in PostgreSQL behind SQLAlchemy, object ownership is checked per /orders/&lt;id&gt; request and every /admin route is gated by an admin-role decorator. Browsers reach a load balancer over HTTPS; the app reaches PostgreSQL over a plain TCP link in the private subnet and the payment provider's API over the internet. Database credentials and the payment API key are injected as environment variables at deploy time. There is no described WAF, rate limiting, MFA, CSRF protection, audit logging or internal TLS.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Customer Browser | web browser used by customers and store administrators | internet |
| Load Balancer | public HTTPS load balancer / TLS termination | DMZ |
| Flask Web Application | Flask monolith serving storefront and /admin | internal |
| Session Store | server-side session storage (service or table holding session id and session data) | internal |
| PostgreSQL Database | relational database holding users, profiles and orders | data tier (private subnet) |
| Payment Provider API | third-party payment processing API | third-party |
| Deploy-Time Environment Variables | runtime process environment injected at deploy time holding secrets | control plane / deploy platform |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Customer Browser | Load Balancer | credentials, session cookie, profile and order data, admin requests | HTTPS | yes | yes |
| Load Balancer | Customer Browser | session cookie, order history, profile data, admin pages | HTTPS | yes | yes |
| Load Balancer | Flask Web Application | HTTP request including session cookie, credentials and form/order data | HTTP (internal hop, unspecified in design) | yes | unknown |
| Flask Web Application | Session Store | session id and session contents (user id, possibly role) | in-process call / cache protocol (unspecified) | no | unknown |
| Flask Web Application | PostgreSQL Database | SQL queries and result sets containing PII, order data and bcrypt password hashes; database credentials | plain TCP (PostgreSQL wire protocol) | yes | no |
| Flask Web Application | Payment Provider API | payment API key, order amount and payment details | HTTPS | yes | unknown |
| Deploy-Time Environment Variables | Flask Web Application | database credentials and payment API key | process environment at deploy/start | yes | unknown |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Customer Browser"]
  end
  subgraph z1["DMZ"]
    n1["Load Balancer"]
  end
  subgraph z2["internal"]
    n2["Flask Web Application"]
    n3["Session Store"]
  end
  subgraph z3["data tier private subnet"]
    n4["PostgreSQL Database"]
  end
  subgraph z4["third-party"]
    n5["Payment Provider API"]
  end
  subgraph z5["control plane / deploy platform"]
    n6["Deploy-Time Environment Variables"]
  end
  n0 -->|"credentials, session cookie, profile and order data, admin r (HTTPS)"| n1
  n1 -->|"session cookie, order history, profile data, admin pages (HTTPS)"| n0
  n1 -.->|"HTTP request including session cookie, credentials and form/ (HTTP internal hop, unspecified in design)"| n2
  n2 -.->|"session id and session contents user id, possibly role (in-process call / cache protocol unspecified)"| n3
  n2 -.->|"SQL queries and result sets containing PII, order data and b (plain TCP PostgreSQL wire protocol)"| n4
  n2 -.->|"payment API key, order amount and payment details (HTTPS)"| n5
  n6 -.->|"database credentials and payment API key (process environment at deploy/start)"| n2
```

**Trust boundaries:** Internet | DMZ (Customer Browser -&gt; Load Balancer); DMZ | Internal application tier (Load Balancer -&gt; Flask Web Application); Application tier | Data tier (Flask Web Application -&gt; PostgreSQL Database, Session Store); Internal | Third-party (Flask Web Application -&gt; Payment Provider API); Deploy/control plane | Runtime (Deploy-Time Environment Variables -&gt; Flask Web Application)

## Assumptions
- The design says only 'A signed-in user gets a server-side session'; where that store lives, how it is reached and whether it is authenticated or encrypted is not stated, so it is modelled as a separate internal datastore reachable from the app tier.
- The load-balancer-to-Flask hop is assumed to be plain HTTP because the design names HTTPS only for the browser-to-load-balancer leg; if internal TLS is configured there, T17 does not apply.
- Payment provider calls are assumed to use HTTPS but with no described certificate pinning or verification policy, so interception/impersonation is modelled (T11, T18).
- No logging or audit component appears anywhere in the design, so all Repudiation threats rest on that omission rather than on a described log.
- No WAF, CDN, rate limiting, account lockout or MFA is described, so authentication and denial-of-service threats assume their absence.
- The admin 'role' is assumed to be a column on the users table; whether authorization reads it from the session or from PostgreSQL on each request is not stated.
- SQL injection against the Flask Web Application is ruled out for all ORM-mapped queries because 'Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.' Any raw text()/execute() usage would invalidate this.
- Offline cracking of dumped password hashes is not raised as its own threat: bcrypt with a per-user salt makes recovery slow and costly, so the impact of a hash disclosure is bounded.
- Cookie theft through cross-site scripting is treated as reduced rather than eliminated by HttpOnly/Secure/SameSite=Lax; output encoding and Content-Security-Policy are not described, so stored XSS itself is out of scope for this model.
- Cloud provider control plane, hypervisor and managed load-balancer internals are out of scope (shared responsibility); only customer-controlled configuration (listeners, TLS policy, IAM, database roles, secrets) is modelled.
- Customer Browser is an external entity, so only Spoofing and Repudiation apply to it; those are covered by T01 (authentication of the human behind the browser) and T15/T21 (audit and payment evidence).
- Payment Provider API is an external entity, so only Spoofing and Repudiation apply (T11, T21); no Tampering/DoS threat is raised because the merchant does not control the provider's infrastructure.
- Load Balancer Repudiation is not modelled separately: the design does not say whether balancer access logs are enabled, retained or tamper-evident, and no customer-controlled audit requirement is described.
- Reason not accepted for Customer Browser (Spoofing) (no sentence of the design backs it): The browser is not trusted for identity; order ownership is checked on the server against the signed-in user.
- Reason not accepted for Customer Browser (Repudiation) (no sentence of the design backs it): The browser is not an accountable principal; user actions are attributed to the server-side session rather than to client-side state.
- No threat identified for Customer Browser -&gt; Load Balancer (Tampering): The browser-to-load-balancer flow is HTTPS, which protects the request from modification in transit. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Customer Browser -&gt; Load Balancer (Information Disclosure): The browser-to-load-balancer flow is HTTPS, which protects credentials and session cookies from eavesdropping in transit. \[design: "Browsers reach the load balancer over HTTPS."\]
- Reason not accepted for Customer Browser -&gt; Load Balancer (Denial of Service) (no sentence of the design backs it): The flow ends at the load balancer, which is the resource that absorbs a flood; the flow itself has no separate capacity to exhaust.
- No threat identified for Load Balancer -&gt; Customer Browser (Tampering): The response direction uses the same HTTPS connection, so response data is protected from modification in transit. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Load Balancer -&gt; Customer Browser (Information Disclosure): The response direction uses HTTPS, so session cookies, order history and profile data are protected from eavesdropping in transit. \[design: "Browsers reach the load balancer over HTTPS."\]
- Reason not accepted for Load Balancer -&gt; Customer Browser (Denial of Service) (no sentence of the design backs it): The response path is not a separate service endpoint with its own capacity; denial of service is a threat to the load balancer, not to the return flow.
- Reason not accepted for Load Balancer -&gt; Flask Web Application (Denial of Service) (no sentence of the design backs it): The internal hop is a request-forwarding path; resource exhaustion occurs at the load balancer or Flask, not on the flow itself.
- Reason not accepted for Flask Web Application -&gt; PostgreSQL Database (Denial of Service) (no sentence of the design backs it): A database wire-protocol flow has no independent service capacity; denial of service targets PostgreSQL or Flask, not the flow itself.
- No threat identified for Deploy-Time Environment Variables -&gt; Flask Web Application (Tampering): The secrets are injected into the Flask process environment at deploy/start, so there is no separate network transit that can be tampered with. \[design: "Database credentials and the payment API key are read from environment variables injected at deploy time."\]
- No threat identified for Deploy-Time Environment Variables -&gt; Flask Web Application (Information Disclosure): The secrets are read directly into the process environment rather than sent over a network flow, so there is no separate transit to eavesdrop on. \[design: "Database credentials and the payment API key are read from environment variables injected at deploy time."\]
- Reason not accepted for Deploy-Time Environment Variables -&gt; Flask Web Application (Denial of Service) (no sentence of the design backs it): Deploy-time injection is not a separate service flow; loss or corruption of the variables is an availability threat to the environment variable store.

## Checks by code
- Threat evidence found verbatim in the design: 31/31.
- STRIDE per element (Microsoft SDL, 2006): 30/43 applicable (element, category) cells have a threat, 6 more were explained away by the completeness pass.
  - without a threat: Customer Browser (external) - Spoofing; Customer Browser (external) - Repudiation; Customer Browser -&gt; Load Balancer (flow) - Denial of Service; Load Balancer -&gt; Customer Browser (flow) - Denial of Service; Load Balancer -&gt; Flask Web Application (flow) - Denial of Service; Flask Web Application -&gt; PostgreSQL Database (flow) - Denial of Service; Deploy-Time Environment Variables -&gt; Flask Web Application (flow) - Denial of Service
- Structural rules (Threagile-style): 8/9 met.
  - unencrypted-communication (CWE-319) on Deploy-Time Environment Variables -&gt; Flask Web Application: expected a Information Disclosure or Tampering threat; the flow carries database credentials and payment API key and the design does not say if it is encrypted
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 74/74.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Customer Browser | · | · | · | · | · | · | **none** |
| Load Balancer | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| Flask Web Application | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| Session Store | · | 1 | · | 1 | 1 | · | 3 |
| PostgreSQL Database | · | 1 | · | 1 | 1 | · | 3 |
| Payment Provider API | 1 | · | 1 | · | · | · | 2 |
| Deploy-Time Environment Variables | · | 1 | · | 1 | 1 | · | 3 |

**Still unaddressed after the completeness pass:** Customer Browser; Customer Browser -&gt; Load Balancer; Load Balancer -&gt; Customer Browser; Deploy-Time Environment Variables -&gt; Flask Web Application

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | high | Spoofing | Flask Web Application | Credential stuffing against email/password login |
| T02 | 6 | high | Information Disclosure | Deploy-Time Environment Variables | Database credentials and payment API key exposed in process environment |
| T03 | 6 | high | Information Disclosure | Flask Web Application -&gt; PostgreSQL Database | Customer PII, orders and password hashes sniffable on the plaintext database link |
| T04 | 6 | high | Tampering | PostgreSQL Database | Over-privileged application database role allows tampering with users and orders |
| T05 | 6 | high | Information Disclosure | Session Store | Live session identifiers readable from the session store |
| T06 | 6 | high | Information Disclosure | Flask Web Application | Missing object-level authorization outside /orders/&lt;id&gt; |
| T07 | 6 | high | Elevation of Privilege | Flask Web Application | Session fixation because the session id is not rotated at login |
| T08 | 6 | high | Tampering | Load Balancer -&gt; Flask Web Application | Internal HTTP hop exposes requests to tampering |
| T09 | 6 | high | Tampering | Flask Web Application -&gt; PostgreSQL Database | Plain TCP database link allows query or result tampering |
| T10 | 6 | high | Tampering | Flask Web Application -&gt; Payment Provider API | Payment API call lacks stated integrity validation |
| T11 | 3 | high | Information Disclosure | Load Balancer | TLS termination exposes plaintext traffic at the load balancer |
| T12 | 3 | high | Elevation of Privilege | Load Balancer | Load balancer compromise gives internal foothold |
| T13 | 6 | high | Information Disclosure | PostgreSQL Database | Direct database access exposes PII and password hashes |
| T14 | 6 | high | Tampering | Deploy-Time Environment Variables | Deploy-time secrets can be altered by deploy access |
| T15 | 4 | medium | Tampering | Flask Web Application | Cross-site request forgery on state-changing routes |
| T16 | 6 | medium | Denial of Service | Flask Web Application | CPU exhaustion through bcrypt work on unauthenticated login |
| T17 | 6 | medium | Denial of Service | Load Balancer | Volumetric denial of service against the public load balancer |
| T18 | 4 | medium | Spoofing | Payment Provider API | Impersonation of the payment provider on the outbound API call |
| T19 | 4 | medium | Tampering | Session Store | Session records writable by an attacker on the internal network |
| T20 | 4 | medium | Denial of Service | Session Store | Session store exhaustion logging out the whole user base |
| T21 | 4 | medium | Denial of Service | PostgreSQL Database | PostgreSQL connection pool exhaustion via expensive request floods |
| T22 | 4 | medium | Repudiation | Flask Web Application | No audit trail for admin and order-changing actions |
| T23 | 4 | medium | Spoofing | Flask Web Application -&gt; PostgreSQL Database | Rogue PostgreSQL server capturing credentials on the unauthenticated TCP link |
| T24 | 4 | medium | Information Disclosure | Load Balancer -&gt; Flask Web Application | Session cookies and credentials on a cleartext load-balancer-to-application hop |
| T25 | 3 | medium | Information Disclosure | Flask Web Application -&gt; Payment Provider API | Payment API key and order data exposed in transit to the provider |
| T26 | 3 | medium | Tampering | Load Balancer | HTTP request smuggling or header manipulation at the load balancer |
| T27 | 4 | medium | Repudiation | Load Balancer | No load balancer audit trail for requests |
| T28 | 4 | medium | Denial of Service | Deploy-Time Environment Variables | Missing or invalid deploy-time secrets prevent startup |
| T29 | 4 | medium | Denial of Service | Flask Web Application -&gt; Payment Provider API | Payment provider outage blocks checkout |
| T30 | 1 | low | Spoofing | Load Balancer | Client identity spoofing via forwarded headers at the load balancer |
| T31 | 2 | low | Repudiation | Payment Provider API | Payment disputes with no signed provider record to reconcile against |

### T01 - Credential stuffing against email/password login
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An unauthenticated external attacker with network access to the login form can replay breached credential lists against customer and admin accounts because the design specifies only an email and a password with no MFA, lockout or rate limiting, leading to account takeover and unauthorised access to orders, profiles and the admin area.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Add per-account and per-source-IP rate limiting with progressive lockout on the /login route (Flask-Limiter), require TOTP/WebAuthn MFA for any account holding the admin role, and screen passwords against a breached-password list at registration and login.

**References:** CWE-307, CWE-308, CAPEC-560

### T02 - Database credentials and payment API key exposed in process environment
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who can read the Flask process environment (through code execution, a crash/traceback page, or a diagnostic endpoint) can harvest the database credentials and payment API key, leading to full compromise of the PostgreSQL database and the merchant payment account.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Move secrets out of environment variables into a secrets manager (AWS Secrets Manager / Vault) fetched at boot via workload identity, disable Flask debug mode and interactive tracebacks in production, and rotate both the database password and the payment API key on a schedule with automatic rotation.

**References:** CWE-526, CWE-312, CWE-214

### T03 - Customer PII, orders and password hashes sniffable on the plaintext database link
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with a foothold on any host or tap in the private subnet can passively capture the application's plain TCP database session, leading to disclosure of customer PII, order history, bcrypt password hashes and the database credentials themselves.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Set sslmode=verify-full with a pinned server CA in the SQLAlchemy engine URL, set hostssl-only rules and reject non-TLS connections in pg_hba.conf, and place PostgreSQL in its own subnet whose security group accepts 5432 only from the application tier.

**References:** CWE-319, CWE-311, CAPEC-157

### T04 - Over-privileged application database role allows tampering with users and orders
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who obtains the application's database credentials can connect with the same monolithic role the app uses, leading to tampering with user roles, password hashes and order amounts, because one credential set serves every query and no least-privilege separation is described.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Create separate least-privilege PostgreSQL roles (catalogue read-only, order writer restricted to INSERT/UPDATE on order tables, no DDL), revoke the app role's UPDATE on users.role (enforce role changes through a SECURITY DEFINER function), and issue short-lived credentials from a secrets manager rather than a static password.

**References:** CWE-250, CWE-269, CAPEC-122

### T05 - Live session identifiers readable from the session store
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who can reach or read the session store (no authentication, TLS or access control on it is described) can read live session ids and their contents, leading to impersonation of any signed-in customer or administrator.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Require a strong password/ACL on the session store, bind it to the application tier's subnet only, encrypt session payloads server-side, and store only an opaque random identifier plus user id (never PII) in the session record.

**References:** CWE-522, CWE-311, CAPEC-21

### T06 - Missing object-level authorization outside /orders/&lt;id&gt;
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An authenticated customer with a valid session can enumerate object ids on user-owned endpoints other than /orders/&lt;id&gt; (profiles, invoices, order lines, addresses) that have no comparable ownership check, leading to disclosure of other customers' personal and order data.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Enforce ownership centrally rather than per route: scope every user-owned SQLAlchemy query by current_user.id in a shared query helper or policy decorator, add automated IDOR regression tests across all object routes, and expose UUIDs instead of sequential primary keys.

**References:** CWE-639, CAPEC-122, ASVS-8.3.1

### T07 - Session fixation because the session id is not rotated at login
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who can plant a known session identifier in a victim's browser before sign-in (cookie injection, a sibling subdomain, or a crafted link) can take over the authenticated session because the design does not state that the session id is regenerated at login, leading to actions with the victim's privileges, including the admin role.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Regenerate the session identifier and clear the pre-authentication session on every successful login and on any role change (Flask-Login session protection / an explicit session.regenerate() call), invalidate the server-side session on logout, and use the __Host- cookie prefix with Secure, HttpOnly and SameSite=Lax.

**References:** CWE-384, CWE-613, CAPEC-61

### T08 - Internal HTTP hop exposes requests to tampering
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

TLS terminates at the load balancer, but the hop from the load balancer to Flask carries the session cookie, credentials and order data over an internal HTTP connection; an attacker with access to the private network can modify requests before Flask processes them.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Use TLS or mTLS on the load balancer-to-Flask hop, validate request integrity at Flask, and segment the internal network so only the load balancer can reach Flask.

**References:** CWE-319, CWE-345

### T09 - Plain TCP database link allows query or result tampering
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The application-to-database link is plain TCP inside the private subnet, so an attacker on that network can alter SQL queries or result sets containing PII, orders and password hashes.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Enforce TLS on PostgreSQL connections, verify server certificates, and restrict database network access to the Flask hosts.

**References:** CWE-319, CWE-345

### T10 - Payment API call lacks stated integrity validation
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The design does not state that the payment provider's HTTPS certificate is validated, so a man-in-the-middle could alter the order amount or payment details in the API call.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Validate the payment provider's TLS certificate and hostname, pin or restrict trust roots, and verify payment responses.

**References:** CWE-295, CWE-345

### T11 - TLS termination exposes plaintext traffic at the load balancer
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** high

Because the load balancer terminates HTTPS, session cookies, credentials and order data exist in plaintext in its memory or logs; compromise or verbose logging can disclose them.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Disable body and cookie logging, protect and patch the load balancer, restrict access to its diagnostics, and consider end-to-end encryption.

**References:** CWE-311, CWE-532

### T12 - Load balancer compromise gives internal foothold
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** high

A compromise of the public load balancer lets an attacker forward or redirect traffic into the internal Flask application and reach systems behind the DMZ.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Harden and patch the load balancer, restrict management access, run it with least privilege, and segment DMZ-to-internal traffic.

**References:** CWE-250, CWE-269

### T13 - Direct database access exposes PII and password hashes
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The database stores users, profiles, orders and bcrypt password hashes; any direct access or overly broad database credential exposes sensitive data.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Restrict database network access and roles to the Flask service, encrypt data at rest, and protect backups and credentials.

**References:** CWE-311, CWE-522

### T14 - Deploy-time secrets can be altered by deploy access
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

Database credentials and the payment API key are injected as environment variables, so anyone able to change the deployment configuration can substitute attacker-controlled secrets.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Restrict deploy permissions, sign or version deployment configuration, use a secrets manager, and verify secret provenance.

**References:** CWE-345, CWE-522

### T15 - Cross-site request forgery on state-changing routes
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious site visited by a signed-in user can submit state-changing requests (place an order, change the profile email/password) because no anti-CSRF token is described and SameSite=Lax still attaches the session cookie to top-level GET navigations, leading to unauthorised modification of the user's orders and account.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Enable Flask-WTF CSRFProtect globally, validate a per-session synchroniser token on every non-idempotent route, never mutate state on GET, and keep SameSite=Lax (Strict for admin routes) as defence in depth.

**References:** CWE-352, CAPEC-62

### T16 - CPU exhaustion through bcrypt work on unauthenticated login
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated attacker can flood the login endpoint with arbitrary email/password pairs, each of which triggers an expensive bcrypt verification, leading to CPU exhaustion and unavailability of the storefront for legitimate customers.

> Design evidence: Passwords are hashed with bcrypt and a per-user salt before they are stored in the `users` table.

**Mitigation:** Rate limit and queue /login per source IP and per account before any hashing occurs, return a pre-computed dummy bcrypt comparison for unknown emails only after rate checks, cap request body size, and front the service with a WAF carrying bot and rate-based rules.

**References:** CWE-400, CWE-770, CAPEC-469

### T17 - Volumetric denial of service against the public load balancer
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An external attacker with no credentials can direct a volumetric or slow-connection flood at the publicly exposed load balancer, which the design places in front of the whole monolith with no CDN, WAF or rate limiting described, leading to outage of the entire storefront and admin area.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Put a CDN/WAF with rate-based rules and DDoS protection in front of the load balancer, configure connection/header/idle timeouts and a max request size, set autoscaling ceilings with billing alarms, and serve a static maintenance page during saturation.

**References:** CWE-770, CAPEC-125, CAPEC-482

### T18 - Impersonation of the payment provider on the outbound API call
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who can intercept the application's outbound HTTPS to the payment provider, when the HTTP client validates certificates loosely or not at all, can impersonate the payment provider, leading to theft of the payment API key and falsified payment results that mark unpaid orders as paid.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Enforce certificate verification with a bundled CA store (no verify=False, no disabled hostname checks), consider certificate/public-key pinning for the provider, and confirm payment status server-side by querying the provider's API for the recorded transaction id before fulfilling an order.

**References:** CWE-295, CAPEC-94

### T19 - Session records writable by an attacker on the internal network
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A network attacker with access to the internal segment where the session store listens can write or overwrite session records because the store's authentication and integrity protection are not described, leading to impersonation of a chosen user id or injection of an elevated role into the session payload.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Authenticate the session store and restrict it to the application subnet, encrypt and integrity-protect session payloads, and re-derive the admin role from the users table on each privileged request instead of trusting role data held in the session.

**References:** CWE-306, CWE-522, CAPEC-122

### T20 - Session store exhaustion logging out the whole user base
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who can drive repeated sign-in attempts can inflate the session store until its memory limit forces eviction, because a server-side session is created for each sign-in attempt and no cap or eviction policy is described, leading to mass session loss and repeated storefront-wide logouts.

> Design evidence: Sessions expire after 30 minutes of inactivity.

**Mitigation:** Configure the store with a maxmemory policy that only evicts expired keys, cap concurrent sessions per account, create sessions only after successful authentication rather than on every attempt, and rate limit session creation.

**References:** CWE-400, CWE-770

### T21 - PostgreSQL connection pool exhaustion via expensive request floods
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthenticated attacker can drive the storefront to open many concurrent database sessions through repeated request floods, because the design describes no connection pool ceiling, query timeout or per-request throttle, leading to PostgreSQL connection exhaustion and outage of the storefront.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Bound the SQLAlchemy pool (pool_size, max_overflow, pool_timeout) behind a queue, set PostgreSQL max_connections and a per-role CONNECTION LIMIT with statement_timeout, and apply rate limits to the expensive read paths.

**References:** CWE-400, CWE-770

### T22 - No audit trail for admin and order-changing actions
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An administrator or customer with a valid session can change orders, prices, profiles or roles and afterwards deny having done so, because the design describes role checks on admin routes but states no audit logging of who changed what and when, leading to untraceable integrity changes in orders and user records.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Write an append-only audit record (actor id, action, object id, before/after values, source IP, request id, timestamp) for every admin action, order state change, role change and login to a separate write-once log store with restricted write access, and alert on privilege and price changes.

**References:** CWE-778, CWE-223

### T23 - Rogue PostgreSQL server capturing credentials on the unauthenticated TCP link
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker with a foothold on the private subnet can impersonate the PostgreSQL server through ARP or DNS spoofing because the plain TCP connection provides no server authentication, leading to capture of the database credentials and of the customer data returned to the application.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Require sslmode=verify-full with a pinned CA so the client authenticates the database server, enable strict network ACLs/security groups between the application and data tiers, and consider a service mesh providing mutual TLS for all internal hops.

**References:** CWE-287, CWE-319, CAPEC-94

### T24 - Session cookies and credentials on a cleartext load-balancer-to-application hop
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker able to observe the internal network can read the session cookie, credentials and order payloads forwarded from the load balancer because the design specifies HTTPS only between browser and balancer and says nothing about protecting the internal hop, leading to session hijacking and order-data disclosure.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Re-encrypt the load-balancer-to-application hop with TLS using an internal certificate, reject plaintext listeners, use the __Host- cookie prefix and mark cookies Secure/HttpOnly so they are never emitted over an unprotected leg, and require HSTS at the edge.

**References:** CWE-319, CWE-311

### T25 - Payment API key and order data exposed in transit to the provider
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker able to observe or intercept the application's outbound payment traffic can capture the payment API key and full order/payment payloads if TLS is terminated loosely or the client is misconfigured, leading to fraudulent charges against the merchant's payment account and disclosure of customer payment details.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Enforce TLS 1.2+ with certificate verification and strong cipher suites for the provider client, restrict the API key to the minimum required scopes (no payouts, no key management), rotate it regularly, and never log request bodies containing the key or card data.

**References:** CWE-319, CWE-522, CAPEC-157

### T26 - HTTP request smuggling or header manipulation at the load balancer
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An external attacker who can exploit a desynchronised Content-Length/Transfer-Encoding parsing difference between the load balancer and the Flask/Werkzeug server can inject or rewrite requests destined for other users, leading to tampering with orders and hijacking of other customers' sessions.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Reject ambiguous requests (both Content-Length and Transfer-Encoding, multiple Content-Length values, non-standard whitespace), normalise headers at the balancer, run a current Werkzeug/gunicorn release behind a server that does not reuse back-end connections across clients, and disable hop-by-hop header forwarding.

**References:** CWE-444, CAPEC-33

### T27 - No load balancer audit trail for requests
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The design does not state that the load balancer logs client requests, source addresses or TLS failures, so abusive or disputed requests cannot be attributed at the edge.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Enable structured access and error logging at the load balancer, protect logs from tampering, and retain them for incident review.

**References:** CWE-778, CWE-117

### T28 - Missing or invalid deploy-time secrets prevent startup
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

If the injected database credentials or payment API key are absent or malformed, Flask cannot connect to the database or payment provider, causing an outage.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Validate required secrets at startup, fail safely with health checks, and use controlled secret rotation and rollback.

**References:** CWE-1188, CWE-665

### T29 - Payment provider outage blocks checkout
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The checkout flow depends on the third-party payment API; an outage or throttling of that API denies payment processing to customers.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Add timeouts, retries with backoff, circuit breakers, and monitoring for payment provider availability; provide a graceful failure path.

**References:** CWE-400, CWE-703

### T30 - Client identity spoofing via forwarded headers at the load balancer
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** low · **Severity:** low

An external attacker can send crafted X-Forwarded-For / X-Forwarded-Proto headers that the load balancer appends rather than overwrites, leading to false source attribution for security controls and audit records and bypass of per-IP throttling on the storefront.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Configure the load balancer to overwrite X-Forwarded-* headers, have the application trust only the balancer's address via ProxyFix with a fixed hop count, and key rate limiting and audit records on the balancer-supplied client address.

**References:** CWE-290, CWE-348

### T31 - Payment disputes with no signed provider record to reconcile against
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** low

A customer who completed a payment can later dispute the charge and the merchant may be unable to prove the payment intent, because the design calls the provider's API but describes no signed webhook handling or stored reconciliation record linking the provider transaction id to the order, leading to chargeback losses.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Verify the payment provider's webhook signatures, persist the provider transaction id, amount, timestamp and idempotency key against each order, and run a daily reconciliation that flags orders without a matching settled provider transaction.

**References:** CWE-345, CWE-778

## Catalog gaps (OWASP pytm threat library)
53 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC03 | Subverting Environment Variable Values | Very High | Process, Lambda | 13 |
| AC06 | Using Malicious Files | Very High | Server | 17 |
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP05 | Command Line Execution through SQL Injection | Very High | Server | 108 |
| INP06 | SQL Injection through SOAP Parameter Tampering | Very High | Server | 110 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP23 | File Content Injection | Very High | Process | 23 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| LLM05 | Excessive Agency via Unauthorized Tool Use | Very High | LLM | - |
| LLM06 | Arbitrary Code Execution via LLM Agent | Very High | LLM | - |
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

*28 more in the JSON report.*
