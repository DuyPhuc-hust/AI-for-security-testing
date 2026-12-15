# Threat model (STRIDE) - d1_shop_monolith.md

## System summary
Shopfront is a Flask monolith serving a public storefront and an admin area. Customers register with email and password (bcrypt + per-user salt) and receive a server-side session delivered in an HttpOnly/Secure/SameSite=Lax cookie with a 30-minute idle timeout. Orders and profiles live in PostgreSQL behind SQLAlchemy; order ownership and the admin role are enforced server-side by an ownership check on /orders/&lt;id&gt; and a decorator on every admin route. Browsers reach the system over HTTPS through a load balancer; the load balancer-to-app hop protection is unstated and the app-to-PostgreSQL link is explicitly plain TCP inside the private subnet. The monolith also calls a third-party payment provider. Database credentials and the payment API key are injected as environment variables at deploy time.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Customer Browser | web browser of a registered shopper | internet |
| Administrator Browser | web browser of a staff member with the admin role | internet |
| Load Balancer | TLS-terminating HTTP load balancer | DMZ |
| Flask Monolith | Flask web application serving storefront and /admin | internal (private subnet) |
| PostgreSQL | relational database holding users, orders and profiles | data tier (private subnet) |
| Session Store | server-side session backend (technology not stated) | internal |
| Deployment Environment (secrets) | environment-variable secret store injected at deploy time | deployment plane |
| Payment Provider API | third-party payment service called with an API key | third-party |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Customer Browser | Load Balancer | login credentials, session cookie, order and profile requests | HTTPS | yes | yes |
| Administrator Browser | Load Balancer | admin credentials, session cookie, admin requests | HTTPS | yes | yes |
| Load Balancer | Flask Monolith | HTTP requests including session cookie, credentials and order data | HTTP (scheme not stated) | yes | unknown |
| Flask Monolith | PostgreSQL | SQL queries and result sets containing users, orders and profiles | PostgreSQL wire protocol over plain TCP | yes | no |
| Flask Monolith | Session Store | session id and session state (user id, role) | not stated | yes | unknown |
| Flask Monolith | Payment Provider API | payment request, order amount, customer data, payment API key | HTTPS/API (not stated) | yes | unknown |
| Deployment Environment (secrets) | Flask Monolith | database credentials and payment API key | environment variables injected at deploy time | yes | unknown |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Customer Browser"]
    n1["Administrator Browser"]
  end
  subgraph z1["DMZ"]
    n2["Load Balancer"]
  end
  subgraph z2["internal private subnet"]
    n3["Flask Monolith"]
  end
  subgraph z3["data tier private subnet"]
    n4["PostgreSQL"]
  end
  subgraph z4["internal"]
    n5["Session Store"]
  end
  subgraph z5["deployment plane"]
    n6["Deployment Environment secrets"]
  end
  subgraph z6["third-party"]
    n7["Payment Provider API"]
  end
  n0 -->|"login credentials, session cookie, order and profile request (HTTPS)"| n2
  n1 -->|"admin credentials, session cookie, admin requests (HTTPS)"| n2
  n2 -.->|"HTTP requests including session cookie, credentials and orde (HTTP scheme not stated)"| n3
  n3 -.->|"SQL queries and result sets containing users, orders and pro (PostgreSQL wire protocol over plain TCP)"| n4
  n3 -.->|"session id and session state user id, role (not stated)"| n5
  n3 -.->|"payment request, order amount, customer data, payment API ke (HTTPS/API not stated)"| n7
  n6 -.->|"database credentials and payment API key (environment variables injected at deploy time)"| n3
```

**Trust boundaries:** internet | DMZ (load balancer); DMZ | application tier (private subnet); application tier | data tier (PostgreSQL, session store); application tier | deployment plane (environment-injected secrets); organisation | third-party payment provider; unauthenticated customer | admin role (privilege boundary inside the Flask Monolith)

## Assumptions
- The design does not state how the server-side session is stored (Redis, database, filesystem); the Session Store is modelled as a datastore reachable only from the application tier.
- The design does not state whether the load balancer-to-application hop or the payment provider call use TLS; both are marked 'unknown' and the related threats assume they may be plaintext.
- The design describes no audit logging, so repudiation threats assume there is no tamper-evident trail of admin or order actions.
- The Load Balancer performs no authentication or authorization of its own, so Spoofing and Elevation of Privilege are not modelled against it; client identity is established by the session in the Flask Monolith, and load-balancer access logging is not described (Repudiation not modelled there).
- The Payment Provider API is a third party; provider-side controls and repudiation by the provider are outside the shop's responsibility and are not modelled, only the shop-controlled flows to and from it.
- Repudiation by the end customer (denying an order) is not modelled as a separate threat: orders are persisted in PostgreSQL and the operator-side trail gap is covered by the admin audit threat, because the design describes no customer-facing receipt or tamper-evident order record.
- SQL injection is not modelled against PostgreSQL because the design states all access goes through the SQLAlchemy ORM with no handwritten SQL; any later raw-SQL escape would invalidate this.
- Spoofing and Elevation of Privilege do not apply to PostgreSQL, the Session Store or the Deployment Environment (secrets): they are datastores with no authentication or authorization logic of their own.
- The design does not state whether administrators must use MFA, so the admin phishing threat assumes password-only authentication for the admin role.
- The bcrypt cost factor, password policy, account lockout thresholds and any upstream WAF or rate limiting are not stated and are assumed absent.
- No instruction-like or review-influencing content was found inside the design document.
- No threat identified for Customer Browser -&gt; Load Balancer (Tampering): The browser-to-load-balancer hop is HTTPS, which provides integrity protection for credentials, session cookies and order data in transit; the application also checks order ownership server-side. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Customer Browser -&gt; Load Balancer (Information Disclosure): HTTPS encrypts the login credentials, session cookie and order/profile requests on this hop, so they are not readable in transit. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Administrator Browser -&gt; Load Balancer (Tampering): The administrator-to-load-balancer hop is HTTPS, which provides integrity protection for admin credentials, session cookie and admin requests. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Administrator Browser -&gt; Load Balancer (Information Disclosure): HTTPS encrypts admin credentials and the session cookie on this hop, preventing disclosure in transit. \[design: "Browsers reach the load balancer over HTTPS."\]
- No threat identified for Load Balancer (Spoofing): The load balancer is reached over HTTPS, so TLS server authentication prevents an attacker from impersonating it to browsers. \[design: "Browsers reach the load balancer over HTTPS."\]

## Checks by code
- Threat evidence found verbatim in the design: 47/47.
- STRIDE per element (Microsoft SDL, 2006): 43/48 applicable (element, category) cells have a threat, 5 more were explained away by the completeness pass.
- Structural rules (Threagile-style): 12/12 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 115/116.
  - not found (invented?): CWE-840 (T05)

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Customer Browser | 1 | · | 1 | · | · | · | 2 |
| Administrator Browser | 1 | · | 1 | · | · | · | 2 |
| Load Balancer | · | 1 | 1 | 1 | 1 | 1 | 5 |
| Flask Monolith | 1 | 2 | 1 | 2 | 1 | 1 | 8 |
| PostgreSQL | · | 1 | · | 1 | 1 | · | 3 |
| Session Store | 1 | 1 | · | 1 | 1 | · | 4 |
| Deployment Environment (secrets) | · | 1 | · | 1 | 1 | · | 3 |
| Payment Provider API | 1 | · | 1 | · | · | · | 2 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | high | Spoofing | Flask Monolith | Credential stuffing against the storefront login |
| T02 | 6 | high | Elevation of Privilege | Flask Monolith | Admin authorization enforced only by a per-route decorator |
| T03 | 6 | high | Information Disclosure | Flask Monolith -&gt; PostgreSQL | Order and profile data readable on the plaintext app-to-database link |
| T04 | 6 | high | Information Disclosure | Deployment Environment (secrets) | Payment API key and database password exposed through environment variables |
| T05 | 6 | high | Tampering | Flask Monolith | Order price and quantity accepted from the client |
| T06 | 6 | high | Denial of Service | Load Balancer | Volumetric and resource-exhaustion attack on the public endpoint |
| T07 | 6 | high | Information Disclosure | Flask Monolith | Ownership check covers /orders/&lt;id&gt; only (profile and order-list IDOR) |
| T08 | 6 | high | Information Disclosure | Load Balancer -&gt; Flask Monolith | Plaintext load-balancer-to-application hop exposes session cookies and credentials |
| T09 | 6 | high | Tampering | Flask Monolith -&gt; PostgreSQL | Plain TCP database traffic can be tampered with on the private subnet |
| T10 | 6 | high | Tampering | Flask Monolith -&gt; Session Store | Session state tampering in transit to session store |
| T11 | 6 | high | Information Disclosure | Flask Monolith -&gt; Session Store | Session identifiers and state exposed on internal session-store link |
| T12 | 6 | high | Tampering | Flask Monolith -&gt; Payment Provider API | Payment request tampering to external payment API |
| T13 | 6 | high | Information Disclosure | Flask Monolith -&gt; Payment Provider API | Payment API key and customer data exposure on external API call |
| T14 | 3 | high | Tampering | Deployment Environment (secrets) -&gt; Flask Monolith | Deployment-time secret injection can be tampered with |
| T15 | 6 | high | Information Disclosure | Deployment Environment (secrets) -&gt; Flask Monolith | Secrets exposed through process environment |
| T16 | 6 | high | Tampering | Load Balancer | Compromised load balancer can alter requests |
| T17 | 6 | high | Information Disclosure | Load Balancer | TLS termination exposes plaintext at load balancer |
| T18 | 6 | high | Elevation of Privilege | Load Balancer | Load balancer compromise as pivot into internal network |
| T19 | 6 | medium | Spoofing | Customer Browser | Unverified email addresses allow registration in someone else's name |
| T20 | 3 | medium | Spoofing | Administrator Browser | Phishing of administrator credentials that unlock the whole admin area |
| T21 | 3 | medium | Spoofing | Session Store | Session identifier not regenerated at authentication |
| T22 | 3 | medium | Tampering | Session Store | Session records are bearer state with no integrity binding |
| T23 | 3 | medium | Information Disclosure | Session Store | Live session ids readable from the session backend |
| T24 | 3 | medium | Information Disclosure | PostgreSQL | Direct bulk dump of users and orders using the application's database credentials |
| T25 | 3 | medium | Tampering | PostgreSQL | Direct modification of orders and password hashes through database credentials |
| T26 | 4 | medium | Denial of Service | PostgreSQL | Connection-pool and query exhaustion against PostgreSQL |
| T27 | 4 | medium | Repudiation | Flask Monolith | Admin actions without an attributable audit trail |
| T28 | 4 | medium | Tampering | Flask Monolith | CSRF on state-changing requests reachable by top-level GET navigation |
| T29 | 4 | medium | Denial of Service | Flask Monolith | Unauthenticated bcrypt work used to exhaust application workers |
| T30 | 3 | medium | Tampering | Load Balancer -&gt; Flask Monolith | Session cookies and order requests exposed on the load balancer-to-app hop |
| T31 | 3 | medium | Spoofing | Flask Monolith -&gt; Payment Provider API | Interception or impersonation of the payment provider call |
| T32 | 3 | medium | Spoofing | Payment Provider API | Stolen payment API key used to impersonate the shop at the provider |
| T33 | 3 | medium | Tampering | Deployment Environment (secrets) | Deployment pipeline can swap the injected database and payment credentials |
| T34 | 6 | medium | Denial of Service | Customer Browser -&gt; Load Balancer | Application-layer request flood on customer storefront path |
| T35 | 4 | medium | Denial of Service | Administrator Browser -&gt; Load Balancer | Admin endpoint request flood through load balancer |
| T36 | 4 | medium | Denial of Service | Load Balancer -&gt; Flask Monolith | Backend connection exhaustion through load balancer |
| T37 | 4 | medium | Denial of Service | Flask Monolith -&gt; PostgreSQL | Database connection disruption on plain TCP link |
| T38 | 4 | medium | Denial of Service | Flask Monolith -&gt; Session Store | Session store link disruption causes logout and outage |
| T39 | 4 | medium | Denial of Service | Flask Monolith -&gt; Payment Provider API | Payment API outage or throttling blocks checkout |
| T40 | 3 | medium | Denial of Service | Deployment Environment (secrets) -&gt; Flask Monolith | Secret injection failure prevents application startup |
| T41 | 4 | medium | Repudiation | Load Balancer | No load balancer request logging for attribution |
| T42 | 3 | medium | Denial of Service | Deployment Environment (secrets) | Secret store unavailability blocks deployment and startup |
| T43 | 4 | medium | Repudiation | Customer Browser | Customer can deny placing an order |
| T44 | 4 | medium | Repudiation | Administrator Browser | Admin can deny performing an admin action |
| T45 | 4 | medium | Repudiation | Payment Provider API | Payment provider can deny receiving a request |
| T46 | 3 | low | Information Disclosure | Flask Monolith | Account enumeration through registration and login responses |
| T47 | 2 | low | Denial of Service | Session Store | Session store exhaustion forces a mass logout |

### T01 - Credential stuffing against the storefront login
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An unauthenticated external attacker with a list of breached email/password pairs can replay them against the login endpoint, for which the design describes no rate limit, lockout or second factor, which leads to account takeover and access to that customer's orders and profile, negatively impacting orders, profiles and the users table.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Add per-account and per-IP rate limiting with progressive lockout on /login (Flask-Limiter backed by a shared store), require TOTP or WebAuthn for admin accounts and offer it to customers, reject passwords found in breached-password corpora, and alert on one-IP-many-accounts and many-failures-per-account patterns.

**References:** CWE-307, CWE-799, CAPEC-49

### T02 - Admin authorization enforced only by a per-route decorator
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

An authenticated customer with a normal account can reach an administrative function through any route registered without the admin decorator (a new blueprint, a case/trailing-slash variant, or a route added outside the decorated set), which leads to unauthorized admin actions such as listing all orders or changing prices, negatively impacting all orders, customer profiles and storefront integrity.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Deny by default: put all admin routes in a dedicated blueprint with a blueprint-level before_request hook that rejects any request unless the user record loaded from PostgreSQL has the admin role, add a test that walks app.url_map and asserts every /admin rule is covered by that hook, and never trust a role value carried in the session cookie.

**References:** CWE-862, CWE-285, CAPEC-122, ASVS-8.2.1

### T03 - Order and profile data readable on the plaintext app-to-database link
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with a foothold on any host in the private subnet, or on the network path between the application and the database, can passively capture the unencrypted PostgreSQL session and recover customer profiles, order contents and the credentials sent at connection setup, which leads to bulk disclosure of personal and order data, negatively impacting the users and orders tables in PostgreSQL.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Turn on PostgreSQL TLS (ssl=on, hostssl-only pg_hba rules) and connect with sslmode=verify-full and a pinned CA in the SQLAlchemy URL, then rotate the database password and move to short-lived IAM/SCRAM credentials instead of a static password.

**References:** CWE-319, CWE-311, CAPEC-157, ASVS-12.1.1

### T04 - Payment API key and database password exposed through environment variables
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with code execution in the app, access to a debug/stack-trace page, or read access to the container or host environment can dump the process environment and recover the database password and payment provider API key, which leads to full database access and the ability to make or refund payments at the shop's expense, negatively impacting PostgreSQL, the users and orders tables and the payment account.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Fetch secrets at runtime from AWS Secrets Manager or Vault using the workload's IAM role instead of putting them in environment variables, run Flask with debug off and generic 500 pages, restrict read access to /proc/self/environ and crash dumps, and rotate both the payment API key and the database password now.

**References:** CWE-526, CWE-522, CWE-209, CAPEC-37

### T05 - Order price and quantity accepted from the client
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

An authenticated customer with a valid session can alter the price, quantity or line-item fields submitted to the order endpoint, which the design protects only with an ownership check, which leads to orders being stored and charged at attacker-chosen amounts, negatively impacting orders and payment settlement.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Accept only product ids and quantities from the client and recompute unit prices and totals server-side from the catalogue, validate every payload with a strict schema that rejects unknown fields, and compare the amount sent to the payment provider with the server-side total before capture.

**References:** CWE-602, CWE-472, CWE-840, ASVS-2.2.1

### T06 - Volumetric and resource-exhaustion attack on the public endpoint
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** high

An unauthenticated external attacker with internet access can flood the load balancer or hammer expensive unauthenticated routes (login, registration, catalogue search), which the design fronts with no WAF, quota or rate limiting, which leads to the storefront and admin area becoming unavailable to customers and staff, negatively impacting the storefront and admin area.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Put AWS WAF rate-based rules (per IP and per session) and Shield in front of the load balancer, add Flask-Limiter quotas on unauthenticated routes, cap pagination and search result sizes, and configure autoscaling and request/connection timeouts so one expensive route cannot saturate the monolith.

**References:** CWE-770, CWE-799, CAPEC-125

### T07 - Ownership check covers /orders/&lt;id&gt; only (profile and order-list IDOR)
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An authenticated customer with a normal account can change the id or query parameters on profile and order-listing endpoints that the design does not describe as ownership-checked, which leads to disclosure of other customers' profiles and order history, negatively impacting customer profiles and orders.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Scope every ORM read to the session user (for example Order.query.filter_by(user_id=session\['user_id'\])) or enforce it in one before_request authorization helper, use UUIDs instead of sequential ids, and add tests that request each endpoint as user A for user B's objects and expect 403/404.

**References:** CWE-639, CWE-284, CAPEC-180, ASVS-8.2.1

### T08 - Plaintext load-balancer-to-application hop exposes session cookies and credentials
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

TLS terminates at the load balancer and the design does not state encryption for the load balancer to Flask hop; an attacker on the internal network could sniff session cookies, credentials and order data.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Re-encrypt traffic between the load balancer and Flask with TLS or mTLS, and restrict network access to the backend subnet.

**References:** CWE-319, CWE-311

### T09 - Plain TCP database traffic can be tampered with on the private subnet
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

Because the application-to-database link is plain TCP, an attacker who gains a foothold in the private subnet can alter SQL queries or result sets, changing orders or profiles.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Use TLS for PostgreSQL connections, segment the database network, and monitor for unexpected query or result changes.

**References:** CWE-319, CWE-345

### T10 - Session state tampering in transit to session store
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The design does not state protection for the Flask-to-session-store link; an attacker on the internal network could alter session state such as user id or role in transit, leading to privilege escalation.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Encrypt and authenticate session-store traffic with TLS or mTLS, and integrity-check session state server-side.

**References:** CWE-345, CWE-319

### T11 - Session identifiers and state exposed on internal session-store link
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The session id and state travel to the session store over a link whose encryption is not stated; an internal attacker could capture session identifiers and hijack user sessions.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Protect session-store traffic with TLS or mTLS, isolate the session store network, and keep session lifetimes short.

**References:** CWE-311, CWE-319

### T12 - Payment request tampering to external payment API
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The design does not state TLS verification or request signing for the payment provider API; a man-in-the-middle could alter order amounts or customer data in transit.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Enforce TLS with certificate validation or pinning, sign payment requests, and validate provider responses.

**References:** CWE-345, CWE-319

### T13 - Payment API key and customer data exposure on external API call
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

The payment API key and customer data are sent to the payment provider over a channel whose encryption is not stated; interception could expose the API key and personal data.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Require TLS for the payment API, minimize customer data sent, and rotate the payment API key regularly.

**References:** CWE-311, CWE-319

### T14 - Deployment-time secret injection can be tampered with
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** high

Database credentials and the payment API key are injected as environment variables at deploy time; an attacker with deployment access could inject malicious values and redirect the application to attacker-controlled services.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Require signed deployments, least-privilege deployment access, and integrity checks or approval gates for secret changes.

**References:** CWE-345, CWE-522

### T15 - Secrets exposed through process environment
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Injecting database credentials and the payment API key as environment variables makes them readable by the application process and potentially by co-located processes, crash dumps or diagnostic output.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Use a secrets manager with short-lived credentials, avoid long-lived environment variables, and redact dumps and diagnostics.

**References:** CWE-522, CWE-311

### T16 - Compromised load balancer can alter requests
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The load balancer terminates TLS and forwards requests to Flask; an attacker who compromises it can modify requests or responses, affecting orders and admin actions.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Harden the load balancer, use immutable configuration, monitor integrity, and mutually authenticate backend traffic.

**References:** CWE-345, CWE-693

### T17 - TLS termination exposes plaintext at load balancer
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Because the load balancer terminates TLS, credentials, session cookies and order data are decrypted there; compromise or misconfiguration could expose them.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Harden the load balancer, restrict memory and debugging access, and re-encrypt traffic to the backend.

**References:** CWE-311, CWE-319

### T18 - Load balancer compromise as pivot into internal network
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who exploits the load balancer could use its edge position and network access to reach the Flask monolith and internal services, escalating from the DMZ to the private subnet.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Segment networks, enforce least-privilege egress from the load balancer, and monitor for lateral movement.

**References:** CWE-269, CWE-693

### T19 - Unverified email addresses allow registration in someone else's name
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated attacker with internet access can register an account with any email address, including one they do not control, because registration only takes an email and a password with no verification step described, which leads to impersonation of a real customer, fraudulent orders and blocking of the legitimate owner's later registration, negatively impacting customer accounts and order records.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Require a verified email (single-use, time-limited token) before an account can order, rate-limit registrations per IP and per email domain, and never reveal during signup whether an address is already registered.

**References:** CWE-290, CWE-804

### T20 - Phishing of administrator credentials that unlock the whole admin area
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who lures an administrator to a lookalike admin login can capture credentials for an account that reaches every admin function, because the design gates /admin only on a role flag carried by that password-authenticated session, which leads to full administrative control of the storefront, negatively impacting all orders, customer profiles and prices.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Require WebAuthn or TOTP for every admin login, shorten admin session lifetime and re-authenticate before price/refund changes, register the shop's domain with DMARC and a registrar lock, and send admins a distinctive admin URL rather than sharing the customer login page.

**References:** CWE-308, CWE-287, CAPEC-98

### T21 - Session identifier not regenerated at authentication
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can plant a known session id in a victim's browser (via a sibling subdomain or a crafted link) can have the victim authenticate into that pre-set session and then reuse the same id, because the design describes session issuance and cookie flags but not regeneration on login, which leads to session hijacking and account takeover, negatively impacting the session store and the victim's orders and profile.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Call session.clear() and issue a new random 128-bit server-side session id on every successful login and on entering /admin, reject session ids the server did not issue, and invalidate all of a user's other sessions when the password changes.

**References:** CWE-384, CWE-613, CAPEC-61

### T22 - Session records are bearer state with no integrity binding
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with read/write access to the session backend (a shared cache or database the design neither specifies nor protects) can edit or insert session records to set an arbitrary user id or role, which leads to impersonation of any user including administrators, negatively impacting the session store and the orders, profiles and admin functions.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Keep the session backend on a private subnet with TLS and credentials only the monolith holds, store only an opaque id in the cookie, reload the user record and role from PostgreSQL on every request instead of trusting session-stored fields, and version/sign session records so manual edits are rejected.

**References:** CWE-565, CWE-522, CWE-384

### T23 - Live session ids readable from the session backend
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who can read the session backend (backups, a shared cache instance, an over-permissive dashboard or a misconfigured security group) can lift live session ids and impersonate those users until the 30-minute idle timeout expires, which leads to account takeover without any password, negatively impacting customer sessions, orders and profiles.

> Design evidence: Sessions expire after 30 minutes of inactivity.

**Mitigation:** Encrypt the session backend at rest and in transit with AUTH/TLS, restrict it to the monolith's security group, keep session payloads to a user id only, reduce the idle timeout for admin sessions, and re-authenticate for sensitive operations rather than trusting a 30-minute-old session.

**References:** CWE-522, CWE-311, CWE-613

### T24 - Direct bulk dump of users and orders using the application's database credentials
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who obtains the environment-injected database credentials can connect directly to PostgreSQL over the plain TCP link and select the whole users and orders tables, bypassing every ORM and ownership control, which leads to mass disclosure of emails, password hashes and order history, negatively impacting the users and orders tables.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Give the application its own least-privilege database role (SELECT/INSERT/UPDATE only on the tables it needs), keep the credential in a secrets manager rather than the environment, require TLS for every connection, and enable pgaudit with alerts on sessions originating from hosts other than the monolith.

**References:** CWE-522, CWE-269, CWE-311

### T25 - Direct modification of orders and password hashes through database credentials
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who has compromised the application host or obtained the injected credentials can connect to PostgreSQL directly and update order amounts, payment status or user password hashes, bypassing the ORM, the ownership check and the admin decorator, which leads to fraudulent orders and account takeover, negatively impacting orders and users.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Remove UPDATE/DELETE on financial columns from the application role or protect them with triggers and insert-only audit rows, require a separate credential and server-side routine for price/refund changes, and monitor PostgreSQL for direct sessions that do not come from the monolith.

**References:** CWE-732, CWE-269, CAPEC-122

### T26 - Connection-pool and query exhaustion against PostgreSQL
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthenticated attacker can drive many concurrent expensive requests (search, order history, login) through the storefront because the monolith shares one connection pool with no per-user quota, which leads to pool exhaustion and database saturation, negatively impacting PostgreSQL and the storefront and admin area availability.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Bound the SQLAlchemy engine (pool_size, max_overflow, pool_timeout), set statement_timeout and idle_in_transaction_session_timeout in PostgreSQL, paginate every list query with a hard cap, and rate-limit search and order-history endpoints per session.

**References:** CWE-770, CWE-400

### T27 - Admin actions without an attributable audit trail
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious or careless administrator with valid admin credentials can change prices, issue refunds or edit customer records and then deny it, because the design specifies only a role check on admin routes and no audit trail, which leads to undetected fraud and failed dispute handling, negatively impacting orders, customer profiles and financial records.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Emit an append-only audit record (actor id, role, route, target object, before/after values, source IP, request id) from a single before_request/after_request hook covering every /admin route, ship it to a write-once store such as CloudWatch Logs with a retention lock or an INSERT-only table with no UPDATE/DELETE grant, and alert on price and refund changes.

**References:** CWE-778, CWE-223, ASVS-16.1.1

### T28 - CSRF on state-changing requests reachable by top-level GET navigation
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker who lures a signed-in customer to a malicious page can trigger state-changing actions that the app exposes over GET (or via the cross-site top-level navigation SameSite=Lax permits), because the design relies on SameSite=Lax alone and describes no CSRF token, which leads to unwanted orders, profile changes or admin actions, negatively impacting orders and customer profiles.

> Design evidence: the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Add Flask-WTF CSRF tokens to every form, restrict all state-changing routes to POST/PUT/DELETE, verify Origin/Referer on state-changing requests, and keep SameSite=Lax only as defence in depth.

**References:** CWE-352, CAPEC-62

### T29 - Unauthenticated bcrypt work used to exhaust application workers
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthenticated attacker can repeatedly post to /login and /register so that the server runs a deliberately expensive bcrypt hash per request, which the design describes without any request throttling, which leads to CPU and worker-pool exhaustion and slow or failed requests for real users, negatively impacting the storefront and admin area availability.

> Design evidence: Passwords are hashed with bcrypt and a per-user salt before they are stored in the `users` table.

**Mitigation:** Rate-limit /login and /register per IP and per account, keep the bcrypt cost factor tuned to the hardware budget and bounded queueing for authentication work, run hashing in a bounded executor so it cannot starve the request workers, and autoscale on latency and CPU.

**References:** CWE-770, CWE-400, CAPEC-125

### T30 - Session cookies and order requests exposed on the load balancer-to-app hop
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with a foothold on the internal network can intercept or modify the traffic between the load balancer and the monolith, capturing session cookies and altering order or admin requests, because the design states HTTPS only up to the load balancer and says nothing about protecting this hop, which leads to session hijack and order tampering, negatively impacting customer sessions, orders and the users table.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Re-encrypt the target-group hop (HTTPS listener with certificate verification, or mTLS between load balancer and monolith), use the __Host- cookie prefix with Secure, and restrict the private subnet so only the load balancer can reach the application port.

**References:** CWE-319, CWE-311, ASVS-12.1.1

### T31 - Interception or impersonation of the payment provider call
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker positioned between the monolith and the payment provider, or able to impersonate the provider endpoint, can intercept or replay the API key and order payment details, because the design says the app talks to the provider's API but does not state TLS with certificate validation for that link, which leads to fraudulent payment calls and disclosure of customer payment data, negatively impacting the payment account and order and customer data.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Force HTTPS to the provider with certificate verification enabled and redirects disabled in the HTTP client, pin the provider hostname, rotate the API key, and send only tokenised payment data so the monolith never handles raw card numbers.

**References:** CWE-295, CWE-319, ASVS-12.1.1

### T32 - Stolen payment API key used to impersonate the shop at the provider
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who obtains the shop's payment API key can act as the shop against the payment provider, issuing charges and refunds that the provider authorises on the key alone, which leads to fraudulent refunds and financial loss booked to the shop, negatively impacting the payment account and financial records.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Scope the API key to the minimum operations and source IP range, store it in a secrets manager with scheduled rotation, enable provider-side webhook/API alerts, and require a second in-app approval for refunds above a threshold.

**References:** CWE-522, CWE-798

### T33 - Deployment pipeline can swap the injected database and payment credentials
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with write access to the deployment configuration or CI/CD pipeline that injects the environment variables can replace the payment API key or the database connection string, which leads to payments being routed to an attacker-controlled provider account or the app writing customer data to an attacker-controlled database, negatively impacting the payment account and order integrity.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Require reviewed, signed commits on protected branches for the deployment repo, restrict who can edit deployment environment variables and the deployment IAM role, keep secrets in a secrets manager with change auditing, and alert when the running payment key id or database host differs from the approved baseline.

**References:** CWE-494, CWE-522

### T34 - Application-layer request flood on customer storefront path
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An unauthenticated attacker can send a high volume of HTTPS requests to the storefront, exhausting load balancer and backend capacity because the design states no rate limiting or request throttling on this path.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Apply rate limiting, connection limits and WAF rules at the load balancer; monitor request rates and add backpressure.

**References:** CWE-770, CAPEC-125

### T35 - Admin endpoint request flood through load balancer
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker can flood the admin login and admin routes, exhausting backend workers and potentially locking out legitimate administrators because no admin-path rate limiting or lockout control is stated.

> Design evidence: A Flask monolith serves the storefront and the admin area.

**Mitigation:** Rate limit admin authentication, use account lockout with alerting, and separate admin traffic from storefront capacity.

**References:** CWE-770, CAPEC-125

### T36 - Backend connection exhaustion through load balancer
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker can open many connections through the load balancer, exhausting Flask worker or connection-pool capacity because no backend connection limits or timeouts are stated.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Configure backend connection limits, request timeouts and queue controls; monitor worker saturation.

**References:** CWE-770, CWE-400

### T37 - Database connection disruption on plain TCP link
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker on the private subnet can reset or blackhole the plain TCP connection between Flask and PostgreSQL, causing application errors and storefront outages.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Use TLS with integrity protection, add connection retries and health checks, and monitor database link availability.

**References:** CWE-319, CWE-400

### T38 - Session store link disruption causes logout and outage
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker on the internal network can disrupt the Flask-to-session-store connection, making sessions unavailable and forcing users out of the application.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Add session-store redundancy, connection timeouts and health checks, and monitor session backend availability.

**References:** CWE-400, CWE-770

### T39 - Payment API outage or throttling blocks checkout
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The application depends on the third-party payment API and the design states no retry, circuit breaker or fallback; an outage or rate-limit exhaustion prevents orders from completing.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Add circuit breakers, bounded retries, request queuing and monitoring for payment-provider failures.

**References:** CWE-400, CWE-770

### T40 - Secret injection failure prevents application startup
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** high · **Severity:** medium

The application reads required database and payment credentials from environment variables at deploy time; if injection fails or the deployment environment is unavailable, the application cannot start or serve requests.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Add pre-flight secret validation, redundant secret delivery and health checks before routing traffic.

**References:** CWE-400, CWE-703

### T41 - No load balancer request logging for attribution
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The design does not state that the load balancer logs requests or client identities, so users can deny actions and investigations lack a reliable source record.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Enable access logs with client IP, timestamps and request identifiers, and forward them to a protected log store.

**References:** CWE-778, CWE-117

### T42 - Secret store unavailability blocks deployment and startup
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** high · **Severity:** medium

Since database credentials and the payment API key are read from the deployment environment at deploy time, an outage or deletion of that environment prevents the application from starting or connecting to dependencies.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Provide redundant secret delivery, break-glass procedures and health checks before deployment promotion.

**References:** CWE-400, CWE-703

### T43 - Customer can deny placing an order
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The design authenticates customers and checks order ownership, but states no audit log or non-repudiation control for order creation; a customer can dispute having placed an order.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Record immutable order audit logs with timestamps and session context, and send confirmations to the customer.

**References:** CWE-778, CWE-117

### T44 - Admin can deny performing an admin action
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Admin routes are protected by role checks, but the design states no audit trail for admin actions; an administrator can deny having changed data or performed an operation.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Write immutable audit logs for all admin actions with actor, timestamp and before/after values, and alert on sensitive changes.

**References:** CWE-778, CWE-117

### T45 - Payment provider can deny receiving a request
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The application calls the payment provider's API with an API key, but the design states no signed acknowledgement or idempotency record; the provider or merchant can dispute whether a payment request was received.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Use signed requests and responses, idempotency keys and durable transaction logs for every payment API call.

**References:** CWE-778, CWE-345

### T46 - Account enumeration through registration and login responses
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** low · **Severity:** low

An unauthenticated attacker can distinguish registered from unregistered email addresses by differing error messages or response times on /register and /login, which leads to a validated list of customer emails for phishing and credential stuffing, negatively impacting customer accounts and profiles.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Return identical messages and comparable timing for unknown-email and wrong-password cases (always run a dummy bcrypt verification), move confirmations to email instead of inline text, and rate-limit the authentication and registration endpoints.

**References:** CWE-203, CWE-204

### T47 - Session store exhaustion forces a mass logout
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** low · **Severity:** low

An unauthenticated attacker can create unlimited server-side session records by repeatedly hitting endpoints that start a session, because the design sets a 30-minute idle timeout but no cap on session count or memory, which leads to store exhaustion or eviction of legitimate sessions, negatively impacting the session store and storefront availability.

> Design evidence: Sessions expire after 30 minutes of inactivity.

**Mitigation:** Create sessions only after successful authentication, set TTLs and a bounded maxmemory eviction policy on the session backend, cap concurrent sessions per user and per IP, and alert on session-store memory growth.

**References:** CWE-770, CWE-400

## Catalog gaps (OWASP pytm threat library)
39 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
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
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| AC19 | Reusing Session IDs (aka Session Replay) - ServerSide | High | Server | 60 |
| AC20 | Reusing Session IDs (aka Session Replay) - ClientSide | High | Process | 60 |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |
| INP03 | Server Side Include (SSI) Injection | High | Server | 101 |
| INP08 | Format String Injection | High | Lambda, Process, Server | 135 |
| INP09 | LDAP Injection | High | Server | 136 |
| INP11 | Relative Path Traversal | High | Server | 139 |
| INP12 | Client-side Injection-induced Buffer Overflow | High | Lambda, Process | 14 |

*14 more in the JSON report.*
