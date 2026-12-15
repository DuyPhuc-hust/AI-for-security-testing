# Threat model (STRIDE) - d1_shop_monolith.md

## System summary
Shopfront is a Flask monolith serving a storefront and an admin area behind a load balancer. Customers register with email + password (bcrypt, per-user salt), get server-side sessions in HttpOnly/Secure/SameSite=Lax cookies with 30-minute idle expiry, and order/profile data lives in PostgreSQL accessed only through SQLAlchemy, with per-request ownership checks on /orders/&lt;id&gt; and an admin-role decorator on admin routes. The app reaches PostgreSQL over plain TCP inside the private subnet and the payment provider over its API; DB credentials and the payment API key come from deploy-time environment variables. The design states no rate limiting, MFA, audit logging, HSTS/CSP, TLS posture for the LB-to-app or provider links, or secret-store controls.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Customer Browser | web browser | internet |
| Load Balancer | TLS terminating load balancer | DMZ |
| Flask Monolith | web application (storefront + admin) | private subnet |
| PostgreSQL | database (users, orders, profiles) | data tier / private subnet |
| Environment Variables | deploy-time secrets injection | deployment / orchestration |
| Payment Provider API | third-party payment service | third-party |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Customer Browser | Load Balancer | credentials, registration data, session cookie, order/profile requests | HTTPS | yes | yes |
| Load Balancer | Flask Monolith | HTTP requests incl. session cookie and admin actions | HTTP(S) | yes | unknown |
| Flask Monolith | Customer Browser | session cookie, HTML pages, order and profile data | HTTPS | yes | yes |
| Flask Monolith | PostgreSQL | user records, bcrypt hashes, orders, profiles | PostgreSQL wire over plain TCP | yes | no |
| Flask Monolith | Payment Provider API | order/payment data, payment API key | HTTPS | yes | unknown |
| Payment Provider API | Flask Monolith | payment result and charge confirmation | HTTPS | yes | unknown |
| Environment Variables | Flask Monolith | database credentials, payment API key | process environment injection | yes | unknown |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Customer Browser"]
  end
  subgraph z1["DMZ"]
    n1["Load Balancer"]
  end
  subgraph z2["private subnet"]
    n2["Flask Monolith"]
  end
  subgraph z3["data tier / private subnet"]
    n3["PostgreSQL"]
  end
  subgraph z4["deployment / orchestration"]
    n4["Environment Variables"]
  end
  subgraph z5["third-party"]
    n5["Payment Provider API"]
  end
  n0 -->|"credentials, registration data, session cookie, order/profil (HTTPS)"| n1
  n1 -.->|"HTTP requests incl. session cookie and admin actions (HTTPS)"| n2
  n2 -->|"session cookie, HTML pages, order and profile data (HTTPS)"| n0
  n2 -.->|"user records, bcrypt hashes, orders, profiles (PostgreSQL wire over plain TCP)"| n3
  n2 -.->|"order/payment data, payment API key (HTTPS)"| n5
  n5 -.->|"payment result and charge confirmation (HTTPS)"| n2
  n4 -.->|"database credentials, payment API key (process environment injection)"| n2
```

**Trust boundaries:** internet | DMZ (load balancer); DMZ | private subnet (Flask Monolith); private subnet (Flask Monolith) | PostgreSQL data tier; private subnet | third-party Payment Provider API (organizational boundary); deployment/orchestration secret injection | Flask Monolith runtime (administrative boundary)

## Assumptions
- The load balancer terminates TLS and the LB-to-app hop may be plaintext inside the private network; the design does not say, so that flow is marked unknown for encryption and its tampering/confidentiality threats rest on that silence.
- No audit, access-log or security-log component is described anywhere, so repudiation threats rest on that stated absence rather than on a missing named component.
- Stated controls (bcrypt with per-user salt, ORM-only data access, ownership check on /orders/&lt;id&gt;, admin-role decorator, HttpOnly/Secure/SameSite=Lax cookie with 30-minute idle expiry, HTTPS to browsers) are accepted and not contradicted by any threat.
- MFA, login rate limiting, session-id rotation at login, HSTS, CSP/output escaping and account recovery are never mentioned; threats based on those gaps are omissions of the design, not invented controls.
- External entities (Customer Browser, Payment Provider API) were assessed for all six categories, but availability and integrity impacts against them are not attackable by us, so their DoS/EoP surface is modelled on the adjacent flows instead.
- Load Balancer and Environment Variables carry no data of their own: LB tampering/info-disclosure/availability are covered on the flows through it and on the LB element (T14, T27, T28, T29, T30, T34, T35, T39, T40), and secret-store availability/tampering/confidentiality on the Environment Variables flows.
- PostgreSQL is not described as a log, so repudiation against it is expressed through the monolith's missing audit trail (T11) rather than as a log-store weakness.
- The database credentials are assumed to be one shared application role with no per-user database identity, which underpins T16.
- No language model, agent, tool, vector store or agent orchestration exists in this design, so owasp_llm and owasp_asi are empty for all threats.
- Cloud provider platform, hypervisor and managed-service patching are out of scope; only customer-controlled configuration (IAM, listeners, secrets injection, rate limits, backups) is modelled.
- No threat identified for Environment Variables (Tampering): The element is a deploy-time injection of values into the application's process environment and the application only reads them, so there is no runtime write interface on the store itself to tamper through; alteration of the injected values on their way into the process is already modelled as tampering on the Environment Variables -&gt; Flask Monolith flow (T25). \[design: "Database credentials and the payment API key are read from environment variables injected at deploy time."\]
- No threat identified for Environment Variables (Denial of Service): The values are static for the life of the process and are read once at start-up rather than served over a reachable interface, so there is no request path to flood against this element; absence or loss of the injected values is a deploy-time/start-up failure already modelled on the Environment Variables -&gt; Flask Monolith flow (T36). \[design: "Database credentials and the payment API key are read from environment variables injected at deploy time."\]
- Reason not accepted for Payment Provider API (Spoofing) (no sentence of the design backs it): The payment provider is an external third party that the design only ever reaches as the callee of the monolith's outbound call, so a rogue endpoint answering in its place is already modelled as spoofing on the Flask Monolith -&gt; Payment Provider API flow (T11) and a forged payment result is modelled as tampering on the returning flow (T07); no separate element-level spoofing threat remains.

## Checks by code
- Threat evidence found verbatim in the design: 44/44.
- STRIDE per element (Microsoft SDL, 2006): 40/43 applicable (element, category) cells have a threat, 2 more were explained away by the completeness pass.
  - without a threat: Payment Provider API (external) - Spoofing
- Structural rules (Threagile-style): 10/10 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 170/170.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Customer Browser | 1 | · | 1 | · | · | · | 2 |
| Load Balancer | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| Flask Monolith | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| PostgreSQL | · | 1 | · | 1 | 1 | · | 3 |
| Environment Variables | · | · | · | 1 | · | · | 1 |
| Payment Provider API | · | · | 1 | · | · | · | 1 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | high | Spoofing | Flask Monolith | Credential stuffing and brute force against customer login |
| T02 | 6 | high | Information Disclosure | Flask Monolith -&gt; PostgreSQL | Customer and order data sniffed on the plaintext database link |
| T03 | 6 | high | Information Disclosure | Customer Browser -&gt; Load Balancer | TLS stripped on the browser-to-load-balancer hop |
| T04 | 6 | high | Elevation of Privilege | Flask Monolith | Admin access depends on per-route decorators with no default deny |
| T05 | 6 | high | Information Disclosure | Environment Variables | Database and payment secrets exposed through process environment |
| T06 | 6 | high | Tampering | Flask Monolith -&gt; PostgreSQL | Orders and prices altered in transit on the unencrypted database link |
| T07 | 6 | high | Tampering | Payment Provider API -&gt; Flask Monolith | Forged payment result accepted in place of a provider confirmation |
| T08 | 6 | high | Tampering | Customer Browser -&gt; Load Balancer | Client-supplied order and price fields trusted at checkout |
| T09 | 6 | high | Spoofing | Flask Monolith -&gt; Customer Browser | Session fixation via a session id not rotated at login |
| T10 | 6 | high | Tampering | Flask Monolith -&gt; Customer Browser | Stored script in profile data alters pages served to browsers |
| T11 | 4 | medium | Spoofing | Flask Monolith -&gt; Payment Provider API | Payment provider impersonated because provider trust is unstated |
| T12 | 4 | medium | Information Disclosure | Flask Monolith -&gt; Payment Provider API | Sensitive order data over-shared with the payment provider |
| T13 | 4 | medium | Information Disclosure | Payment Provider API -&gt; Flask Monolith | Provider charge metadata retained and exposed from the order store |
| T14 | 4 | medium | Repudiation | Flask Monolith | Admin and order actions not attributable without audit logging |
| T15 | 3 | medium | Information Disclosure | Load Balancer | Weak TLS policy at the load balancer permits traffic decryption |
| T16 | 4 | medium | Tampering | Load Balancer -&gt; Flask Monolith | Requests altered on the unprotected load balancer-to-app hop |
| T17 | 4 | medium | Information Disclosure | Load Balancer -&gt; Flask Monolith | Session cookies readable on the hop behind the load balancer |
| T18 | 4 | medium | Repudiation | Load Balancer | No load balancer access log to attribute requests |
| T19 | 6 | medium | Denial of Service | Load Balancer -&gt; Flask Monolith | Slow-request flood through the load balancer exhausts app workers |
| T20 | 6 | medium | Denial of Service | Customer Browser -&gt; Load Balancer | TLS handshake exhaustion at the public load balancer |
| T21 | 3 | medium | Spoofing | Load Balancer | Storefront name hijacked so traffic bypasses the load balancer |
| T22 | 4 | medium | Spoofing | Load Balancer -&gt; Flask Monolith | Requests spoofed to the app as if they came from the load balancer |
| T23 | 3 | medium | Tampering | Load Balancer | Load balancer TLS or routing configuration changed to redirect traffic |
| T24 | 3 | medium | Elevation of Privilege | Load Balancer | Over-scoped IAM on the load balancer control plane grants edge control |
| T25 | 3 | medium | Tampering | Environment Variables -&gt; Flask Monolith | Injected configuration swapped to redirect database or payment calls |
| T26 | 6 | medium | Denial of Service | Load Balancer | Distributed flooding of the public storefront edge |
| T27 | 4 | medium | Denial of Service | PostgreSQL | Database link disrupted by an on-path attacker |
| T28 | 4 | medium | Denial of Service | Flask Monolith -&gt; PostgreSQL | Unbounded ORM queries saturate the database |
| T29 | 3 | medium | Tampering | Flask Monolith -&gt; Payment Provider API | Payment amount altered in transit to the provider |
| T30 | 4 | medium | Denial of Service | Payment Provider API -&gt; Flask Monolith | Checkout wedged by unbounded waits on the payment provider |
| T31 | 4 | medium | Denial of Service | Flask Monolith -&gt; Payment Provider API | Checkout request flood exhausts payment provider quota |
| T32 | 3 | medium | Tampering | PostgreSQL | Order and profile rows written directly by a database-level attacker |
| T33 | 6 | medium | Spoofing | Customer Browser | Look-alike storefront used to phish customer credentials |
| T34 | 4 | medium | Repudiation | Customer Browser | Customer denies an order or profile change they made |
| T35 | 6 | medium | Tampering | Flask Monolith | Only order ownership is checked server-side; request field values are trusted |
| T36 | 6 | medium | Denial of Service | Flask Monolith | Unauthenticated login and registration requests can burn bcrypt CPU per request |
| T37 | 4 | medium | Information Disclosure | PostgreSQL | Orders and profile PII held in PostgreSQL without at-rest protection |
| T38 | 2 | low | Repudiation | Payment Provider API | Payment charges not attributable to a single customer transaction |
| T39 | 2 | low | Denial of Service | Environment Variables -&gt; Flask Monolith | Missing or corrupt injected secret prevents the app from starting |
| T40 | 2 | low | Information Disclosure | Environment Variables -&gt; Flask Monolith | Injected secrets leaked through error output |
| T41 | 2 | low | Denial of Service | Flask Monolith -&gt; Customer Browser | Oversized order responses exhaust app and network capacity |
| T42 | 3 | low | Information Disclosure | Flask Monolith -&gt; Customer Browser | Admin-visible customer data exfiltrated through injected script |
| T43 | 2 | low | Information Disclosure | Flask Monolith | Authenticated order pages cached and readable without the session |
| T44 | 3 | low | Spoofing | Environment Variables -&gt; Flask Monolith | Monolith redirected to an impersonated PostgreSQL server |

### T01 - Credential stuffing and brute force against customer login
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An unauthorized external user with breached email/password pairs can replay them at the public login form, which has no stated throttling, lockout or MFA, leading to takeover of customer accounts and exposure of their orders and profiles on Shopfront.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Add per-account and per-IP throttling plus progressive lockout on /login and /register (Flask-Limiter), require MFA for admin accounts, and reject credentials found in breached-password lists.

**References:** CWE-307, CWE-308, CAPEC-600, ASVS-6.2.1

### T02 - Customer and order data sniffed on the plaintext database link
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor or compromised workload with a sniffing position on the private subnet can capture the unencrypted PostgreSQL traffic, leading to disclosure of bcrypt password hashes, profiles and order records carried on that link.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Enforce sslmode=verify-full with a pinned CA on every SQLAlchemy connection, set PostgreSQL hostssl-only in pg_hba.conf, and restrict port 5432 to the app security group only.

**References:** CWE-319, CWE-311, CAPEC-157, ASVS-12.1.1

### T03 - TLS stripped on the browser-to-load-balancer hop
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An external threat actor on a hostile network can strip the TLS upgrade from the customer's first request because the design states no HSTS policy, leading to disclosure of submitted email/password credentials and session cookies on Shopfront.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Serve Strict-Transport-Security with a long max-age, includeSubDomains and preload at the load balancer, and never serve any account page over HTTP.

**References:** CWE-319, CWE-311, CAPEC-94, ASVS-12.1.1

### T04 - Admin access depends on per-route decorators with no default deny
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A customer role with a valid session can call an admin route that was registered outside the decorated set (new blueprint, AJAX helper or error path), leading to privileged storefront administration with a non-admin account.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Add a deny-by-default before_request check on the whole /admin blueprint, read the role only from the server-side session, and keep a route-enumeration test asserting every admin route is protected.

**References:** CWE-863, CWE-1220, CAPEC-122, ASVS-8.3.1

### T05 - Database and payment secrets exposed through process environment
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor with access to the app host's process environment or a verbose traceback can read the injected values, leading to disclosure of the database credentials and payment API key that protect Shopfront's data and payment capability.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Move both secrets to a secret manager fetched at start-up into memory, mount them as files rather than environment variables, and redact configuration from error handlers.

**References:** CWE-526, CWE-214, CAPEC-37, ASVS-13.3.1

### T06 - Orders and prices altered in transit on the unencrypted database link
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor with a network position on the private subnet can inject or rewrite unencrypted PostgreSQL traffic, leading to altered order totals, changed profile and email data and rewritten password hashes in the users table.

> Design evidence: the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Require TLS with server certificate verification on the SQLAlchemy engine, isolate the data-tier subnet behind a security group, and re-validate order totals server-side against catalogue prices before fulfilment.

**References:** CWE-319, CWE-345, CAPEC-94, ASVS-12.1.1

### T07 - Forged payment result accepted in place of a provider confirmation
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

An external threat actor who can reach the shop's payment result endpoint or intercept the provider hop can return a forged charge confirmation, leading to orders being marked paid without settled funds on Shopfront.

> Design evidence: the application talks to PostgreSQL and to the payment provider's API;

**Mitigation:** Verify a provider signature/HMAC on every inbound payment result, re-query the provider for the charge status before marking an order paid, and reconcile daily.

**References:** CWE-345, CWE-347, CAPEC-141, ASVS-12.2.1

### T08 - Client-supplied order and price fields trusted at checkout
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A customer with a valid session can alter client-supplied order fields (quantity, amount, product id) posted through the storefront, since the only documented server-side check is order ownership, leading to underpaid or mismatched orders in the shop's records.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Recompute prices and totals server-side from the catalogue on every order write, bind only allow-listed fields to the order model, and compare charged amount with the stored total before fulfilment.

**References:** CWE-472, CWE-602, CAPEC-129, ASVS-5.2.1

### T09 - Session fixation via a session id not rotated at login
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An unauthorized external user who can plant a known session id in a victim's browser can inherit the victim's authenticated session because the design never states that the session id is rotated at login, leading to account takeover on Shopfront.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Regenerate the server-side session id at login and on privilege change, invalidate the old id server-side, and bind the session record to the authenticated user id.

**References:** CWE-384, CWE-613, CAPEC-61, ASVS-3.2.1

### T10 - Stored script in profile data alters pages served to browsers
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A customer who stores script in a profile or order field can have that content rendered unescaped into pages served to other users and to admins because the design names no output-escaping or CSP control, leading to modified page content and actions taken as the victim.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Rely on Jinja2 autoescaping everywhere (no |safe), validate/normalise profile fields, and ship a strict Content-Security-Policy without unsafe-inline from the monolith.

**References:** CWE-79, CWE-116, CAPEC-63, ASVS-1.2.2

### T11 - Payment provider impersonated because provider trust is unstated
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An external threat actor who can intercept the provider hop can present a look-alike endpoint and return forged charge confirmations, leading to orders marked paid and payment payload disclosure for Shopfront.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API.

**Mitigation:** Require TLS with certificate verification and hostname pinning in the payment client, hard-code the provider base URL, and confirm each charge by id before fulfilling the order.

**References:** CWE-295, CWE-297, CAPEC-94, ASVS-12.2.1

### T12 - Sensitive order data over-shared with the payment provider
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A legitimate user's checkout makes the monolith send order and profile attributes to a third party whose data handling the design does not bound, leading to disclosure of customer data beyond what payment authorisation requires.

> Design evidence: the application talks to PostgreSQL and to the payment provider's API;

**Mitigation:** Send only the fields payment authorisation needs (amount, currency, provider token), never card data or full profile records, and enforce a field allow-list in the payment client.

**References:** CWE-359, CWE-201, CAPEC-116, ASVS-14.2.1

### T13 - Provider charge metadata retained and exposed from the order store
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An external threat actor able to read the provider's responses can observe the charge metadata (provider charge ids, card brand/last digits, amounts) that the monolith ingests and persists with orders, leading to disclosure of financial data from Shopfront.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Persist only the provider charge id and amount on the order, drop card metadata at the payment client boundary, and encrypt any stored financial identifiers at the application level.

**References:** CWE-359, CWE-311, CAPEC-116, ASVS-14.2.1

### T14 - Admin and order actions not attributable without audit logging
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A legitimate user or a malicious admin with a valid session can change orders or perform privileged admin operations and later deny them, because the design describes no security event log to attribute the action to an identity.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Emit structured audit events (actor id, session id, route, order id, outcome, timestamp) for logins, order writes and every admin action to append-only storage shipped off-host.

**References:** CWE-778, CWE-117, CAPEC-268, ASVS-16.1.1

### T15 - Weak TLS policy at the load balancer permits traffic decryption
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious actor retaining captured TLS traffic can decrypt it later because the design states no minimum TLS version or cipher policy at the load balancer, leading to disclosure of credentials and session cookies from Shopfront.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Restrict the listener to TLS 1.2+ with modern AEAD cipher suites and forward secrecy, disable legacy protocols/renegotiation, and monitor the certificate and policy drift.

**References:** CWE-326, CWE-327, CAPEC-217, ASVS-12.1.1

### T16 - Requests altered on the unprotected load balancer-to-app hop
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious internal actor with a foothold in the private subnet can modify requests on the hop behind the load balancer, whose protection the design does not state, leading to altered order parameters and injected admin actions reaching the monolith.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Terminate TLS inside the app or re-encrypt the LB-to-app hop (HTTPS/mTLS) and restrict the app security group to the load balancer's identity only.

**References:** CWE-319, CWE-345, CAPEC-94, ASVS-12.1.1

### T17 - Session cookies readable on the hop behind the load balancer
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious internal actor with a network position behind the load balancer can read session cookies and request bodies on that hop if it is plaintext, leading to replay of customer sessions against the monolith.

> Design evidence: the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Encrypt the LB-to-app hop (TLS with certificate verification) and restrict it to the load balancer so no other host can observe session cookies.

**References:** CWE-319, CWE-522, CAPEC-157, ASVS-12.1.1

### T18 - No load balancer access log to attribute requests
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious internal actor with a foothold in the DMZ can drive admin actions through the load balancer and later deny them because the design describes no load balancer access logging, leading to unauditable request attribution for Shopfront.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Enable load balancer access logging to a write-once bucket with client IP, TLS metadata and request ids, and correlate them with application audit events.

**References:** CWE-778, CWE-779, CAPEC-268, ASVS-16.1.1

### T19 - Slow-request flood through the load balancer exhausts app workers
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An external threat actor can open many slow requests through the load balancer and hold worker connections on the monolith, whose concurrency limits the design does not state, leading to unavailability of the storefront for legitimate customers.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Set listener and target-group timeouts, request and connection limits plus WAF rate rules at the load balancer, and configure the WSGI server with a bounded worker pool and request timeouts.

**References:** CWE-400, CWE-770, CAPEC-125, ASVS-2.2.1

### T20 - TLS handshake exhaustion at the public load balancer
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An external threat actor can open a large number of half-finished HTTPS connections to the internet-facing load balancer, whose protection policy the design does not state, leading to exhaustion of handshake capacity and unavailability of the storefront.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Front the load balancer with a CDN/WAF that absorbs handshake floods, enable SYN-cookie and connection limits, and alert on connection counts and TLS handshake errors.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-2.2.1

### T21 - Storefront name hijacked so traffic bypasses the load balancer
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

An external threat actor who hijacks DNS for the storefront name (no DNSSEC or registrar controls are described) can redirect customer traffic away from the load balancer, leading to credential and cookie capture at a look-alike endpoint for Shopfront.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Enable DNSSEC, registrar lock and MFA on DNS changes, monitor certificate transparency for unauthorised certificates, and pin issuance with CAA records.

**References:** CWE-350, CWE-290, CAPEC-142, ASVS-12.2.1

### T22 - Requests spoofed to the app as if they came from the load balancer
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious internal actor with a foothold in the private subnet can connect directly to the Flask app and pose as the load balancer with forged forwarding headers, leading to bypass of edge controls and attacker-chosen client identity being trusted by the storefront.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Restrict the app security group to the load balancer only, authenticate the LB-to-app hop (mTLS or validated ALB-signed headers), and never take trust decisions from unvalidated X-Forwarded-* values.

**References:** CWE-290, CWE-348, CAPEC-141, ASVS-12.1.1

### T23 - Load balancer TLS or routing configuration changed to redirect traffic
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor with load-balancer or cloud administrative credentials can change listener certificates, TLS policy or target groups, leading to customer sessions terminating on an attacker host and cookies and credentials harvested in transit.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Restrict listener/certificate/target-group changes to a tightly scoped IAM role with CloudTrail alerting on configuration changes, and enforce a modern TLS policy and HSTS at the listener.

**References:** CWE-345, CWE-319, CAPEC-176, ASVS-13.2.1

### T24 - Over-scoped IAM on the load balancer control plane grants edge control
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor who reaches the load balancer's management control plane with over-broad IAM permissions can escalate to full control of the edge (creating listeners, rules and target groups), leading to redirection of all storefront traffic and admin traffic.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Scope IAM to named load balancers and actions, require change approval for listener/rule edits, keep the control plane off the application network, and alert on new target groups or rules.

**References:** CWE-269, CWE-732, CAPEC-122, ASVS-8.2.1

### T25 - Injected configuration swapped to redirect database or payment calls
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor with deploy-configuration write access can change the injected values so the monolith talks to a rogue database or a look-alike payment endpoint, leading to captured credentials and falsified order and payment records.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Protect deploy configuration with least-privilege IAM and signed-pipeline review, pin the database host and payment base URL in code, and alert on connections to unknown endpoints.

**References:** CWE-441, CWE-345, CAPEC-176, ASVS-13.3.1

### T26 - Distributed flooding of the public storefront edge
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An external threat actor can flood the internet-facing load balancer, which the design fronts with no WAF, rate limit or bot control, leading to unavailability of the storefront and admin area for legitimate customers.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Front the load balancer with a CDN/WAF using rate-based and bot-control rules, set listener request limits, and add autoscaling with 5xx and latency alerting.

**References:** CWE-770, CWE-400, CAPEC-125, ASVS-2.2.1

### T27 - Database link disrupted by an on-path attacker
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A malicious internal actor with a network position on the plaintext database link can corrupt or drop the traffic between app and database, leading to failed transactions and unavailable order and profile reads for all customers.

> Design evidence: the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Encrypt and authenticate the database link with TLS, restrict the data tier to the app security group, and monitor for connection resets and replication/backup health.

**References:** CWE-319, CWE-400, CAPEC-125, ASVS-12.1.1

### T28 - Unbounded ORM queries saturate the database
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthorized external user can drive unbounded listing and search queries through the storefront because the design states no query limits, timeouts or pagination, leading to long-running queries saturating PostgreSQL for all customers.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Paginate and cap every ORM query, set statement_timeout and per-role connection limits in PostgreSQL, and add indexes for the storefront's filtered order/profile lookups.

**References:** CWE-400, CWE-770, CAPEC-130, ASVS-15.2.1

### T29 - Payment amount altered in transit to the provider
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor with an on-path position on the provider hop can alter the amount or currency of a payment request when that hop's protection is unstated, leading to charges that differ from the stored order.

> Design evidence: the application talks to PostgreSQL and to the payment provider's API;

**Mitigation:** Use TLS with certificate verification for the provider client, and verify the settled amount against the server-side order total on every provider callback.

**References:** CWE-345, CWE-319, CAPEC-94, ASVS-12.2.1

### T30 - Checkout wedged by unbounded waits on the payment provider
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A legitimate user or external actor can cause provider responses to stall because the design states no checkout timeout or circuit breaker, leaving checkout requests blocked and customers unable to complete orders.

> Design evidence: the application talks to PostgreSQL and to the payment provider's API;

**Mitigation:** Set explicit connect/read timeouts, retries with jitter and a circuit breaker on the payment client, and queue orders for asynchronous reconciliation when the provider is degraded.

**References:** CWE-1088, CWE-400, CAPEC-125, ASVS-15.2.1

### T31 - Checkout request flood exhausts payment provider quota
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthorized external user can trigger many checkout attempts that each call the payment provider, and the undesignated retry behaviour means the shop can be throttled or billed for the excess calls, leading to checkout unavailability.

> Design evidence: the application talks to PostgreSQL and to the payment provider's API;

**Mitigation:** Rate-limit checkout initiation per account, use idempotency keys so retries cannot duplicate calls, and cap payment client concurrency with a queue.

**References:** CWE-770, CWE-799, CAPEC-125, ASVS-2.2.1

### T32 - Order and profile rows written directly by a database-level attacker
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A malicious internal actor or an attacker holding the shared application database credentials can write directly to the users, orders and profile tables, bypassing the ORM and the ownership checks in the monolith, leading to reassigned order ownership and altered account data.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Run the app as a least-privilege role without DDL or superuser rights, keep human DBA access on a separate audited role, and enable pgaudit with alerting on out-of-band writes.

**References:** CWE-269, CWE-732, CAPEC-122, ASVS-8.2.1

### T33 - Look-alike storefront used to phish customer credentials
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** medium

An external threat actor can stand up a look-alike Shopfront login page and lure customers to it, since the design states no anti-phishing control such as HSTS preload or look-alike domain monitoring, leading to harvested credentials and account takeover.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Send HSTS with preload, register and monitor look-alike domains, and detect anomalous logins (new device/ASN) with step-up verification.

**References:** CWE-451, CWE-290, CAPEC-98, ASVS-3.1.1

### T34 - Customer denies an order or profile change they made
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A legitimate customer with a valid session can place or change an order and then deny it, because no per-transaction evidence retained by the design ties the action to the authenticated account beyond a 30-minute session.

> Design evidence: Sessions expire after 30 minutes of inactivity.

**Mitigation:** Retain an immutable order history with confirmation email, session id and timestamp per checkout, and surface it in the customer account for dispute resolution.

**References:** CWE-778, CWE-1050, CAPEC-268, ASVS-16.1.1

### T35 - Only order ownership is checked server-side; request field values are trusted
**STRIDE:** Tampering · **Likelihood:** high · **Impact:** medium · **Severity:** medium

The design specifies a server-side ownership check on order requests and a role decorator on admin routes, but no server-side validation or allowlist of the writable fields in the order/profile/registration payloads. A signed-in customer can therefore tamper with the request body (quantities, prices, order or profile attributes) and the SQLAlchemy ORM persists the altered values, letting them change data they should not control.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Validate every request body against an explicit schema, allowlist the fields a customer may set (never accept price, total, role or ownership fields from the client), recompute prices and totals server-side, and reject unknown fields instead of mass-assigning them onto ORM models.

**References:** CWE-472, CWE-915, OWASP ASVS V5.1

### T36 - Unauthenticated login and registration requests can burn bcrypt CPU per request
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

bcrypt is deliberately expensive and the design hashes with it on unauthenticated endpoints (registration, and password verification at login). No rate limiting, lockout or throttling is stated, so a burst of concurrent login/registration requests forces a full bcrypt computation each and can saturate the monolith's worker pool for legitimate customers and admins.

> Design evidence: Passwords are hashed with bcrypt and a per-user salt before they are stored in the `users` table.

**Mitigation:** Apply per-IP and per-account rate limiting and progressive lockout on login and registration, cap concurrent password-hash operations, tune the bcrypt cost factor to capacity, and front authentication endpoints with a challenge or CAPTCHA.

**References:** CWE-770, CWE-400, CWE-307

### T37 - Orders and profile PII held in PostgreSQL without at-rest protection
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The data tier stores user accounts, orders and profiles and the design states protection only for passwords (bcrypt hashing). No at-rest encryption or column-level protection is described for the remaining personal data, so anyone with access to the database volumes, snapshots or backups - or a restored copy outside the private subnet - reads customer emails, order history and profile attributes directly.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Encrypt the data tier at rest (volume/storage encryption and encrypted backups), restrict snapshot and backup access to the data-tier role, minimise and tokenise stored PII, and add column-level encryption for the most sensitive profile fields.

**References:** CWE-311, CWE-312, OWASP ASVS V6.1

### T38 - Payment charges not attributable to a single customer transaction
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** low

A legitimate user or an internal operator can dispute charges because a single shared payment API key is used for all checkouts and the provider sees no per-actor attribution, leading to unprovable payment claims for the shop.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Send a unique idempotency key and order reference with every charge, persist the provider charge id against the acting user's order, and reconcile provider statements with orders daily.

**References:** CWE-778, CWE-1050, CAPEC-268

### T39 - Missing or corrupt injected secret prevents the app from starting
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A negligent operator or an attacker able to edit deployment configuration can remove or corrupt an injected value so the monolith fails at boot or at first database call, leading to an outage of the storefront and admin area.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Validate required configuration at start-up with fail-fast schema checks, hold the previous known-good release for rollback, and alert on failed secret mounts and crash loops.

**References:** CWE-1188, CWE-20, CAPEC-125, ASVS-13.3.1

### T40 - Injected secrets leaked through error output
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** low

A negligent operator or an attacker can surface injected secret values in user-visible output because the design gives no handling rule for configuration errors, leading to disclosure of the database password and payment key through the monolith.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Disable debug mode and tracebacks in production, use a custom error handler that returns generic pages, and grep CI for accidental printing of configuration values.

**References:** CWE-209, CWE-526, CAPEC-37, ASVS-13.3.1

### T41 - Oversized order responses exhaust app and network capacity
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An unauthorized external user can request large or unpaginated order/profile listings so the monolith builds oversized responses, leading to worker and bandwidth exhaustion that slows the storefront for other customers.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Cap page sizes server-side, stream or paginate large listings behind the load balancer's buffering, and add response size and duration metrics with alerts.

**References:** CWE-400, CWE-770, CAPEC-130, ASVS-15.2.1

### T42 - Admin-visible customer data exfiltrated through injected script
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** low

A malicious user who gets script executed in an admin's browser can read the customer profiles and orders the admin pages render and send them to an external host, leading to bulk disclosure of customer data from Shopfront.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Escape all rendered profile fields, apply a CSP that blocks external script and connect targets, and mark admin responses no-store with a strict referrer policy.

**References:** CWE-79, CWE-200, CAPEC-63, ASVS-1.2.2

### T43 - Authenticated order pages cached and readable without the session
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** low

A malicious internal actor or a shared-device user with access to a browser or intermediary cache can retrieve previously rendered authenticated pages, because the design specifies cookie flags but no Cache-Control policy, leading to disclosure of profiles and orders.

> Design evidence: the session id travels in a cookie that is marked HttpOnly and Secure

**Mitigation:** Send Cache-Control: no-store and Pragma: no-cache on every authenticated and admin response, and forbid caching of order pages at intermediaries.

**References:** CWE-525, CWE-524, CAPEC-37, ASVS-3.5.1

### T44 - Monolith redirected to an impersonated PostgreSQL server
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** low

An external threat actor who can influence injected configuration or resolve the configured database hostname can direct the monolith to a look-alike PostgreSQL server, because the design states no verification of the database server's identity, leading to credential and order data capture.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Verify the PostgreSQL server certificate against a pinned CA (sslmode=verify-full) and fix database hostnames in code rather than configuration.

**References:** CWE-295, CWE-350, CAPEC-94, ASVS-12.1.1

## Catalog gaps (OWASP pytm threat library)
19 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
| HA01 | Path Traversal | Very High | Server | 126 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AA04 | Exploiting Trust in Client | High | Server | 22 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| AC19 | Reusing Session IDs (aka Session Replay) - ServerSide | High | Server | 60 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| INP04 | HTTP Request Splitting | High | Server | 105 |
| INP08 | Format String Injection | High | Lambda, Process, Server | 135 |
| INP11 | Relative Path Traversal | High | Server | 139 |
| INP16 | PHP Remote File Inclusion | High | Server | 193 |
| INP28 | XSS Targeting URI Placeholders | High | Server, Process | 244 |
| INP34 | SOAP Array Overflow | High | Server | 256 |
| INP37 | HTTP Request Smuggling | High | Server | 33 |
| SC03 | Embedding Scripts within Scripts | High | Server | 19 |
| SC04 | XSS Using Alternate Syntax | High | Server | 199 |
