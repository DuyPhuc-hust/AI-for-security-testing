# Threat model (STRIDE) - d1_shop_monolith.md

## System summary
Shopfront is a Flask monolith that serves both the customer storefront and the admin area from one codebase. Customers register with email and password; bcrypt with a per-user salt protects stored passwords and users get a server-side session carried in an HttpOnly/Secure/SameSite=Lax cookie with a 30-minute idle timeout. Orders and profiles live in PostgreSQL and are accessed only through the SQLAlchemy ORM, with server-side ownership checks on /orders/&lt;id&gt; and a role decorator on every /admin route. Browsers reach an HTTPS load balancer; behind it the application talks to PostgreSQL over a plain TCP connection in the private subnet and to a third-party payment provider API. Database credentials and the payment API key arrive as environment variables injected at deploy time. The analysis focuses on the cleartext database hop, the password-only authentication surface, the trust the design places in a per-route admin decorator, the handling of long-lived secrets, and the absence of any described throttling or audit trail.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Browser | web browser used by customers and by administrators | internet |
| Load Balancer | public HTTPS load balancer and TLS terminator | DMZ |
| Flask Monolith | Flask web application serving storefront and admin area | internal (private subnet) |
| PostgreSQL Database | PostgreSQL database holding users, orders and profiles | internal (private subnet) |
| Payment Provider API | third-party payment service API | third-party |
| Environment Variables | deploy-time configuration holding database credentials and the payment API key | deployment control plane |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Browser | Load Balancer | credentials, session cookie, profile and order data | HTTPS | yes | yes |
| Load Balancer | Flask Monolith | HTTP requests including session cookie and credentials | HTTP (not stated in the design) | yes | unknown |
| Flask Monolith | Load Balancer | HTML responses and Set-Cookie session id | HTTP (not stated in the design) | yes | unknown |
| Flask Monolith | PostgreSQL Database | SQL statements writing users (bcrypt hashes), orders and profiles | SQL over plain TCP | yes | no |
| PostgreSQL Database | Flask Monolith | result sets containing password hashes, profiles and orders | SQL over plain TCP | yes | no |
| Flask Monolith | Payment Provider API | payment API key, order amount and customer payment data | HTTPS (not stated in the design) | yes | unknown |
| Payment Provider API | Flask Monolith | transaction authorisation result | HTTPS (not stated in the design) | yes | unknown |
| Environment Variables | Flask Monolith | database credentials and payment API key | environment injection at deploy time | yes | unknown |

```mermaid
flowchart LR
  subgraph z0["internet"]
    n0["Browser"]
  end
  subgraph z1["DMZ"]
    n1["Load Balancer"]
  end
  subgraph z2["internal private subnet"]
    n2["Flask Monolith"]
    n3["PostgreSQL Database"]
  end
  subgraph z3["third-party"]
    n4["Payment Provider API"]
  end
  subgraph z4["deployment control plane"]
    n5["Environment Variables"]
  end
  n0 -->|"credentials, session cookie, profile and order data (HTTPS)"| n1
  n1 -.->|"HTTP requests including session cookie and credentials (HTTP not stated in the design)"| n2
  n2 -.->|"HTML responses and Set-Cookie session id (HTTP not stated in the design)"| n1
  n2 -.->|"SQL statements writing users bcrypt hashes, orders and profi (SQL over plain TCP)"| n3
  n3 -.->|"result sets containing password hashes, profiles and orders (SQL over plain TCP)"| n2
  n2 -.->|"payment API key, order amount and customer payment data (HTTPS not stated in the design)"| n4
  n4 -.->|"transaction authorisation result (HTTPS not stated in the design)"| n2
  n5 -.->|"database credentials and payment API key (environment injection at deploy time)"| n2
```

**Trust boundaries:** internet | DMZ (public load balancer); DMZ | private subnet (application tier); application process | PostgreSQL database; internal | third-party payment provider; deployment control plane | application runtime (secret injection); authenticated customer | admin role (authorisation boundary inside the monolith)

## Assumptions
- The load balancer is provider-operated infrastructure; patching and hypervisor concerns are out of scope, and because it performs no authentication or business logic its Spoofing, Tampering, Repudiation and Elevation surface is covered by the flows through it (T12, T13) and by the monolith's audit gap (T15).
- The load-balancer-to-application hop is assumed to be plain HTTP because the design only states that browsers reach the load balancer over HTTPS; if it is already TLS, the likelihood of T12 drops.
- The payment provider is assumed to be reached over the public internet with TLS and certificate validation performed by the HTTP client; T07 covers the case where that is not implemented, and the provider's own infrastructure is outside customer control.
- SameSite=Lax plus the HttpOnly and Secure flags are accepted as the CSRF control; no CSRF token is described, so any state-changing GET endpoint would be exposed (not modelled further).
- Session state is assumed to be server-side only (the cookie carries just the session id), so cookie tampering yields no elevation by itself; only fixation (T08) is modelled.
- The PostgreSQL volume and its backups are assumed to be encrypted at rest by the managed database service; the design is silent, so this must be verified (T19 covers the gap).
- The application is assumed to run as a single database role that owns the users, orders and profiles tables, since the design names no separate roles.
- Environment variables are assumed to be injected by a CI/CD pipeline or orchestrator secret store with restricted read access; loss of that store would stop deployments, a denial impact accepted and not modelled.
- No WAF, bot management, login throttling or account lockout is described anywhere in the design, so these are treated as absent rather than assumed present.
- Payment provider webhooks or callbacks into the shop are not described and are out of scope.
- Admin and customer accounts share the same login and session mechanism, because the design describes one monolith with one session model.
- Denial of service against the Environment Variables store itself is not modelled: unavailability there prevents deployment rather than degrading runtime.

## Checks by code
- Threat evidence found verbatim in the design: 21/21.
- STRIDE per element (Microsoft SDL, 2006): 17/46 applicable (element, category) cells have a threat.
  - without a threat: Load Balancer (process) - Spoofing; Load Balancer (process) - Tampering; Load Balancer (process) - Repudiation; Load Balancer (process) - Information Disclosure; Load Balancer (process) - Elevation of Privilege; Payment Provider API (external) - Spoofing; Environment Variables (datastore) - Information Disclosure; Environment Variables (datastore) - Denial of Service; Browser -&gt; Load Balancer (flow) - Tampering; Browser -&gt; Load Balancer (flow) - Denial of Service; Load Balancer -&gt; Flask Monolith (flow) - Tampering; Load Balancer -&gt; Flask Monolith (flow) - Denial of Service; Flask Monolith -&gt; Load Balancer (flow) - Tampering; Flask Monolith -&gt; Load Balancer (flow) - Information Disclosure; Flask Monolith -&gt; Load Balancer (flow) - Denial of Service; Flask Monolith -&gt; PostgreSQL Database (flow) - Tampering; Flask Monolith -&gt; PostgreSQL Database (flow) - Information Disclosure; Flask Monolith -&gt; PostgreSQL Database (flow) - Denial of Service; PostgreSQL Database -&gt; Flask Monolith (flow) - Tampering; PostgreSQL Database -&gt; Flask Monolith (flow) - Information Disclosure; PostgreSQL Database -&gt; Flask Monolith (flow) - Denial of Service; Flask Monolith -&gt; Payment Provider API (flow) - Tampering; Flask Monolith -&gt; Payment Provider API (flow) - Information Disclosure; Flask Monolith -&gt; Payment Provider API (flow) - Denial of Service; Payment Provider API -&gt; Flask Monolith (flow) - Tampering; Payment Provider API -&gt; Flask Monolith (flow) - Information Disclosure; Payment Provider API -&gt; Flask Monolith (flow) - Denial of Service; Environment Variables -&gt; Flask Monolith (flow) - Tampering; Environment Variables -&gt; Flask Monolith (flow) - Denial of Service
- Structural rules (Threagile-style): 6/11 met.
  - missing-authentication (CWE-306) on Browser -&gt; Load Balancer: expected a Spoofing or Elevation of Privilege threat; who is calling must be established where an untrusted source reaches a process
  - unencrypted-communication (CWE-319) on Flask Monolith -&gt; Load Balancer: expected a Information Disclosure or Tampering threat; the flow carries HTML responses and Set-Cookie session id and the design does not say if it is encrypted
  - unencrypted-communication (CWE-319) on Flask Monolith -&gt; PostgreSQL Database: expected a Information Disclosure or Tampering threat; the flow carries SQL statements writing users (bcrypt hashes), orders and profiles over SQL over plain TCP
  - unencrypted-communication (CWE-319) on PostgreSQL Database -&gt; Flask Monolith: expected a Information Disclosure or Tampering threat; the flow carries result sets containing password hashes, profiles and orders over SQL over plain TCP
  - unencrypted-communication (CWE-319) on Flask Monolith -&gt; Payment Provider API: expected a Information Disclosure or Tampering threat; the flow carries payment API key, order amount and customer payment data and the design does not say if it is encrypted
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 55/56.
  - not found (invented?): CWE-840 (T18)

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Browser | 1 | · | 1 | · | · | · | 2 |
| Load Balancer | · | · | · | · | 1 | · | 1 |
| Flask Monolith | 2 | 1 | 1 | 1 | 1 | 2 | 8 |
| PostgreSQL Database | · | 1 | · | 1 | 1 | · | 3 |
| Payment Provider API | · | · | 1 | · | · | · | 1 |
| Environment Variables | · | 1 | · | · | · | · | 1 |

**Still unaddressed after the completeness pass:** Flask Monolith -&gt; Load Balancer; Flask Monolith -&gt; PostgreSQL Database; PostgreSQL Database -&gt; Flask Monolith; Payment Provider API -&gt; Flask Monolith

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Information Disclosure | Flask Monolith -&gt; PostgreSQL | Cleartext application-to-database traffic exposes password hashes and customer data |
| T02 | 9 | high | Spoofing | Flask Monolith | No login throttling enables credential stuffing against customer and admin accounts |
| T03 | 9 | high | Spoofing | Browser | Password-only sign-in is phishable with a look-alike storefront |
| T04 | 6 | high | Elevation of Privilege | Flask Monolith | Profile update binding onto the ORM model allows role self-assignment |
| T05 | 6 | high | Elevation of Privilege | Flask Monolith | Admin authorisation depends on a per-route decorator being remembered |
| T06 | 6 | high | Information Disclosure | Environment Variables -&gt; Flask Monolith | Payment API key and database credentials exposed through the process environment |
| T07 | 6 | high | Spoofing | Flask Monolith -&gt; Payment Provider API | Payment provider endpoint can be impersonated if TLS is not verified or pinned |
| T08 | 6 | high | Spoofing | Flask Monolith | Session identifier is not rotated at sign-in, enabling session fixation |
| T09 | 6 | medium | Denial of Service | Flask Monolith | Unthrottled bcrypt verification turns a login flood into CPU exhaustion |
| T10 | 3 | medium | Tampering | Environment Variables | Deploy-time configuration can be repointed at attacker-controlled endpoints |
| T11 | 6 | medium | Denial of Service | Load Balancer | Volumetric and TLS-handshake flood against the public load balancer |
| T12 | 3 | medium | Information Disclosure | Load Balancer -&gt; Flask Monolith | Load-balancer-to-application hop carries session cookies without stated encryption |
| T13 | 3 | medium | Information Disclosure | Browser -&gt; Load Balancer | No HSTS or stated TLS floor allows downgrade of the browser-to-load-balancer path |
| T14 | 3 | medium | Tampering | PostgreSQL Database | A single application database role can rewrite password hashes and grant admin |
| T15 | 4 | medium | Repudiation | Flask Monolith | Admin actions are not audited, allowing later denial |
| T16 | 4 | medium | Denial of Service | PostgreSQL Database | Unbounded order and registration writes can exhaust database storage |
| T17 | 4 | medium | Repudiation | Browser | Customer can deny having placed an order |
| T18 | 4 | medium | Tampering | Flask Monolith | Order parameters are not validated, allowing business-logic tampering |
| T19 | 3 | medium | Information Disclosure | PostgreSQL Database | Database volume and backups are not stated to be encrypted at rest |
| T20 | 3 | low | Information Disclosure | Flask Monolith | Registration and sign-in responses disclose which emails have accounts |
| T21 | 2 | low | Repudiation | Payment Provider API | Provider-side transaction records are not mirrored, so a transaction cannot be proven |

### T01 - Cleartext application-to-database traffic exposes password hashes and customer data
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A network attacker positioned inside the private subnet, with the ability to sniff or ARP-spoof the plain TCP connection between the application host and the database, can capture the SQLAlchemy query stream, leading to disclosure of bcrypt password hashes, customer profiles and order records on the PostgreSQL Database.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Require TLS on the PostgreSQL connection (psycopg sslmode=verify-full with the managed CA bundled in the image), restrict the database security group so only the application hosts can reach port 5432, and apply deny-by-default network policy between the application and database subnets.

**References:** CWE-319, CWE-311, CAPEC-158, ASVS-12.1.1

### T02 - No login throttling enables credential stuffing against customer and admin accounts
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An external attacker, with a list of breached email and password pairs and an unthrottled sign-in route on the internet-facing storefront, can replay credentials automatically against the login endpoint, leading to takeover of customer and administrator accounts on the storefront and admin area.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Add per-account and per-IP rate limiting with exponential backoff on the login and registration routes (Flask-Limiter backed by Redis), reject passwords found in a breached-password list, alert on distributed low-and-slow attempts, and require passkey or TOTP MFA for accounts holding the admin role so a valid password alone is insufficient.

**References:** CWE-307, CWE-799, CAPEC-49, CAPEC-600

### T03 - Password-only sign-in is phishable with a look-alike storefront
**STRIDE:** Spoofing · **Likelihood:** high · **Impact:** high · **Severity:** high

An external attacker, with a look-alike domain and only a reusable password protecting the account, can lure a customer or administrator onto a cloned sign-in page and replay the captured password, leading to impersonation of that user against the storefront and, for administrators, the admin area.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Offer passkeys (WebAuthn) and require them for admin accounts, publish and enforce SPF/DKIM/DMARC on the shop domain, and send new-device sign-in notifications with one-click session revocation so a replayed password is detectable and reversible.

**References:** CAPEC-98, CWE-522, CWE-290

### T04 - Profile update binding onto the ORM model allows role self-assignment
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

An authenticated customer, with the ability to submit arbitrary form fields to the profile update endpoint that binds request data straight onto the SQLAlchemy user model, can set the role column to admin, leading to full control of orders, profiles and users through the admin area.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Bind profile updates to an explicit allowlist schema (a WTForms form or Pydantic model covering only email, name and address), mark role and is_admin as non-writable by any customer-facing endpoint, and derive the admin decision from a server-side session or database lookup rather than from request data.

**References:** CWE-915, CWE-269, CAPEC-122

### T05 - Admin authorisation depends on a per-route decorator being remembered
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

An authenticated non-admin user, with knowledge of an admin URL that was registered without the admin decorator or of an admin helper reachable outside a decorated route, can invoke it directly, leading to unauthorised administration of orders, profiles and users on the Flask Monolith.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Move the check into a central before_request hook keyed on the /admin URL prefix (or register the admin blueprint with a single guard), deny by default, and add a CI test that walks app.url_map and fails the build if any /admin rule is missing the guard.

**References:** CWE-863, CWE-285, CAPEC-122

### T06 - Payment API key and database credentials exposed through the process environment
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker who gains code execution, an exposed debug endpoint or a verbose traceback inside the Flask Monolith, with the process environment readable, can dump the database password and payment API key, leading to direct database access and fraudulent payment operations against stored profiles and orders.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Load both secrets at start-up from a secrets manager (AWS Secrets Manager or Vault) under a narrowly scoped instance role instead of plain environment variables, keep Flask debug and stack traces disabled in production, restrict the payment key to the minimum scope and amount, and rotate it on a schedule with revocation tested.

**References:** CWE-526, CWE-522

### T07 - Payment provider endpoint can be impersonated if TLS is not verified or pinned
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

A network attacker who controls DNS or routing on the application's egress path, with a certificate the HTTP client accepts because validation or pinning is not specified, can impersonate the payment provider API, leading to theft of the payment API key and order payment data and to falsified authorisation results on customer orders.

> Design evidence: Behind the load balancer the application talks to PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the private subnet.

**Mitigation:** Enforce TLS with full certificate and hostname verification in the payment client (requests with verify pointing at a pinned CA bundle), pin the provider's certificate or public key and alert on change, route egress through a NAT or proxy with a hostname allowlist, and reconcile every authorisation against the provider's server-side transaction records.

**References:** CWE-295, CWE-319, CAPEC-94, ASVS-12.1.1

### T08 - Session identifier is not rotated at sign-in, enabling session fixation
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker, with the ability to plant a chosen session cookie in a victim's browser before authentication (for example through a sibling subdomain or a crafted link), can keep using the same session id after the victim signs in, leading to impersonation of the customer or admin session on the storefront.

> Design evidence: A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and has a SameSite=Lax attribute.

**Mitigation:** Regenerate the server-side session id and delete the pre-authentication session record on every successful login and on every privilege change (Flask-Login session_protection='strong' plus an explicit session regeneration), and use the __Host- cookie prefix so the cookie cannot be set from a sibling subdomain.

**References:** CWE-384, CAPEC-60

### T09 - Unthrottled bcrypt verification turns a login flood into CPU exhaustion
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An external attacker, with no rate limit on the sign-in and registration routes and a deliberately expensive bcrypt work factor on every attempt, can send a high volume of authentication requests, leading to exhaustion of application worker CPU and unavailability of the storefront and admin area.

> Design evidence: Passwords are hashed with bcrypt and a per-user salt before they are stored in the `users` table.

**Mitigation:** Rate-limit the login and registration routes per IP and per account, cap concurrent bcrypt verifications with a dedicated worker pool or token bucket, reject oversized credential payloads before hashing, and set request timeouts plus horizontal scaling on the load balancer target group.

**References:** CWE-770, CWE-400, CAPEC-125

### T10 - Deploy-time configuration can be repointed at attacker-controlled endpoints
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with write access to the deployment configuration (CI/CD pipeline or platform console), where the database connection details and payment endpoint are supplied as plain environment variables, can redirect them to attacker-controlled hosts, leading to capture of database credentials, the payment API key and customer order data.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Define the database host and payment endpoint in immutable infrastructure-as-code reviewed by a second person, protect the pipeline with MFA and branch protection, sign deployment artefacts, and have the application log and alert on the endpoints it resolved at start-up.

**References:** CWE-494, CWE-345

### T11 - Volumetric and TLS-handshake flood against the public load balancer
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

An external attacker, with the storefront's public HTTPS endpoint reachable, can flood the load balancer with connection and TLS handshake requests, leading to exhaustion of listener capacity and unavailability of the storefront for all customers and administrators.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Attach AWS Shield Advanced and a WAF with rate-based rules and bot control to the load balancer, set listener connection limits plus idle and request timeouts, and configure target-group autoscaling and health checks so cheap connection floods cannot starve real sessions.

**References:** CWE-770, CAPEC-125

### T12 - Load-balancer-to-application hop carries session cookies without stated encryption
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

A network attacker with a foothold in the private subnet, where the hop behind the TLS-terminating load balancer is not stated to be encrypted, can sniff or spoof proxied requests, leading to theft of session cookies and credentials for customer and administrator accounts.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Re-encrypt the hop behind the load balancer with TLS or mTLS (backend protocol HTTPS with a trusted internal CA), restrict the application security group to the load balancer only, and use the __Host- cookie prefix so a stolen cookie is only replayable over that TLS path.

**References:** CWE-319, CWE-311, ASVS-12.1.1

### T13 - No HSTS or stated TLS floor allows downgrade of the browser-to-load-balancer path
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

A network attacker on the client's path, with no HSTS header or documented minimum TLS version on the listener, can strip TLS or force a weak protocol version on the first request, leading to disclosure of credentials and the session cookie for the storefront.

> Design evidence: Browsers reach the load balancer over HTTPS.

**Mitigation:** Serve Strict-Transport-Security with max-age=63072000, includeSubDomains and preload, configure the listener for TLS 1.2 or higher with modern cipher suites only, redirect all HTTP to HTTPS at the load balancer, and submit the domain to the HSTS preload list.

**References:** CWE-319, CWE-757, CAPEC-94, ASVS-12.1.1

### T14 - A single application database role can rewrite password hashes and grant admin
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who has obtained the database credentials from the application environment, with a single application role that owns the users, orders and profiles tables, can update password hashes or set the role column to admin directly, leading to persistent account takeover and integrity loss of order and profile data.

> Design evidence: Database credentials and the payment API key are read from environment variables injected at deploy time.

**Mitigation:** Give the runtime a least-privilege PostgreSQL role with no DDL or GRANT rights and column-level restrictions so role and is_admin cannot be updated, keep a separate migration role, enable pgaudit on users and orders, and alert on writes to users.role outside the application path.

**References:** CWE-250, CWE-269

### T15 - Admin actions are not audited, allowing later denial
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An administrator, with a valid admin session and no action logging described by the design, can change or delete orders and user records and later deny having done so, leading to an inability to attribute changes to orders, profiles and users during a dispute or incident.

> Design evidence: The `/admin` pages require the `admin` role, which is checked in a decorator on every admin route.

**Mitigation:** Emit an append-only audit event (actor id, route, target id, before and after values, source IP, request id, timestamp) from the admin guard into a write-once store such as S3 Object Lock or CloudWatch Logs with a retention policy, and make the application's database role unable to modify that store.

**References:** CWE-778, CAPEC-93

### T16 - Unbounded order and registration writes can exhaust database storage
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An external attacker, with no per-account quota or rate limit on registration and order creation, can generate large volumes of profiles and orders, leading to exhaustion of PostgreSQL storage and connection pool capacity and degradation of the storefront.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Apply per-account and per-IP quotas on registration and order creation, cap request body sizes and the SQLAlchemy pool size and overflow, set statement and idle-in-transaction timeouts, and monitor disk usage and table growth with alerting.

**References:** CWE-770, CWE-400

### T17 - Customer can deny having placed an order
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A customer, with a valid session and no tamper-evident order record or signed confirmation described by the design, can dispute the charge and claim the order was never placed, leading to unprovable chargebacks against order and payment records.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Persist an immutable order-placement event at checkout (user id, cart contents hash, price, source IP, timestamp, payment transaction id), email a confirmation carrying the provider's transaction reference, and retain it for at least the chargeback window.

**References:** CWE-778, CWE-345

### T18 - Order parameters are not validated, allowing business-logic tampering
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An authenticated customer, with control over the order fields in the request such as quantity, price and order state and only an ownership check described for the order route, can submit altered values, leading to underpayment or unauthorised order state changes on order records.

> Design evidence: Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user.

**Mitigation:** Recompute prices and totals server-side from the product catalogue at checkout, accept only an allowlisted set of editable fields with type and range validation, enforce allowed order-state transitions in the model layer, and ignore client-supplied price or state values.

**References:** CWE-840, CWE-472

### T19 - Database volume and backups are not stated to be encrypted at rest
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker who obtains access to the database's underlying storage or to a backup snapshot, with no at-rest encryption described in the design, can read the users, orders and profiles tables offline, leading to disclosure of bcrypt password hashes and customer PII.

> Design evidence: Passwords are hashed with bcrypt and a per-user salt before they are stored in the `users` table.

**Mitigation:** Enable storage encryption on the PostgreSQL instance and its automated backups and snapshots with a customer-managed KMS key, restrict snapshot sharing to the account only, and verify restore permissions are limited to the DBA role.

**References:** CWE-311, CWE-311

### T20 - Registration and sign-in responses disclose which emails have accounts
**STRIDE:** Information Disclosure · **Likelihood:** high · **Impact:** low · **Severity:** low

An unauthenticated attacker, with a registration form that must reject duplicate emails and a sign-in form whose error messages are distinguishable, can enumerate valid customer and admin email addresses, leading to a targeted credential-stuffing and phishing list against user accounts.

> Design evidence: Customers register with an email and a password.

**Mitigation:** Return one generic error for failed sign-in with identical response timing for known and unknown emails, move duplicate-email detection into an email-confirmation flow that does not reveal account existence, and rate-limit registration attempts per IP.

**References:** CWE-204, CWE-209, CAPEC-16

### T21 - Provider-side transaction records are not mirrored, so a transaction cannot be proven
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** low

A third-party payment provider, with no reconciliation record of authorisations kept by the shop because only orders and profiles are stored, can dispute or lose a transaction record, leading to an inability to prove payment status for a customer order.

> Design evidence: Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.

**Mitigation:** Persist the provider's transaction id, amount, status and timestamp against each order, reconcile daily against the provider's settlement report, and alert on unmatched or missing transactions.

**References:** CWE-778, CWE-345

## Catalog gaps (OWASP pytm threat library)
22 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC06 | Using Malicious Files | Very High | Server | 17 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP05 | Command Line Execution through SQL Injection | Very High | Server | 108 |
| INP06 | SQL Injection through SOAP Parameter Tampering | Very High | Server | 110 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AA04 | Exploiting Trust in Client | High | Server | 22 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| INP03 | Server Side Include (SSI) Injection | High | Server | 101 |
| INP08 | Format String Injection | High | Lambda, Process, Server | 135 |
| INP09 | LDAP Injection | High | Server | 136 |
| INP11 | Relative Path Traversal | High | Server | 139 |
| INP16 | PHP Remote File Inclusion | High | Server | 193 |
| INP28 | XSS Targeting URI Placeholders | High | Server, Process | 244 |
| INP34 | SOAP Array Overflow | High | Server | 256 |
| SC03 | Embedding Scripts within Scripts | High | Server | 19 |
| SC04 | XSS Using Alternate Syntax | High | Server | 199 |
| SC05 | Removing Important Client Functionality | High | Server | - |
