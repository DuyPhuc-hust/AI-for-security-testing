# Design: Shopfront (web shop monolith)

A Flask monolith serves the storefront and the admin area. Customers register with an email and a password.

**Accounts.** Passwords are hashed with bcrypt and a per-user salt before they are stored in the `users` table.
A signed-in user gets a server-side session; the session id travels in a cookie that is marked HttpOnly and Secure and
has a SameSite=Lax attribute. Sessions expire after 30 minutes of inactivity.

**Data.** Orders and profiles are stored in PostgreSQL through the SQLAlchemy ORM; no handwritten SQL is used.
Every `/orders/<id>` request checks on the server that the order belongs to the signed-in user. The `/admin` pages
require the `admin` role, which is checked in a decorator on every admin route.

**Network.** Browsers reach the load balancer over HTTPS. Behind the load balancer the application talks to
PostgreSQL and to the payment provider's API; the application-to-database link is a plain TCP connection inside the
private subnet.

**Secrets.** Database credentials and the payment API key are read from environment variables injected at deploy time.
