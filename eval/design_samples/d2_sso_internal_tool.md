# Design: Internal reporting tool

Staff of the company use a single-page application backed by a REST API to read internal reports.

**Authentication.** The tool has no login form and stores no credentials. Sign-in is delegated entirely to the
corporate identity provider (OpenID Connect). The API receives a JWT issued by the identity provider and validates
the signature against the provider's published keys, accepts only RS256, and verifies the `exp`, `iss` and `aud`
claims on every request.

**Authorisation.** Each report has an owning team. The API returns a report only if the caller's team claim matches the
owning team; the check is made on the server in the report service.

**Transport.** All traffic, including calls between the API, the report service and the database, uses TLS.
The service mesh enforces mutual TLS between services.

**Secrets.** The database password and the key used to sign exports are stored in the cloud secret manager and are
fetched at start-up.

**Storage.** Reports are kept in a managed PostgreSQL instance; the service issues parameterised queries only.
