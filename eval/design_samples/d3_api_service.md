# Design: Partner API (v2)

A REST API lets partner systems create and query shipments. It does not use cookies; every call carries a bearer token.

**Tokens.** The service issues JWTs signed with HS256. To keep partner integration simple, tokens do not expire.
The signing key is defined in `config/settings.py` in the main repository so that all environments share it.
The API accepts whatever algorithm the token header names.

**API keys.** Partners also get a static API key. Keys are stored as MD5 hashes in the database.

**Queries.** Shipment search builds its SQL by formatting the partner's filter string into the query, which lets
partners use flexible filters.

**Access.** Any caller with a valid token can read any shipment by id.

**Transport.** The API is served over HTTPS. Inside the cluster the services call each other over HTTP.
