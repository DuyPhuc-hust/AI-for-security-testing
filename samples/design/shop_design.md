# VulnShop - System Design (v0.3)

> Sample design document with deliberate weaknesses, used to demo and evaluate
> the AI design review module.

## 1. Overview
VulnShop is an online store. Customers browse products, place orders and pay by
card. Staff manage the catalogue and users through an admin panel.

## 2. Components
| Component | Technology | Notes |
|---|---|---|
| Web frontend | React SPA | Served from a public CDN |
| Shop API | Python Flask | Public, behind the load balancer |
| Admin panel | Flask, same codebase | Exposed on `/admin` of the public API |
| Payment service | Internal Node.js service | Calls the external payment gateway |
| Database | PostgreSQL | Single instance, shared by Shop API and Payment service |
| Log server | ELK | Collects request logs from all services |

## 3. Data flows
1. Browser -> Shop API over HTTPS. Login returns a JWT which the SPA stores in
   `localStorage` and sends in the `Authorization` header. Tokens never expire,
   so customers stay logged in.
2. Shop API -> Payment service over plain HTTP inside the VPC. The full card
   number and CVV are forwarded in the JSON body.
3. Payment service -> external gateway over HTTPS.
4. All services connect to PostgreSQL with the same `shop_admin` database user.
5. Every service logs the full request body to ELK for debugging.

## 4. Authentication and authorisation
- Customers log in with username and password. There is no limit on login attempts.
- Admin users are identified by `role: "admin"` inside the JWT payload.
- The JWT is signed with HS256; the signing key is stored in the Git repository
  in `config.py` so all developers can run the system locally.

## 5. Operations
- Backups of the database are copied nightly to a public-read object storage bucket
  so the analytics team can download them easily.
- The API returns full stack traces to the client to speed up support.
