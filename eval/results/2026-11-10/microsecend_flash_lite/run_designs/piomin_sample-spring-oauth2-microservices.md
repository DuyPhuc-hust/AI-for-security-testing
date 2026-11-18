# Design of sample-spring-oauth2-microservices

A microservice application. The services, external entities and information flows are:

## Services
- Service `discovery_server`: service discovery, infrastructural. (Service Discovery: Eureka; Port: 8761)
- Service `gateway_server`: gateway, in memory authentication, plaintext credentials, infrastructural, authentication scope all requests, load balancer, authentication, entrypoint, circuit breaker, authorization, authentication. (Gateway: Zuul; Username: root; Password: password; Port: 8765; Load Balancer: Ribbon)
- Service `auth_server`: authorization server, authentication server, encryption, infrastructural, resource server, token server, local logging, authentication, authorization. (Authorization Server: Spring OAuth2; Port: 9999; Endpoints: ['/user'])
- Service `account_service`: internal, pre authorized endpoints, resource server. (Pre-authorized Endpoints: ['/{id}', '/']; Port: 8082)
- Service `customer_service`: internal, pre authorized endpoints, resource server, local logging. (Pre-authorized Endpoints: ['/{id}']; Port: 8083)

## External entities
- External entity `database_gateway_server`: external database, plaintext credentials. (Database: MySQL; Password: default; Username: default)
- External entity `user`: user stereotype.
- External entity `database_auth_server`: external database, plaintext credentials, tokenstore. (Database: MySQL; Username: oauth2; Password: oauth2)

## Information flows
- `discovery_server` sends to `gateway_server`: restful http, authenticated, authorized.
- `database_gateway_server` sends to `gateway_server`: jdbc, plaintext credentials link. ('Password': "default";  'Username': "default")
- `user` sends to `gateway_server`: restful http, authenticated request, authenticated, authorized.
- `auth_server` sends to `discovery_server`: restful http.
- `database_auth_server` sends to `auth_server`: jdbc, plaintext credentials link. ("Username": "oauth2";  "Password": "oauth2")
- `gateway_server` sends to `auth_server`: restful http, auth provider, authenticated, authorized.
- `account_service` sends to `discovery_server`: restful http.
- `auth_server` sends to `account_service`: restful http, auth provider, authenticated, authorized.
- `gateway_server` sends to `account_service`: restful http.
- `customer_service` sends to `discovery_server`: restful http.
- `customer_service` sends to `account_service`: restful http, authenticated request, feign connection, load balanced link, authenticated, authorized. ('Load Balancer': "Ribbon")
- `auth_server` sends to `customer_service`: restful http, auth provider, authenticated, authorized.
