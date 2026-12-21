# Design of spring-boot-microservices

A microservice application. The services, external entities and information flows are:

## Services
- Service `configserver`: configuration server, infrastructural. (Configuration Server: Spring Cloud Config; Port: 8888)
- Service `webservice_registry`: service discovery, infrastructural. (Service Discovery: Eureka; Port: 8761)
- Service `auth_server`: authorization server, authentication server, infrastructural, encryption, tokenstore, plaintext credentials, resource server, authorization scope all requests, authentication, authorization, entrypoint. (Authorization Server: Spring OAuth2; Port: 8899; Endpoints: ['/me']; Username: dave; Password: secret)
- Service `web_portal`: internal, local logging. (Port: 8080)
- Service `user_webservice`: internal, resource server, authentication scope all requests, authentication, authorization. (Port: 8080; Endpoints: ['/', '/{userName}'])
- Service `comments_webservice`: internal, resource server, authentication scope all requests, authentication, authorization. (Port: 8080; Endpoints: ['/comments', '/comments/{taskId}'])
- Service `task_webservice`: internal, circuit breaker, resource server, authentication scope all requests, authentication, authorization. (Port: 8080; Endpoints: ['/', '/{taskId}', '/usertask/{userName}'])
- Service `api_gateway`: gateway, infrastructural, authentication scope all requests, load balancer, entrypoint, circuit breaker, authentication, authorization. (Gateway: Zuul; Port: 8080; Load Balancer: Ribbon)

## External entities
- External entity `github_repository`: github repository. (URL: https://github.com/anilallewar/sample-config)
- External entity `database_auth_server`: external database, plaintext credentials. (Database: MySQL; Port: 3306; Username: root; Password: password)
- External entity `user`: user stereotype.

## Information flows
- `github_repository` sends to `configserver`: restful http. (Protocol: HTTPS)
- `configserver` sends to `webservice_registry`: restful http, authenticated, authorized.
- `database_auth_server` sends to `auth_server`: jdbc, plaintext credentials link. ('Username': "root";  'Password': "password")
- `configserver` sends to `auth_server`: restful http, authenticated, authorized.
- `auth_server` sends to `webservice_registry`: restful http, auth provider, authenticated, authorized.
- `configserver` sends to `web_portal`: restful http, authenticated, authorized.
- `web_portal` sends to `webservice_registry`: restful http, authenticated, authorized.
- `configserver` sends to `user_webservice`: restful http, authenticated, authorized.
- `user_webservice` sends to `webservice_registry`: restful http, authenticated, authorized.
- `auth_server` sends to `user_webservice`: restful http, auth provider, authenticated, authorized.
- `configserver` sends to `comments_webservice`: restful http, authenticated, authorized.
- `comments_webservice` sends to `webservice_registry`: restful http, authenticated, authorized.
- `auth_server` sends to `comments_webservice`: restful http, auth provider, authenticated, authorized.
- `task_webservice` sends to `webservice_registry`: restful http, circuit breaker link, authenticated, authorized.
- `auth_server` sends to `task_webservice`: restful http, auth provider, authenticated, authorized.
- `configserver` sends to `task_webservice`: restful http, authenticated, authorized.
- `task_webservice` sends to `comments_webservice`: restful http, circuit breaker link, authenticated, authorized.
- `user` sends to `api_gateway`: restful http, authenticated request, authenticated, authorized.
- `user` sends to `auth_server`: restful http, authenticated, authorized.
- `api_gateway` sends to `auth_server`: restful http, auth provider, authenticated, authorized.
- `database_auth_server` sends to `api_gateway`: jdbc, plaintext credentials link. ('Username': "root";  'Password': "password")
- `api_gateway` sends to `user_webservice`: restful http, authenticated, authorized.
- `api_gateway` sends to `task_webservice`: restful http, authenticated, authorized.
- `api_gateway` sends to `web_portal`: restful http, authenticated, authorized.
- `configserver` sends to `api_gateway`: restful http, authenticated, authorized.
- `webservice_registry` sends to `api_gateway`: restful http, authenticated, authorized.
