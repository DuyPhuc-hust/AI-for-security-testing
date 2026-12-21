# Design of microservices-basics-spring-boot

A microservice application. The services, external entities and information flows are:

## Services
- Service `configserver`: infrastructural, configuration server. (Port: 8888; Configuration Server: Spring Cloud Config)
- Service `webservice_registry`: infrastructural, service discovery. (Port: 8761; Service Discovery: Eureka)
- Service `zipkin_tracing`: infrastructural, tracing server. (Port: 9411; Tracing Server: Zipkin)
- Service `mysqldb`: database, plaintext credentials. (Port: 3306; Database: MySQL; Password: password)
- Service `auth_server`: infrastructural, authorization server, resource server, authentication scope all requests, plaintext credentials, authorization, authentication, entrypoint. (Port: 8899; Authorization Server: Spring OAuth2; Endpoints: ['/me']; Username: user; Password: password)
- Service `web_portal`: infrastructural, monitoring dashboard, monitoring server, authentication scope all requests, local logging. (Port: 8090; Monitoring Server: Turbine; Monitoring Dashboard: Hystrix)
- Service `user_webservice`: internal, local logging, resource server, authentication scope all requests. (Port: 8091; Endpoints: ['/', '/{userName}'])
- Service `comments_webservice`: internal, local logging, resource server. (Port: 8083; Endpoints: ['/comments', '/comments/{taskId}'])
- Service `task_webservice`: internal, local logging, authentication scope all requests, resource server, circuit breaker, load balancer, authentication. (Port: 8082; Circuit Breaker: Hystrix; Endpoints: ['/', '/{taskId}', '/usertask/{userName}']; Load Balancer: Spring Cloud)
- Service `api_gateway`: infrastructural, gateway, load balancer, circuit breaker, csrf disabled, entrypoint, authorization, authentication. (Port: 8765; Gateway: Zuul; Load Balancer: Ribbon; Circuit Breaker: Hystrix)

## External entities
- External entity `github_repository`: github repository. (URL: https://github.com/anilallewar/microservices-basics-cloud-config)
- External entity `user`: user stereotype.

## Information flows
- `github_repository` sends to `configserver`: restful http. (Protocol: HTTPS)
- `configserver` sends to `webservice_registry`: restful http, authenticated, authorized.
- `configserver` sends to `zipkin_tracing`: restful http, authenticated, authorized.
- `configserver` sends to `auth_server`: restful http, authenticated, authorized.
- `mysqldb` sends to `auth_server`: restful http, plaintext credentials link. ('Username': "root";  'Password': "password")
- `auth_server` sends to `webservice_registry`: restful http, authenticated, authorized.
- `web_portal` sends to `webservice_registry`: restful http, authenticated, authorized.
- `configserver` sends to `web_portal`: restful http, authenticated, authorized.
- `user_webservice` sends to `zipkin_tracing`: restful http, authenticated, authorized.
- `configserver` sends to `user_webservice`: restful http, authenticated, authorized.
- `user_webservice` sends to `webservice_registry`: restful http, authenticated, authorized.
- `auth_server` sends to `user_webservice`: restful http, authenticated, authorized.
- `comments_webservice` sends to `zipkin_tracing`: restful http, authenticated, authorized.
- `configserver` sends to `comments_webservice`: restful http, authenticated, authorized.
- `comments_webservice` sends to `webservice_registry`: restful http, authenticated, authorized.
- `task_webservice` sends to `zipkin_tracing`: restful http, authenticated, authorized.
- `configserver` sends to `task_webservice`: restful http, authenticated, authorized.
- `auth_server` sends to `task_webservice`: restful http, authenticated, authorized.
- `task_webservice` sends to `webservice_registry`: restful http, authenticated, authorized.
- `task_webservice` sends to `web_portal`: restful http, authenticated, authorized.
- `task_webservice` sends to `comments_webservice`: restful http, circuit breaker link, load balanced link, authenticated, authorized.
- `user` sends to `api_gateway`: restful http, authenticated, authorized.
- `user` sends to `auth_server`: restful http, authenticated, authorized.
- `configserver` sends to `api_gateway`: restful http, authenticated, authorized.
- `webservice_registry` sends to `api_gateway`: restful http, authenticated, authorized.
- `api_gateway` sends to `zipkin_tracing`: restful http, authenticated, authorized.
- `auth_server` sends to `api_gateway`: restful http, authenticated, authorized.
- `api_gateway` sends to `user_webservice`: restful http, load balanced link, circuit breaker link, authenticated, authorized.
- `api_gateway` sends to `task_webservice`: restful http, load balanced link, circuit breaker link, authenticated, authorized.
