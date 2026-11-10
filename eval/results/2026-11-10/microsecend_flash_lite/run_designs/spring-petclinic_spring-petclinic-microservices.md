# Design of spring-petclinic-microservices

A microservice application. The services, external entities and information flows are:

## Services
- Service `config_server`: configuration server, infrastructural. (Configuration Server: Spring Cloud Config; Port: 8888)
- Service `discovery_server`: service discovery, infrastructural. (Service Discovery: Eureka; Port: 8761)
- Service `tracing_server`: tracing server, infrastructural. (Tracing Server: Zipkin; Port: 9411)
- Service `admin_server`: administration server, infrastructural. (Administration Server: Spring Boot Admin; Port: 9090)
- Service `prometheus_server`: metrics server, infrastructural. (Metrics Server: Prometheus; Port: 9090)
- Service `grafana_server`: monitoring dashboard, infrastructural. (Monitoring Dashboard: Grafana; Port: 3000)
- Service `customers_service`: in memory data store, local logging, internal. (Port: 8081; In-Memory Data Store: HSQLDB; Logging Technology: Lombok; Endpoints: ['/owners', '/owners/{ownerId}', '/petTypes', '/owners/{ownerId}/pets', '/owners/*/pets/{petId}'])
- Service `vets_service`: in memory data store, internal. (Port: 8083; In-Memory Data Store: HSQLDB; Endpoints: ['/vets'])
- Service `visits_service`: in memory data store, local logging, internal. (Port: 8082; In-Memory Data Store: HSQLDB; Logging Technology: Lombok; Endpoints: ['/owners/*/pets/{petId}/visits', '/pets/visits'])
- Service `api_gateway`: gateway, infrastructural, load balancer, entrypoint, circuit breaker. (Gateway: Spring Cloud Gateway; Port: 8080; Load Balancer: Spring Cloud; Endpoints: ['/api/gatewayowners/{ownerId}', '/api/gateway'])

## External entities
- External entity `github_repository`: github repository. (URL: https://github.com/spring-petclinic/spring-petclinic-microservices-config)
- External entity `user`: user stereotype.

## Information flows
- `github_repository` sends to `config_server`: restful http. (Protocol: HTTPS)
- `config_server` sends to `discovery_server`: restful http.
- `tracing_server` sends to `discovery_server`: restful http.
- `config_server` sends to `tracing_server`: restful http.
- `admin_server` sends to `discovery_server`: restful http.
- `config_server` sends to `admin_server`: restful http.
- `prometheus_server` sends to `grafana_server`: restful http.
- `customers_service` sends to `discovery_server`: restful http.
- `config_server` sends to `customers_service`: restful http.
- `customers_service` sends to `tracing_server`: restful http.
- `customers_service` sends to `prometheus_server`: restful http.
- `vets_service` sends to `discovery_server`: restful http.
- `config_server` sends to `vets_service`: restful http.
- `vets_service` sends to `tracing_server`: restful http.
- `vets_service` sends to `prometheus_server`: restful http.
- `visits_service` sends to `discovery_server`: restful http.
- `config_server` sends to `visits_service`: restful http.
- `visits_service` sends to `tracing_server`: restful http.
- `visits_service` sends to `prometheus_server`: restful http.
- `discovery_server` sends to `api_gateway`: restful http.
- `user` sends to `api_gateway`: restful http.
- `config_server` sends to `api_gateway`: restful http.
- `api_gateway` sends to `prometheus_server`: restful http, load balanced link.
- `api_gateway` sends to `vets_service`: restful http, load balanced link.
- `api_gateway` sends to `visits_service`: restful http, load balanced link.
- `api_gateway` sends to `customers_service`: restful http, load balanced link, circuit breaker link.
- `api_gateway` sends to `tracing_server`: restful http, load balanced link.
