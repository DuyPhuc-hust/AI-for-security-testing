# Design of springboot-microservice

A microservice application. The services, external entities and information flows are:

## Services
- Service `service_registry`: infrastructural, service discovery. (Port: 8761; Service Discovery: Eureka)
- Service `config_server`: infrastructural, configuration server. (Port: 9296; Configuration Server: Spring Cloud Config)
- Service `zipkin_server`: infrastructural, tracing server. (Port: 9411; Tracing Server: Zipkin)
- Service `department_service`: internal, local logging. (Port: 9001; Endpoints: ['/departments', '/departments/{id}']; Logging Technology: Lombok)
- Service `user_service`: internal, local logging, load balancer. (Port: 9002; Endpoints: ['/users', '/users/{id}']; Load Balancer: Spring Cloud; Logging Technology: Lombok)
- Service `hystrix_dashboard`: infrastructural, monitoring dashboard, local logging. (Port: 9295; Monitoring Dashboard: Hystrix)
- Service `api_gateway`: infrastructural, gateway, circuit breaker, load balancer, entrypoint. (Port: 9191; Gateway: Spring Cloud Gateway; Circuit Breaker: Hystrix; Endpoints: ['/userServiceFallBack', '/departmentServiceFallBack'])

## External entities
- External entity `github_repository`: github repository. (URL: https://github.com/shabbirdwd53/config-server)
- External entity `user`: user stereotype.

## Information flows
- `github_repository` sends to `config_server`: restful http. (Protocol: HTTPS)
- `config_server` sends to `service_registry`: restful http.
- `department_service` sends to `zipkin_server`: restful http.
- `config_server` sends to `department_service`: restful http.
- `department_service` sends to `service_registry`: restful http.
- `user_service` sends to `zipkin_server`: restful http, load balanced link.
- `config_server` sends to `user_service`: restful http.
- `user_service` sends to `service_registry`: restful http, load balanced link.
- `user_service` sends to `department_service`: restful http, load balanced link.
- `config_server` sends to `hystrix_dashboard`: restful http.
- `hystrix_dashboard` sends to `service_registry`: restful http.
- `user` sends to `api_gateway`: restful http.
- `service_registry` sends to `api_gateway`: restful http.
- `config_server` sends to `api_gateway`: restful http.
- `api_gateway` sends to `user_service`: restful http, circuit breaker link, load balanced link.
- `api_gateway` sends to `department_service`: restful http, circuit breaker link, load balanced link.
- `zipkin_server` sends to `hystrix_dashboard`: restful http.
