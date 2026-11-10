# Design of spring-cloud-netflix-example

A microservice application. The services, external entities and information flows are:

## Services
- Service `admin_dashboard`: administration server, infrastructural, csrf disabled. (Administration Server: Spring Boot Admin; Port: 8040)
- Service `eureka_server`: service discovery, infrastructural, csrf disabled. (Service Discovery: Eureka; Port: 8761)
- Service `rabbitmq`: message broker, infrastructural. (Message Broker: RabbitMQ; Port: 4369)
- Service `config_server`: configuration server, infrastructural, csrf disabled. (Configuration Server: Spring Cloud Config; Port: 8100)
- Service `hystrix_dashboard`: monitoring dashboard, monitoring server, infrastructural, csrf disabled. (Monitoring Dashboard: Hystrix; Monitoring Server: Turbine; Port: 8050)
- Service `service_a`: internal, circuit breaker, csrf disabled. (Port: 8080; Endpoints: ['/']; Circuit Breaker: Hystrix)
- Service `service_b`: internal, csrf disabled. (Port: 8070; Endpoints: ['/'])
- Service `zuul`: gateway, infrastructural, load balancer, csrf disabled, entrypoint, circuit breaker. (Gateway: Zuul; Port: 8060; Load Balancer: Ribbon)
- Service `zipkin`: tracing server, infrastructural. (Tracing Server: Zipkin; Port: 9411)

## External entities
- External entity `user`: user stereotype.

## Information flows
- `admin_dashboard` sends to `config_server`: restful http.
- `config_server` sends to `eureka_server`: restful http.
- `config_server` sends to `rabbitmq`: restful http.
- `admin_dashboard` sends to `eureka_server`: restful http.
- `admin_dashboard` sends to `hystrix_dashboard`: restful http.
- `hystrix_dashboard` sends to `eureka_server`: restful http.
- `admin_dashboard` sends to `service_a`: restful http.
- `service_a` sends to `rabbitmq`: restful http.
- `config_server` sends to `service_a`: restful http.
- `service_a` sends to `eureka_server`: restful http.
- `service_a` sends to `hystrix_dashboard`: restful http.
- `admin_dashboard` sends to `service_b`: restful http.
- `service_b` sends to `rabbitmq`: restful http.
- `config_server` sends to `service_b`: restful http.
- `service_b` sends to `eureka_server`: restful http.
- `service_a` sends to `service_b`: restful http, feign connection.
- `user` sends to `zuul`: restful http.
- `zuul` sends to `service_a`: restful http.
- `eureka_server` sends to `zuul`: restful http.
- `rabbitmq` sends to `zipkin`: restful http.
- `service_b` sends to `zipkin`: restful http.
- `service_b` sends to `hystrix_dashboard`: restful http.
- `service_a` sends to `zipkin`: restful http.
- `admin_dashboard` sends to `rabbitmq`: restful http.
- `admin_dashboard` sends to `zuul`: restful http.
- `zuul` sends to `rabbitmq`: restful http.
- `zuul` sends to `zipkin`: restful http.
- `zuul` sends to `config_server`: restful http.
