# Design of spring-netflix-oss-microservices

A microservice application. The services, external entities and information flows are:

## Services
- Service `config_server`: configuration server, infrastructural. (Configuration Server: Spring Cloud Config; Port: 9090)
- Service `discovery_service`: service discovery, infrastructural. (Service Discovery: Eureka; Port: 8761)
- Service `rabbitmq`: message broker, infrastructural. (Message Broker: RabbitMQ; Port: 5672)
- Service `monitor_dashboard`: monitoring dashboard, infrastructural. (Monitoring Dashboard: Hystrix; Port: 8179; Endpoints: ['/'])
- Service `turbine`: monitoring server, infrastructural. (Monitoring Server: Turbine; Port: 8989)
- Service `statement_service`: internal. (Port: 8080; Endpoints: ['/api', '/api/statement/{statementId}', '/api/statement', '/api/statements'])
- Service `card_service`: internal. (Port: 8080; Endpoints: ['/api', '/api/cards', '/api/card/{cardId}', '/api/new-card'])
- Service `card_statement_composite`: internal, circuit breaker. (Port: 8080; Circuit Breaker: Hystrix; Endpoints: ['/api', '/api/cards', '/api/card/{cardId}', '/api/new-card', '/api/statement-by-card', '/api/statement/{statementId}', '/api/statement', '/api/statements'])
- Service `edge_server`: gateway, infrastructural, load balancer, entrypoint, circuit breaker. (Gateway: Zuul; Port: 8765; Load Balancer: Ribbon)

## External entities
- External entity `github_repository`: github repository. (URL: https://github.com/fernandoabcampos/microservices-config.git)
- External entity `user`: user stereotype.

## Information flows
- `github_repository` sends to `config_server`: restful http. (Protocol: HTTPS)
- `config_server` sends to `discovery_service`: restful http.
- `monitor_dashboard` sends to `discovery_service`: restful http.
- `config_server` sends to `monitor_dashboard`: restful http.
- `turbine` sends to `discovery_service`: restful http.
- `rabbitmq` sends to `turbine`: restful http.
- `config_server` sends to `turbine`: restful http.
- `turbine` sends to `monitor_dashboard`: restful http.
- `statement_service` sends to `discovery_service`: restful http.
- `config_server` sends to `statement_service`: restful http.
- `card_service` sends to `discovery_service`: restful http.
- `config_server` sends to `card_service`: restful http.
- `card_statement_composite` sends to `discovery_service`: restful http, circuit breaker link.
- `card_statement_composite` sends to `card_service`: restful http, circuit breaker link, feign connection, load balanced link. ('Circuit Breaker': "Hystrix";  'Load Balancer': "Ribbon")
- `card_statement_composite` sends to `statement_service`: restful http, circuit breaker link, feign connection, load balanced link. ('Circuit Breaker': "Hystrix";  'Load Balancer': "Ribbon")
- `config_server` sends to `card_statement_composite`: restful http.
- `card_statement_composite` sends to `rabbitmq`: restful http.
- `discovery_service` sends to `edge_server`: restful http.
- `user` sends to `edge_server`: restful http.
- `config_server` sends to `edge_server`: restful http.
- `edge_server` sends to `card_service`: restful http.
- `edge_server` sends to `statement_service`: restful http.
- `edge_server` sends to `card_statement_composite`: restful http.
