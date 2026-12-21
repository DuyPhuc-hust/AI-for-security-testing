# Design of java-microservice

A microservice application. The services, external entities and information flows are:

## Services
- Service `config_server`: configuration server, infrastructural, local logging. (Configuration Server: Spring Cloud Config; Port: 8888)
- Service `admin`: administration server, infrastructural, local logging. (Administration Server: Spring Boot Admin; Port: 8026)
- Service `eureka_server`: service discovery, infrastructural, local logging. (Service Discovery: Eureka; Port: 8010)
- Service `user_service`: internal, local logging. (Port: 8016; Endpoints: ['/accounts', '/accounts/{id}', '/accounts/search', '/users'])
- Service `kafka`: message broker, infrastructural. (Message Broker: Kafka; Port: 9092)
- Service `mailer`: internal, local logging. (Port: 8020; Endpoints: ['/emails', '/send', '/send/email'])
- Service `reminder`: internal, local logging. (Port: 8015; Endpoints: ['/todo-changes', '/todos', '/todos/search', '/todos/{id}', '/todos/{id}/status', '/todo-statistics'])
- Service `api_gateway`: gateway, circuit breaker, resource server, infrastructural, csrf disabled, local logging, entrypoint, authorization, authentication. (Circuit Breaker: Hystrix; Port: 8018; Endpoints: ['/todos', '/accounts', '/accounts/me', '/accounts/me/todos'])
- Service `oauth`: authorization server, tokenstore, infrastructural, circuit breaker, local logging, authorization, authentication, entrypoint. (Authorization Server: Spring OAuth2; Port: 8017; Circuit Breaker: Hystrix)
- Service `proxy`: web application, infrastructural, local logging. (Web Application: Nginx; Port: 80)
- Service `zookeeper`: configuration server, infrastructural. (Configuration Server: ZooKeeper; Port: 2181)
- Service `jmx_monitoring`: internal.
- Service `todo_infra`: internal.

## External entities
- External entity `user`: user stereotype.
- External entity `logstash`: logging server. (Logging Server: Logstash; Port: 5044)

## Information flows
- `admin` sends to `config_server`: restful http.
- `config_server` sends to `eureka_server`: restful http.
- `eureka_server` sends to `admin`: restful http.
- `admin` sends to `user_service`: restful http.
- `config_server` sends to `user_service`: restful http.
- `admin` sends to `mailer`: restful http.
- `config_server` sends to `mailer`: restful http.
- `mailer` sends to `eureka_server`: restful http.
- `kafka` sends to `mailer`: restful http, message consumer kafka. ('Consumer Topic': "todo-mail")
- `reminder` sends to `eureka_server`: restful http.
- `admin` sends to `reminder`: restful http.
- `config_server` sends to `reminder`: restful http.
- `reminder` sends to `kafka`: restful http, message producer kafka. ('Producer Topic': "todo-mail")
- `eureka_server` sends to `api_gateway`: restful http.
- `admin` sends to `api_gateway`: restful http.
- `config_server` sends to `api_gateway`: restful http.
- `api_gateway` sends to `user_service`: restful http, load balanced link, feign connection. ('Load Balancer': "Ribbon")
- `config_server` sends to `oauth`: restful http.
- `oauth` sends to `user_service`: restful http, auth provider, load balanced link, feign connection. ('Load Balancer': "Ribbon")
- `oauth` sends to `eureka_server`: restful http.
- `admin` sends to `oauth`: restful http.
- `user` sends to `proxy`: restful http, authenticated, authorized.
- `user` sends to `oauth`: restful http, authenticated, authorized.
- `proxy` sends to `api_gateway`: restful http, authenticated, authorized.
- `zookeeper` sends to `kafka`: restful http.
- `proxy` sends to `logstash`: restful http.
- `user_service` sends to `logstash`: restful http.
- `reminder` sends to `logstash`: restful http.
- `eureka_server` sends to `logstash`: restful http.
- `api_gateway` sends to `logstash`: restful http.
- `oauth` sends to `logstash`: restful http.
- `admin` sends to `logstash`: restful http.
- `config_server` sends to `logstash`: restful http.
- `mailer` sends to `logstash`: restful http.
