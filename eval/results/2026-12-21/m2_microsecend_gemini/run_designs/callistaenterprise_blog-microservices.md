# Design of blog-microservices

A microservice application. The services, external entities and information flows are:

## Services
- Service `elasticsearch`: infrastructural, search engine. (Port: 9200; Search Engine: Elasticsearch)
- Service `kibana`: infrastructural, monitoring dashboard. (Port: 5601; Monitoring Dashboard: Kibana)
- Service `logstash`: infrastructural, logging server. (Port: 25826; Logging Server: Logstash)
- Service `rabbitmq`: infrastructural, message broker. (Port: 15672; Message Broker: RabbitMQ)
- Service `discovery_server`: infrastructural, service discovery, plaintext credentials. (Port: 8762; Service Discovery: Eureka; Username: user; Password: password)
- Service `config_server`: infrastructural, configuration server, local logging. (Port: 8888; Configuration Server: Spring Cloud Config)
- Service `auth_server`: infrastructural, authorization server, resource server, local logging, plaintext credentials, entrypoint, authorization, authentication. (Port: 9999; Authorization Server: Spring OAuth2; Endpoints: ['/user']; Username: acme; Password: acmesecret)
- Service `monitor_dashboard`: infrastructural, monitoring dashboard, local logging. (Port: 7979; Monitoring Dashboard: Hystrix; Endpoints: ['/'])
- Service `turbine_server`: infrastructural, monitoring server, local logging. (Port: 8989; Monitoring Server: Turbine)
- Service `zipkin_server`: infrastructural, tracing server. (Port: 9411; Tracing Server: Zipkin)
- Service `product_service`: internal, local logging. (Port: 8080; Endpoints: ['/product/{productId}', '/set-processing-time'])
- Service `recommendation_service`: internal, local logging. (Port: 8080; Endpoints: ['/recommendation', '/set-processing-time'])
- Service `review_service`: internal, local logging. (Port: 8080; Endpoints: ['/review', '/set-processing-time'])
- Service `composite_service`: internal, local logging, load balancer, circuit breaker, resource server. (Port: 8080; Endpoints: ['/', '/{productId}']; Load Balancer: Spring Cloud)
- Service `edge_server`: infrastructural, gateway, resource server, local logging, circuit breaker, load balancer, entrypoint, authorization, authentication. (Port: 8765; Gateway: Zuul; Load Balancer: Ribbon)

## External entities
- External entity `github_repository`: github repository. (URL: https://github.com/callistaenterprise/blog-microservices-config)
- External entity `user`: user stereotype.

## Information flows
- `elasticsearch` sends to `kibana`: restful http.
- `logstash` sends to `elasticsearch`: restful http.
- `github_repository` sends to `config_server`: restful http, encrypted.
- `config_server` sends to `discovery_server`: restful http. (Protocol: HTTPS)
- `config_server` sends to `rabbitmq`: restful http. (Protocol: HTTPS)
- `config_server` sends to `auth_server`: restful http, authenticated, authorized. (Protocol: HTTPS)
- `config_server` sends to `monitor_dashboard`: restful http. (Protocol: HTTPS)
- `monitor_dashboard` sends to `discovery_server`: restful http.
- `rabbitmq` sends to `turbine_server`: restful http.
- `turbine_server` sends to `discovery_server`: restful http.
- `config_server` sends to `turbine_server`: restful http. (Protocol: HTTPS)
- `turbine_server` sends to `monitor_dashboard`: restful http.
- `rabbitmq` sends to `zipkin_server`: restful http.
- `config_server` sends to `product_service`: restful http. (Protocol: HTTPS)
- `product_service` sends to `discovery_server`: restful http.
- `config_server` sends to `recommendation_service`: restful http. (Protocol: HTTPS)
- `recommendation_service` sends to `discovery_server`: restful http.
- `config_server` sends to `review_service`: restful http. (Protocol: HTTPS)
- `review_service` sends to `discovery_server`: restful http.
- `config_server` sends to `composite_service`: restful http, authenticated, authorized. (Protocol: HTTPS)
- `auth_server` sends to `composite_service`: restful http, authenticated, authorized. (Protocol: HTTPS)
- `composite_service` sends to `discovery_server`: restful http, circuit breaker link, load balanced link.
- `composite_service` sends to `rabbitmq`: restful http.
- `composite_service` sends to `product_service`: restful http, load balanced link.
- `composite_service` sends to `recommendation_service`: restful http, load balanced link.
- `composite_service` sends to `review_service`: restful http, load balanced link.
- `user` sends to `edge_server`: restful http, authenticated, authorized, encrypted.
- `user` sends to `auth_server`: restful http, authenticated, authorized, encrypted.
- `edge_server` sends to `composite_service`: restful http, circuit breaker link, authenticated, authorized. (Protocol: HTTPS)
- `discovery_server` sends to `edge_server`: restful http, authenticated, authorized.
- `config_server` sends to `edge_server`: restful http, authenticated, authorized. (Protocol: HTTPS)
- `edge_server` sends to `auth_server`: restful http, authenticated, authorized. (Protocol: HTTPS)
- `discovery_server` sends to `logstash`: restful http.
- `config_server` sends to `logstash`: restful http. (Protocol: HTTPS)
- `auth_server` sends to `logstash`: restful http. (Protocol: HTTPS)
- `product_service` sends to `logstash`: restful http.
- `recommendation_service` sends to `logstash`: restful http.
- `review_service` sends to `logstash`: restful http.
- `composite_service` sends to `logstash`: restful http.
- `monitor_dashboard` sends to `logstash`: restful http.
- `edge_server` sends to `logstash`: restful http. (Protocol: HTTPS)
- `zipkin_server` sends to `logstash`: restful http.
