# Design of piggymetrics

A microservice application. The services, external entities and information flows are:

## Services
- Service `config`: configuration server, plaintext credentials, infrastructural, csrf disabled, basic authentication, authentication. (Port: 8888; Configuration Server: Spring Cloud Config; Username: user; Password: password)
- Service `registry`: service discovery, plaintext credentials, infrastructural. (Service Discovery: Eureka; Port: 8761)
- Service `monitoring`: monitoring dashboard, infrastructural. (Monitoring Dashboard: Hystrix; Port: 8080)
- Service `turbine_stream_service`: monitoring server, infrastructural. (Monitoring Server: Turbine; Port: 8989)
- Service `rabbitmq`: message broker, infrastructural. (Message Broker: RabbitMQ; Port: 15672)
- Service `auth_service`: authorization server, authentication server, pre authorized endpoints, infrastructural, token server, encryption, local logging, resource server, csrf disabled, authentication scope all requests, authorization, authentication. (Authorization Server: Spring OAuth2; Port: 5000; Pre-authorized Endpoints: ['/uaa/users']; Endpoints: ['/uaa/users'])
- Service `account_service`: internal, pre authorized endpoints, local logging, resource server, circuit breaker, authentication, authorization. (Port: 6000; Pre-authorized Endpoints: ['/{name}']; Circuit Breaker: Hystrix; Endpoints: ['/{name}', '/', '/current', '/accounts/{accountName}'])
- Service `notification_service`: internal, local logging, resource server. (Port: 8000; Endpoints: ['/recipients/current', '/recipients'])
- Service `statistics_service`: internal, local logging, pre authorized endpoints, resource server, authentication, authorization. (Port: 7000; Pre-authorized Endpoints: ['/{accountName}']; Endpoints: ['/current', '/{accountName}', '/statistics/{accountName}'])
- Service `auth_mongodb`: database, plaintext credentials. (Database: MongoDB; Username: user; Password: password)
- Service `account_mongodb`: database, plaintext credentials. (Database: MongoDB; Username: user; Password: password)
- Service `statistics_mongodb`: database, plaintext credentials. (Database: MongoDB; Username: user; Password: password)
- Service `notification_mongodb`: database, plaintext credentials. (Database: MongoDB; Username: user; Password: password)
- Service `gateway`: gateway, infrastructural, load balancer, entrypoint, circuit breaker. (Gateway: Zuul; Port: 4000; Load Balancer: Ribbon)

## External entities
- External entity `mail_server`: mail server, plaintext credentials. (Mail Server: Gmail; Host: smtp.gmail.com; Port: 465; Username: dev-user; Password: dev-password)
- External entity `external_website`: external website. (URL: https://api.exchangeratesapi.io)
- External entity `user`: user stereotype.

## Information flows
- `config` sends to `registry`: restful http, plaintext credentials link, authenticated, authorized.
- `config` sends to `monitoring`: restful http, plaintext credentials link, authenticated, authorized.
- `turbine_stream_service` sends to `registry`: restful http, authenticated, authorized.
- `config` sends to `turbine_stream_service`: restful http, plaintext credentials link, authenticated, authorized.
- `turbine_stream_service` sends to `monitoring`: restful http, authenticated, authorized.
- `rabbitmq` sends to `turbine_stream_service`: restful http, authenticated, authorized.
- `auth_service` sends to `registry`: restful http, authenticated, authorized.
- `config` sends to `auth_service`: plaintext credentials link, restful http, authenticated, authorized.
- `account_service` sends to `registry`: restful http, circuit breaker link, authenticated, authorized. ('Circuit Breaker': "Hystrix")
- `auth_service` sends to `account_service`: restful http, plaintext credentials link, auth provider, authentication with plaintext credentials, authenticated, authorized.
- `account_service` sends to `auth_service`: restful http, feign connection, load balanced link, authenticated, authorized. ('Load Balancer': "Ribbon")
- `config` sends to `account_service`: plaintext credentials link, restful http, authenticated, authorized.
- `account_service` sends to `rabbitmq`: restful http, circuit breaker link, authenticated, authorized.
- `notification_service` sends to `registry`: restful http, authenticated, authorized.
- `auth_service` sends to `notification_service`: restful http, plaintext credentials link, auth provider, authentication with plaintext credentials, authenticated, authorized.
- `config` sends to `notification_service`: plaintext credentials link, restful http, authenticated, authorized.
- `notification_service` sends to `rabbitmq`: restful http, authenticated, authorized.
- `notification_service` sends to `mail_server`: plaintext credentials link, restful http, authenticated, authorized.
- `statistics_service` sends to `registry`: restful http, authenticated, authorized.
- `auth_service` sends to `statistics_service`: restful http, plaintext credentials link, auth provider, authentication with plaintext credentials, authenticated, authorized.
- `config` sends to `statistics_service`: plaintext credentials link, restful http, authenticated, authorized.
- `statistics_service` sends to `rabbitmq`: restful http, authenticated, authorized.
- `external_website` sends to `statistics_service`: restful http, authenticated, authorized.
- `account_service` sends to `statistics_service`: restful http, feign connection, circuit breaker link, load balanced link, authenticated, authorized. ('Circuit Breaker': "Hystrix";  'Load Balancer': "Ribbon")
- `notification_service` sends to `account_service`: restful http, feign connection, load balanced link, authenticated, authorized. ('Load Balancer': "Ribbon")
- `account_mongodb` sends to `account_service`: jdbc, plaintext credentials link, authenticated, authorized.
- `notification_mongodb` sends to `notification_service`: jdbc, plaintext credentials link, authenticated, authorized.
- `statistics_mongodb` sends to `statistics_service`: jdbc, plaintext credentials link, authenticated, authorized.
- `auth_mongodb` sends to `auth_service`: jdbc, plaintext credentials link, authenticated, authorized.
- `registry` sends to `gateway`: restful http, authenticated, authorized.
- `user` sends to `gateway`: restful http, authenticated, authorized.
- `config` sends to `gateway`: plaintext credentials link, restful http, authenticated, authorized.
- `gateway` sends to `account_service`: restful http, circuit breaker link, load balanced link, authenticated, authorized. ('Load Balancer': "Ribbon";  'Circuit Breaker': "Hystrix")
- `gateway` sends to `statistics_service`: restful http, circuit breaker link, load balanced link, authenticated, authorized. ('Load Balancer': "Ribbon";  'Circuit Breaker': "Hystrix")
- `gateway` sends to `notification_service`: restful http, circuit breaker link, load balanced link, authenticated, authorized. ('Load Balancer': "Ribbon";  'Circuit Breaker': "Hystrix")
- `gateway` sends to `auth_service`: restful http, circuit breaker link, load balanced link, auth provider, authenticated, authorized. ('Load Balancer': "Ribbon";  'Circuit Breaker': "Hystrix")
