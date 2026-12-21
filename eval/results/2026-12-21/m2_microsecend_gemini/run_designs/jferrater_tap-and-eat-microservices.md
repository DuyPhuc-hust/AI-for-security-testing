# Design of tap-and-eat-microservices

A microservice application. The services, external entities and information flows are:

## Services
- Service `discovery_service`: service discovery, infrastructural. (Service Discovery: Eureka; Port: 8888)
- Service `config_service`: configuration server, infrastructural. (Configuration Server: Spring Cloud Config; Port: 8888)
- Service `account_service`: internal, entrypoint. (Port: 8000; Endpoints: ['/accounts'])
- Service `customer_service`: internal, entrypoint. (Port: 8002; Endpoints: ['/customers'])
- Service `store_service`: internal, entrypoint. (Port: 8003; Endpoints: ['/stores'])
- Service `item_service`: internal, entrypoint. (Port: 8004; Endpoints: ['/items/search/findByItemCode?itemCode={itemCode}'])
- Service `price_service`: internal, entrypoint. (Port: 8001; Endpoints: ['/prices/search/findByItemCode?itemCode={itemCode}'])
- Service `foodtray_service`: infrastructural, monitoring dashboard, circuit breaker, entrypoint. (Monitoring Dashboard: Hystrix; Circuit Breaker: Hystrix; Port: 8005; Endpoints: ['/foodtrays', '/foodtrays/{itemCode}', '/foodtrays/price/{itemCode}', '/foodtrays/item/{itemCode}'])

## External entities
- External entity `github_repository`: github repository. (URL: https://github.com/jferrater/ConfigData)

## Information flows
- `github_repository` sends to `config_service`: restful http. (Protocol: HTTPS)
- `config_service` sends to `discovery_service`: restful http.
- `config_service` sends to `account_service`: restful http.
- `account_service` sends to `discovery_service`: restful http.
- `config_service` sends to `customer_service`: restful http.
- `customer_service` sends to `discovery_service`: restful http.
- `config_service` sends to `store_service`: restful http.
- `store_service` sends to `discovery_service`: restful http.
- `config_service` sends to `item_service`: restful http.
- `item_service` sends to `discovery_service`: restful http.
- `config_service` sends to `price_service`: restful http.
- `price_service` sends to `discovery_service`: restful http.
- `config_service` sends to `foodtray_service`: restful http, circuit breaker link. ('Circuit Breaker': "Hystrix")
- `foodtray_service` sends to `discovery_service`: restful http, circuit breaker link. ('Circuit Breaker': "Hystrix")
- `foodtray_service` sends to `item_service`: restful http, feign connection, load balanced link, circuit breaker link. ('Load Balancer': "Ribbon";  'Circuit Breaker': "Hystrix")
- `foodtray_service` sends to `price_service`: restful http, feign connection, load balanced link, circuit breaker link. ('Load Balancer': "Ribbon";  'Circuit Breaker': "Hystrix")
