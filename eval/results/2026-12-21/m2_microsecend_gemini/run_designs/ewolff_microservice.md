# Design of microservice

A microservice application. The services, external entities and information flows are:

## Services
- Service `eureka`: service discovery, infrastructural. (Service Discovery: Eureka; Port: 8761)
- Service `zuul`: gateway, load balancer, infrastructural, entrypoint, circuit breaker. (Gateway: Zuul; Load Balancer: Ribbon; Port: 8080)
- Service `turbine`: monitoring server, monitoring dashboard, infrastructural. (Monitoring Server: Turbine; Monitoring Dashboard: Hystrix; Port: 8989)
- Service `catalog`: internal. (Port: 8080; Endpoints: ['/{id}.html', '/list.html', '/form.html', '/searchForm.html', '/searchByName.html'])
- Service `customer`: internal. (Port: 8080; Endpoints: ['/form.html', '/list.html', '/{id}.html'])
- Service `order`: internal, load balancer, circuit breaker, local logging. (Load Balancer: Ribbon; Circuit Breaker: Hystrix; Port: 8080; Endpoints: ['/', '/form.html', '/{id}', '/line'])

## External entities
- External entity `user`: user stereotype.

## Information flows
- `eureka` sends to `zuul`: restful http.
- `user` sends to `zuul`: restful http.
- `turbine` sends to `eureka`: restful http.
- `catalog` sends to `eureka`: restful http.
- `customer` sends to `eureka`: restful http.
- `order` sends to `eureka`: restful http.
- `order` sends to `catalog`: restful http.
- `order` sends to `customer`: restful http.
- `order` sends to `turbine`: restful http.
- `zuul` sends to `customer`: restful http.
- `zuul` sends to `catalog`: restful http.
- `zuul` sends to `order`: restful http.
