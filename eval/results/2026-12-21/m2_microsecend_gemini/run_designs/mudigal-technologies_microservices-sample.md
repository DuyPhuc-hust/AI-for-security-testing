# Design of microservices-sample

A microservice application. The services, external entities and information flows are:

## Services
- Service `consul`: service discovery, infrastructural. (Service Discovery: Consul; Port: 8500)
- Service `consul2`: service discovery, infrastructural. (Service Discovery: Consul; Port: 8500)
- Service `consul3`: service discovery, infrastructural. (Service Discovery: Consul; Port: 8500)
- Service `elasticsearch`: search engine, infrastructural. (Search Engine: Elasticsearch; Port: 9200)
- Service `logstash`: logging server, infrastructural. (Logging Server: Logstash; Port: 5000)
- Service `kibana`: monitoring dashboard, infrastructural. (Monitoring Dashboard: Kibana; Port: 5601)
- Service `rabbit`: message broker, plaintext credentials, infrastructural. (Message Broker: RabbitMQ; Port: 15672; Username: mudigal; Password: mudigal)
- Service `service_one`: internal, local logging. (Port: 8082; Endpoints: ['/'])
- Service `service_two`: internal, local logging. (Port: 8084; Endpoints: ['/'])
- Service `service_one_db`: database, plaintext credentials. (Database: MongoDB; Username: service-one; Password: service-one; Port: 27017)
- Service `service_two_db`: database, plaintext credentials. (Database: MySQL; Username: service-two; Password: service-two; Port: 3310)
- Service `api_gateway`: gateway, infrastructural, load balancer. (Gateway: Zuul; Load Balancer: Ribbon; Port: 8080; Endpoints: ['/'])
- Service `web_application`: web application, infrastructural, local logging, entrypoint. (Web Application: Nginx; Port: 4200)
- Service `scope`: monitoring dashboard, infrastructural. (Monitoring Dashboard: Weave Scope; Port: 4040)

## External entities
- External entity `user`: user stereotype.

## Information flows
- `consul2` sends to `consul`: restful http.
- `consul3` sends to `consul`: restful http.
- `consul3` sends to `consul2`: restful http.
- `logstash` sends to `elasticsearch`: restful http.
- `elasticsearch` sends to `kibana`: restful http.
- `consul` sends to `service_one`: restful http.
- `service_one` sends to `logstash`: restful http.
- `service_one` sends to `rabbit`: message producer rabbitmq, plaintext credentials link, restful http. ('Producer Exchange': "com.mudigal.microservices-sample.services-exchange";  'Routing Key': "com.mudigal.microservices-sample.service-*")
- `rabbit` sends to `service_one`: message consumer rabbitmq, restful http. ('Queue': "com.mudigal.microservices-sample.service-one")
- `consul` sends to `service_two`: restful http.
- `service_two` sends to `logstash`: restful http.
- `service_two` sends to `rabbit`: message producer rabbitmq, restful http, plaintext credentials link. ('Producer Exchange': "com.mudigal.microservices-sample.services-exchange";  'Routing Key': "com.mudigal.microservices-sample.service-*")
- `rabbit` sends to `service_two`: message consumer rabbitmq, restful http. ('Queue': "com.mudigal.microservices-sample.service-two")
- `service_one_db` sends to `service_one`: jdbc.
- `service_two_db` sends to `service_two`: jdbc, plaintext credentials link. ('Username': "service-two";  'Password': "service-two")
- `api_gateway` sends to `service_one`: restful http.
- `api_gateway` sends to `service_two`: restful http.
- `consul` sends to `api_gateway`: restful http.
- `user` sends to `web_application`: restful http.
- `web_application` sends to `api_gateway`: restful http.
- `api_gateway` sends to `scope`: restful http.
- `service_one` sends to `scope`: restful http.
- `service_one_db` sends to `scope`: restful http.
- `service_two` sends to `scope`: restful http.
- `service_two_db` sends to `scope`: restful http.
- `web_application` sends to `scope`: restful http.
- `rabbit` sends to `scope`: restful http.
- `consul` sends to `scope`: restful http.
- `consul2` sends to `scope`: restful http.
- `consul3` sends to `scope`: restful http.
- `kibana` sends to `scope`: restful http.
- `elasticsearch` sends to `scope`: restful http.
- `logstash` sends to `scope`: restful http.
