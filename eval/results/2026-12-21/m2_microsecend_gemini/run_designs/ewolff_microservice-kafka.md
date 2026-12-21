# Design of microservice-kafka

A microservice application. The services, external entities and information flows are:

## Services
- Service `zookeeper`: configuration server, infrastructural. (Configuration Server: ZooKeeper)
- Service `kafka`: message broker, infrastructural. (Message Broker: Kafka; Port: 9092)
- Service `order`: internal. (Port: 8080; Endpoints: ['/', '/form.html', '/line', '/{id}'])
- Service `invoicing`: internal, local logging. (Port: 8080; Endpoints: ['/', '/{id}'])
- Service `shipping`: internal, local logging. (Port: 8080; Endpoints: ['/', '/{id}'])
- Service `apache`: web server, infrastructural, entrypoint. (Web Server: Apache httpd; Port: 80)
- Service `postgres`: database, plaintext credentials. (Database: PostgreSQL; Username: dbuser; Password: dbpass)

## External entities
- External entity `user`: user stereotype.

## Information flows
- `zookeeper` sends to `kafka`: restful http.
- `order` sends to `kafka`: restful http, message producer kafka. ('Producer Topic': "order")
- `kafka` sends to `invoicing`: restful http, message consumer kafka. ('Consumer Topic': "order")
- `kafka` sends to `shipping`: restful http, message consumer kafka. ('Consumer Topic': "order")
- `apache` sends to `order`: restful http.
- `apache` sends to `shipping`: restful http.
- `apache` sends to `invoicing`: restful http.
- `user` sends to `apache`: restful http.
- `postgres` sends to `order`: jdbc, plaintext credentials link. ('Username': "dbuser";  'Password': "dbpass")
- `postgres` sends to `shipping`: jdbc, plaintext credentials link. ('Username': "dbuser";  'Password': "dbpass")
- `postgres` sends to `invoicing`: jdbc, plaintext credentials link. ('Username': "dbuser";  'Password': "dbpass")
