# Design of apache-spring-boot-microservice-example

A microservice application. The services, external entities and information flows are:

## Services
- Service `apache_server`: web server, infrastructural, entrypoint. (Web Server: Apache httpd)
- Service `content_service`: internal. (Port: 11080; Endpoints: ['/'])
- Service `product_service`: internal. (Port: 11081; Endpoints: ['/', '/add/{seoName}'])
- Service `cart_service`: internal. (Port: 11082; Endpoints: ['/', '/count', '/{seoName}'])

## External entities
- External entity `user`: user stereotype.

## Information flows
- `user` sends to `apache_server`: restful http.
- `cart_service` sends to `product_service`: restful http.
- `apache_server` sends to `cart_service`: restful http.
- `apache_server` sends to `product_service`: restful http.
- `apache_server` sends to `content_service`: restful http.
