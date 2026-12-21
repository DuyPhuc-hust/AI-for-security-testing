# Design of spring-boot-microservices-workshop

A microservice application. The services, external entities and information flows are:

## Services
- Service `discovery_server`: infrastructural, service discovery. (Port: 8761; Service Discovery: Eureka)
- Service `ratings_data_service`: internal, entrypoint. (Port: 8083; Endpoints: ['/ratingsdata', '/ratingsdata/movies/{movieId}', '/ratingsdata/user/{userId}'])
- Service `movie_info_service`: internal, entrypoint. (Port: 8082; Endpoints: ['/movies', '/movies/{movieId}'])
- Service `movie_catalog_service`: internal, load balancer, entrypoint. (Port: 8081; Load Balancer: Spring Cloud; Endpoints: ['/catalog', '/catalog/{userId}'])

## External entities
- External entity `external_website`: external website. (URL: https://api.themoviedb.org)

## Information flows
- `ratings_data_service` sends to `discovery_server`: restful http.
- `movie_info_service` sends to `discovery_server`: restful http.
- `external_website` sends to `movie_info_service`: restful http.
- `movie_catalog_service` sends to `discovery_server`: restful http, load balanced link.
- `movie_catalog_service` sends to `ratings_data_service`: restful http, load balanced link.
- `movie_catalog_service` sends to `movie_info_service`: restful http, load balanced link.
