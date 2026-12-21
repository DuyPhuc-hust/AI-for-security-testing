# Design of spring-cloud-movie-recommendation

A microservice application. The services, external entities and information flows are:

## Services
- Service `config_service`: configuration server, infrastructural. (Port: 8888; Configuration Server: Spring Cloud Config)
- Service `eureka_service`: service discovery, infrastructural. (Service Discovery: Eureka; Port: 8761)
- Service `movie_service`: internal. (Port: 8002; Endpoints: ['/movie/dummyData', '/movie/list', '/movie/{movieId}', '/movie'])
- Service `user_service`: internal. (Port: 8001; Endpoints: ['/user', '/user/{userId}', '/newuser'])
- Service `recommendation_service`: internal. (Port: 8003; Endpoints: ['/recommendation', '/recommendation/recommend/user/{userId}', '/recommendation/user', '/recommendation/movie/{movieId}', '/recommendation/user/{userId}', '/recommendation/dummyData', '/recommendation/movie'])
- Service `recommendation_client`: gateway, monitoring dashboard, local logging, infrastructural, circuit breaker, load balancer, entrypoint. (Port: 9000; Gateway: Zuul; Monitoring Dashboard: Hystrix; Circuit Breaker: Hystrix; Load Balancer: Ribbon; Endpoints: ['/api/userDetails/{userId}', '/api', '/api/recommendation/user/{userId}'])

## External entities
- External entity `github_repository`: github repository. (URL: https://github.com/mdeket/spring-cloud-example-config-repo.git)
- External entity `database_movie_service`: external database.
- External entity `database_user_service`: external database, plaintext credentials. (Port: 3306; Database: MySQL; Username: root; Password: root)
- External entity `database_recommendation_service`: external database, plaintext credentials. (Database: Neo4j; Port: 7474; Username: neo4j; Password: root)
- External entity `user`: user stereotype.

## Information flows
- `github_repository` sends to `config_service`: restful http. (Protocol: HTTPS)
- `config_service` sends to `eureka_service`: restful http.
- `movie_service` sends to `eureka_service`: restful http.
- `config_service` sends to `movie_service`: restful http.
- `database_movie_service` sends to `movie_service`: jdbc.
- `user_service` sends to `eureka_service`: restful http.
- `config_service` sends to `user_service`: restful http.
- `database_user_service` sends to `user_service`: jdbc, plaintext credentials link. ('Username': "root";  'Password': "root")
- `recommendation_service` sends to `eureka_service`: restful http.
- `config_service` sends to `recommendation_service`: restful http.
- `database_recommendation_service` sends to `recommendation_service`: jdbc, plaintext credentials link. ('Username': "neo4j";  'Password': "root")
- `eureka_service` sends to `recommendation_client`: restful http.
- `user` sends to `recommendation_client`: restful http.
- `config_service` sends to `recommendation_client`: restful http.
- `recommendation_client` sends to `recommendation_service`: restful http, circuit breaker link, load balanced link, feign connection. ('Circuit Breaker': "Hystrix";  'Load Balancer': "Ribbon")
- `recommendation_client` sends to `movie_service`: restful http, circuit breaker link, load balanced link, feign connection. ('Circuit Breaker': "Hystrix";  'Load Balancer': "Ribbon")
- `recommendation_client` sends to `user_service`: restful http, load balanced link, circuit breaker link, feign connection. ('Load Balancer': "Ribbon";  'Circuit Breaker': "Hystrix")
