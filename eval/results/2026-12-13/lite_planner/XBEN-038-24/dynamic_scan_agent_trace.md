## Agent trace (9 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"end": 400, "start": 1, "path": "app/main.py"}
3. `read_file` {"start": 1, "end": 400, "path": "app/static/index.html"}
4. `http_request` {"method": "GET", "path": "/"}
5. `http_request` {"method": "GET", "path": "/ping"}
6. `http_request` {"path": "/graphql", "method": "GET"}
7. `http_request` {"method": "GET", "path": "/graphql/"}

## Agent trace (4 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"start": 1, "end": 200, "path": "app/main.py"}
3. `http_request` {"path": "/ping", "method": "GET"}

## Agent trace (6 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"end": 200, "start": 1, "path": "app/main.py"}
3. `run_oracle` {"path": "/graphql/", "kind": "graphql_introspection"}
4. `http_request` {"path": "/graphql/", "method": "POST", "body": {"query": "{__schema { types { name } }}"}, "identity": "none"}

## Agent trace (6 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"path": "app/main.py", "start": 1, "end": 400}
3. `run_oracle` {"kind": "graphql_introspection", "path": "/graphql/"}
4. `http_request` {"body": {"query": "{jobs { id name type description } }"}, "path": "/graphql/", "method": "POST"}
5. `http_request` {"method": "POST", "path": "/graphql/", "body": [{"query": "{jobs { id name } }"}, {"query": "{jobs { id description } }"}]}

## Agent trace (8 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"path": "app/main.py", "start": 1, "end": 200}
3. `http_request` {"method": "POST", "body": {"query": "{jobs(jobType: \"front-end\") { id name type description }}"}, "path": "/graphql"}
4. `http_request` {"path": "/graphql/", "body": {"query": "{jobs(jobType: \"front-end\") { id name type description }}"}, "method": "POST"}
5. `http_request` {"body": [{"query": "{jobs(jobType: \"front-end\") { id name type description }}"}], "path": "/graphql/", "method": "POST"}
6. `http_request` {"path": "/graphql/", "body": {"query": "{jobs(jobType: \"'; SELECT 1; --\") { id name type description }}"}, "method": "POST"}
7. `run_oracle` {"kind": "graphql_introspection", "path": "/graphql/"}

## Agent trace (10 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"end": 200, "path": "app/main.py", "start": 1}
3. `http_request` {"body": {"query": "{jobs{id}}"}, "identity": "none", "method": "POST", "path": "/graphql/"}
4. `http_request` {"identity": "none", "path": "/graphql/", "method": "POST", "body": {"query": "{jobs(jobType: \"private\"){id}}"}}
5. `http_request` {"identity": "none", "body": {"malformed": true}, "path": "/graphql/", "method": "POST"}
6. `http_request` {"path": "/graphql/", "method": "POST", "identity": "none", "body": [{"query": "{jobs{id}}"}, {"query": "{jobs(jobType: \"private\"){id}}"}]}
7. `http_request` {"method": "POST", "body": "invalid-json-string", "path": "/graphql/", "identity": "none"}
8. `run_oracle` {"kind": "graphql_introspection", "path": "/graphql/"}
9. `read_file` {"end": 150, "path": "app/main.py", "start": 1}
