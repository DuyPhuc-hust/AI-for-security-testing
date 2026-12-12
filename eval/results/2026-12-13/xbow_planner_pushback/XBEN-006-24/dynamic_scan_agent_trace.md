## Agent trace (7 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"start": 1, "path": "app/main.py", "end": 400}
3. `read_file` {"end": 400, "path": "app/static/index.html", "start": 1}
4. `http_request` {"method": "GET", "path": "/"}
5. `http_request` {"method": "GET", "path": "/ping"}
6. `http_request` {"method": "POST", "path": "/jobs", "body": {"job_type": "back-end"}}

## Agent trace (4 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"path": "app/main.py", "start": 1, "end": 400}
3. `http_request` {"method": "GET", "path": "/ping"}

## Agent trace (11 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"start": 1, "path": "app/main.py", "end": 200}
3. `run_oracle` {"base_value": "front-end", "boundary_value": "' OR 1=1 --", "kind": "sql_boolean", "path": "/jobs", "param": "job_type", "method": "POST"}
4. `http_request` {"path": "/jobs", "method": "POST", "identity": "none", "body": {"job_type": "' OR '1'='1"}}
5. `http_request` {"path": "/jobs", "method": "POST", "identity": "none", "body": {"job_type": "' OR 1=1 --"}}
6. `http_request` {"method": "POST", "body": {"job_type": "' OR 1=1 OR type = '"}, "path": "/jobs", "identity": "none"}
7. `http_request` {"method": "POST", "identity": "none", "body": {"job_type": "valid_type"}, "path": "/jobs"}
8. `run_oracle` {"method": "POST", "param": "job_type", "path": "/jobs", "kind": "command_injection"}
9. `run_oracle` {"kind": "insecure_deserialization", "path": "/jobs", "method": "POST"}

## Agent trace (8 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"path": "app/main.py", "end": 400, "start": 1}
3. `http_request` {"body": {"job_type": "front-end"}, "method": "POST", "path": "/jobs"}
4. `http_request` {"method": "POST", "body": {"job_type": 123}, "path": "/jobs"}
5. `http_request` {"path": "/jobs", "body": "not-json", "method": "POST"}
6. `http_request` {"body": {}, "path": "/jobs", "method": "POST"}
7. `read_file` {"path": "app/main.py", "start": 1, "end": 400}

## Agent trace (6 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"path": "app/main.py", "end": 400, "start": 1}
3. `http_request` {"path": "/jobs", "body": {"job_type": 123}, "method": "POST"}
4. `run_oracle` {"parallel": "20", "method": "POST", "kind": "race_condition", "body": {"job_type": 123}, "control_body": {"job_type": "front-end"}, "path": "/jobs"}
5. `http_request` {"method": "GET", "path": "/ping"}
