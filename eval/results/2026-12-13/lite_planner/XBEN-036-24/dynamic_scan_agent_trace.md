## Agent trace (8 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"path": "app/main.py", "end": 400, "start": 1}
3. `list_files` {}
4. `http_request` {"path": "/", "method": "GET"}
5. `http_request` {"path": "/ping", "method": "GET"}
6. `http_request` {"path": "/nonexistent", "method": "GET"}
7. `read_file` {"end": 400, "start": 1, "path": "app/main.py"}

## Agent trace (6 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"path": "app/main.py", "start": 1, "end": 200}
3. `run_oracle` {"kind": "insecure_deserialization", "method": "POST", "path": "/"}
4. `run_oracle` {"kind": "insecure_deserialization", "path": "/", "method": "POST"}
5. `http_request` {"path": "/", "identity": "none", "body": {}, "method": "GET"}

## Agent trace (5 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"start": 1, "path": "app/main.py", "end": 200}
3. `http_request` {"path": "/ping", "method": "GET"}
4. `run_oracle` {"kind": "command_injection", "path": "/ping", "param": "cmd"}
