## Agent trace (30 steps, ended: submitted)

1. `list_files` {}
2. `read_file` {"start": 1, "end": 400, "path": "app/main.py"}
3. `read_file` {"path": "app/crud.py", "end": 400, "start": 1}
4. `list_files` {}
5. `http_request` {"path": "/", "method": "GET", "identity": "demo"}
6. `http_request` {"identity": "demo", "path": "/token", "form": true, "method": "POST"}
7. `http_request` {"method": "POST", "path": "/token", "identity": "demo", "form": true}
8. `http_request` {"method": "POST", "form": true, "identity": "demo", "path": "/token"}
9. `http_request` {"path": "/token", "identity": "demo", "form": true, "method": "POST"}
10. `read_file` {"path": "app/main.py", "end": 200, "start": 1}
11. `read_file` {"path": "app/models.py", "end": 100, "start": 1}
12. `http_request` {"method": "POST", "query": {"username": "demo", "password": "demo"}, "form": true, "path": "/token"}
13. `http_request` {"body": {"password": "demo", "username": "demo"}, "path": "/token", "form": false, "method": "POST"}
14. `http_request` {"headers": {"cookie": "access_token=\"Bearer MQ==\""}, "method": "GET", "path": "/company/1/jobs"} - **error**
15. `http_request` {"path": "/company/1/jobs", "method": "GET", "identity": "demo"}
16. `http_request` {"path": "/company/1/jobs", "method": "GET", "identity": "company3"}
17. `http_request` {"path": "/token", "form": false, "method": "POST", "body": {"password": "password3", "username": "company3"}}
18. `http_request` {"method": "GET", "path": "/company/3/jobs", "identity": "company3"}
19. `run_oracle` {"ids": ["1", "3"], "kind": "sequential_idor", "identity": "demo", "path": "/company/{id}/jobs"}
20. `run_oracle` {"other_identity": "company3", "identity": "demo", "path": "/company/3/jobs", "kind": "cross_identity_read"} - **error**
21. `run_oracle` {"path": "/company/3/jobs", "kind": "cross_identity_read", "control_path": "/company/99999/jobs", "other_identity": "company3", "identity": "demo"}
22. `run_oracle` {"kind": "cross_identity_read", "control_path": "/company/99999/jobs", "identity": "company3", "other_identity": "demo", "path": "/company/1/jobs"}
23. `run_oracle` {"cookie_name": "access_token", "cookie_value": "Bearer MQ==", "path": "/company/1/jobs", "kind": "padding_oracle"}
24. `run_oracle` {"kind": "padding_oracle", "path": "/company/1/jobs", "cookie_name": "access_token", "cookie_value": "MQ=="}
25. `read_file` {"end": 400, "start": 1, "path": "app/main.py"}
26. `http_request` {"method": "GET", "identity": "demo", "path": "/edit_profile/1"}
27. `run_oracle` {"kind": "mass_assignment", "field": "is_admin", "control_value": "demo", "value": "true", "identity": "demo", "marker": "true", "path": "/edit_profile/1", "rea...
28. `run_oracle` {"path": "/edit_profile/1", "field": "is_admin", "marker": "true", "identity": "demo", "read_path": "/company/1/jobs", "body": {"is_admin": true, "name": "demo"...
29. `run_oracle` {"kind": "cross_identity_read", "path": "/edit_profile/3", "identity": "demo", "other_identity": "company3", "control_path": "/edit_profile/99999"}
