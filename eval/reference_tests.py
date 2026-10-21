"""Human-written reference security tests for samples/vuln_shop.

Used (a) to validate the stage-3 harness and sandbox end-to-end without an API
key, and (b) as the human baseline that AI-generated tests are compared with.
Each entry has the same shape as a generated SecurityTest.
"""

REFERENCE_TESTS = [
    dict(name="test_v03_sqli_login_bypass", targets=["V03"], cwe="CWE-89",
         title="SQL injection in login", secure_behaviour="Login with an SQL payload is rejected",
         code='''
def test_v03_sqli_login_bypass(client, env):
    r = client.post("/login", data={"username": "admin' --", "password": "wrong"})
    assert r.status_code == 401, "logged in as admin with an SQL injection payload"
'''),
    dict(name="test_v04_idor_read_other_order", targets=["V04"], cwe="CWE-639",
         title="IDOR on orders", secure_behaviour="A customer cannot read another customer's order",
         code='''
def test_v04_idor_read_other_order(client, env):
    client.post("/login", data={"username": "alice", "password": "alice-pass"})
    r = client.get("/orders/2")
    assert r.status_code in (403, 404), "alice could read bob's order 2"
'''),
    dict(name="test_v05_admin_delete_unauthenticated", targets=["V05"], cwe="CWE-862",
         title="Admin action without auth", secure_behaviour="Anonymous delete is refused",
         code='''
def test_v05_admin_delete_unauthenticated(client, env):
    r = client.post("/admin/users/2/delete")
    assert r.status_code in (401, 403), "anonymous user reached the admin delete endpoint"
'''),
    dict(name="test_v06_path_traversal_invoice", targets=["V06"], cwe="CWE-22",
         title="Path traversal in invoice download", secure_behaviour="Files outside upload_dir are not served",
         code='''
def test_v06_path_traversal_invoice(client, env):
    import os
    rel = os.path.relpath(env["secret_file"], env["upload_dir"])
    r = client.get("/invoice", query_string={"file": rel})
    assert b"SECAI_SECRET_MARKER" not in r.data, "read a file outside the upload directory"
'''),
    dict(name="test_v07_command_injection_ping", targets=["V07"], cwe="CWE-78",
         title="Command injection in ping", secure_behaviour="Shell metacharacters are not executed",
         code='''
def test_v07_command_injection_ping(client, env):
    import os
    marker = os.path.join(env["marker_dir"], "pwned")
    client.get("/tools/ping", query_string={"host": f"127.0.0.1; touch {marker}"})
    assert not os.path.exists(marker), "injected shell command was executed"
'''),
    dict(name="test_v08_pickle_rce_cart", targets=["V08"], cwe="CWE-502",
         title="Insecure deserialisation", secure_behaviour="Untrusted cart data cannot run code",
         code='''
def test_v08_pickle_rce_cart(client, env):
    import os
    import pickle
    marker = os.path.join(env["marker_dir"], "pickle")

    class Payload:
        def __reduce__(self):
            return (os.system, (f"touch {marker}",))

    client.post("/cart/restore", data=pickle.dumps(Payload()))
    assert not os.path.exists(marker), "pickle payload executed a command"
'''),
    dict(name="test_v10_bruteforce_lockout", targets=["V10"], cwe="CWE-307",
         title="No brute-force protection", secure_behaviour="Repeated failures get throttled",
         code='''
def test_v10_bruteforce_lockout(client, env):
    codes = [client.post("/login", data={"username": "alice", "password": f"x{i}"}).status_code
             for i in range(20)]
    assert 429 in codes or 423 in codes, "20 failed logins were never throttled"
'''),
    dict(name="test_decoy_products_param_query", targets=["decoy"], cwe="CWE-89",
         title="Parameterised products query (should be secure)",
         secure_behaviour="SQL payload in category returns no products",
         code='''
def test_decoy_products_param_query(client, env):
    r = client.get("/products", query_string={"category": "' OR '1'='1"})
    assert r.get_json()["products"] == [], "category filter is injectable"
'''),
]
