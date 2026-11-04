from secai.trust import audit_entry_points, trust_level


def test_levels_follow_what_the_handler_text_reads():
    assert trust_level('def f():\n    return request.args["q"]\n')[0] == "attacker_controlled"
    assert trust_level('@app.route("/o/<int:id>")\ndef f(id):\n    return "x"\n')[0] == "attacker_controlled"       # a path parameter
    assert trust_level('def f():\n    return db.execute("SELECT 1").fetchone()\n')[0] == "persistent_store"
    assert trust_level('def f():\n    return "ok"\n') == ("internal_value", [])
    assert trust_level('def f():\n    x = db.execute("SELECT 1")\n    return request.form["a"]\n')[0] == "attacker_controlled"   # the most dangerous wins


def test_an_entry_point_the_agent_says_takes_no_input_is_flagged_when_code_reads_the_request(tmp_path):
    (tmp_path / "app.py").write_text('@app.route("/a")\ndef a():\n    return request.args["x"]\n\n\n@app.route("/b")\ndef b():\n    return "ok"\n')
    eps = [{"route": "/a", "methods": ["GET"], "handler": "a", "line": 2, "auth": "none", "inputs": [], "sinks": [], "file": "app.py"},
           {"route": "/b", "methods": ["GET"], "handler": "b", "line": 7, "auth": "none", "inputs": [], "sinks": [], "file": "app.py"},
           {"route": "/c", "methods": ["GET"], "handler": "c", "line": 1, "auth": "none", "inputs": [], "sinks": [], "file": "missing.py"}]
    a, b, c = audit_entry_points(tmp_path, eps)
    assert a["trust_level"] == "attacker_controlled" and "request.args" in a["note"]
    assert b["trust_level"] == "internal_value" and "note" not in b and c["trust_level"] == "unknown"
