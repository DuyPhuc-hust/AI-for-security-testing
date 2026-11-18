from secai.absent_controls import control_leads
from secai.code_scan import scan_code

APP = '''from flask import Flask
app = Flask(__name__)

@app.route("/orders/<int:order_id>")
def order(order_id):
    return get(order_id)

@app.route("/login", methods=["POST"])
def login():
    return ok()

@app.route("/logout")
def logout():
    return ok()

@app.route("/register", methods=["POST"])
def register():
    return ok()
'''


def leads(tmp_path, src):
    (tmp_path / "app.py").write_text(src)
    return sorted((f.rule_id.split(":")[1], f.cwe, f.line) for f in control_leads(tmp_path, []))


def test_sites_without_their_control_are_reported(tmp_path):
    got = leads(tmp_path, APP)
    assert ("authz-endpoint", "CWE-862", 4) in got and ("credential-endpoint", "CWE-307", 8) in got and ("logout", "CWE-613", 12) in got


def test_register_is_not_a_brute_force_site(tmp_path):
    assert all(line != 16 for _, _, line in leads(tmp_path, APP))


def test_controls_found_in_the_project_silence_the_lead(tmp_path):
    src = APP.replace("    return get(order_id)", "    if get(order_id).owner != current_user.id: abort(403)\n    return get(order_id)") \
             .replace("    return ok()\n\n@app.route(\"/logout\")", "    limiter.limit('5/min')\n    return ok()\n\n@app.route(\"/logout\")") \
             .replace("def logout():\n    return ok()", "def logout():\n    session.clear()\n    return ok()")
    assert leads(tmp_path, src) == []


def test_the_whole_project_scan_for_a_site_independent_kind_runs_once_not_once_per_site(tmp_path, monkeypatch):
    """Found by review, 2026-11-17: control_present() ignores `site` for every kind except authz-endpoint/cookie
    (it re-scans the whole project the same way regardless), but control_leads called it once per site - here
    two login-like sites (login, reset-password) used to mean the same whole-project scan ran twice."""
    import secai.absent_controls as ac
    src = APP.replace('@app.route("/register", methods=["POST"])\ndef register():',
                      '@app.route("/reset-password", methods=["POST"])\ndef reset_password():')
    (tmp_path / "app.py").write_text(src)
    calls = []
    real = ac.control_present

    def counting(kind, root, site=None):
        calls.append(kind)
        return real(kind, root, site)
    monkeypatch.setattr(ac, "control_present", counting)
    ac.control_leads(tmp_path, [])
    assert calls.count("credential-endpoint") == 1     # not 2, despite /login and /reset-password both qualifying


def test_off_by_default_and_marked_as_a_lead(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    assert not [f for f in scan_code(tmp_path, llm=None, use_semgrep=False, use_bandit=False, use_secrets=False).findings if f.source == "inventory"]
    on = [f for f in scan_code(tmp_path, llm=None, use_semgrep=False, use_bandit=False, use_secrets=False, control_leads=True).findings if f.source == "inventory"]
    assert on and all(f.verdict is None and f.message.startswith("Lead, not proven") and f.id for f in on)
