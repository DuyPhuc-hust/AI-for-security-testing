"""Web API tests: real SQLite + real file handling, LLM replaced by a fake."""

import io
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secai.models import (DesignFlaw, DesignReview, PolicyDraft, PolicyResult, PolicySelection, SelectedPolicy,
                          ThreatModel, Component, Threat, TriageBatch, TriageVerdict, EntryPoint, NewIssue, PolicyBatch,
                          Policy)
from secai.web import create_app

ROOT = Path(__file__).resolve().parent.parent
H = {"X-SecAI": "1"}


class FakeLLM:
    def __init__(self, handler):
        self.handler, self.usage = handler, {"calls": 0}

    def structured(self, system, user, schema):
        self.usage["calls"] += 1
        return self.handler(user, schema)


def zip_dir(path: Path, prefix: str = "") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for f in sorted(path.rglob("*")):
            if f.is_file() and "__pycache__" not in f.parts:
                zf.write(f, prefix + str(f.relative_to(path)))
    return buf.getvalue()


@pytest.fixture
def make_client(tmp_path):
    def make(handler=lambda user, schema: None):
        return TestClient(create_app(tmp_path / "data", llm_factory=lambda: FakeLLM(handler), inline=True))
    return make


@pytest.fixture
def client(make_client):
    return make_client()


def new_project(client, name="shop"):
    r = client.post("/api/projects", data={"name": name}, headers=H)
    assert r.status_code == 201, r.text
    return r.json()["id"]


# ---------------- guards ----------------

def test_write_requires_custom_header_and_host_is_checked(client):
    assert client.post("/api/projects", data={"name": "x"}).status_code == 403
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 403
    r = client.get("/api/health")
    assert r.status_code == 200 and "nosniff" in r.headers["x-content-type-options"]
    assert client.get("/").status_code == 200  # static UI is served


# ---------------- policy library ----------------

def test_library_is_seeded_and_filterable(client):
    r = client.get("/api/policies").json()
    assert r["total"] >= 49 and "authentication" in r["facets"]["categories"]
    jwt = client.get("/api/policies", params={"tag": "jwt"}).json()["policies"]
    assert {p["id"] for p in jwt} == {"POL-11", "POL-14"}
    assert all(p["category"] == "files" for p in client.get("/api/policies", params={"category": "files"}).json()["policies"])
    assert client.get("/api/policies", params={"q": "csrf"}).json()["policies"][0]["id"] == "POL-17"
    sets = {s["id"]: s for s in client.get("/api/policy-sets").json()["sets"]}
    assert len(sets["preset:baseline"]["policy_ids"]) == 15 and sets["preset:full"]["builtin"]


def test_policy_set_save_and_delete(client):
    created = client.post("/api/policy-sets", json={"name": "My set", "policy_ids": ["POL-08", "POL-11"],
                                                     "description": "for this project"}, headers=H).json()
    sets = {s["id"]: s for s in client.get("/api/policy-sets").json()["sets"]}
    assert created["id"] in sets and sets[created["id"]]["policy_ids"] == ["POL-08", "POL-11"]
    assert not sets[created["id"]]["builtin"]
    # an inactive/unknown policy id in the set is rejected, same check as a run's own selection
    bad = client.post("/api/policy-sets", json={"name": "Bad set", "policy_ids": ["NOT-A-POLICY"]}, headers=H)
    assert bad.status_code == 422
    assert client.delete(f"/api/policy-sets/{created['id']}", headers=H).json() == {"deleted": created["id"]}
    assert created["id"] not in {s["id"] for s in client.get("/api/policy-sets").json()["sets"]}
    assert client.delete(f"/api/policy-sets/{created['id']}", headers=H).status_code == 404  # already gone
    assert client.delete("/api/policy-sets/preset:baseline", headers=H).status_code == 404  # built-in, protected


def test_custom_policy_crud_and_builtin_protection(client):
    body = dict(title="Tokens expire", requirement="API tokens must expire within one hour of issue.",
                applies_to=["code"], severity="high", category="session", tags=["tokens"], cwe=["CWE-613"])
    created = client.post("/api/policies", json=body, headers=H).json()
    assert created["id"] == "CUS-001" and created["source"] == "custom"
    assert client.put(f"/api/policies/{created['id']}", json=body | {"severity": "low"}, headers=H).json()["severity"] == "low"
    assert client.put("/api/policies/POL-01", json=body, headers=H).status_code == 403
    assert client.delete("/api/policies/POL-01", headers=H).status_code == 403
    assert client.delete(f"/api/policies/{created['id']}", headers=H).status_code == 200
    assert client.post("/api/policies", json=body | {"requirement": "too short"}, headers=H).status_code == 422
    assert client.post("/api/policies", json=body | {"applies_to": ["network"]}, headers=H).status_code == 422


def test_generate_creates_drafts_that_cannot_be_used_until_approved(make_client):
    def handler(user, schema):
        assert schema is PolicyDraft and "Passwords stored with an adaptive hash" in user  # existing titles passed
        mk = lambda t: Policy(id="x", title=t, requirement="Webhooks must verify signatures on every call.",
                              applies_to=["code"], category="api", tags=["webhook"])
        return PolicyDraft(policies=[mk("Passwords stored with an adaptive hash"), mk("Stripe webhook signatures"),
                                     mk("stripe webhook signatures")])

    client = make_client(handler)
    created = client.post("/api/policies/generate", json={"brief": "Flask app taking Stripe webhooks"}, headers=H).json()["created"]
    assert [p["title"] for p in created] == ["Stripe webhook signatures"]  # duplicates dropped
    assert created[0]["status"] == "draft" and created[0]["id"] == "GEN-001"
    pid = new_project(client)
    assert client.put(f"/api/projects/{pid}/selection", json={"policy_ids": ["GEN-001"]}, headers=H).status_code == 422
    client.post("/api/policies/GEN-001/status", params={"status": "active"}, headers=H)
    assert client.put(f"/api/projects/{pid}/selection", json={"policy_ids": ["GEN-001"]}, headers=H).status_code == 200


def test_generate_reports_llm_failure(make_client):
    def broken():
        raise RuntimeError("no credentials")
    from secai.web import create_app as make
    import tempfile
    c = TestClient(make(Path(tempfile.mkdtemp()), llm_factory=broken, inline=True))
    r = c.post("/api/policies/generate", json={"brief": "anything at all"}, headers=H)
    assert r.status_code == 502 and "no credentials" in r.json()["detail"]


# ---------------- uploads ----------------

def test_upload_rejects_unsafe_archives(client):
    pid = new_project(client)
    def post(data):
        return client.post(f"/api/projects/{pid}/source", files={"file": ("a.zip", data)}, headers=H)
    assert post(b"not a zip").status_code == 422
    for name in ("../evil.py", "/abs.py", "a/../../evil.py"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(name, "x")
        r = post(buf.getvalue())
        assert r.status_code == 422 and "unsafe path" in r.json()["detail"], name
    assert client.post(f"/api/projects/{pid}/source", params={"kind": "other"},
                       files={"file": ("a.zip", b"x")}, headers=H).status_code == 422


def test_delete_file_removes_it_and_is_idempotent(client):
    pid = new_project(client)
    client.post(f"/api/projects/{pid}/design", data={"text": "# Design\nsome text"}, headers=H)
    assert client.get(f"/api/projects/{pid}", headers=H).json()["files"]["design"] is True
    r = client.delete(f"/api/projects/{pid}/files/design", headers=H)
    assert r.status_code == 200 and r.json()["design"] is False
    assert client.get(f"/api/projects/{pid}", headers=H).json()["files"]["design"] is False
    # deleting again (nothing there) is not an error
    assert client.delete(f"/api/projects/{pid}/files/design", headers=H).status_code == 200
    assert client.delete(f"/api/projects/{pid}/files/not-a-kind", headers=H).status_code == 422


def test_design_upload_limit_is_raised_and_configurable(client, monkeypatch):
    import secai.web as web
    pid = new_project(client)
    # The default cap is now 10 MB (was 1 MB): a 2 MB document is accepted where it used to be rejected.
    assert web.MAX_DESIGN_BYTES >= 10 * 2**20
    doc = ("# Design\n" + "a" * 1000 + "\n") * 2000  # ~2 MB of UTF-8 text, over the old 1 MB cap
    assert len(doc.encode()) > 1_000_000
    r = client.post(f"/api/projects/{pid}/design",
                    files={"file": ("design.md", doc.encode(), "text/markdown")}, headers=H)
    assert r.status_code == 200, r.text
    assert client.get(f"/api/projects/{pid}", headers=H).json()["files"]["design"] is True
    # The cap and its 413 message both follow the constant, which SECAI_MAX_DESIGN_MB sets at import.
    monkeypatch.setattr(web, "MAX_DESIGN_BYTES", 3 * 2**20)
    r = client.post(f"/api/projects/{pid}/design",
                    files={"file": ("big.md", b"a" * (3 * 2**20 + 10), "text/markdown")}, headers=H)
    assert r.status_code == 413
    assert "3 MB" in r.json()["detail"]


def test_upload_flattens_wrapper_dir_and_skips_git(client):
    pid = new_project(client)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("repo-main/app.py", "x = 1\n")
        zf.writestr("repo-main/repo-main/inner.py", "y = 2\n")
        zf.writestr("repo-main/.git/config", "secret")
    r = client.post(f"/api/projects/{pid}/source", files={"file": ("a.zip", buf.getvalue())}, headers=H).json()
    assert r["source"] and r["source_files"] == 2 and r["extracted"] == 2
    assert client.post(f"/api/projects/{pid}/design", data={"text": "# Design\nAPI over HTTP"}, headers=H).json()["design"]


# ---------------- runs ----------------

def test_run_requires_policy_selection_and_inputs(client):
    pid = new_project(client)
    r = client.post(f"/api/projects/{pid}/runs", json={"module": "design"}, headers=H)
    assert r.status_code == 422 and "select at least one policy" in r.json()["detail"]
    client.put(f"/api/projects/{pid}/selection", json={"policy_ids": ["POL-08"]}, headers=H)
    run = client.post(f"/api/projects/{pid}/runs", json={"module": "design"}, headers=H).json()
    done = client.get(f"/api/runs/{run['id']}").json()
    assert done["status"] == "error" and "design document" in done["error"]
    assert client.post(f"/api/projects/{pid}/runs", json={"module": "hack"}, headers=H).status_code == 422


def test_run_rejects_malformed_options_before_queuing(client):
    """options validation happens at POST time (422, nothing queued) instead of letting the run start and
    only discover e.g. a non-numeric max_requests once execute() hits int(options[...])."""
    pid = new_project(client)
    before = len(client.get(f"/api/projects/{pid}/runs", headers=H).json()["runs"])
    bad = [
        {"module": "scan", "options": {"max_requests": "lots"}},
        {"module": "scan", "options": {"rounds": 0}},
        {"module": "scan", "options": {"rounds": 9}},
        {"module": "scan", "options": {"max_probes_per_entry": -1}},
        {"module": "test", "options": {"mode": "not-a-mode"}},
        {"module": "test", "options": {"max_requests": True}},  # bool is not a whole number here
    ]
    for body in bad:
        r = client.post(f"/api/projects/{pid}/runs", json=body, headers=H)
        assert r.status_code == 422, body
    after = client.get(f"/api/projects/{pid}/runs", headers=H).json()["runs"]
    assert len(after) == before  # none of the rejected bodies created a run row


def test_design_run_uses_snapshot_of_selected_policies(make_client):
    from secai.criteria_judge import CriteriaJudgement, CriterionAnswer
    doc = (ROOT / "samples/design/shop_design.md").read_text()
    quote = next(l for l in doc.splitlines() if len(l) > 40)[:60]

    def handler(user, schema):
        if schema is CriteriaJudgement:        # the selected policy has criteria: its own call
            assert "POL-08" in user and "POL-01" not in user                       # only the selection
            return CriteriaJudgement(answers=[CriterionAnswer(kind="non_compliant", condition="HTTP", answer="yes", quote=quote)],
                                     remediation="x")
        assert schema is DesignReview and "POL-08" not in user and "POL-01" not in user
        return DesignReview(summary="s", flaws=[DesignFlaw(id="D01", title="HTTP", severity="high", description="d",
                            design_evidence="e", recommendation="TLS", policy_ids=["POL-08"])], checklist=[])

    client = make_client(handler)
    pid = new_project(client)
    client.post(f"/api/projects/{pid}/design", data={"text": (ROOT / "samples/design/shop_design.md").read_text()}, headers=H)
    client.put(f"/api/projects/{pid}/selection", json={"policy_ids": ["POL-08"]}, headers=H)
    run = client.post(f"/api/projects/{pid}/runs", json={"module": "design"}, headers=H).json()
    done = client.get(f"/api/runs/{run['id']}").json()
    assert done["status"] == "done" and done["policy_ids"] == ["POL-08"] and done["usage"]["calls"] == 2
    assert "Design flaws" in done["markdown"] and "D01" in done["markdown"]
    assert [p["id"] for p in done["policies"]] == ["POL-08"]
    md = client.get(f"/api/runs/{run['id']}/download", params={"format": "md"})
    assert md.status_code == 200 and "attachment" in md.headers["content-disposition"]
    assert client.get(f"/api/runs/{run['id']}/download", params={"format": "sarif"}).status_code == 404


def test_recommend_filters_unknown_ids(make_client):
    def handler(user, schema):
        # POL-14 (JWT) is selected by code from the design text, so the model is only asked about the rest
        assert schema is PolicySelection and "POL-14" not in user and "POL-30" in user
        return PolicySelection(selected=[SelectedPolicy(policy_id="POL-30", reason="resets exist"),
                                         SelectedPolicy(policy_id="POL-30", reason="dup"),
                                         SelectedPolicy(policy_id="POL-14", reason="already chosen by code"),
                                         SelectedPolicy(policy_id="POL-999", reason="invented")])

    client = make_client(handler)
    pid = new_project(client)
    assert client.post(f"/api/projects/{pid}/runs", json={"module": "recommend"}, headers=H).json()["id"]
    err = client.get(f"/api/projects/{pid}/runs").json()["runs"][0]
    assert err["status"] == "error" and "Upload a design" in err["error"]
    client.post(f"/api/projects/{pid}/design", data={"text": "Tokens are JWTs signed with HS256."}, headers=H)
    run = client.post(f"/api/projects/{pid}/runs", json={"module": "recommend"}, headers=H).json()
    done = client.get(f"/api/runs/{run['id']}").json()
    chosen = {s["policy_id"]: s["reason"] for s in done["data"]["selected"]}
    assert len(done["data"]["selected"]) == len(chosen)                      # no duplicates
    assert chosen["POL-14"].startswith("Automatic: detected jwt") and chosen["POL-30"] == "resets exist"
    assert "POL-999" not in chosen


def test_review_without_llm_then_policy_filtered_tests_need_matching_findings(make_client):
    client = make_client()
    pid = new_project(client)
    client.post(f"/api/projects/{pid}/source", files={"file": ("s.zip", zip_dir(ROOT / "samples/vuln_shop"))}, headers=H)
    run = client.post(f"/api/projects/{pid}/runs", json={"module": "review", "options": {"no_llm": True}}, headers=H).json()
    done = client.get(f"/api/runs/{run['id']}").json()
    assert done["status"] == "done" and done["has_sarif"]
    ids = {f["cwe"] for f in done["data"]["findings"]}
    assert {"CWE-89", "CWE-78", "CWE-502"} <= ids
    assert client.get(f"/api/runs/{run['id']}/download", params={"format": "sarif"}).status_code == 200

    # policy-driven testing: selecting only a policy whose CWEs match nothing leaves nothing to test
    client.put(f"/api/projects/{pid}/selection", json={"policy_ids": ["POL-36"]}, headers=H)
    t = client.post(f"/api/projects/{pid}/runs", json={"module": "test"}, headers=H).json()
    err = client.get(f"/api/runs/{t['id']}").json()
    assert err["status"] == "error" and "matches the selected policies" in err["error"]


def test_pr_module_diffs_source_against_patched(make_client):
    from secai.models import PRReview
    seen = {}

    def handler(user, schema):
        assert schema is PRReview
        seen["diff"] = user
        return PRReview(summary="ok", verdict="approve", comments=[], fixed_finding_ids=[], remaining_finding_ids=[])

    client = make_client(handler)
    pid = new_project(client)
    client.post(f"/api/projects/{pid}/source", files={"file": ("s.zip", zip_dir(ROOT / "samples/vuln_shop"))}, headers=H)
    client.put(f"/api/projects/{pid}/selection", json={"policy_ids": ["POL-03"]}, headers=H)
    run = client.post(f"/api/projects/{pid}/runs", json={"module": "pr"}, headers=H).json()
    assert "patched" in client.get(f"/api/runs/{run['id']}").json()["error"]
    client.post(f"/api/projects/{pid}/source", params={"kind": "patched"},
                files={"file": ("p.zip", zip_dir(ROOT / "samples/vuln_shop_fixed"))}, headers=H)
    run = client.post(f"/api/projects/{pid}/runs", json={"module": "pr"}, headers=H).json()
    done = client.get(f"/api/runs/{run['id']}").json()
    assert done["status"] == "done", done["error"]
    assert "## File: app.py" in seen["diff"] and "+" in seen["diff"] and "pbkdf2_hmac" in seen["diff"]


def test_delete_project_removes_files_and_runs(client, tmp_path):
    pid = new_project(client)
    client.post(f"/api/projects/{pid}/design", data={"text": "hello design"}, headers=H)
    assert (tmp_path / "data" / "projects" / pid / "design.md").exists()
    assert client.delete(f"/api/projects/{pid}", headers=H).status_code == 200
    assert not (tmp_path / "data" / "projects" / pid).exists()
    assert client.get(f"/api/projects/{pid}").status_code == 404


def test_missing_credentials_become_a_readable_run_error(tmp_path):
    from secai.llm import LLM
    import anthropic

    def no_key_llm():  # a real LLM wrapper whose SDK has no credentials
        return LLM(client=anthropic.Anthropic(api_key=None, auth_token=None))

    import os
    saved = {k: os.environ.pop(k, None) for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")}
    try:
        c = TestClient(create_app(tmp_path / "d", llm_factory=no_key_llm, inline=True))
        pid = c.post("/api/projects", data={"name": "x"}, headers=H).json()["id"]
        c.post(f"/api/projects/{pid}/design", data={"text": "some design text"}, headers=H)
        c.put(f"/api/projects/{pid}/selection", json={"policy_ids": ["POL-08"]}, headers=H)
        run = c.post(f"/api/projects/{pid}/runs", json={"module": "threats"}, headers=H).json()
        err = c.get(f"/api/runs/{run['id']}").json()
        assert err["status"] == "error" and "credentials" in err["error"] and "TypeError" not in err["error"]
    finally:
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v


def test_threat_run_can_be_downloaded_for_threat_dragon(make_client):
    from secai.models import Component, Threat, ThreatModel
    tm = ThreatModel(system_summary="s", assumptions=[], components=[Component(name="API", kind="api", trust_zone="DMZ")],
                     threats=[Threat(id="T01", title="Tamper", stride="Tampering", component="API", description="d",
                                     design_evidence="e", likelihood="high", impact="high", severity="high",
                                     mitigation="m", references=[])])
    client = make_client(lambda user, schema: tm if schema is ThreatModel else schema(threats=[]))
    pid = new_project(client)
    client.post(f"/api/projects/{pid}/design", data={"text": "design text"}, headers=H)
    run = client.post(f"/api/projects/{pid}/runs", json={"module": "threats"}, headers=H).json()
    r = client.get(f"/api/runs/{run['id']}/download", params={"format": "tdmodel"})
    assert r.status_code == 200 and r.headers["content-disposition"].endswith('.tdmodel.json"')
    cells = r.json()["detail"]["diagrams"][0]["cells"]
    assert cells[0]["data"]["threats"][0]["title"] == "Tamper"
    # only a threat model has this export
    design = client.post(f"/api/projects/{pid}/runs", json={"module": "recommend"}, headers=H).json()
    assert client.get(f"/api/runs/{design['id']}/download", params={"format": "tdmodel"}).status_code in (404, 409)
    assert client.get("/favicon.ico").status_code == 204


def test_static_files_are_revalidated_so_an_upgrade_is_not_hidden_by_the_browser_cache(tmp_path):
    from fastapi.testclient import TestClient
    from secai.web import create_app
    client = TestClient(create_app(tmp_path))
    for path in ("/app.css", "/app.js", "/", "/api/health"):
        assert client.get(path).headers.get("cache-control") == "no-cache", path
