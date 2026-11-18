"""Seed a data directory with one project and two finished runs (design review, threat model) from the saved model output of 2026-11-03, so the web app can show real reports without a model.

    python scripts/seed_demo.py data_demo && python -m secai serve --data-dir data_demo --port 8001

Run from the repository root. The runs are marked as demo in the project name; nothing is sent to any model.
"""
import json, sys
from pathlib import Path
sys.path.insert(0, ".")
from fastapi.testclient import TestClient
from secai import report
from secai.models import DesignReview, ThreatModel, Policy
from secai.store import Store, now
from secai.web import create_app

DEMO = Path(sys.argv[1]); R = Path("eval/results/2026-11-03")
app = create_app(DEMO); c = TestClient(app, base_url="http://127.0.0.1", headers={"X-SecAI": "1"})
design = Path("eval/design_samples/d3_api_service.md").read_text(encoding="utf-8")
pid = c.post("/api/projects", data={"name": "Partner API v2 (demo: saved model output, 2026-11-03)"}).json()["id"]
assert c.post(f"/api/projects/{pid}/design", data={"text": design}).status_code == 200
store = Store(DEMO / "secai.db")
dr = DesignReview.model_validate(json.load(open(R / "module2_agent_hardened/d3_api_service/design_review.json")))
ids = [r.policy_id for r in dr.checklist]
rows = [store.get_policy(i) for i in ids]; rows = [r for r in rows if r]
store.set_selection(pid, [r["id"] for r in rows])
pols = [Policy.model_validate({k: v for k, v in r.items() if k in Policy.model_fields}) for r in rows]
rid = store.create_run(pid, "design", {"demo": True}, rows)
store.update_run(rid, status="done", finished=now(), markdown=report.design_markdown(dr, "d3_api_service.md", pols), data=dr.model_dump())
tm = ThreatModel.model_validate(json.load(open(R / "module3_pipeline_complete/d3_r1/threat_model.json")))
rid2 = store.create_run(pid, "threats", {"demo": True}, [])
store.update_run(rid2, status="done", finished=now(), markdown=report.threats_markdown(tm, "d3_api_service.md"), data=tm.model_dump())
print("project", pid, "design run", rid, "threats run", rid2, "policies", len(rows), "of", len(ids))
