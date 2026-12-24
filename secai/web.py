"""Web application: projects, a policy library to select from, and the five modules as background runs.

Run with:  python -m secai serve   (binds to 127.0.0.1 - there is no login, do not expose it).
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import library
from .llm import LLMError, StructuredLLM
from .models import Policy, ThreatModel
from .requirements import generate_policies, validate
from .settings import Settings, SettingsError
from .service import MODULES, ProjectFiles, RunError, needs_llm, run_module, validate_options
from .store import Store, now
from .threat_dragon import to_threat_dragon
from .uploads import MAX_ZIP_BYTES, UploadError, _limit, extract_zip

log = logging.getLogger("secai.web")
STATIC = Path(__file__).resolve().parent / "static"
# A design document is plain text/Markdown fed to the LLM, so the real ceiling is the model's context window, not this gate;
# the cap only guards a full disk on the local, login-less server. Default 10 MB (~2.5M tokens of text, far past any context);
# change it with SECAI_MAX_DESIGN_MB.
MAX_DESIGN_BYTES = _limit("SECAI_MAX_DESIGN_MB", 10) * 1024 * 1024
SAFE_HOSTS = {"127.0.0.1", "localhost", "[::1]", "testserver"}
FILE_KINDS = ("design", "source", "patched")


class PolicyIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    requirement: str = Field(min_length=10, max_length=2000)
    applies_to: list[str] = Field(min_length=1)
    severity: str = "medium"
    category: str = "general"
    tags: list[str] = []
    references: list[str] = []
    cwe: list[str] = []

    def to_policy(self) -> Policy:
        if self.severity not in ("critical", "high", "medium", "low", "info"):
            raise HTTPException(422, "invalid severity")
        if not set(self.applies_to) <= {"code", "design"}:
            raise HTTPException(422, "applies_to must be code and/or design")
        policy = Policy(id="new", **self.model_dump())
        if problems := validate([policy]):
            raise HTTPException(422, "; ".join(problems))
        return policy


class SetIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    policy_ids: list[str]
    description: str = ""


class GenerateIn(BaseModel):
    brief: str = Field(min_length=10, max_length=20000)
    count: int = Field(default=15, ge=1, le=40)


class SelectionIn(BaseModel):
    policy_ids: list[str]


class SettingsIn(BaseModel):
    provider: str | None = None
    model: str | None = None
    base_url: str | None = None  # "" clears it; omitted keeps it (while the provider is unchanged)
    effort: str | None = None
    api_key: str | None = Field(default=None, repr=False)  # write-only: never returned, never logged
    clear_key: bool = False


class RunIn(BaseModel):
    module: str
    options: dict = {}
    policy_ids: list[str] | None = None  # default: the project's current selection


def _host(request: Request) -> str:
    h = request.headers.get("host", "")
    return h.split("]")[0] + "]" if h.startswith("[") else h.split(":")[0]


def create_app(data_dir: Path, llm_factory: Callable[[], StructuredLLM] | None = None, inline: bool = False,
               settings: Settings | None = None) -> FastAPI:
    """`inline=True` runs jobs synchronously inside the request (used by tests)."""
    data_dir = Path(data_dir)
    (data_dir / "projects").mkdir(parents=True, exist_ok=True)
    store = Store(data_dir / "secai.db")
    store.seed_builtin()
    store.fail_interrupted()
    settings = settings or Settings()
    factory = llm_factory or settings.make_llm
    pool = None if inline else ThreadPoolExecutor(max_workers=2, thread_name_prefix="secai-run")
    allowed_hosts = SAFE_HOSTS | {h for h in os.environ.get("SECAI_ALLOWED_HOSTS", "").split(",") if h}

    app = FastAPI(title="secai", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Local tool without login: refuse foreign Host headers (DNS rebinding) and cross-site
        # writes (a custom header cannot be sent cross-origin without a CORS preflight, which we never grant).
        if _host(request) not in allowed_hosts:
            return JSONResponse({"detail": "host not allowed"}, status_code=403)
        if request.method not in ("GET", "HEAD") and request.headers.get("x-secai") != "1":
            return JSONResponse({"detail": "missing X-SecAI header"}, status_code=403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        # StaticFiles sends an ETag but no Cache-Control, so a browser may reuse its copy of app.css or app.js without asking: after an upgrade the page
        # then runs the old UI. `no-cache` makes it revalidate every time (a 304 when nothing changed), and API answers are never reused.
        response.headers.setdefault("Cache-Control", "no-cache")
        return response

    def project_or_404(pid: str) -> dict:
        project = store.get_project(pid)
        if project is None:
            raise HTTPException(404, "project not found")
        return project

    def files_for(pid: str) -> ProjectFiles:
        return ProjectFiles(data_dir / "projects" / pid)

    def as_policy(d: dict) -> Policy:
        return Policy(**{k: v for k, v in d.items() if k not in ("source", "status")})

    def active_policies(ids: list[str]) -> list[Policy]:
        out = []
        for pid in dict.fromkeys(ids):
            d = store.get_policy(pid)
            if d is None or d["status"] != "active":
                raise HTTPException(422, f"policy {pid} does not exist or is not active")
            out.append(as_policy(d))
        return out

    # ---------------- health ----------------

    @app.get("/api/health")
    def health():
        cfg = settings.public()
        return {"llm_configured": cfg["ready"], "provider": cfg["provider"], "model": cfg["model"],
                "docker": shutil.which("docker") is not None, "modules": list(MODULES)}

    # ---------------- LLM provider settings (the key is write-only) ----------------

    @app.get("/api/settings")
    def get_settings():
        return settings.public()

    @app.put("/api/settings")
    def put_settings(body: SettingsIn):
        try:
            settings.update(**body.model_dump())
        except SettingsError as e:
            raise HTTPException(422, str(e))
        return settings.public()

    @app.post("/api/settings/test")
    def test_settings():
        return settings.test()

    # ---------------- policy library ----------------

    @app.get("/api/policies")
    def list_policies(category: str | None = None, tag: str | None = None, severity: str | None = None,
                      applies_to: str | None = None, q: str | None = None, status: str | None = None,
                      source: str | None = None):
        rows = store.list_policies(status=status, source=source)
        by_id = {r["id"]: r for r in rows}
        kept = library.filter_policies([as_policy(r) for r in rows], category, tag, severity, applies_to, q)
        return {"policies": [by_id[p.id] for p in kept], "facets": library.facets([as_policy(r) for r in rows]),
                "total": len(rows)}

    @app.post("/api/policies", status_code=201)
    def create_policy(body: PolicyIn):
        return store.add_policy(body.to_policy(), "custom")

    @app.put("/api/policies/{policy_id}")
    def update_policy(policy_id: str, body: PolicyIn):
        try:
            updated = store.update_policy(policy_id, body.to_policy())
        except PermissionError as e:
            raise HTTPException(403, str(e))
        if updated is None:
            raise HTTPException(404, "policy not found")
        return updated

    @app.post("/api/policies/{policy_id}/status")
    def set_status(policy_id: str, status: str):
        if status not in ("active", "draft"):
            raise HTTPException(422, "status must be active or draft")
        updated = store.update_policy(policy_id, status=status)
        if updated is None:
            raise HTTPException(404, "policy not found")
        return updated

    @app.delete("/api/policies/{policy_id}")
    def delete_policy(policy_id: str):
        try:
            if not store.delete_policy(policy_id):
                raise HTTPException(404, "policy not found")
        except PermissionError as e:
            raise HTTPException(403, str(e))
        return {"deleted": policy_id}

    @app.post("/api/policies/generate")
    def generate(body: GenerateIn):
        """Ask the model for many new templates; they are stored as drafts until a human approves them."""
        existing = [as_policy(r) for r in store.list_policies()]
        try:
            drafted = generate_policies(body.brief, factory(), existing, body.count)
        except LLMError as e:
            raise HTTPException(502, str(e))
        except Exception as e:  # LLM construction (no credentials) and unexpected provider errors
            log.exception("policy generation failed")
            raise HTTPException(502, settings.redact(f"LLM unavailable: {type(e).__name__}: {e}"))
        return {"created": [store.add_policy(p, "generated", "draft") for p in drafted]}

    # ---------------- policy sets ----------------

    @app.get("/api/policy-sets")
    def list_sets():
        return {"sets": store.list_sets()}

    @app.post("/api/policy-sets", status_code=201)
    def save_set(body: SetIn):
        active_policies(body.policy_ids)
        return store.save_set(body.name, body.policy_ids, body.description)

    @app.delete("/api/policy-sets/{set_id}")
    def delete_set(set_id: str):
        if not store.delete_set(set_id):
            raise HTTPException(404, "set not found or built-in")
        return {"deleted": set_id}

    # ---------------- projects ----------------

    @app.get("/api/projects")
    def list_projects():
        return {"projects": store.list_projects()}

    @app.post("/api/projects", status_code=201)
    def create_project(name: str = Form(min_length=1, max_length=100)):
        project = store.create_project(name.strip())
        files_for(project["id"]).root.mkdir(parents=True, exist_ok=True)
        return project

    @app.get("/api/projects/{pid}")
    def get_project(pid: str):
        project = project_or_404(pid)
        latest = {m: (r := store.latest_run(pid, m)) and {"id": r["id"], "finished": r["finished"]} for m in MODULES}
        return project | {"files": files_for(pid).summary(), "latest": latest}

    @app.delete("/api/projects/{pid}")
    def delete_project(pid: str):
        project_or_404(pid)
        store.delete_project(pid)
        shutil.rmtree(files_for(pid).root, ignore_errors=True)
        return {"deleted": pid}

    @app.put("/api/projects/{pid}/selection")
    def set_selection(pid: str, body: SelectionIn):
        project_or_404(pid)
        ids = [p.id for p in active_policies(body.policy_ids)]
        store.set_selection(pid, ids)
        return {"selected": ids}

    @app.post("/api/projects/{pid}/design")
    async def upload_design(pid: str, file: UploadFile | None = File(None), text: str | None = Form(None)):
        project_or_404(pid)
        raw = (await file.read(MAX_DESIGN_BYTES + 1)) if file else (text or "").encode("utf-8")
        if not raw.strip():
            raise HTTPException(422, "provide a design document file or text")
        if len(raw) > MAX_DESIGN_BYTES:
            raise HTTPException(413, f"design document larger than {MAX_DESIGN_BYTES // 2**20} MB")
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(422, "design document must be UTF-8 text or Markdown")
        files = files_for(pid)
        files.root.mkdir(parents=True, exist_ok=True)
        files.design.write_text(decoded, encoding="utf-8")
        return files.summary()

    @app.post("/api/projects/{pid}/source")
    async def upload_source(pid: str, kind: str = "source", file: UploadFile = File(...)):
        project_or_404(pid)
        if kind not in ("source", "patched"):
            raise HTTPException(422, "kind must be source or patched")
        files = files_for(pid)
        files.root.mkdir(parents=True, exist_ok=True)
        tmp, size = files.root / "upload.tmp.zip", 0
        try:
            with open(tmp, "wb") as out:
                while chunk := await file.read(1 << 20):
                    size += len(chunk)
                    if size > MAX_ZIP_BYTES:
                        raise HTTPException(413, f"archive larger than {MAX_ZIP_BYTES // 2**20} MB")
                    out.write(chunk)
            count = extract_zip(tmp, files.source if kind == "source" else files.patched)
        except UploadError as e:
            raise HTTPException(422, str(e))
        finally:
            tmp.unlink(missing_ok=True)
        return files.summary() | {"extracted": count}

    @app.delete("/api/projects/{pid}/files/{kind}")
    def delete_file(pid: str, kind: str):
        project_or_404(pid)
        if kind not in FILE_KINDS:
            raise HTTPException(422, "unknown file kind")
        files = files_for(pid)
        target = getattr(files, kind)
        shutil.rmtree(target, ignore_errors=True) if target.is_dir() else target.unlink(missing_ok=True)
        return files.summary()

    # ---------------- runs ----------------

    def execute(run_id: str) -> None:
        run = store.get_run(run_id)
        store.update_run(run_id, status="running")
        llm = None
        try:
            files = files_for(run["project_id"])
            policies = [as_policy(p) for p in run["policies"]]
            if run["module"] == "recommend":
                policies = [as_policy(r) for r in store.list_policies(status="active")]
            if needs_llm(run["module"], run["options"]):
                llm = factory()
            latest = {m: store.latest_run(run["project_id"], m) for m in ("review", "threats")}
            result = run_module(run["module"], files, policies, run["options"], llm,
                                files.root / "runs" / run_id, latest)
            store.update_run(run_id, status="done", markdown=result.markdown, data=result.data, sarif=result.sarif,
                             usage=({**llm.usage, "provider": llm.provider, "model": llm.model} if llm is not None
                                    and hasattr(llm, "usage") and hasattr(llm, "provider") else getattr(llm, "usage", None)),
                             finished=now())
        except (RunError, LLMError, ValueError) as e:
            store.update_run(run_id, status="error", error=settings.redact(str(e))[:1000], finished=now())
        except Exception as e:  # never leave a run hanging, never leak a traceback to the client
            log.error("run %s failed:\n%s", run_id, traceback.format_exc())
            store.update_run(run_id, status="error", error=settings.redact(f"{type(e).__name__}: {str(e)[:500]}"),
                             finished=now())

    @app.post("/api/projects/{pid}/runs", status_code=202)
    def start_run(pid: str, body: RunIn):
        project_or_404(pid)
        if body.module not in MODULES:
            raise HTTPException(422, f"module must be one of {', '.join(MODULES)}")
        bad_options = validate_options(body.module, body.options)
        if bad_options:
            raise HTTPException(422, bad_options)
        ids = body.policy_ids if body.policy_ids is not None else store.get_project(pid)["selected"]
        policies = active_policies(ids)
        needs_policies = body.module in ("design", "review", "pr") and needs_llm(body.module, body.options)
        if needs_policies and not policies:
            raise HTTPException(422, "select at least one policy on the Policies tab before running this module")
        snapshot = [p.model_dump() | {"id": p.id} for p in policies] if body.module != "recommend" else []
        run_id = store.create_run(pid, body.module, body.options, snapshot)
        if pool is None:
            execute(run_id)
        else:
            pool.submit(execute, run_id)
        return store.get_run(run_id, full=False)

    @app.get("/api/projects/{pid}/runs")
    def list_runs(pid: str):
        project_or_404(pid)
        return {"runs": store.list_runs(pid)}

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str):
        run = store.get_run(run_id)
        if run is None:
            raise HTTPException(404, "run not found")
        return run

    @app.get("/api/runs/{run_id}/download")
    def download(run_id: str, format: str = "md"):
        run = store.get_run(run_id)
        if run is None or run["status"] != "done":
            raise HTTPException(404, "no finished run with this id")
        name = f"{run['module']}-{run_id}"
        if format == "md":
            return Response(run["markdown"], media_type="text/markdown; charset=utf-8",
                            headers={"Content-Disposition": f'attachment; filename="{name}.md"'})
        if format == "json":
            return Response(json.dumps(run["data"], indent=2), media_type="application/json",
                            headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
        if format == "sarif":
            sarif = store.get_sarif(run_id)
            if sarif is None:
                raise HTTPException(404, "this run has no SARIF output")
            return Response(json.dumps(sarif, indent=2), media_type="application/json",
                            headers={"Content-Disposition": f'attachment; filename="{name}.sarif"'})
        if format == "tdmodel":
            if run["module"] != "threats":
                raise HTTPException(404, "only a threat model run can be exported for Threat Dragon")
            doc = to_threat_dragon(ThreatModel.model_validate(run["data"]), "secai threat model")
            return Response(json.dumps(doc, indent=2, ensure_ascii=False), media_type="application/json",
                            headers={"Content-Disposition": f'attachment; filename="{name}.tdmodel.json"'})
        raise HTTPException(422, "format must be md, json, sarif or tdmodel")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        return Response(status_code=204)

    app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")
    return app
