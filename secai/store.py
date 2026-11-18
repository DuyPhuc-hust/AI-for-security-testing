"""SQLite persistence for the web app: policy library, policy sets, projects, runs."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .library import load_catalog, load_presets, resolve_preset
from .models import Policy

SCHEMA = """
CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, status TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policy_sets (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    builtin INTEGER NOT NULL, policy_ids TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, created TEXT NOT NULL, selected TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, module TEXT NOT NULL, status TEXT NOT NULL,
    created TEXT NOT NULL, finished TEXT, options TEXT NOT NULL, policies TEXT NOT NULL,
    markdown TEXT, data TEXT, sarif TEXT, error TEXT, usage TEXT);
CREATE INDEX IF NOT EXISTS runs_project ON runs(project_id, created);
"""

PREFIX = {"custom": "CUS", "generated": "GEN"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        with self._db() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _db(self):
        with self._lock:
            con = sqlite3.connect(self.path, timeout=30)
            con.row_factory = sqlite3.Row
            try:
                yield con
                con.commit()
            finally:
                con.close()

    # ---------------- policy library ----------------

    def seed_builtin(self) -> None:
        """Insert/refresh built-in policies and presets. User-created rows are never touched."""
        catalog = load_catalog()
        with self._db() as db:
            for p in catalog:
                existing = db.execute("SELECT source FROM policies WHERE id = ?", (p.id,)).fetchone()
                if existing is None or existing["source"] == "builtin":
                    db.execute("INSERT OR REPLACE INTO policies VALUES (?, 'builtin', 'active', ?)",
                               (p.id, p.model_dump_json()))
            for preset in load_presets():
                db.execute("INSERT OR REPLACE INTO policy_sets VALUES (?, ?, ?, 1, ?)",
                           (f"preset:{preset['id']}", preset["name"], preset.get("description", ""),
                            json.dumps(resolve_preset(preset, catalog))))

    def list_policies(self, status: str | None = None, source: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM policies WHERE 1=1", []
        for col, val in (("status", status), ("source", source)):
            if val:
                sql += f" AND {col} = ?"
                args.append(val)
        with self._db() as db:
            rows = db.execute(sql, args).fetchall()
        out = [json.loads(r["data"]) | {"source": r["source"], "status": r["status"]} for r in rows]
        return sorted(out, key=lambda p: (p["source"] != "builtin", p["id"]))

    def get_policy(self, policy_id: str) -> dict | None:
        with self._db() as db:
            r = db.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
        return json.loads(r["data"]) | {"source": r["source"], "status": r["status"]} if r else None

    def _next_policy_id(self, db, source: str) -> str:
        prefix = PREFIX[source]
        rows = db.execute("SELECT id FROM policies WHERE source = ?", (source,)).fetchall()
        nums = [int(m.group(1)) for r in rows if (m := re.fullmatch(rf"{prefix}-(\d+)", r["id"]))]
        return f"{prefix}-{max(nums, default=0) + 1:03d}"

    def next_policy_id(self, source: str) -> str:
        with self._db() as db:
            return self._next_policy_id(db, source)

    def add_policy(self, policy: Policy, source: str, status: str = "active") -> dict:
        # id and insert must share one locked _db() scope (not next_policy_id() then a separate _db()): otherwise two
        # concurrent calls can both compute the same next id before either inserts (found by review, 2026-11-18).
        with self._db() as db:
            policy = policy.model_copy(update={"id": self._next_policy_id(db, source)})
            db.execute("INSERT INTO policies VALUES (?, ?, ?, ?)", (policy.id, source, status, policy.model_dump_json()))
        return self.get_policy(policy.id)

    def update_policy(self, policy_id: str, policy: Policy | None = None, status: str | None = None) -> dict | None:
        cur = self.get_policy(policy_id)
        if cur is None:
            return None
        if cur["source"] == "builtin" and policy is not None:
            raise PermissionError("built-in policies cannot be edited; copy it to a custom policy instead")
        data = (policy.model_copy(update={"id": policy_id}) if policy else Policy(**{k: v for k, v in cur.items()
                if k not in ("source", "status")}))
        with self._db() as db:
            db.execute("UPDATE policies SET data = ?, status = ? WHERE id = ?",
                       (data.model_dump_json(), status or cur["status"], policy_id))
        return self.get_policy(policy_id)

    def delete_policy(self, policy_id: str) -> bool:
        cur = self.get_policy(policy_id)
        if cur is None:
            return False
        if cur["source"] == "builtin":
            raise PermissionError("built-in policies cannot be deleted")
        with self._db() as db:
            db.execute("DELETE FROM policies WHERE id = ?", (policy_id,))
        return True

    # ---------------- policy sets ----------------

    def list_sets(self) -> list[dict]:
        with self._db() as db:
            rows = db.execute("SELECT * FROM policy_sets ORDER BY builtin DESC, name").fetchall()
        return [{"id": r["id"], "name": r["name"], "description": r["description"], "builtin": bool(r["builtin"]),
                 "policy_ids": json.loads(r["policy_ids"])} for r in rows]

    def save_set(self, name: str, policy_ids: list[str], description: str = "") -> dict:
        set_id = f"set:{uuid.uuid4().hex[:8]}"
        with self._db() as db:
            db.execute("INSERT INTO policy_sets VALUES (?, ?, ?, 0, ?)", (set_id, name, description, json.dumps(policy_ids)))
        return {"id": set_id, "name": name, "description": description, "builtin": False, "policy_ids": policy_ids}

    def delete_set(self, set_id: str) -> bool:
        with self._db() as db:
            cur = db.execute("DELETE FROM policy_sets WHERE id = ? AND builtin = 0", (set_id,))
        return cur.rowcount > 0

    # ---------------- projects ----------------

    def create_project(self, name: str) -> dict:
        pid = uuid.uuid4().hex[:12]
        with self._db() as db:
            db.execute("INSERT INTO projects (id, name, created) VALUES (?, ?, ?)", (pid, name, now()))
        return self.get_project(pid)

    @staticmethod
    def _project(r: sqlite3.Row) -> dict:
        return {"id": r["id"], "name": r["name"], "created": r["created"], "selected": json.loads(r["selected"])}

    def get_project(self, pid: str) -> dict | None:
        with self._db() as db:
            r = db.execute("SELECT * FROM projects WHERE id = ?", (pid,)).fetchone()
        return self._project(r) if r else None

    def list_projects(self) -> list[dict]:
        with self._db() as db:
            return [self._project(r) for r in db.execute("SELECT * FROM projects ORDER BY created DESC")]

    def set_selection(self, pid: str, policy_ids: list[str]) -> None:
        with self._db() as db:
            db.execute("UPDATE projects SET selected = ? WHERE id = ?", (json.dumps(policy_ids), pid))

    def delete_project(self, pid: str) -> bool:
        with self._db() as db:
            db.execute("DELETE FROM runs WHERE project_id = ?", (pid,))
            return db.execute("DELETE FROM projects WHERE id = ?", (pid,)).rowcount > 0

    # ---------------- runs ----------------

    def create_run(self, project_id: str, module: str, options: dict, policies: list[dict]) -> str:
        rid = uuid.uuid4().hex[:12]
        with self._db() as db:
            db.execute("INSERT INTO runs (id, project_id, module, status, created, options, policies) "
                       "VALUES (?, ?, ?, 'queued', ?, ?, ?)", (rid, project_id, module, now(), json.dumps(options), json.dumps(policies)))
        return rid

    RUN_COLUMNS = {"status", "finished", "markdown", "data", "sarif", "error", "usage"}   # what a run may update later

    def update_run(self, rid: str, **fields) -> None:
        json_cols = {"data", "sarif", "usage"}
        unknown = set(fields) - self.RUN_COLUMNS
        if unknown:   # column names go into the SQL text, so they must never come from anything but this list
            raise ValueError(f"cannot update run column(s): {', '.join(sorted(unknown))}")
        sets = ", ".join(f"{k} = ?" for k in fields)
        vals = [json.dumps(v) if k in json_cols and v is not None else v for k, v in fields.items()]
        with self._db() as db:
            db.execute(f"UPDATE runs SET {sets} WHERE id = ?", [*vals, rid])  # nosec B608 # nosemgrep: sql-string-formatting - names checked against RUN_COLUMNS

    @staticmethod
    def _run(r: sqlite3.Row, full: bool) -> dict:
        out = {"id": r["id"], "project_id": r["project_id"], "module": r["module"], "status": r["status"],
               "created": r["created"], "finished": r["finished"], "error": r["error"],
               "options": json.loads(r["options"]), "policy_ids": [p["id"] for p in json.loads(r["policies"])],
               "usage": json.loads(r["usage"]) if r["usage"] else None}
        if full:
            out |= {"markdown": r["markdown"], "data": json.loads(r["data"]) if r["data"] else None,
                    "policies": json.loads(r["policies"]), "has_sarif": bool(r["sarif"])}
        return out

    def get_run(self, rid: str, full: bool = True) -> dict | None:
        with self._db() as db:
            r = db.execute("SELECT * FROM runs WHERE id = ?", (rid,)).fetchone()
        return self._run(r, full) if r else None

    def get_sarif(self, rid: str) -> dict | None:
        with self._db() as db:
            r = db.execute("SELECT sarif FROM runs WHERE id = ?", (rid,)).fetchone()
        return json.loads(r["sarif"]) if r and r["sarif"] else None

    def list_runs(self, project_id: str) -> list[dict]:
        with self._db() as db:
            rows = db.execute("SELECT * FROM runs WHERE project_id = ? ORDER BY created DESC", (project_id,)).fetchall()
        return [self._run(r, False) for r in rows]

    def latest_run(self, project_id: str, module: str) -> dict | None:
        with self._db() as db:
            r = db.execute("SELECT * FROM runs WHERE project_id = ? AND module = ? AND status = 'done' "
                           "ORDER BY created DESC LIMIT 1", (project_id, module)).fetchone()
        return self._run(r, True) if r else None

    def fail_interrupted(self) -> None:
        """Runs left queued/running by a previous process can never finish."""
        with self._db() as db:
            db.execute("UPDATE runs SET status = 'error', error = 'interrupted by server restart', finished = ? "
                       "WHERE status IN ('queued', 'running')", (now(),))
