"""Single-writer GCP Compute posture service. No host agent or seed data."""
import asyncio
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager, closing
from typing import Literal

from pathlib import Path
from fastapi.staticfiles import StaticFiles
from fastapi import Request, Depends, FastAPI, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import settings
from .connectors import gcp

DB = settings.data_dir / "gcp-fleet.sqlite3"
log = logging.getLogger(__name__)


def connect():
    return sqlite3.connect(DB, timeout=30)


def initialize(projects):
    with closing(connect()) as db, db:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS inventory(
                project TEXT, kind TEXT, id TEXT, body TEXT,
                PRIMARY KEY(project,kind,id)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS coverage(
                project TEXT PRIMARY KEY, success REAL, error TEXT,
                assets INTEGER, findings INTEGER);
        """)
        for (project,) in db.execute("SELECT project FROM coverage").fetchall():
            if project not in projects:
                db.execute("DELETE FROM inventory WHERE project=?", (project,))
                db.execute("DELETE FROM coverage WHERE project=?", (project,))
        db.executemany("INSERT OR IGNORE INTO coverage(project) VALUES (?)", [(p,) for p in projects])


class CollectionError(Exception):
    pass


def refresh(project):
    try:
        result = gcp.collect([project])
        if result["errors"]:
            failures = [(e["resource"], e["status"]) for e in result["errors"]]
            raise CollectionError(str(failures))
        norm = gcp.normalize(result["raw"], instance_ids=True)
        assets = [a for a in norm["assets"] if a["id"] != "gcp-internet"]
        findings = [f for f in gcp.posture_findings(norm) if f["id"].startswith("GCP-EXP-")]
        for asset in assets:
            if asset["asset_type"] == "GCP Compute VM":
                for gap in asset["software"]["governance_gaps"]:
                    findings.append({"id": f"GCP-GAP-{asset['id']}-{gap}",
                                     "asset_id": asset["id"], "gap": gap})
        with closing(connect()) as db, db:
            db.execute("DELETE FROM inventory WHERE project=?", (project,))
            for kind, rows in (("assets", assets), ("findings", findings)):
                db.executemany("INSERT INTO inventory VALUES (?,?,?,?)", (
                    (project, kind, row["id"], json.dumps(row)) for row in rows
                ))
            db.execute("UPDATE coverage SET success=?,error=NULL,assets=?,findings=? WHERE project=?",
                       (time.time(), len(assets), len(findings), project))
    except Exception as exc:
        error = str(exc) if isinstance(exc, CollectionError) else type(exc).__name__
        log.error("GCP refresh failed for %s (%s)", project, error)
        with closing(connect()) as db, db:
            db.execute("UPDATE coverage SET error=? WHERE project=?", (error, project))


@asynccontextmanager
async def lifespan(app):
    tenants = json.loads(os.getenv("FLEET_WORKSPACES", "null"))
    if tenants is None:
        tenants = {"Default": {"tokens": [os.getenv("FLEET_TOKEN", "")],
                              "projects": settings.gcp_project_ids.split(",")}}
    if not isinstance(tenants, dict) or not tenants:
        raise ValueError("Configure at least one workspace")
    projects = set()
    keys = {}
    for name, config in tenants.items():
        ids = config["projects"]
        tokens = config["tokens"]
        if not name.strip() or not isinstance(ids, list) or not ids or not isinstance(tokens, list) or not tokens:
            raise ValueError("Each workspace needs projects and tokens")
        scope = frozenset(p.strip() for p in ids)
        if projects & scope or not all(re.fullmatch("[a-z][a-z0-9-]{4,28}[a-z0-9]", p) for p in scope):
            raise ValueError("Projects must be valid and unique across workspaces")
        projects.update(scope)
        for token in tokens:
            if not isinstance(token, str) or len(token) < 32 or token.encode() in keys:
                raise ValueError("Use unique random workspace tokens of at least 32 characters")
            keys[token.encode()] = (name, scope)
    app.state.keys = keys
    projects = sorted(projects)
    settings.gcp_auth = "adc"
    initialize(projects)
    stop = asyncio.Event()

    async def scan():
        while not stop.is_set():
            for project in projects:
                if stop.is_set():
                    return
                await asyncio.to_thread(refresh, project)
            try:
                await asyncio.wait_for(stop.wait(), timeout=300)
            except asyncio.TimeoutError:
                pass

    worker = asyncio.create_task(scan())
    try:
        yield
    finally:
        stop.set()
        await worker


def authorize(request: Request, auth: HTTPAuthorizationCredentials = Depends(HTTPBearer())):
    for key, identity in request.app.state.keys.items():
        if secrets.compare_digest(auth.credentials.encode(), key):
            return identity
    raise HTTPException(401)


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def headers(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; style-src 'self' 'unsafe-inline'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/coverage")
def coverage(identity=Depends(authorize)):
    name, scope = identity
    with closing(connect()) as db:
        db.row_factory = sqlite3.Row
        return [dict(row, workspace=name, stale=bool(row["error"] or not row["success"] or
                                    time.time() - row["success"] > 900))
                for row in db.execute("SELECT * FROM coverage ORDER BY project") if row["project"] in scope]


@app.get("/projects/{project}/{kind}")
def page(project: str, kind: Literal["assets", "findings"], after: str = "",
         limit: int = Query(100, ge=1, le=500), q: str = "", identity=Depends(authorize)):
    if project not in identity[1]:
        raise HTTPException(404)
    if len(q) > 128:
        raise HTTPException(422)
    with closing(connect()) as db:
        db.execute("BEGIN")
        status = db.execute("SELECT success,error FROM coverage WHERE project=?", (project,)).fetchone()
        if not status:
            raise HTTPException(404)
        if not status[0]:
            raise HTTPException(503, "No complete snapshot")
        rows = db.execute("""SELECT id,body FROM inventory WHERE project=? AND kind=? AND id>?
                             AND (?='' OR instr(lower(body), lower(?))>0)
                             ORDER BY id LIMIT ?""", (project, kind, after, q, q, limit + 1)).fetchall()
        return {"snapshot": status[0], "stale": bool(status[1] or time.time()-status[0] > 900),
                "items": [json.loads(body) for _, body in rows[:limit]],
                "next": rows[limit-1][0] if len(rows) > limit else None}


ui = Path(__file__).resolve().parents[2] / "frontend" / "dist-fleet"
if ui.is_dir():
    app.mount("/", StaticFiles(directory=ui, html=True))
