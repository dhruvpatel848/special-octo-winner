"""Single-writer GCP Compute posture service. No host agent or seed data."""
import asyncio
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import time
from collections import OrderedDict
from contextlib import asynccontextmanager, closing
from typing import Literal

from pathlib import Path
from fastapi.staticfiles import StaticFiles
from fastapi import Request, Depends, FastAPI, HTTPException, Query, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from google.auth import exceptions as google_auth_exceptions

from . import asset_push, exposure
from .config import settings
from .connectors import gcp

DB = settings.data_dir / "gcp-fleet.sqlite3"
log = logging.getLogger(__name__)
STALE_AFTER_SECONDS = 900
FLEET_SCAN_INTERVAL = 300
MIN_HINT_SCAN_INTERVAL = 30


def connect():
    return sqlite3.connect(DB, timeout=30)


def initialize(projects, workspaces=None):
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
        db.executescript(exposure.SCHEMA)
        owners = workspaces if workspaces is not None else dict.fromkeys(projects, "Default")
        previous_owners = dict(db.execute("SELECT project,workspace FROM exposure_workspace"))
        for (project,) in db.execute("SELECT project FROM coverage").fetchall():
            if project not in owners or previous_owners.get(project, owners[project]) != owners[project]:
                db.execute("DELETE FROM inventory WHERE project=?", (project,))
                db.execute("DELETE FROM coverage WHERE project=?", (project,))
        db.executemany("INSERT OR IGNORE INTO coverage(project) VALUES (?)", [(p,) for p in projects])
        exposure.retain_projects(db, owners)


class CollectionError(Exception):
    pass


def refresh(project):
    observed_at = time.time()
    try:
        result = gcp.collect([project])
        if result["errors"]:
            failures = [(e["resource"], e["status"]) for e in result["errors"]]
            raise CollectionError(str(failures))
        raw = result["raw"].get(project)
        if not isinstance(raw, dict) or any(not isinstance(raw.get(kind), list) for kind in gcp.RESOURCES):
            raise CollectionError("Missing complete Compute inventory")
        norm = gcp.normalize(result["raw"], instance_ids=True)
        observed = exposure.candidates(project, raw)
        assets = [a for a in norm["assets"] if a["id"] != "gcp-internet"]
        findings = [f for f in gcp.posture_findings(norm) if f["id"].startswith("GCP-EXP-")]
        for asset in assets:
            if asset["asset_type"] == "GCP Compute VM":
                for gap in asset["software"]["governance_gaps"]:
                    findings.append({"id": f"GCP-GAP-{asset['id']}-{gap}",
                                     "asset_id": asset["id"], "gap": gap})
        with closing(connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            status = db.execute("SELECT success FROM coverage WHERE project=?", (project,)).fetchone()
            if status is None:
                return
            if status[0] is not None and observed_at < status[0] - 1:
                raise CollectionError("Collection clock precedes the retained snapshot")
            if status[0] is not None and observed_at <= status[0]:
                observed_at = math.nextafter(status[0], math.inf)
            db.execute("DELETE FROM inventory WHERE project=?", (project,))
            for kind, rows in (("assets", assets), ("findings", findings)):
                db.executemany("INSERT INTO inventory VALUES (?,?,?,?)", (
                    (project, kind, row["id"], json.dumps(row)) for row in rows
                ))
            exposure.reconcile(db, project, observed_at, observed)
            db.execute("UPDATE coverage SET success=?,error=NULL,assets=?,findings=? WHERE project=?",
                       (observed_at, len(assets), len(findings), project))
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
    workspaces = {}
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
        workspaces.update(dict.fromkeys(scope, name))
        for token in tokens:
            if not isinstance(token, str) or len(token) < 32 or token.encode() in keys:
                raise ValueError("Use unique random workspace tokens of at least 32 characters")
            keys[token.encode()] = (name, scope)
    app.state.keys = keys
    app.state.push = asset_push.Settings.load(os.getenv("FLEET_ASSET_PUSH"), projects)
    app.state.hinted = set()
    app.state.recent_messages = OrderedDict()
    app.state.verify_slots = asyncio.Semaphore(4)
    wake = app.state.scan_wake = asyncio.Event()
    projects = sorted(projects)
    settings.gcp_auth = "adc"
    initialize(projects, workspaces)
    stop = asyncio.Event()

    async def scan():
        due = dict.fromkeys(projects, 0.0)
        last_started = dict.fromkeys(projects, -MIN_HINT_SCAN_INTERVAL)
        while not stop.is_set():
            wake.clear()
            now = time.monotonic()
            next_scan = {
                project: min(due_at, last_started[project] + MIN_HINT_SCAN_INTERVAL)
                if project in app.state.hinted else due_at
                for project, due_at in due.items()
            }
            project = min(next_scan, key=next_scan.__getitem__)
            delay = next_scan[project] - now
            if delay > 0:
                try:
                    await asyncio.wait_for(wake.wait(), timeout=delay)
                except asyncio.TimeoutError:
                    pass
                continue
            app.state.hinted.discard(project)
            last_started[project] = now
            try:
                await asyncio.to_thread(refresh, project)
            except sqlite3.Error:
                # A failed coverage/error write must not terminate polling.
                log.exception("Fleet storage unavailable while refreshing %s", project)
            due[project] = time.monotonic() + FLEET_SCAN_INTERVAL

    worker = asyncio.create_task(scan())
    try:
        yield
    finally:
        stop.set()
        wake.set()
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


@app.post("/cloud-asset/push", status_code=204)
async def cloud_asset_hint(request: Request, auth: HTTPAuthorizationCredentials | None = Depends(
    HTTPBearer(auto_error=False),
)):
    settings = request.app.state.push
    if settings is None:
        raise HTTPException(404)
    if auth is None or len(auth.credentials) > 4096 or not re.fullmatch(
        r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", auth.credentials
    ):
        raise HTTPException(401)
    length = request.headers.get("content-length")
    if length is not None and (not length.isdecimal() or len(length) > 8 or int(length) > asset_push.MAX_BODY_BYTES):
        raise HTTPException(413)
    slots = request.app.state.verify_slots
    if slots.locked():
        raise HTTPException(503, "Push authentication busy")
    async with slots:
        try:
            allowed = await asyncio.to_thread(asset_push.verify, auth.credentials, settings)
        except google_auth_exceptions.TransportError as exc:
            raise HTTPException(503, "Push authentication unavailable") from exc
        except (ValueError, google_auth_exceptions.GoogleAuthError) as exc:
            raise HTTPException(401) from exc
    if not allowed:
        raise HTTPException(403)
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > asset_push.MAX_BODY_BYTES:
            raise HTTPException(413)
        raw.extend(chunk)
    try:
        hint = asset_push.read_hint(raw, settings)
    except (ValueError, RecursionError) as exc:
        raise HTTPException(400, "Invalid wrapped message") from exc
    if hint:
        message_id, project = hint
        recent = request.app.state.recent_messages
        if message_id not in recent:
            recent[message_id] = None
            if len(recent) > asset_push.RECENT_MESSAGE_LIMIT:
                recent.popitem(last=False)
            request.app.state.hinted.add(project)
            request.app.state.scan_wake.set()
    return Response(status_code=204)


@app.get("/coverage")
def coverage(identity=Depends(authorize)):
    name, scope = identity
    with closing(connect()) as db:
        db.row_factory = sqlite3.Row
        return [dict(row, workspace=name, stale=_stale(row["success"], row["error"]))
                for row in db.execute("SELECT * FROM coverage ORDER BY project") if row["project"] in scope]


def _stale(observed_at, error):
    # A small negative tolerance covers an equal-clock snapshot revision.
    return bool(error or observed_at is None or not -1 <= time.time() - observed_at <= STALE_AFTER_SECONDS)


def _exposure_status(db, project, snapshot):
    row = db.execute("""
        SELECT exposure_snapshot.observed_at, coverage.error FROM coverage
        LEFT JOIN exposure_snapshot USING (project) WHERE coverage.project=?
    """, (project,)).fetchone()
    if row is None:
        raise HTTPException(404)
    last, error = row
    if snapshot is not None and snapshot != last:
        raise HTTPException(409, "Snapshot changed. Restart pagination.")
    return {"snapshot": last, "stale": _stale(last, error)}


@app.get("/projects/{project}/exposures")
def exposures(project: str, after: str = Query("", max_length=64),
              limit: int = Query(100, ge=1, le=500), snapshot: float | None = None,
              identity=Depends(authorize)):
    if project not in identity[1]:
        raise HTTPException(404)
    with closing(connect()) as db:
        db.execute("BEGIN")
        status = _exposure_status(db, project, snapshot)
        counts = {"candidate": 0, "no_longer_observed": 0}
        counts.update(db.execute("SELECT status,count(*) FROM exposure WHERE project=? GROUP BY status", (project,)))
        rows = db.execute("""
            SELECT id,body FROM exposure WHERE project=? AND id>? ORDER BY id LIMIT ?
        """, (project, after, limit + 1)).fetchall()
        return {**status, "counts": counts, "items": [json.loads(body) for _, body in rows[:limit]],
                "next": rows[limit - 1][0] if len(rows) > limit else None}


@app.get("/projects/{project}/exposures/{exposure_id}/history")
def exposure_history(project: str, exposure_id: str, after: float = Query(0, ge=0),
                     limit: int = Query(100, ge=1, le=500), snapshot: float | None = None,
                     identity=Depends(authorize)):
    if project not in identity[1]:
        raise HTTPException(404)
    with closing(connect()) as db:
        db.execute("BEGIN")
        status = _exposure_status(db, project, snapshot)
        if not db.execute("SELECT 1 FROM exposure WHERE project=? AND id=?", (project, exposure_id)).fetchone():
            raise HTTPException(404)
        rows = db.execute("""
            SELECT at,body FROM exposure_history WHERE project=? AND id=? AND at>? ORDER BY at LIMIT ?
        """, (project, exposure_id, after, limit + 1)).fetchall()
        return {**status, "items": [json.loads(body) for _, body in rows[:limit]],
                "next": rows[limit - 1][0] if len(rows) > limit else None}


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
        return {"snapshot": status[0], "stale": _stale(*status),
                "items": [_inventory_item(row_id, body) for row_id, body in rows[:limit]],
                "next": rows[limit-1][0] if len(rows) > limit else None}


def _inventory_item(row_id, body):
    item = json.loads(body)
    if row_id.startswith("GCP-EXP-"):
        # Older caches may include illustrative CVSS, CVE and exploit values.
        for field in ("cvss", "cve", "exploitability", "known_exploited", "fixed_version"):
            item.pop(field, None)
        item["effective_access"] = "unknown"
    return item


ui = Path(__file__).resolve().parents[2] / "frontend" / "dist-fleet"
if ui.is_dir():
    app.mount("/", StaticFiles(directory=ui, html=True))
