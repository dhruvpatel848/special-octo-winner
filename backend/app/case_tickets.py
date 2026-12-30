"""On-demand ServiceNow change status mirroring. External records never grant authority."""
import http.client
import json
import re
import threading
import time
from contextlib import contextmanager
from urllib.parse import urlencode

from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from . import enforcement as console
from .connection_http import ConnectionFailure, exchange
from .llm_integrations import _box

router = APIRouter(prefix="/api/enforcement/tickets", dependencies=[Depends(console.member)])
# Deployment uses a single process per volume. Never hold the console writer lock during I/O.
_busy = threading.Lock()


@contextmanager
def exclusive():
    if not _busy.acquire(blocking=False):
        raise HTTPException(409, "Another ticket operation is in progress. Retry shortly.")
    try:
        yield
    finally:
        _busy.release()


def migrate():
    with console.storage().transaction() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS ticket_connector(
            id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS ticket_receipt(
            scope TEXT PRIMARY KEY, case_id TEXT, ticket TEXT, status TEXT,
            external_state TEXT, synced_at REAL)""")


class Connector(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    url: str = Field(pattern=r"^https://[a-z0-9][a-z0-9-]{0,61}[a-z0-9]?\.service-now\.com$")
    field: str = Field(default="u_emberwatch_status", pattern=r"^u_emberwatch_[a-z0-9_]{1,27}$")
    token: SecretStr = Field(min_length=8, max_length=8192)


class Sync(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    url: str = Field(max_length=128)
    field: str = Field(max_length=64)
    scope: console.pilot.Identifier
    case_id: str = Field(pattern=r"^[0-9a-f-]{36}$")


def load(db):
    row = db.execute("SELECT payload FROM ticket_connector WHERE id=1").fetchone()
    if row:
        try:
            return Connector.model_validate_json(_box().decrypt(row["payload"].encode()))
        except (InvalidToken, ValidationError):
            raise HTTPException(503, "Restore the integration key or disconnect the ticket connector.") from None


def call(config, params, record_id="", patch=None):
    url = config.url + "/api/now/table/change_request" + ("/" + record_id if record_id else "")
    headers = {"Authorization": "Bearer " + config.token.get_secret_value(), "Content-Type": "application/json"}
    try:
        data = json.dumps(patch).encode() if patch else None
        return exchange(url + "?" + urlencode(params), "PATCH" if patch else "GET", headers, data, 10)["result"]
    except (ConnectionFailure, http.client.HTTPException, OSError, ValueError, TypeError, KeyError,
            IndexError, RecursionError):
        raise HTTPException(502, "Check ServiceNow connectivity, token and change-request permissions. "
                            "Retry sync to reconcile any accepted write.") from None


def lookup(config, ticket):
    rows = call(config, {"sysparm_query": "number=" + ticket, "sysparm_limit": 2,
                         "sysparm_fields": "number,sys_id,state," + config.field})
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise HTTPException(409, "Provide one unique, readable ServiceNow change number.")
    row = rows[0]
    if (row.get("number") != ticket or not isinstance(row.get("sys_id"), str)
            or not re.fullmatch("[a-f0-9]{32}", row["sys_id"])
            or not re.fullmatch("-?[0-9]{1,10}", str(row.get("state")))
            or not isinstance(row.get(config.field), str)):
        raise HTTPException(409, "Check the change number, numeric state and readable custom status field.")
    return row


@router.get("")
def state(request: Request):
    user = console.member(request)
    admin = user.role == "admin" and console.resource_access.resolve(user) is None
    with console.storage().transaction(write=False) as db:
        config = load(db)
        items = []
        for receipt in db.execute("SELECT * FROM ticket_receipt ORDER BY synced_at DESC"):
            row = db.execute("SELECT * FROM boundaries WHERE id=?", (receipt["scope"],)).fetchone()
            if row and console.visible(console.decrypt(row), user):
                items.append(dict(receipt))
        return dict(configured=bool(config), admin=admin, url=config.url if admin and config else "",
                    field=config.field if admin and config else "", items=items)


@router.post("/config")
def configure(body: Connector, request: Request):
    user = console.admin(request)
    token = body.token.get_secret_value()
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        raise HTTPException(422, "Paste the OAuth access token without its Bearer prefix.")
    with exclusive():
        rows = call(body, {"sysparm_limit": 1, "sysparm_fields": "sys_id"})
        if not isinstance(rows, list):
            raise HTTPException(502, "Expected a ServiceNow Table API response.")
        payload = _box().encrypt(json.dumps(dict(url=body.url, field=body.field, token=token)).encode()).decode()
        with console.storage().transaction() as db:
            console.verify_chain(db)
            old = load(db)
            if old and (old.url, old.field) != (body.url, body.field):
                db.execute("DELETE FROM ticket_receipt")
            db.execute("INSERT OR REPLACE INTO ticket_connector VALUES(1,?)", (payload,))
            console.record(db, "", user.principal, "ticket_configured", {"url":body.url, "field":body.field})
    return {"ok": True}


@router.post("/disconnect")
def disconnect(request: Request):
    user = console.admin(request)
    with exclusive(), console.storage().transaction() as db:
        db.execute("DELETE FROM ticket_connector")
        db.execute("DELETE FROM ticket_receipt")
        console.record(db, "", user.principal, "ticket_disconnected", {})
    return {"ok": True}


def latest(db, body):
    if db.execute("SELECT 1 FROM retired WHERE id=?", (body.scope,)).fetchone():
        raise HTTPException(409, "Retired scopes cannot publish ticket updates.")
    row = db.execute("""SELECT id,status FROM gcp_pilot_case WHERE scope=?
                        ORDER BY created_at DESC,rowid DESC LIMIT 1""", (body.scope,)).fetchone()
    if not row or row["id"] != body.case_id:
        raise HTTPException(409, "Refresh and choose the latest case for this scope.")
    return row["status"]


def mirror(config, ticket, body, status):
    field = config.field
    row = lookup(config, ticket)
    expected = f"{body.case_id} {status}"
    if row[field] != expected:
        with console.storage().transaction(write=False) as db:
            if latest(db, body) != status:
                raise HTTPException(409, "Case changed. Refresh and sync again.")
            # A previous case in this scope may own the field. Never overwrite foreign data.
            if row[field] and not db.execute(
                    "SELECT id FROM gcp_pilot_case WHERE scope=? AND id=?",
                    (body.scope, row[field].split(" ")[0])).fetchone():
                raise HTTPException(409, "The dedicated status field belongs to another case or workspace.")
        call(config, {"sysparm_fields":"sys_id"}, row["sys_id"], {field: expected})
        check = lookup(config, ticket)
        if check["sys_id"] != row["sys_id"] or check[field] != expected:
            raise HTTPException(502, "ServiceNow readback failed. Check field write permission and retry.")
        row = check
    return str(row["state"])


@router.post("/sync")
def sync(body: Sync, request: Request):
    user = console.admin(request)
    with exclusive():
        with console.storage().transaction() as db:
            console.verify_chain(db)
            config = load(db)
            if not config:
                raise HTTPException(409, "Connect ServiceNow first.")
            if (config.url, config.field) != (body.url, body.field):
                raise HTTPException(409, "Ticket destination changed. Reopen Ticket sync and review the destination.")
            status = latest(db, body)
            row = db.execute("SELECT * FROM boundaries WHERE id=?", (body.scope,)).fetchone()
            if not row or not console.visible(plan := console.decrypt(row), user):
                raise HTTPException(403, "Scope unavailable.")
            ticket = plan["scope"]["authority_ref"]
            if not re.fullmatch("[a-zA-Z0-9_-]+", ticket):
                raise HTTPException(422, "A ServiceNow change number is required for this scope.")
            event = {"case": body.case_id, "ticket": ticket, "status": status}
            console.record(db, body.scope, user.principal, "ticket_intent", event)
        try:
            external = mirror(config, ticket, body, status)
            with console.storage().transaction() as db:
                if latest(db, body) != status:
                    raise HTTPException(409, "Case changed during sync. Refresh and sync again.")
                db.execute("INSERT OR REPLACE INTO ticket_receipt VALUES(?,?,?,?,?,?)",
                           (body.scope, body.case_id, ticket, status, external, time.time()))
                console.record(db, body.scope, user.principal, "ticket_synced",
                               {**event, "external_state": external})
        except HTTPException as exc:
            with console.storage().transaction() as db:
                console.record(db, body.scope, user.principal, "ticket_unconfirmed",
                               {**event, "code": exc.status_code})
            raise
    return {"ok": True}
