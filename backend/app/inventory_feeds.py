"""Source-scoped inventory import. No network access or action dispatch."""
import json
import secrets
from datetime import datetime
from ipaddress import ip_interface
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import update
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Mapped, mapped_column
from starlette.concurrency import run_in_threadpool

from .access import TOKEN, User, access, digest, unique_keys
from .db import Asset, AuditEvent, Base, session_scope, utcnow
from .events import bus

router = APIRouter()
BASE = "/api/integrations/inventory"


class InventoryFeed(Base):
    __tablename__ = "inventory_feeds"
    id: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    kind: Mapped[str]
    key_hash: Mapped[str | None] = mapped_column(unique=True)
    checked: Mapped[datetime | None]
    received: Mapped[datetime | None]
    count: Mapped[int] = mapped_column(default=0)
    revision: Mapped[int] = mapped_column(default=1)

    def public(self):
        data = self.to_dict()
        data["enabled"] = bool(data.pop("key_hash"))
        return data


class Registration(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=56, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9 _.-]*$")
    kind: Literal["ServiceNow", "NetBox", "Intune", "EC2", "Generic"]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True,
                              str_min_length=1, str_max_length=255, allow_inf_nan=False)
    external_id: str
    hostname: str
    category: Literal["server", "cloud", "network", "ot", "identity"] = "server"
    asset_type: str = "device"
    ip: str | None = None
    os: str | None = None
    model: str | None = None
    vendor: str | None = None
    owner: str | None = None
    zone: str | None = None
    criticality: Literal["critical", "high", "medium", "low"] = "medium"


def inventory_user(header: str) -> User | None:
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not TOKEN.fullmatch(token):
        return None
    hashed = digest(token)
    with session_scope() as db:
        feed = db.query(InventoryFeed).filter_by(key_hash=hashed).first()
        return User("inventory:" + feed.id, "inventory", hashed) if feed else None


@router.get(BASE)
def feeds():
    with session_scope() as db:
        return [row.public() for row in db.query(InventoryFeed).order_by(InventoryFeed.name)]


@router.post(BASE)
def register(item: Registration, request: Request):
    key, fid = secrets.token_urlsafe(40), secrets.token_hex(12)
    with session_scope() as db:
        statement = insert(InventoryFeed).values(id=fid, name=item.name, kind=item.kind, key_hash=digest(key))
        if db.execute(statement.on_conflict_do_nothing()).rowcount != 1:
            raise HTTPException(409, "Choose a different inventory source name.")
        db.add(AuditEvent(kind="integration", agent=request.state.principal,
                          message="Inventory source registered", data={"feed_id": fid, "kind": item.kind}))
    return {"id": fid, "token": key}


@router.post(BASE + "/{fid}/import")
async def upload(fid: str, revision: int, request: Request):
    payload = await read_payload(request)
    return await run_in_threadpool(accept, request.state.user, fid, payload, revision)


@router.post(BASE + "/{fid}/{action}")
def change(fid: str, action: Literal["rotate", "disable"], revision: int, request: Request):
    key = secrets.token_urlsafe(40) if action == "rotate" else None
    with session_scope() as db:
        stmt = update(InventoryFeed).filter_by(id=fid, revision=revision).values(
            key_hash=digest(key) if key else None, revision=revision + 1, checked=None)
        if db.execute(stmt).rowcount != 1:
            raise HTTPException(409, "Configuration changed. Refresh before retrying.")
        db.add(AuditEvent(kind="integration", agent=request.state.principal,
                          message="Inventory key rotated" if key else "Inventory source disabled",
                          data={"feed_id": fid}))
    return {"id": fid, "token": key}


def label(value):
    if isinstance(value, dict):
        return value.get("display_value") or value.get("display") or value.get("name") or value.get("value")
    return value


def adapt(kind, row):
    if kind == "ServiceNow":
        fields = dict(external_id=label(row["sys_id"]), hostname=label(row.get("name") or row.get("host_name")),
                      asset_type=label(row.get("sys_class_name")), ip=label(row.get("ip_address")),
                      owner=label(row.get("owned_by")), os=label(row.get("os")), vendor=label(row.get("manufacturer")),
                      model=label(row.get("model_id")))
    elif kind == "NetBox":
        primary = row.get("primary_ip") or row.get("primary_ip4") or row.get("primary_ip6") or {}
        fields = dict(external_id=str(row["id"]) if type(row["id"]) is int else row["id"],
                      hostname=row["name"], ip=primary.get("address"), category="network",
                      model=label(row.get("device_type")), zone=label(row.get("site")),
                      asset_type=label(row.get("role")), os=label(row.get("platform")))
    elif kind == "Intune":
        fields = dict(external_id=row["id"], hostname=row["deviceName"], os=row.get("operatingSystem"),
                      vendor=row.get("manufacturer"), model=row.get("model"), owner=row.get("userPrincipalName"))
    elif kind == "EC2":
        name = next((tag.get("Value") for tag in row.get("Tags", []) if tag.get("Key") == "Name"), None)
        fields = dict(external_id=row["InstanceId"], hostname=name or row.get("PrivateDnsName") or row["InstanceId"],
                      ip=row.get("PrivateIpAddress"), zone=row.get("Placement", {}).get("AvailabilityZone"),
                      category="cloud", asset_type="EC2 instance", model=row.get("InstanceType"),
                      os=row.get("PlatformDetails"))
    else:
        return row
    return {k: v for k, v in fields.items() if v is not None and v != ""}


def records(kind, payload):
    try:
        if isinstance(payload, dict):
            if kind == "EC2" and "Reservations" in payload:
                payload = [r for group in payload["Reservations"] for r in group["Instances"]]
            else:
                wrapper = {"ServiceNow": "result", "NetBox": "results", "Intune": "value",
                           "Generic": "assets", "EC2": "Instances"}[kind]
                payload = payload.get(wrapper, payload)
        rows = payload if isinstance(payload, list) else [payload]
        if not 1 <= len(rows) <= 250:
            raise HTTPException(422, "Send between 1 and 250 asset records.")
        result = {}
        for i, row in enumerate(rows, 1):
            record = Record.model_validate(adapt(kind, row))
            if record.external_id in result:
                raise HTTPException(422, f"Duplicate identifier at row {i}.")
            if record.ip:
                record.ip = str(ip_interface(record.ip).ip)
            values = record.model_dump(exclude={"external_id"}, exclude_none=True, exclude_unset=True)
            if "category" in values:
                values["environment"] = "it" if record.category == "server" else record.category
            result[record.external_id] = values
        return result
    except ValidationError as exc:
        names = ", ".join(str(e["loc"][0]) for e in exc.errors() if e["loc"])
        raise HTTPException(422, f"Check row {i} for {kind}. Verify required fields and types. {names[:120]}") from None
    except (KeyError, ValueError, TypeError, AttributeError):
        raise HTTPException(422, f"Check the {kind} export format, identifiers and IP addresses.") from None


def accept(user: User, fid: str, payload, revision=None):
    now = utcnow()
    with session_scope() as db:
        guard = update(InventoryFeed).filter_by(id=fid).where(InventoryFeed.key_hash.is_not(None))
        if user.role == "inventory" and user.principal == "inventory:" + fid:
            guard = guard.filter_by(key_hash=user.sha256).values(checked=now)
        elif user.role == "admin" and revision is not None:
            guard = guard.filter_by(revision=revision).values(received=now)
        else:
            raise HTTPException(403, "Inventory access required.")
        if db.execute(guard).rowcount != 1:
            raise HTTPException(409 if revision is not None else 401, "Source changed or disabled.")
        if payload is None:
            return {"ok": True}
        feed = db.get(InventoryFeed, fid)
        values = records(feed.kind, payload)
        ids = {eid: "inv-" + digest(fid + ":" + eid) for eid in values}
        old = {a.id: a for a in db.query(Asset).filter(Asset.id.in_(ids.values()))}
        for eid, fields in values.items():
            aid = ids[eid]
            asset = old.get(aid)
            if not asset:
                asset = Asset(id=aid, category="server", asset_type="device", environment="it",
                              status="discovered", managed=False, zone="unknown", first_seen=now,
                              discovery_sources=[f"{feed.kind} · {feed.name}"])
                db.add(asset)
            for field, value in fields.items():
                setattr(asset, field, value)
            asset.last_seen = now
        created = len(values) - len(old)
        feed.count += created
        feed.received = now
        summary = {"feed_id": fid, "created": created, "refreshed": len(old)}
        db.add(AuditEvent(kind="integration", agent=user.principal, message="Inventory imported", data=summary))
    bus.publish("asset", summary)
    bus.publish("graph", summary)
    return {**summary, "ids": ids}


async def read_payload(request):
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 1024 * 1024:
            raise HTTPException(413, "Split the export into batches under 1 MiB.")
        raw.extend(chunk)
    try:
        payload = json.loads(raw.decode("utf8"), object_pairs_hook=unique_keys)
        if not isinstance(payload, (list, dict)):
            raise ValueError()
        return payload
    except (ValueError, RecursionError):
        raise HTTPException(422, "Send a UTF-8 JSON object or array with unique keys.") from None


@router.post("/api/ingest/assets")
async def ingest(request: Request):
    user = getattr(request.state, "user", None)
    if not access.production or not user or user.role != "inventory":
        raise HTTPException(403, "An enrolled inventory source is required.")
    payload = await read_payload(request)
    ping = isinstance(payload, dict) and len(payload) == 1 and payload.get("ping") is True
    return await run_in_threadpool(accept, user, user.principal.removeprefix("inventory:"), None if ping else payload)

