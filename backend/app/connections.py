"""Admin-managed API observations. Sync only writes inventory, alerts and audit records."""
import asyncio
import logging
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from typing import Literal

from cryptography.fernet import Fernet
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import text, or_
from sqlalchemy.orm import Mapped, mapped_column

from . import vendor_api, inventory_feeds, feeds
from .access import access, digest
from .connection_http import ConnectionFailure, validate_url, transport
from .db import Base, Asset, Alert, AuditEvent, session_scope, utcnow
from .events import bus

router = APIRouter(prefix="/api/integrations/connections")
providers = {p["id"]: p for p in vendor_api.PROVIDERS}
GUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"


class Source(Base):
    __tablename__ = "direct_connections"
    id: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    provider: Mapped[str]
    url: Mapped[str]
    auth: Mapped[str]
    username: Mapped[str]
    credential: Mapped[str]
    interval: Mapped[int]
    revision: Mapped[int]
    enabled: Mapped[bool]
    last_success: Mapped[datetime | None]
    next_run: Mapped[datetime | None]
    lease: Mapped[str | None]
    expires: Mapped[datetime | None]
    error: Mapped[str | None]
    count: Mapped[int] = mapped_column(default=0)

    def public(self):
        fields = self.to_dict()
        for key in ("credential", "lease", "expires"):
            fields.pop(key)
        fields["running"] = bool(self.lease and self.expires > utcnow())
        return fields


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str | None = None
    revision: int | None = None
    name: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,63}$")
    provider: str
    url: str = Field(max_length=512)
    auth: str
    username: str = Field(default="", max_length=160)
    secret: SecretStr = Field(default=SecretStr(""), max_length=16384)
    interval: int = Field(ge=1, le=1440)
    enabled: bool


def cipher():
    return Fernet(os.environ["AEGIS_INTEGRATION_KEY"])


def audit(db, row, user, message):
    db.add(AuditEvent(kind="integration", agent=user, message=message,
                      data={"connection":row.id, "provider":row.provider, "revision":row.revision}))


def require(db, key, revision):
    row = db.get(Source, key)
    if not row or row.revision != revision:
        raise HTTPException(409, "Connection changed. Refresh the settings and try again.")
    return row


def prepare(config):
    provider = providers.get(config.provider)
    if not provider or config.auth not in provider["auth"]:
        raise ConnectionFailure("Select a supported authentication method.")
    config.url = config.url.strip().rstrip("/")
    config.name = config.name.strip()
    validate_url(config.url, config.provider)
    if config.auth == "Microsoft OAuth":
        if not re.fullmatch(GUID + "/" + GUID, config.username):
            raise ConnectionFailure("Enter tenant ID and client ID as two GUIDs separated by a slash.")
    elif config.auth == "Basic":
        if not config.username.strip() or ":" in config.username:
            raise ConnectionFailure("Enter the API username.")
    else:
        config.username = ""
    secret = config.secret.get_secret_value()
    if config.id:
        with session_scope() as db:
            prior = require(db, config.id, config.revision)
            if prior.provider != config.provider:
                raise ConnectionFailure("Create a separate connection for a different provider.")
            if not secret and all(getattr(prior, k) == getattr(config, k) for k in ("url","username","auth")):
                secret = cipher().decrypt(prior.credential.encode()).decode()
    if not secret.strip() or "\r" in secret or "\n" in secret:
        raise ConnectionFailure("Enter the credential for this URL and account.")
    return secret


def download(config, secret, test=False, since=None):
    try:
        kind, items = vendor_api.fetch(config.provider, transport(config, secret), test, since=since)
        values = {}
        inventory = kind in ("NetBox","Intune","ServiceNow")
        if inventory:
            for i in range(0,len(items),250):
                values.update(inventory_feeds.records(kind, items[i:i+250]))
        else:
            for record in items:
                event, evidence = feeds.normalize(kind, record)
                reported = record.get("_occurred_at")
                stamp = None
                if reported:
                    stamp = datetime.fromisoformat(reported.replace("Z", "+00:00"))
                    if stamp.tzinfo:
                        stamp = stamp.astimezone(timezone.utc).replace(tzinfo=None)
                if record.get("_host"):
                    evidence["host"] = str(record["_host"])[:255]
                values[event.event_id] = (event, evidence, stamp)
        return inventory, values
    except ConnectionFailure:
        raise
    except (OSError, TimeoutError):
        raise ConnectionFailure("Cannot reach the API. Check DNS, port and certificate trust.") from None
    except Exception:
        raise ConnectionFailure("Unexpected API response. Check the vendor version, record fields and query limits.") from None


def persist(db, source, inventory, values, now):
    prefix = "inv-" if inventory else "EXT-"
    ids = {key:prefix + digest(source.id + ":" + key) for key in values}
    model = Asset if inventory else Alert
    existing = {}
    keys = list(ids.values())
    for i in range(0,len(keys),500):
        existing.update({r.id:r for r in db.query(model).filter(model.id.in_(keys[i:i+500]))})
    hosts = {}
    if not inventory and values:
        for aid, hostname in db.query(Asset.id, Asset.hostname):
            key = hostname.casefold()
            hosts[key] = aid if key not in hosts else None
    label = providers[source.provider]["label"] + " · " + source.name
    for external, data in values.items():
        key = ids[external]
        row = existing.get(key)
        if inventory:
            if not row:
                row = Asset(id=key, category="server", asset_type="device", environment="it",
                            status="discovered", managed=False, zone="unknown", first_seen=now)
                db.add(row)
            for field, value in data.items():
                setattr(row, field, value)
            row.discovery_sources = [label]
            row.last_seen = now
        else:
            event, evidence, stamp = data
            if not row:
                row = Alert(id=key, ts=stamp or now)
                db.add(row)
            for field, value in event.model_dump(exclude={"event_id", "asset_id"}).items():
                setattr(row, field, value)
            row.asset_id = hosts.get(str(evidence.get("host","")).casefold())
            row.evidence = {"event_id":external, "connection_id":source.id, **evidence}
            row.source = label
    source.count = len(values)


def sync(key, revision, actor, automatic=False):
    start = utcnow()
    lease = secrets.token_hex()
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        row = require(db,key,revision)
        if automatic and (not row.enabled or not row.next_run or row.next_run > start):
            return
        if row.lease and row.expires > start:
            raise HTTPException(409,"A sync is already in progress.")
        row.lease, row.expires = lease, start + timedelta(minutes=4)
        audit(db,row,actor,"API sync started")
    try:
        secret = cipher().decrypt(row.credential.encode()).decode()
        since = row.last_success - timedelta(minutes=5) if row.last_success else None
        inventory, values = download(row, secret, since=since)
        with session_scope() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            current = require(db,key,revision)
            if current.lease != lease or current.expires <= utcnow():
                raise HTTPException(409, "Sync expired or superseded.")
            persist(db,current,inventory,values,start)
            current.error = current.lease = current.expires = None
            current.last_success = start
            current.next_run = utcnow()+timedelta(minutes=current.interval) if current.enabled else None
            audit(db,current,actor,f"API sync completed · {len(values)} records")
    except HTTPException:
        raise
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ConnectionFailure) else "Sync failed. Check credentials and storage."
        with session_scope() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            current = require(db,key,revision)
            if current.lease == lease:
                current.lease = current.expires = None
                current.error = reason
                current.next_run = utcnow()+timedelta(minutes=current.interval) if current.enabled else None
                audit(db,current,actor,"API sync failed · " + reason)
        raise HTTPException(502, reason) from None
    bus.publish("asset" if inventory else "alert", {"connection":key})
    if inventory:
        bus.publish("graph", {"connection":key})
    bus.publish("settings", {"reason":"connections"})
    return {"count":len(values)}

