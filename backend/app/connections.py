"""Admin-managed API observations. Sync only writes inventory, alerts and audit records."""
import asyncio
import logging
import random
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from typing import Literal

from cryptography.fernet import Fernet
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import JSON, text, or_, case, func
from sqlalchemy.orm import Mapped, mapped_column

from . import cloud_findings, cloud_sources, vendor_api, inventory_feeds, feeds, discovery
from .access import access, digest
from .connection_http import ConnectionFailure, RateLimited, validate_url, transport
from . import resource_inventory, cloud_graph, access_observations
from .db import dumps, Base, Asset, Alert, AuditEvent, session_scope, utcnow
from .events import bus

router = APIRouter(prefix="/api/integrations/connections")
providers = {p["id"]: p for p in vendor_api.PROVIDERS + discovery.PROVIDERS}
GUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"


CLOUD_INVENTORY = {"aws", "azure", "gcp", *resource_inventory.KINDS, *discovery.AWS}


class ObservationRevision(Base):
    """Normalized direct API payloads only. No connection secrets or raw HTTP bodies."""
    __tablename__ = "observation_revisions"
    alert: Mapped[str] = mapped_column(primary_key=True)
    revision: Mapped[int] = mapped_column(primary_key=True)
    received: Mapped[datetime]
    fingerprint: Mapped[str]
    observation: Mapped[dict] = mapped_column(JSON)


def record_observation(db, source, key, row, event, evidence, stamp, now):
    observation = dict(schema=1, connection=source.id, provider=source.provider,
                       reported=stamp.isoformat()+"Z" if stamp else None,
                       fields=event.model_dump(), evidence=evidence)
    fingerprint = digest(dumps(observation))
    prior = (row.evidence or {}).get("observation", {})
    if prior.get("fingerprint")==fingerprint:
        return prior
    revision = prior.get("revision",0)+1
    db.add(ObservationRevision(alert=key, revision=revision, received=now,
                               fingerprint=fingerprint, observation=observation))
    return {"revision":revision, "fingerprint":fingerprint}


class CollectionState(Base):
    __tablename__ = "collection_state"
    source: Mapped[str] = mapped_column(primary_key=True)
    attempted: Mapped[datetime | None]
    failed_since: Mapped[datetime | None]
    failures: Mapped[int] = mapped_column(default=0)


def collection_summary(db, now):
    rows = db.query(Source, CollectionState).outerjoin(
        CollectionState, Source.id == CollectionState.source).order_by(Source.name)
    def stamp(value):
        return value.isoformat()+"Z" if value else None
    return [dict(name=row.name, state=row.collection_status(now), count=row.count,
                 observed=stamp(row.last_success), next_run=stamp(row.next_run), attempted=stamp(state.attempted) if state else None,
                 failed_since=stamp(state.failed_since) if state else None,
                 failures=state.failures if state else 0, interval=row.interval)
            for row, state in rows]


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

    def collection_status(self, now):
        if not self.enabled:
            return "Paused"
        if self.lease and (not self.expires or self.expires <= now):
            return "Interrupted"
        if self.error:
            return "Failed"
        if self.last_success and now - self.last_success >= timedelta(minutes=self.interval+min(5,self.interval)):
            return "Stale"
        if not self.last_success and self.next_run and now-self.next_run >= timedelta(minutes=min(5,self.interval)):
            return "Overdue"
        if self.lease:
            return "Syncing"
        return "Synced" if self.last_success else "Pending"

    def public(self):
        fields = self.to_dict()
        for key in ("credential", "lease", "expires"):
            fields.pop(key)
        fields["running"] = bool(self.lease and self.expires and self.expires > utcnow())
        if self.provider == "mapped_inventory" and getattr(self,"mapping",None):
            fields["mapping"] = self.mapping.model_dump()
        if self.credential.startswith("gcp-account:"):
            fields["google_account"] = self.credential.split(":", 1)[1]
        return fields


class Config(BaseModel):
    mapping: discovery.Mapping | None = None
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
    if (config.provider=="mapped_inventory") != (config.mapping is not None):
        raise ConnectionFailure("Set a field mapping only for custom inventory.")
    provider = providers.get(config.provider)
    if not provider or config.auth not in provider["auth"]:
        raise ConnectionFailure("Select a supported authentication method.")
    config.url = config.url.strip().rstrip("/")
    config.name = config.name.strip()
    validate_url(config.url, config.provider)
    if config.provider in discovery.AWS and not re.fullmatch(cloud_sources.ENDPOINTS["aws_assets"],config.url):
        raise ConnectionFailure("Use a regional AWS Config URL.")
    cloud_sources.validate(config)
    if config.auth == "Microsoft OAuth":
        if not re.fullmatch(GUID + "/" + GUID, config.username):
            raise ConnectionFailure("Enter tenant ID and client ID as two GUIDs separated by a slash.")
    elif config.auth == "Basic":
        if not config.username.strip() or ":" in config.username:
            raise ConnectionFailure("Enter the API username.")
    elif config.auth not in ("Service account","AWS Signature V4","Falcon OAuth"):
        config.username = ""
    secret = config.secret.get_secret_value()
    if config.id:
        with session_scope() as db:
            prior = require(db, config.id, config.revision)
            if prior.credential.startswith("gcp-account:"):
                raise ConnectionFailure("Manage this connection through Google Cloud accounts.")
            if prior.provider != config.provider:
                raise ConnectionFailure("Create a separate connection for a different provider.")
            if not secret and all(getattr(prior, k) == getattr(config, k) for k in ("url","username","auth")):
                secret = cipher().decrypt(prior.credential.encode()).decode()
    if config.auth == "Service account":
        if not secret.strip().startswith("-----BEGIN PRIVATE KEY-----"):
            raise ConnectionFailure("Enter the service account PEM private key.")
        return secret
    if not secret.strip() or "\r" in secret or "\n" in secret:
        raise ConnectionFailure("Enter the credential for this URL and account.")
    return secret


def download(config, secret, test=False, since=None):
    try:
        if config.provider in discovery.IDS:
            return True, discovery.collect(config,transport(config,secret),test)
        if config.provider in access_observations.LABELS:
            return False, access_observations.download(config,transport(config,secret))
        kind, items = vendor_api.fetch(config.provider, transport(config, secret), test, since=since)
        values = {}
        inventory = kind in ("NetBox","Intune","ServiceNow","Generic","EC2")
        if inventory:
            cloud_keys = {}
            if config.provider in resource_inventory.KINDS:
                enriched = [(resource_inventory.normalize(config,item),cloud_graph.facts(config,item)) for item in items]
                items = [row for row,_ in enriched]
            if config.provider in ("aws","azure","gcp",*resource_inventory.KINDS):
                cloud_keys = dict(cloud_findings.inventory_keys(config,item) for item in items)
                items = [{k:v for k,v in item.items() if not k.startswith("_")} for item in items]
            for i in range(0,len(items),250):
                batch = inventory_feeds.records(kind, items[i:i+250])
                if values.keys() & batch.keys():
                    raise ConnectionFailure("Duplicate inventory identifiers across pages.")
                values.update(batch)
            for key,aliases in cloud_keys.items():
                values[key]["_cloud_keys"] = aliases
            if config.provider in resource_inventory.KINDS:
                for row, facts in enriched:
                    values[row["external_id"]]["_cloud_facts"] = {**facts,"source":config.id}
        else:
            for record in items:
                if config.provider in cloud_findings.KINDS:
                    event, evidence, reported = cloud_findings.normalize(config,record)
                else:
                    event, evidence = feeds.normalize(kind, record)
                    reported = record.get("_occurred_at")
                stamp = None
                if reported:
                    stamp = datetime.fromisoformat(reported.replace("Z", "+00:00"))
                    if stamp.tzinfo:
                        stamp = stamp.astimezone(timezone.utc).replace(tzinfo=None)
                if kind == "Splunk":
                    evidence["search_id"] = str(record["sid"])[:256]
                if record.get("_host"):
                    evidence["host"] = str(record["_host"])[:255]
                candidate = (event, evidence, stamp)
                if event.event_id in values and values[event.event_id] != candidate:
                    raise ConnectionFailure("Conflicting records share an event ID. Check source identifiers and retry.")
                values[event.event_id] = candidate
        return inventory, values
    except ConnectionFailure:
        raise
    except (OSError, TimeoutError):
        raise ConnectionFailure("Cannot reach the API. Check DNS, port and certificate trust.") from None
    except Exception:
        raise ConnectionFailure("Unexpected API response. Check the vendor version, record fields and query limits.") from None


def persist(db, source, inventory, values, now):
    if source.provider in discovery.IDS:
        discovery.apply(db,source,values,now,providers[source.provider]["label"])
        if source.provider in discovery.AWS:
            cloud_findings.reconcile(db)
        source.count = len(values)
        return
    if source.provider in access_observations.LABELS:
        db.merge(access_observations.Snapshot(source=source.id,counts=values))
        if isinstance(values, access_observations.GoogleWindow):
            access_observations.persist_google(db, source, values)
        source.count = sum(values.values())
        return
    prefix = "inv-" if inventory else "EXT-"
    ids = {key:prefix + digest(source.id + ":" + key) for key in values}
    model = Asset if inventory else Alert
    existing = {}
    keys = list(ids.values())
    for i in range(0,len(keys),500):
        existing.update({r.id:r for r in db.query(model).filter(model.id.in_(keys[i:i+500]))})
    if inventory and source.provider in CLOUD_INVENTORY:
        for old in db.query(Asset).filter(or_(
                Asset.software["cloud_facts"]["source"].as_string()==source.id,
                Asset.software["inventory_source"].as_string()==source.id)):
            if old.id not in existing:
                old.software = {k:v for k,v in old.software.items() if k not in ("cloud_facts","cloud_keys")}
    hosts = {}
    if not inventory and values:
        for aid, hostname in db.query(Asset.id, Asset.hostname).filter(Asset.status!="stale"):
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
                if field in ("_cloud_keys","_cloud_facts"):
                    row.software = {**(row.software or {}),field[1:]:value}
                else:
                    setattr(row, field, value)
            if source.provider in CLOUD_INVENTORY:
                row.software = {**(row.software or {}), "inventory_source": source.id}
            row.discovery_sources = [label]
            row.last_seen = now
        else:
            event, evidence, stamp = data
            if not row:
                row = Alert(id=key, ts=stamp or now)
                db.add(row)
            observation = record_observation(db,source,key,row,event,evidence,stamp,now)
            for field, value in event.model_dump(exclude={"event_id", "asset_id"}).items():
                setattr(row, field, value)
            hostname = str(evidence.get("host") or "").casefold()
            row.asset_id = hosts.get(hostname) if hostname else None
            row.evidence = {**evidence, "event_id":external, "connection_id":source.id, "observation":observation}
            if source.provider not in cloud_findings.KINDS:
                row.evidence["asset_match"] = ("Matched" if row.asset_id else
                                              "Ambiguous" if hostname and hostname in hosts else "Unmatched")
            row.source = label
    if source.provider in cloud_findings.KINDS or source.provider in ("aws","azure","gcp",*resource_inventory.KINDS):
        cloud_findings.reconcile(db)
    source.count = len(values)


def sync(key, revision, actor, automatic=False):
    start = utcnow()
    lease = secrets.token_hex()
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        row = require(db,key,revision)
        if automatic and (not row.enabled or not row.next_run or row.next_run > start):
            return
        if row.provider=="mapped_inventory":
            row.mapping = discovery.Mapping.model_validate(db.get(discovery.Spec,key).fields)
        if row.lease and row.expires > start:
            raise HTTPException(409,"A sync is already in progress.")
        state = db.get(CollectionState, key)
        if not state:
            state = CollectionState(source=key, failures=0)
            db.add(state)
        if row.lease:
            state.failed_since = state.failed_since or state.attempted or start
            state.failures += 1
            audit(db,row,actor,"Previous sync interrupted · retrying from last success")
        state.attempted = start
        row.lease, row.expires = lease, start + timedelta(minutes=4)
        audit(db,row,actor,"API sync started")
    try:
        if row.credential.startswith("gcp-account:"):
            from .gcp_accounts import sync_secret
            secret = sync_secret(row)
        else:
            secret = cipher().decrypt(row.credential.encode()).decode()
        # Anchor the initial window across failures, even before the first successful checkpoint.
        since = (row.last_success - timedelta(minutes=5) if row.last_success
                 else (state.failed_since or start) - timedelta(days=1))
        inventory, values = download(row, secret, since=since)
        with session_scope() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            current = require(db,key,revision)
            if current.lease != lease or current.expires <= utcnow():
                raise HTTPException(409, "Sync expired or superseded.")
            persist(db,current,inventory,values,start)
            current.error = current.lease = current.expires = None
            checkpoint = db.get(CollectionState, key)
            checkpoint.failed_since, checkpoint.failures = None, 0
            current.last_success = start
            current.next_run = utcnow()+timedelta(minutes=current.interval) if current.enabled else None
            count = current.count
            audit(db,current,actor,f"API sync completed · {count} records")
    except HTTPException:
        raise
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ConnectionFailure) else "Sync failed. Check credentials and storage."
        with session_scope() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            current = require(db,key,revision)
            if current.lease == lease:
                current.lease = current.expires = None
                checkpoint = db.get(CollectionState, key)
                checkpoint.failed_since = checkpoint.failed_since or start
                checkpoint.failures += 1
                current.error = reason
                retry = current.interval * 60
                if isinstance(exc, RateLimited):
                    backoff = min(3600, 60 * 2**min(checkpoint.failures-1, 6))
                    retry = max(retry, exc.delay, backoff) + random.randint(1,15)
                current.next_run = utcnow()+timedelta(seconds=retry) if current.enabled else None
                audit(db,current,actor,"API sync failed · " + reason)
        bus.publish("settings", {"reason":"connections"})
        raise HTTPException(502, reason) from None
    bus.publish("asset" if inventory else "alert", {"connection":key})
    if inventory or row.provider in cloud_findings.KINDS:
        from .graphsvc import invalidate_cache
        invalidate_cache()
        bus.publish("graph", {"connection":key})
        if inventory:
            bus.publish("alert", {"connection":key})
    bus.publish("settings", {"reason":"connections"})
    return {"count":count}


@router.get("")
def catalog():
    with session_scope() as db:
        rows = db.query(Source, CollectionState).outerjoin(
            CollectionState, Source.id == CollectionState.source).order_by(Source.name)
        now = utcnow()
        specs = {s.source:s.fields for s in db.query(discovery.Spec)}
        return {"providers":list(providers.values()), "connections":[
            dict(s.public(), state=s.collection_status(now), failures=state.failures if state else 0,
                 **({"mapping":specs[s.id]} if s.id in specs else {}),
                 failed_since=state.failed_since.isoformat()+"Z" if state and state.failed_since else None,
                 reports_alerts=s.provider not in CLOUD_INVENTORY | set(access_observations.LABELS) |
                                {"netbox", "servicenow", "intune"} | discovery.IDS)
            for s, state in rows]}


@router.get("/{key}/quality")
def correlation_quality(key: str, revision: int):
    """Inspect retained observations on demand without copying payloads into settings."""
    with session_scope() as db:
        require(db, key, revision)
        reason = case(
            (Asset.id.is_not(None), "linked"),
            (Alert.asset_id.is_not(None), "removed"),
            (Alert.evidence["asset_match"].as_string() == "Ambiguous", "ambiguous"),
            (or_(func.length(Alert.evidence["host"].as_string()) > 0,
                 func.json_array_length(Alert.evidence["cloud_keys"]) > 0), "unmatched"),
            else_="missing")
        records = db.query(Alert).outerjoin(Asset, Asset.id == Alert.asset_id).filter(
            Alert.id.like("EXT-%"), Alert.evidence["connection_id"].as_string() == key)
        counts = dict.fromkeys(("linked", "removed", "ambiguous", "unmatched", "missing"), 0)
        counts.update(records.with_entities(reason, func.count()).group_by(reason).all())
        latest = records.filter(Asset.id.is_(None)).with_entities(
            Alert.id, Alert.ts, reason).order_by(Alert.ts.desc(), Alert.id).limit(10)
        return {"counts": counts, "recent": [
            dict(id=aid, ts=ts.isoformat()+"Z", reason=issue) for aid, ts, issue in latest]}


@router.post("/test")
@router.post("/save")
def configure(config: Config, request: Request):
    actor = request.state.principal
    try:
        secret = prepare(config)
        _, sample = download(config, secret, test=True)
    except ConnectionFailure as exc:
        raise HTTPException(400, str(exc)) from None
    if request.url.path.endswith("/test"):
        return {"count":sum(sample.values()) if config.provider in access_observations.LABELS else len(sample)}
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        if db.query(Source).filter(Source.name == config.name, Source.id != config.id).first():
            raise HTTPException(409,"Choose a unique connection name.")
        if config.id:
            row = require(db,config.id,config.revision)
            if row.provider in discovery.IDS and row.url != config.url:
                raise HTTPException(409,"Create a new source for a different inventory address.")
            if config.mapping:
                old = db.get(discovery.Spec,row.id).fields
                if any(old[k]!=getattr(config.mapping,k) for k in ("namespace","external_id","rows")):
                    raise HTTPException(409,"Create a new source for a different identity mapping.")
            if (row.url != config.url or row.username != config.username or row.auth != config.auth
                    or config.secret.get_secret_value() or (config.mapping and old != config.mapping.model_dump())):
                if row.provider in CLOUD_INVENTORY:
                    persist(db,row,True,{},utcnow())
                db.query(CollectionState).filter_by(source=row.id).delete()
                db.query(access_observations.Snapshot).filter_by(source=row.id).delete()
                row.last_success = None
                row.count = 0
        else:
            row = Source(id=secrets.token_hex(12),revision=0)
            db.add(row)
        for key, value in config.model_dump(exclude={"id","revision","secret","mapping"}).items():
            setattr(row,key,value)
        row.credential = cipher().encrypt(secret.encode()).decode()
        if config.mapping:
            row.mapping = config.mapping
            db.merge(discovery.Spec(source=row.id,fields=config.mapping.model_dump()))
        row.revision += 1
        row.lease = row.expires = row.error = None
        row.next_run = utcnow() if row.enabled else None
        audit(db,row,actor,"Verified API connection saved")
    bus.publish("settings", {"reason":"connections"})
    if config.provider in CLOUD_INVENTORY:
        from .graphsvc import invalidate_cache
        invalidate_cache()
        bus.publish("graph", {"connection": row.id})
        bus.publish("alert", {"connection": row.id})
    return row.public()


@router.post("/{key}/{action}")
def action(key: str, action: Literal["sync","pause","resume","delete"], revision: int, request: Request):
    if action == "sync":
        return sync(key, revision, request.state.principal)
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        row = require(db,key,revision)
        row.revision += 1
        row.lease = row.expires = None
        row.enabled = action == "resume"
        row.next_run = utcnow() if row.enabled else None
        audit(db,row,request.state.principal,"API connection " + action)
        if action == "delete":
            if row.provider in CLOUD_INVENTORY or row.provider in discovery.IDS:
                persist(db,row,True,{},utcnow())
            db.query(discovery.Spec).filter_by(source=key).delete()
            db.query(access_observations.Snapshot).filter_by(source=row.id).delete()
            db.query(CollectionState).filter_by(source=key).delete()
            db.delete(row)
    if action == "delete":
        from .graphsvc import invalidate_cache
        invalidate_cache()
        bus.publish("graph", {"connection":key})
        bus.publish("alert", {"connection":key})
    bus.publish("settings", {"reason":"connections"})
    return {"ok":True}


def due():
    now = utcnow()
    with session_scope() as db:
        return db.query(Source.id, Source.revision).filter(
            Source.enabled.is_(True), Source.next_run <= now,
            or_(Source.lease.is_(None), Source.expires <= now)
        ).order_by(Source.next_run).limit(4).all()


async def worker():
    async def run(key, revision):
        try:
            await asyncio.to_thread(sync, key, revision, "scheduler", True)
        except HTTPException:
            # Failed deliveries are persisted by sync. A concurrent edit cancels the old run.
            pass
    while True:
        try:
            jobs = await asyncio.to_thread(due)
            await asyncio.gather(*(run(key, revision) for key, revision in jobs))
        except Exception:
            logging.getLogger(__name__).error("Failed to process the API sync schedule")
        await asyncio.sleep(3)


@asynccontextmanager
async def scheduler():
    task = asyncio.create_task(worker()) if access.production else None
    try:
        yield
    finally:
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

