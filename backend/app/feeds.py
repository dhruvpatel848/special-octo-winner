"""Authenticated, push-only normalized alerts. Receiving an alert cannot initiate a host action."""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import update
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Mapped, mapped_column
from starlette.concurrency import run_in_threadpool

from .access import TOKEN, User, access, digest, unique_keys
from .db import Alert, AuditEvent, Base, session_scope, utcnow
from .events import bus

router = APIRouter()


class Feed(Base):
    __tablename__ = "alert_feeds"
    id: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    kind: Mapped[str]
    key_hash: Mapped[str | None]
    checked: Mapped[datetime | None]
    received: Mapped[datetime | None]
    count: Mapped[int] = mapped_column(default=0)
    revision: Mapped[int] = mapped_column(default=1)

    def public(self):
        data = self.to_dict()
        data.pop("key_hash")
        return {**data, "enabled": self.key_hash is not None}


class Registration(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=56, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9 _.-]*$")
    kind: str

    @field_validator("kind")
    @classmethod
    def known_format(cls, value):
        if value not in FORMATS:
            raise ValueError("Choose a known format.")
        return value


class Incoming(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    event_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    severity: Literal["critical", "high", "medium", "low", "info"]
    confidence: float = Field(ge=0, le=1, allow_inf_nan=False)
    rule: str = Field(min_length=1, max_length=96)
    asset_id: str | None = Field(None, min_length=1, max_length=128)
    tactic: str = Field("", max_length=96)
    technique: str = Field("", max_length=96)


# The stored kind pins the parser. A sender cannot select a more permissive
# schema by adding an HTTP header or a field to the payload.
STANDARD = "One JSON object with event_id, title, rule, severity (critical, high, medium, low or info) and confidence (0–1). Optional asset_id, tactic and technique."
FORMATS = {
    **{name: STANDARD for name in ("SIEM", "SOAR", "EDR", "Webhook")},
    "Splunk": "Search webhook with sid, search_name and result.severity. Include result.event_id for per-result alerts. Optional result.title, host, confidence (0–1), asset_id, tactic and technique.",
    "Elastic Security": "One flat alert document with kibana.alert.uuid, kibana.alert.rule.name and kibana.alert.severity. Optional host.name.",
    "Wazuh": "One alerts.json record with id and rule fields id, level and description. Levels 0–2 map to info, 3–6 low, 7–9 medium, 10–12 high and 13–16 critical.",
    "Microsoft Sentinel": "One incident resource with name or properties.incidentNumber, properties.title and properties.severity. Also accepts the incident under object.",
    "Microsoft Defender": "One Microsoft Graph security alert v2 with id, title, severity and detectorId or category. Optional mitreTechniques and serviceSource.",
    "Cortex XSOAR": "One incident with id, name, type and numeric severity (0 or 0.5 info, 1 low, 2 medium, 3 high, 4 critical).",
    "AWS Security Hub": "One ASFF finding with ProductArn, Id, Title, GeneratorId and Severity.Label. Optional Confidence (0–100). Split finding arrays before sending.",
}


@router.get("/api/integrations/feeds/formats")
def formats():
    return {kind: {"guide": guide, "normalized": guide == STANDARD, "kib": size_limit(kind) // 1024}
            for kind, guide in FORMATS.items()}


def _text(value):
    if isinstance(value, str) and value.strip():
        return value.strip()
    if type(value) is int:
        return str(value)
    raise ValueError


def _first(values):
    if not isinstance(values, list):
        raise ValueError
    return _text(values[0]) if values else ""


def normalize(kind, payload):
    if not isinstance(payload, dict):
        raise ValueError
    if kind != "Falcon direct" and FORMATS[kind] == STANDARD:
        return Incoming.model_validate(payload), {}

    evidence = {}
    confidence = None
    asset = None
    tactic = technique = ""
    if kind == "Falcon direct":
        eid = payload.get("composite_id") or payload["id"]
        if len(eid)>128:
            eid = digest(eid)
        title = payload.get("name") or payload.get("display_name") or payload["description"]
        rule = payload.get("pattern_id") or title
        severity = payload.get("severity_name")
        if not severity:
            severity = next(label for minimum,label in (
                (80,"critical"),(60,"high"),(40,"medium"),(20,"low"),(0,"info")
            ) if payload["severity"]>=minimum)
        tactic = payload.get("tactic") or ""
        technique = payload.get("technique_id") or ""
        if payload.get("confidence") is not None:
            confidence = payload["confidence"]/100
        evidence["host"] = payload.get("_host")
        evidence["product"] = payload.get("product")
    elif kind == "Splunk":
        result = payload["result"]
        eid = result.get("event_id") or payload["sid"]
        rule = payload["search_name"]
        title = result.get("title") or rule
        severity = result["severity"]
        confidence = result.get("confidence")
        if isinstance(confidence, str):
            confidence = float(confidence)
        asset = result.get("asset_id")
        tactic = result.get("tactic", "")
        technique = result.get("technique", "")
        evidence["host"] = result.get("host")
    elif kind == "Elastic Security":
        eid = payload["kibana.alert.uuid"]
        rule = payload.get("kibana.alert.rule.uuid") or payload["kibana.alert.rule.name"]
        title = payload["kibana.alert.rule.name"]
        severity = payload["kibana.alert.severity"]
        evidence["host"] = payload.get("host.name")
    elif kind == "Wazuh":
        data = payload["rule"]
        eid, rule, title = payload["id"], data["id"], data["description"]
        level = data["level"]
        if type(level) is not int or not 0 <= level <= 16:
            raise ValueError
        severity = next(label for minimum, label in (
            (13, "critical"), (10, "high"), (7, "medium"), (3, "low"), (0, "info")) if level >= minimum)
        evidence["rule_level"] = level
        evidence["host"] = payload.get("agent", {}).get("name")
        mitre = data.get("mitre", {})
        tactic, technique = _first(mitre.get("tactic", [])), _first(mitre.get("id", []))
    elif kind == "Microsoft Sentinel":
        incident = payload.get("object", payload)
        props = incident["properties"]
        eid = incident.get("name") or props["incidentNumber"]
        title, severity = props["title"], props["severity"]
        rule = props.get("providerName") or kind
        evidence["incident_number"] = props.get("incidentNumber")
    elif kind == "Microsoft Defender":
        eid, title, severity = payload["id"], payload["title"], payload["severity"]
        rule = payload.get("detectorId") or payload["category"]
        technique = _first(payload.get("mitreTechniques") or [])
        evidence["service"] = payload.get("serviceSource")
    elif kind == "Cortex XSOAR":
        eid, title, rule = payload["id"], payload["name"], payload["type"]
        if type(payload["severity"]) not in (int, float):
            raise ValueError
        severity = {0:"info", 0.5:"info", 1:"low", 2:"medium", 3:"high", 4:"critical"}[payload["severity"]]
    elif kind == "AWS Security Hub":
        eid = digest(json.dumps([_text(payload["ProductArn"]), _text(payload["Id"])]))
        title, rule, severity = payload["Title"], payload["GeneratorId"], payload["Severity"]["Label"]
        evidence["finding_id"] = payload["Id"]
        if "Confidence" in payload:
            if type(payload["Confidence"]) is not int:
                raise ValueError
            confidence = payload["Confidence"] / 100
    else:
        raise ValueError
    severity = _text(severity).lower()
    # The original database requires a numeric confidence. Mark unknown values
    # explicitly so the analyst never sees an invented confidence estimate.
    evidence = {k: _text(v)[:512] for k, v in evidence.items() if v is not None}
    evidence["confidence_reported"] = confidence is not None
    event = Incoming(
        event_id=_text(eid), title=_text(title)[:256], rule=_text(rule)[:96],
        severity="info" if severity in ("informational", "information") else severity,
        asset_id=asset, confidence=confidence if confidence is not None else 0.0,
        tactic=tactic, technique=technique,
    )
    return event, evidence


def parse_event(kind, raw):
    try:
        payload = json.loads(raw, object_pairs_hook=unique_keys)
        if isinstance(payload, dict) and len(payload) == 1 and payload.get("ping") is True:
            return None, {}
        return normalize(kind, payload)
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError, OverflowError):
        raise HTTPException(422, FORMATS[kind]) from None


async def read_event(request, limit):
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > limit:
            raise HTTPException(413, f"Maximum event size is {limit // 1024} KiB.")
        raw.extend(chunk)
    return raw


@router.post("/api/integrations/feeds/preview")
async def preview(kind: str, request: Request):
    if kind not in FORMATS:
        raise HTTPException(422, "Choose a known format.")
    event, evidence = parse_event(kind, await read_event(request, size_limit(kind)))
    if event is None:
        raise HTTPException(422, "Use an alert rather than a connection check.")
    values = event.model_dump()
    if evidence.get("confidence_reported") is False:
        values["confidence"] = None
    return values


def size_limit(kind):
    return 8192 if FORMATS[kind] == STANDARD else 262144


@dataclass(frozen=True)
class FeedUser(User):
    kind: str


def feed_user(header: str) -> User | None:
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not TOKEN.fullmatch(value):
        return None
    hashed = digest(value)
    with session_scope() as db:
        row = db.query(Feed).filter_by(key_hash=hashed).first()
        return FeedUser("feed:" + row.id, "ingest", hashed, row.kind) if row else None


@router.get("/api/integrations/feeds")
def feeds():
    with session_scope() as db:
        return [row.public() for row in db.query(Feed).order_by(Feed.name)]


@router.post("/api/integrations/feeds")
def create_feed(item: Registration, request: Request):
    key = secrets.token_urlsafe(40)
    fid = secrets.token_hex(12)
    with session_scope() as db:
        statement = insert(Feed).values(id=fid, name=item.name, kind=item.kind, key_hash=digest(key))
        if db.execute(statement.on_conflict_do_nothing()).rowcount != 1:
            raise HTTPException(409, "Choose a different source name.")
        db.add(AuditEvent(kind="integration", agent=request.state.principal,
                          message="Alert feed registered", data={"feed_id": fid}))
    return {"id": fid, "token": key}


@router.post("/api/integrations/feeds/{fid}/{action}")
def change_feed(fid: str, action: Literal["rotate", "disable"], revision: int, request: Request):
    key = secrets.token_urlsafe(40) if action == "rotate" else None
    with session_scope() as db:
        change = update(Feed).where(Feed.id == fid, Feed.revision == revision).values(
            key_hash=digest(key) if key else None, revision=revision + 1, checked=None)
        if db.execute(change).rowcount != 1:
            raise HTTPException(409, "Configuration changed. Refresh before retrying.")
        db.add(AuditEvent(kind="integration", agent=request.state.principal,
                          message="Alert feed " + action, data={"feed_id": fid}))
    return {"id": fid, "token": key}


def accept(user: FeedUser, event: Incoming | None, evidence: dict):
    fid = user.principal.removeprefix("feed:")
    now = utcnow()
    with session_scope() as db:
        guard = update(Feed).where(Feed.id == fid, Feed.key_hash == user.sha256).values(checked=now)
        if db.execute(guard).rowcount != 1:
            raise HTTPException(401, "Source credential expired.")
        if event is None:
            return {"ok": True}
        feed = db.get(Feed, fid)
        aid = "EXT-" + digest(fid + ":" + event.event_id)
        values = event.model_dump(exclude={"event_id"})
        statement = insert(Alert).values(id=aid, ts=now, source=f"{feed.kind} · {feed.name}",
                                        evidence={"event_id": event.event_id, "feed_id": fid, **evidence}, **values)
        if db.execute(statement.on_conflict_do_nothing()).rowcount == 0:
            original = db.get(Alert, aid)
            if any(getattr(original, k) != v for k, v in values.items()) or any(
                original.evidence.get(k) != v for k, v in evidence.items()
            ):
                raise HTTPException(409, "Event ID already used with different content.")
            return {"id": aid, "duplicate": True}
        feed.received = now
        feed.count += 1
        db.add(AuditEvent(kind="alert", agent=user.principal, message="External alert received",
                          data={"feed_id": fid, "alert_id": aid}))
    bus.publish("alert", {"id": aid})
    return {"id": aid, "duplicate": False}


@router.post("/api/ingest/alerts")
async def ingest(request: Request):
    user = getattr(request.state, "user", None)
    if not access.production or not user or user.role != "ingest":
        raise HTTPException(403, "An enrolled feed is required.")
    raw = await read_event(request, size_limit(user.kind))
    event, evidence = await run_in_threadpool(parse_event, user.kind, raw)
    return await run_in_threadpool(accept, user, event, evidence)
