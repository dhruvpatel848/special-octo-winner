"""SQLAlchemy models and session management. SQLite is the single source of truth."""
from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .config import settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


engine = create_engine(settings.db_url, connect_args={"check_same_thread": False, "timeout": 30})


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_conn, _):  # pragma: no cover - driver hook
    cur = dbapi_conn.cursor()
    if cur.execute("PRAGMA user_version").fetchone()[0] > 1:
        raise RuntimeError("Database is newer than this server")
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA synchronous=NORMAL")
    cur.execute("PRAGMA foreign_keys=ON")
    cur.close()


SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON}

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for col in self.__table__.columns:
            val = getattr(self, col.name)
            if isinstance(val, datetime):
                val = val.isoformat() + "Z"
            out[col.name] = val
        return out


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    hostname: Mapped[str] = mapped_column(String)
    category: Mapped[str] = mapped_column(String)  # server|cloud|network|ot|identity
    asset_type: Mapped[str] = mapped_column(String)
    environment: Mapped[str] = mapped_column(String)  # it|ot|cloud|network|identity
    ip: Mapped[str | None] = mapped_column(String, nullable=True)
    mac: Mapped[str | None] = mapped_column(String, nullable=True)
    os: Mapped[str | None] = mapped_column(String, nullable=True)
    vendor: Mapped[str | None] = mapped_column(String, nullable=True)
    model: Mapped[str | None] = mapped_column(String, nullable=True)
    firmware: Mapped[str | None] = mapped_column(String, nullable=True)
    owner: Mapped[str | None] = mapped_column(String, nullable=True)
    criticality: Mapped[str] = mapped_column(String, default="medium")  # low|medium|high|critical
    zone: Mapped[str] = mapped_column(String, default="corp")
    known: Mapped[bool] = mapped_column(Boolean, default=True)
    managed: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String, default="healthy")
    # healthy|discovered|suspicious|compromised|isolated|patched|recovering|recovered|degraded
    classification_confidence: Mapped[float] = mapped_column(Float, default=1.0)
    sandbox_service: Mapped[str | None] = mapped_column(String, nullable=True)
    software: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    tags: Mapped[list[Any]] = mapped_column(JSON, default=list)
    discovery_sources: Mapped[list[Any]] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Dependency(Base):
    __tablename__ = "dependencies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String, ForeignKey("assets.id"))
    target: Mapped[str] = mapped_column(String, ForeignKey("assets.id"))
    relation: Mapped[str] = mapped_column(String)  # depends_on|authenticates_via|routes_through|stores_data_in|controls|backs_up
    criticality: Mapped[str] = mapped_column(String, default="medium")
    discovered: Mapped[bool] = mapped_column(Boolean, default=False)  # added by discovery at runtime
    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # e.g. ports/process for live connections


class BusinessService(Base):
    __tablename__ = "business_services"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str] = mapped_column(String)
    description: Mapped[str] = mapped_column(Text)
    tier: Mapped[str] = mapped_column(String)  # tier0|tier1|tier2
    owner: Mapped[str] = mapped_column(String)
    rto_minutes: Mapped[int] = mapped_column(Integer)
    revenue_per_hour: Mapped[int] = mapped_column(Integer)
    assets: Mapped[list[Any]] = mapped_column(JSON, default=list)
    entry_asset: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String, default="operational")  # operational|degraded|down|recovering


class TelemetryEvent(Base):
    __tablename__ = "telemetry"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime)
    source: Mapped[str] = mapped_column(String)  # dhcp|dns|edr|cloud_inventory|ot_passive|ot_passive_raw|auth|netflow|config|fim
    asset_id: Mapped[str | None] = mapped_column(String, nullable=True)
    event_type: Mapped[str] = mapped_column(String)
    severity: Mapped[str] = mapped_column(String, default="info")
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    raw: Mapped[str | None] = mapped_column(Text, nullable=True)
    parsed: Mapped[bool] = mapped_column(Boolean, default=True)
    parser: Mapped[str | None] = mapped_column(String, nullable=True)
    injected_by: Mapped[str | None] = mapped_column(String, nullable=True)  # scenario injection marker


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    cve: Mapped[str] = mapped_column(String)
    title: Mapped[str] = mapped_column(String)
    asset_id: Mapped[str] = mapped_column(String, ForeignKey("assets.id"))
    software: Mapped[str] = mapped_column(String)
    installed_version: Mapped[str] = mapped_column(String)
    fixed_version: Mapped[str | None] = mapped_column(String, nullable=True)
    cvss: Mapped[float] = mapped_column(Float)
    exploitability: Mapped[float] = mapped_column(Float)  # 0..1 synthetic EPSS-like
    known_exploited: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String, default="open")  # open|in_progress|mitigated|closed|risk_accepted
    patch_id: Mapped[str | None] = mapped_column(String, nullable=True)
    closed_evidence: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


class Patch(Base):
    __tablename__ = "patches"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str] = mapped_column(String)
    software: Mapped[str] = mapped_column(String)
    from_version: Mapped[str] = mapped_column(String)
    to_version: Mapped[str] = mapped_column(String)
    approved: Mapped[bool] = mapped_column(Boolean, default=True)
    requires_reboot: Mapped[bool] = mapped_column(Boolean, default=False)
    maintenance_window: Mapped[str] = mapped_column(String, default="any")  # any|weekend|emergency
    compatible_os: Mapped[list[Any]] = mapped_column(JSON, default=list)
    sha256: Mapped[str] = mapped_column(String)
    config_changes: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class Backup(Base):
    __tablename__ = "backups"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    asset_id: Mapped[str] = mapped_column(String, ForeignKey("assets.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime)
    kind: Mapped[str] = mapped_column(String)  # full|incremental|snapshot
    immutable: Mapped[bool] = mapped_column(Boolean, default=True)
    size_mb: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String)
    location: Mapped[str] = mapped_column(String)
    file_path: Mapped[str | None] = mapped_column(String, nullable=True)
    malware_scan: Mapped[str] = mapped_column(String, default="clean")
    status: Mapped[str] = mapped_column(String, default="available")


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime)
    rule: Mapped[str] = mapped_column(String)
    title: Mapped[str] = mapped_column(String)
    asset_id: Mapped[str | None] = mapped_column(String, nullable=True)
    severity: Mapped[str] = mapped_column(String)
    confidence: Mapped[float] = mapped_column(Float)
    tactic: Mapped[str] = mapped_column(String)
    technique: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String, default="new")  # new|triaged|correlated|contained|closed|false_positive
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    source: Mapped[str] = mapped_column(String, default="siem")  # siem|detection_engine
    mission_id: Mapped[str | None] = mapped_column(String, nullable=True)


class Policy(Base):
    __tablename__ = "policies"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str] = mapped_column(String)
    description: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String)
    mandatory: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    locked: Mapped[bool] = mapped_column(Boolean, default=True)  # cannot be disabled from UI / agents
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class Mission(Base):
    __tablename__ = "missions"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    scenario: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String)  # pending|running|paused|awaiting_approval|completed|failed|blocked|cancelled
    stage: Mapped[str] = mapped_column(String, default="queued")
    speed: Mapped[float] = mapped_column(Float, default=1.0)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    sim_recovery_minutes: Mapped[float] = mapped_column(Float, default=0.0)
    outcome: Mapped[str | None] = mapped_column(String, nullable=True)
    llm_mode: Mapped[str] = mapped_column(String, default="offline")
    sandbox_mode: Mapped[str] = mapped_column(String, default="local")
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    report: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    mission_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String)  # stage|tool|decision|evidence|approval|policy|asset|error|system|llm
    agent: Mapped[str | None] = mapped_column(String, nullable=True)
    stage: Mapped[str | None] = mapped_column(String, nullable=True)
    message: Mapped[str] = mapped_column(Text)
    execution: Mapped[str] = mapped_column(String, default="system")  # sandbox|simulated|synthetic|system|llm
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    mission_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    stage: Mapped[str] = mapped_column(String)
    title: Mapped[str] = mapped_column(String)
    execution: Mapped[str] = mapped_column(String)  # sandbox|simulated|synthetic
    result: Mapped[str] = mapped_column(String, default="info")  # pass|fail|info|inconclusive
    asset_id: Mapped[str | None] = mapped_column(String, nullable=True)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    sha256: Mapped[str] = mapped_column(String)


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    mission_id: Mapped[str | None] = mapped_column(String, nullable=True)
    kind: Mapped[str] = mapped_column(String)  # containment|agent_activation|patch|restart
    title: Mapped[str] = mapped_column(String)
    description: Mapped[str] = mapped_column(Text)
    asset_id: Mapped[str | None] = mapped_column(String, nullable=True)
    risk: Mapped[str] = mapped_column(String, default="high")
    policy_id: Mapped[str | None] = mapped_column(String, nullable=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String, default="pending")  # pending|approved|rejected|expired
    decided_by: Mapped[str | None] = mapped_column(String, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)


class PilotBaseline(Base):
    __tablename__ = "pilot_baselines"
    review_id: Mapped[str] = mapped_column(String, primary_key=True)
    seconds: Mapped[int] = mapped_column(Integer)
    source: Mapped[str] = mapped_column(String)
    complete_before: Mapped[bool] = mapped_column(Boolean)
    complete_after: Mapped[bool] = mapped_column(Boolean)


class AgentVersion(Base):
    __tablename__ = "agent_registry"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String, index=True)
    version: Mapped[str] = mapped_column(String)
    kind: Mapped[str] = mapped_column(String)  # core|generated
    status: Mapped[str] = mapped_column(String)  # active|pending_approval|rejected|failed_validation|superseded
    description: Mapped[str] = mapped_column(Text)
    capabilities: Mapped[list[Any]] = mapped_column(JSON, default=list)
    permissions: Mapped[list[Any]] = mapped_column(JSON, default=list)
    input_schema: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    output_schema: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    spec: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    code: Mapped[str | None] = mapped_column(Text, nullable=True)
    code_sha256: Mapped[str | None] = mapped_column(String, nullable=True)
    tests: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    validation: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    generated_by: Mapped[str | None] = mapped_column(String, nullable=True)
    mission_id: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String, primary_key=True)
    value: Mapped[Any] = mapped_column(JSON)


def init_db() -> None:
    from .access import access
    if access.production:
        from . import case_tickets, enforcement, gcp_accounts, soc_workbench  # register additive integration tables
        enforcement.migrate()
        case_tickets.migrate()
    Base.metadata.create_all(engine)
    if access.production and engine.name=="sqlite":
        from .read_snapshot import install_revisions, install_telemetry_counts
        with engine.begin() as connection:
            install_revisions(connection.connection.driver_connection)
            install_telemetry_counts(connection.connection.driver_connection)


@contextmanager
def session_scope() -> Iterator[Session]:
    s = SessionLocal()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


DEFAULT_SETTINGS: dict[str, Any] = {
    "simulation_speed": 1.0,
    "demo_autopilot": False,  # auto-approve pending approvals after a short delay (unattended demos)
    "autopilot_delay_s": 4,
    "llm_mode": None,  # None -> use env
    "sandbox_mode": None,
    "containment_confidence_threshold": 0.7,
    "auto_response": True,  # live mode: the host monitor launches missions on correlated detections
    "ioc_watchlist": {},
}


def get_setting(key: str) -> Any:
    with session_scope() as s:
        row = s.get(Setting, key)
        if row is None:
            return DEFAULT_SETTINGS.get(key)
        return row.value


def set_setting(key: str, value: Any) -> None:
    with session_scope() as s:
        row = s.get(Setting, key)
        if row is None:
            s.add(Setting(key=key, value=value))
        else:
            row.value = value


def all_settings() -> dict[str, Any]:
    out = dict(DEFAULT_SETTINGS)
    with session_scope() as s:
        for row in s.query(Setting).all():
            out[row.key] = row.value
    return out


def dumps(obj: Any) -> str:
    return json.dumps(obj, default=str, sort_keys=True)
