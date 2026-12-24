"""Bounded read-only posture projection for the local command centre."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from urllib.parse import urlencode

from fastapi import APIRouter, Request, Response
from sqlalchemy import case

from .config import settings
from .db import Asset, AuditEvent, BusinessService, Dependency, Evidence, Mission, Vulnerability, session_scope

router = APIRouter()
MAX_ASSETS = 64
MAX_SERVICES = 16
MAX_EDGES = 112
MAX_SERVICE_ASSETS = 4
RECENT_LIMIT = 8
ACTIVE_MISSIONS = ("pending", "running", "paused", "awaiting_approval")


def recorded_agents(db, mission_id: str) -> list[dict]:
    events = db.query(AuditEvent.agent, AuditEvent.stage, AuditEvent.ts).filter(
        AuditEvent.mission_id == mission_id, AuditEvent.kind.in_(("stage", "decision")), AuditEvent.agent.is_not(None),
    ).order_by(AuditEvent.id.desc()).limit(24).all()
    participants = {}
    for event in events:
        if event.agent not in participants:
            participants[event.agent] = {
                "id": f"agent:{event.agent}", "label": event.agent.replace("-", " ").replace("_", " "),
                "status": "recorded", "detail": (event.stage or "Mission").replace("_", " "),
                "observed_at": iso_utc(event.ts),
            }
            if len(participants) == 4:
                break
    return list(participants.values())


def iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    utc = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    return utc.isoformat().replace("+00:00", "Z")


def local_scope() -> tuple[str, str | None, int | None, str]:
    if settings.data_source != "live":
        return "reference", None, None, "reference"

    from .host import monitor

    observed = monitor.status()
    last_tick = observed["last_tick"]
    operating_mode = "legacy_opt_in" if settings.legacy_host_writes else "observation"
    if last_tick is None:
        return ("scanning" if observed["running"] else "unknown"), None, None, operating_mode
    observed_at = iso_utc(datetime.fromtimestamp(last_tick, tz=timezone.utc))
    fresh = observed["running"] and 0 <= time.time() - last_tick <= 4 * monitor.TICK_S
    if not fresh:
        return "stale", observed_at, None, operating_mode
    return "observing", observed_at, len(observed["findings"]), operating_mode


def topology(db, inventory, assets_total: int, services_total: int) -> dict:
    criticality_order = case({"critical": 0, "high": 1, "medium": 2}, value=Asset.criticality, else_=3)
    assets = inventory.order_by(criticality_order, Asset.id).limit(MAX_ASSETS).all()
    asset_ids = {asset.id for asset in assets}
    services = db.query(BusinessService).order_by(BusinessService.tier, BusinessService.id).limit(MAX_SERVICES).all()
    dependencies = db.query(Dependency.source, Dependency.target, Dependency.relation).filter(
        Dependency.source.in_(asset_ids), Dependency.target.in_(asset_ids),
    ).distinct().order_by(Dependency.source, Dependency.target, Dependency.relation).limit(MAX_EDGES + 1).all()
    nodes = [
        {"id": a.id, "label": a.hostname, "kind": a.category, "criticality": a.criticality, "status": a.status}
        for a in assets
    ]
    edges = [
        {"source": source, "target": target, "kind": relation}
        for source, target, relation in dependencies[:MAX_EDGES]
    ]
    truncated = len(assets) < assets_total or len(services) < services_total or len(dependencies) > MAX_EDGES
    for service in services:
        service_id = f"service:{service.id}"
        criticality = {"tier0": "critical", "tier1": "high"}.get(service.tier, "medium")
        nodes.append(
            {"id": service_id, "label": service.name, "kind": "service", "criticality": criticality, "status": service.status}
        )
        members = dict.fromkeys(
            asset_id for asset_id in [service.entry_asset, *(service.assets or [])]
            if isinstance(asset_id, str) and asset_id in asset_ids
        )
        truncated |= len(members) > MAX_SERVICE_ASSETS
        edges.extend(
            {"source": service_id, "target": asset_id, "kind": "depends_on"}
            for asset_id in list(members)[:MAX_SERVICE_ASSETS]
        )
    return {"nodes": nodes, "edges": edges, "truncated": truncated}


@router.get("/api/command")
def command_posture(request: Request, response: Response) -> dict:
    response.headers["Cache-Control"] = "no-store"
    live = settings.data_source == "live"
    status, observed_at, detections, operating_mode = local_scope()
    with session_scope() as db:
        # GCP inventory is tracked separately. Its reachability evidence is a candidate observation.
        inventory = db.query(Asset).filter(Asset.known.is_(True), ~Asset.id.like("gcp-%"))
        assets_total = inventory.count()
        services_total = db.query(BusinessService).count()
        open_findings = db.query(Vulnerability.id).join(Asset, Asset.id == Vulnerability.asset_id).filter(
            Asset.known.is_(True), ~Asset.id.like("gcp-%"),
            Vulnerability.status.in_(("open", "in_progress")),
        ).count()
        graph = topology(db, inventory, assets_total, services_total)
        mission_origin = Mission.scenario == "live_response" if live else Mission.scenario != "live_response"
        mission = db.query(Mission.id, Mission.stage, Mission.status, Mission.started_at, Mission.summary).filter(
            Mission.status.in_(ACTIVE_MISSIONS), mission_origin,
        ).order_by(Mission.started_at.desc(), Mission.id).first()
        active = None
        participants = []
        if mission is not None:
            trigger = (mission.summary or {}).get("trigger") or {}
            trigger = trigger.get("source") if isinstance(trigger, dict) else None
            active = {
                "id": mission.id, "stage": mission.stage, "status": mission.status,
                "started_at": iso_utc(mission.started_at), "trigger": trigger if isinstance(trigger, str) else None,
            }
            participants = recorded_agents(db, mission.id)
        executions = ("host", "recommendation") if live else ("sandbox", "simulated", "synthetic")
        evidence = db.query(Evidence.id, Evidence.title, Evidence.result, Evidence.ts, Evidence.execution).filter(
            Evidence.execution.in_(executions),
        ).order_by(Evidence.ts.desc(), Evidence.id).limit(RECENT_LIMIT).all()
        recent = [
            {"id": row.id, "title": row.title, "state": row.result, "observed_at": iso_utc(row.ts),
             "execution": row.execution, "href": f"/evidence?{urlencode({'id': row.id})}"}
            for row in evidence
        ]

    label = "Local host" if live else "Synthetic reference"
    monitor_label = "Host monitor" if live else "Reference inventory"
    sources = [{"id": "local", "label": monitor_label, "status": status, "observed_at": observed_at}]
    agents = [{
        "id": "local-collector", "label": monitor_label, "status": status,
        "detail": "Host telemetry and detection" if live else "Scenario data and recorded evidence",
    }]
    if active:
        agents.append({
            "id": "mission-coordinator", "label": "Mission coordinator", "status": active["status"],
            "detail": active["stage"],
        })
        agents.extend(participants)
    return {
        "scope": {"mode": "live" if live else "synthetic", "label": label, "observed_at": observed_at, "status": status},
        "coverage": {"assets": assets_total, "services": services_total},
        "protection": {"operating_mode": operating_mode, "sources": sources},
        "risk": {"open_findings": open_findings, "active_detections": detections},
        "activity": {"active": active, "recent": recent},
        "agents": agents,
        "topology": graph,
        "sandbox": {"enabled": getattr(request.app.state, "defence", None) is not None},
    }
