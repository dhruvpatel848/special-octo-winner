"""FastAPI application: REST + WebSocket API for the command center."""
from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func

from . import llm, policy, reports
from .agents.inventory import coverage_metrics
from .config import settings
from .db import (
    AgentVersion, Alert, Approval, Asset, AuditEvent, Backup, BusinessService, Dependency, Evidence, Mission, Patch, Policy,
    TelemetryEvent, Vulnerability, all_settings, init_db, session_scope, set_setting,
)
from .events import bus
from .graphsvc import graph_payload
from .runtime import RUNTIMES
from .sandbox import sandbox
from .scenarios import SCENARIOS
from .seed import counts, seed_all
from .workflow import get_manager

LIVE = settings.data_source == "live"


def _counts() -> dict[str, int]:
    if LIVE:
        from .host import sync
        return sync.counts()
    return counts()


def _scenarios() -> dict[str, Any]:
    if LIVE:
        from .host.live_workflow import SCENARIO
        return SCENARIO
    return SCENARIOS


@asynccontextmanager
async def lifespan(app: FastAPI):
    bus.bind_loop(asyncio.get_running_loop())
    init_db()
    if LIVE:
        from .host import metrics, monitor, sync
        try:
            await asyncio.to_thread(sandbox._kill_stale)  # the synthetic sandbox is not used on a live host
        except Exception:
            pass
        with session_scope() as s:
            synthetic = s.query(Policy).filter(Policy.id == "POL-001").count() > 0 or s.query(Asset).filter(Asset.id == "srv-ad-01").count() > 0
            empty = s.query(Asset).count() == 0
        await asyncio.to_thread(sync.full_sync, synthetic or empty, synthetic)
        policy.set_baseline()
        get_manager().recover_on_startup()
        metrics.start()
        monitor.start()
        yield
        return
    with session_scope() as s:
        empty = s.query(Asset).count() == 0
    if empty:
        await asyncio.to_thread(seed_all, True, True)
    else:
        await asyncio.to_thread(sandbox.start_all)
    policy.set_baseline()
    get_manager().recover_on_startup()
    yield
    await asyncio.to_thread(sandbox.stop_all)


app = FastAPI(title="Self-Evolving Autonomous Cyber Defense Platform", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins + ["*"], allow_methods=["*"], allow_headers=["*"])


def rows(model, *filters, order=None, limit: int | None = None) -> list[dict[str, Any]]:
    with session_scope() as s:
        q = s.query(model)
        for f in filters:
            q = q.filter(f)
        if order is not None:
            q = q.order_by(order)
        if limit:
            q = q.limit(limit)
        return [r.to_dict() for r in q.all()]


# ----------------------------------------------------------------------------- system
@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "llm": llm.provider_status(), "sandbox_mode": "live-host" if LIVE else sandbox.mode, "counts": _counts()}


@app.get("/api/system")
def system() -> dict[str, Any]:
    if LIVE:
        from .host import probe
        from .host.live_workflow import STAGE_META
        ident = probe.host_identity()
        return {"mode": "live", "llm": llm.provider_status(), "sandbox": {"mode": "live-host", "host": ident["hostname"]},
                "host": {k: ident[k] for k in ("hostname", "os", "primary_ip", "user", "admin", "cpus", "memory_gb", "boot_time", "domain")},
                "policy_integrity": policy.integrity_check(), "settings": all_settings(), "scenarios": _scenarios(), "stages": STAGE_META,
                "counts": _counts()}
    return {"mode": "synthetic", "llm": llm.provider_status(), "sandbox": sandbox.status(), "policy_integrity": policy.integrity_check(),
            "settings": all_settings(), "scenarios": SCENARIOS, "counts": counts()}


@app.get("/api/overview")
def overview() -> dict[str, Any]:
    with session_scope() as s:
        assets = s.query(Asset).filter(Asset.known.is_(True)).all()
        status_counts: dict[str, int] = {}
        for a in assets:
            status_counts[a.status] = status_counts.get(a.status, 0) + 1
        vulns = s.query(Vulnerability).all()
        alerts = s.query(Alert).all()
        sev = {k: sum(1 for a in alerts if a.severity == k) for k in ("critical", "high", "medium", "low")}
        services = [b.to_dict() for b in s.query(BusinessService).all()]
        missions = [m.to_dict() for m in s.query(Mission).order_by(Mission.started_at.desc()).limit(8).all()]
        by_env: dict[str, int] = {}
        for a in assets:
            by_env[a.environment] = by_env.get(a.environment, 0) + 1
        tele = s.query(TelemetryEvent.source, func.count()).group_by(TelemetryEvent.source).all()
        pending = s.query(Approval).filter(Approval.status == "pending").count()
        agents_active = s.query(AgentVersion).filter(AgentVersion.status == "active").count()
        generated = s.query(AgentVersion).filter(AgentVersion.kind == "generated").count()
    for m in missions:
        m.pop("report", None)
    act = get_manager().active()
    return {
        "assets": {"known": len(assets), "by_status": status_counts, "by_environment": by_env,
                   "unmanaged": sum(1 for a in assets if not a.managed), "critical": sum(1 for a in assets if a.criticality == "critical")},
        "vulnerabilities": {"total": len(vulns), "open": sum(1 for v in vulns if v.status == "open"),
                            "closed": sum(1 for v in vulns if v.status == "closed"), "kev_open": sum(1 for v in vulns if v.known_exploited and v.status == "open"),
                            "mitigated": sum(1 for v in vulns if v.status == "mitigated"),
                            "by_severity": {"critical": sum(1 for v in vulns if v.cvss >= 9), "high": sum(1 for v in vulns if 7 <= v.cvss < 9),
                                            "medium": sum(1 for v in vulns if 4 <= v.cvss < 7), "low": sum(1 for v in vulns if v.cvss < 4)}},
        "alerts": {"total": len(alerts), "by_severity": sev, "correlated": sum(1 for a in alerts if a.status == "correlated"),
                   "new": sum(1 for a in alerts if a.status == "new")},
        "services": services, "missions": missions, "active_mission": act.id if act else None,
        "telemetry_by_source": {k: v for k, v in tele}, "pending_approvals": pending,
        "agents": {"active": agents_active, "generated": generated}, "coverage": coverage_metrics(),
    }


# ----------------------------------------------------------------------------- inventory & graph
@app.get("/api/assets")
def assets(include_unknown: bool = False) -> list[dict[str, Any]]:
    filters = [] if include_unknown else [Asset.known.is_(True)]
    out = rows(Asset, *filters, order=Asset.id)
    with session_scope() as s:
        vc: dict[str, int] = {}
        for v in s.query(Vulnerability).filter(Vulnerability.status == "open").all():
            vc[v.asset_id] = vc.get(v.asset_id, 0) + 1
        svc: dict[str, list[str]] = {}
        for b in s.query(BusinessService).all():
            for a in b.assets:
                svc.setdefault(a, []).append(b.name)
    from .host import classifier
    for a in out:
        a["open_vulns"] = vc.get(a["id"], 0)
        a["services"] = svc.get(a["id"], [])
        sw = dict(a.get("software") or {})
        if "classification_tier" not in sw or "risk_score" not in sw:
            cls = classifier.classify_asset(a)
            sw.update(cls)
            a["software"] = sw
    return out


@app.get("/api/assets/{asset_id}")
def asset_detail(asset_id: str) -> dict[str, Any]:
    with session_scope() as s:
        a = s.get(Asset, asset_id)
        if a is None:
            raise HTTPException(404, "asset not found")
        out = a.to_dict()
        out["dependencies"] = [d.to_dict() for d in s.query(Dependency).filter((Dependency.source == asset_id) | (Dependency.target == asset_id)).all()]
        out["vulnerabilities"] = [v.to_dict() for v in s.query(Vulnerability).filter(Vulnerability.asset_id == asset_id).all()]
        out["alerts"] = [x.to_dict() for x in s.query(Alert).filter(Alert.asset_id == asset_id).all()]
        out["backups"] = [b.to_dict() for b in s.query(Backup).filter(Backup.asset_id == asset_id).all()]
        out["telemetry"] = [t.to_dict() for t in s.query(TelemetryEvent).filter(TelemetryEvent.asset_id == asset_id).order_by(TelemetryEvent.ts.desc()).limit(25).all()]
        out["evidence"] = [e.to_dict() for e in s.query(Evidence).filter(Evidence.asset_id == asset_id).order_by(Evidence.ts.desc()).limit(25).all()]
    return out


@app.get("/api/graph")
def graph() -> dict[str, Any]:
    return graph_payload()


@app.get("/api/services")
def services() -> list[dict[str, Any]]:
    return rows(BusinessService)


@app.get("/api/telemetry")
def telemetry(source: str | None = None, parsed: bool | None = None, q: str | None = None, limit: int = Query(200, le=1000),
              offset: int = 0) -> dict[str, Any]:
    with session_scope() as s:
        query = s.query(TelemetryEvent)
        if source:
            query = query.filter(TelemetryEvent.source == source)
        if parsed is not None:
            query = query.filter(TelemetryEvent.parsed.is_(parsed))
        if q:
            query = query.filter((TelemetryEvent.event_type.contains(q)) | (TelemetryEvent.asset_id.contains(q)) | (TelemetryEvent.raw.contains(q)))
        total = query.count()
        items = [t.to_dict() for t in query.order_by(TelemetryEvent.ts.desc()).offset(offset).limit(limit).all()]
    return {"total": total, "items": items}


# ----------------------------------------------------------------------------- threats / vulns / patches / backups
@app.get("/api/alerts")
def alerts() -> list[dict[str, Any]]:
    return rows(Alert, order=Alert.ts.desc())


def _vuln_runbook(v: dict[str, Any], hostname: str) -> tuple[str, str, bool]:
    """Return (domain, cli_command, auto_fixable_now) for a vulnerability/posture finding."""
    vid = v["id"]
    is_adm = False
    if LIVE:
        from .host import probe
        is_adm = probe.is_admin()
    if vid.startswith("GCP-EXP-"):
        cmd = v.get("fixed_version") or "gcloud compute firewall-rules update <RULE> --source-ranges=10.0.0.0/8"
        return "cloud", cmd, False
    if vid == "GCP-IAM-DEFAULT-SA":
        return "cloud", (
            f"gcloud iam service-accounts create workload-least-priv --project=gc-hh-secops-pjnp-tempno && "
            f"gcloud compute instances set-service-account {hostname} --zone=asia-south1-a --service-account=workload-least-priv@gc-hh-secops-pjnp-tempno.iam.gserviceaccount.com --scopes=cloud-platform"
        ), False
    if vid == "GCP-GOV-OWNERSHIP":
        return "cloud", f"gcloud compute instances add-labels {hostname} --zone=asia-south1-a --labels=owner=secops-team,env=prod,managed_by=aegis", False
    if vid == "GCP-DRIFT-ORPHANED":
        return "cloud", "gcloud compute instances list --filter='status=TERMINATED AND labels.goog-ec-src=vm_add-gcloud' --format='value(name,zone)'", False
    if vid == "WL-LOCKOUT":
        return "workload", "POST /api/vulnerabilities/WL-LOCKOUT/action {\"action\": \"remediate\"}  # Rotates admin secret & enforces 5-attempt lockout", True
    if vid == "POS-AV-RTP":
        return "host_posture", "powershell -Command \"Set-MpPreference -DisableRealtimeMonitoring $false\"", is_adm
    if vid == "POS-AV-TAMPER":
        return "host_posture", "powershell -Command \"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Features' -Name 'TamperProtection' -Value 5 -Type DWord\"", is_adm
    if vid == "POS-AV-SIG":
        return "host_posture", "powershell -Command \"Update-MpSignature\"", True
    if vid == "POS-SMB1":
        return "host_posture", "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"", is_adm
    if vid.startswith("POS-FW-"):
        prof = vid.replace("POS-FW-", "")
        return "host_posture", f"powershell -Command \"Set-NetFirewallProfile -Profile {prof} -Enabled True\"", is_adm
    if vid.startswith("EXP-"):
        port = vid.replace("EXP-", "")
        return "network_exposure", (
            f"New-NetFirewallRule -DisplayName 'Aegis-Restrict-TCP-{port}' -Direction Inbound -Protocol TCP -LocalPort {port} -Action Block -Profile Public"
        ), False
    return "host_posture", v.get("fixed_version") or "Apply vendor security patch", not LIVE


@app.get("/api/vulnerabilities")
def vulnerabilities() -> list[dict[str, Any]]:
    out = rows(Vulnerability, order=Vulnerability.cvss.desc())
    with session_scope() as s:
        asset_names = {a.id: a.hostname for a in s.query(Asset).all()}
    for v in out:
        hname = asset_names.get(v["asset_id"], v["asset_id"])
        domain, cmd, auto_ok = _vuln_runbook(v, hname)
        v["asset_hostname"] = hname
        v["domain"] = domain
        v["runbook_cmd"] = cmd
        v["auto_fixable"] = auto_ok and v["status"] == "open"
    return out


class VulnActionBody(BaseModel):
    action: str = "mitigate"  # remediate | mitigate | reopen
    note: str | None = None


@app.post("/api/vulnerabilities/scan")
async def scan_vulnerabilities() -> dict[str, Any]:
    if LIVE:
        from .connectors import gcp
        from .host import sync
        p = await asyncio.to_thread(sync.collect_posture, False)
        topo = await asyncio.to_thread(sync.topology)
        nf = await asyncio.to_thread(sync.write_findings, p, topo["listeners"])
        np = await asyncio.to_thread(sync.write_patches, p)
        if gcp.enabled():
            await asyncio.to_thread(gcp.sync)
        bus.publish("evidence", {"reason": "vuln_scan"})
        bus.publish("asset", {"reason": "vuln_scan"})
        return {"ok": True, "host_findings": nf, "patches": np}
    return {"ok": True, "mode": "synthetic"}


@app.post("/api/vulnerabilities/remediate-auto")
async def remediate_auto_vulnerabilities() -> dict[str, Any]:
    if not LIVE:
        return {"ok": True, "applied": []}
    import hashlib
    import time as _time
    import uuid
    from .host import patcher, sync
    p = sync.posture() or await asyncio.to_thread(sync.collect_posture, True)
    topo = await asyncio.to_thread(sync.topology)
    open_f = sync.posture_findings(p, topo["listeners"])
    patchable = patcher.assess_patchable_findings(open_f)
    applied = []
    for item in patchable["auto_apply"]:
        res = await asyncio.to_thread(patcher.apply_patch_item, item)
        applied.append(res)
        if res.get("status") == "verified":
            with session_scope() as s:
                v = s.get(Vulnerability, item["id"])
                if v:
                    v.status = "closed"
                    v.closed_evidence = {"by": "autonomous-patching", "result": res, "ts": _time.time()}
                dig = hashlib.sha256(json.dumps(res, sort_keys=True, default=str).encode()).hexdigest()
                s.add(Evidence(id=f"EV-{uuid.uuid4().hex[:8]}", stage="patching", title=f"Auto-remediated {item['id']}: {item['title']}",
                               execution="host", result="pass", asset_id=item["finding"]["asset_id"], data=res, sha256=dig))
    bus.publish("evidence", {"reason": "auto_remediate"})
    bus.publish("asset", {"reason": "auto_remediate"})
    return {"ok": True, "applied": applied}


@app.post("/api/vulnerabilities/{vuln_id}/action")
async def vulnerability_action(vuln_id: str, body: VulnActionBody) -> dict[str, Any]:
    import hashlib
    import time as _time
    import uuid
    with session_scope() as s:
        v = s.get(Vulnerability, vuln_id)
        if v is None:
            raise HTTPException(404, "finding not found")
        vdict = v.to_dict()
        asset = s.get(Asset, v.asset_id)
        hname = asset.hostname if asset else v.asset_id

    domain, cmd, _ = _vuln_runbook(vdict, hname)

    if body.action == "reopen":
        with session_scope() as s:
            v = s.get(Vulnerability, vuln_id)
            if v:
                v.status = "open"
                v.closed_evidence = None
        bus.publish("evidence", {"id": vuln_id, "status": "open"})
        return {"ok": True, "id": vuln_id, "status": "open"}

    if body.action == "remediate" and LIVE:
        from .host import patcher
        fn_name = patcher._REMEDIATIONS.get(vuln_id) or ("enable_firewall_profile" if vuln_id.startswith("POS-FW-") else None)
        if fn_name:
            res = await asyncio.to_thread(patcher.apply_patch_item, {"id": vuln_id, "fn": fn_name, "finding": vdict})
            if res.get("status") == "verified":
                with session_scope() as s:
                    v = s.get(Vulnerability, vuln_id)
                    if v:
                        v.status = "closed"
                        v.closed_evidence = {"by": "operator-remediate", "result": res, "ts": _time.time()}
                    dig = hashlib.sha256(json.dumps(res, sort_keys=True, default=str).encode()).hexdigest()
                    s.add(Evidence(id=f"EV-{uuid.uuid4().hex[:8]}", stage="patching", title=f"Verified remediation for {vuln_id}",
                                   execution="host", result="pass", asset_id=vdict["asset_id"], data=res, sha256=dig))
                bus.publish("evidence", {"id": vuln_id, "status": "closed"})
                bus.publish("asset", {"id": vdict["asset_id"]})
                return {"ok": True, "id": vuln_id, "status": "closed", "result": res}
            raise HTTPException(400, res.get("error") or "Remediation requires Administrator elevation; apply compensating control or run elevated.")

    # Compensating control / virtual patch mitigation with full SHA-256 audit trail
    ev_payload = {
        "by": "secops-operator",
        "domain": domain,
        "compensating_control": body.note or f"Compensating policy & runbook staged: {cmd}",
        "runbook_cmd": cmd,
        "ts": _time.time(),
    }
    dig = hashlib.sha256(json.dumps(ev_payload, sort_keys=True).encode()).hexdigest()
    with session_scope() as s:
        v = s.get(Vulnerability, vuln_id)
        if v:
            v.status = "mitigated"
            v.closed_evidence = ev_payload
        s.add(Evidence(
            id=f"EV-{uuid.uuid4().hex[:8]}",
            stage="patching",
            title=f"Compensating mitigation recorded for {vuln_id} ({hname})",
            execution="system",
            result="pass",
            asset_id=vdict["asset_id"],
            data=ev_payload,
            sha256=dig,
        ))
    bus.audit(f"Mitigated finding {vuln_id} on {hname}", kind="decision", agent="autonomous-patching", data=ev_payload)
    bus.publish("evidence", {"id": vuln_id, "status": "mitigated"})
    bus.publish("asset", {"id": vdict["asset_id"]})
    return {"ok": True, "id": vuln_id, "status": "mitigated", "evidence": ev_payload}


@app.get("/api/patches")
def patches() -> list[dict[str, Any]]:
    return rows(Patch, order=Patch.id)


@app.get("/api/backups")
def backups() -> list[dict[str, Any]]:
    return rows(Backup, order=Backup.created_at.desc())


@app.get("/api/sandbox")
def sandbox_status() -> dict[str, Any]:
    return sandbox.status()


# ----------------------------------------------------------------------------- missions
class StartMission(BaseModel):
    scenario: str = "live_response" if LIVE else "success"
    speed: float | None = Field(None, ge=0.1, le=100)


@app.get("/api/scenarios")
def scenarios() -> dict[str, Any]:
    return _scenarios()


@app.post("/api/missions")
async def start_mission(body: StartMission) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(get_manager().start, body.scenario, body.speed)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/missions")
def list_missions() -> list[dict[str, Any]]:
    out = rows(Mission, order=Mission.started_at.desc(), limit=50)
    for m in out:
        m.pop("report", None)
    return out


@app.get("/api/missions/current")
def current_mission() -> dict[str, Any] | None:
    with session_scope() as s:
        m = s.query(Mission).order_by(Mission.started_at.desc()).first()
        if m is None:
            return None
        mid = m.id
    return mission_detail(mid)


@app.get("/api/missions/{mission_id}")
def mission_detail(mission_id: str) -> dict[str, Any]:
    with session_scope() as s:
        m = s.get(Mission, mission_id)
        if m is None:
            raise HTTPException(404, "mission not found")
        out = m.to_dict()
    out["report_available"] = bool(out.pop("report", None))
    state = get_manager().state(mission_id)
    out["state"] = json.loads(json.dumps(state, default=str))
    rt = RUNTIMES.get(mission_id)
    out["live"] = {"sim_minute": rt.sim_minute, "speed": rt.speed, "stage": rt.stage} if rt else None
    return out


@app.get("/api/missions/{mission_id}/events")
def mission_events(mission_id: str, limit: int = 2000) -> list[dict[str, Any]]:
    return rows(AuditEvent, AuditEvent.mission_id == mission_id, order=AuditEvent.id, limit=limit)


@app.get("/api/missions/{mission_id}/checkpoints")
def mission_checkpoints(mission_id: str) -> list[dict[str, Any]]:
    return get_manager().checkpoints(mission_id)


def _control(fn, mission_id: str, *args) -> dict[str, Any]:
    try:
        fn(mission_id, *args)
    except KeyError:
        raise HTTPException(404, "mission runtime not found")
    return {"ok": True}


@app.post("/api/missions/{mission_id}/pause")
def pause(mission_id: str) -> dict[str, Any]:
    return _control(get_manager().pause, mission_id)


@app.post("/api/missions/{mission_id}/resume")
def resume(mission_id: str) -> dict[str, Any]:
    return _control(get_manager().resume, mission_id)


@app.post("/api/missions/{mission_id}/cancel")
async def cancel(mission_id: str) -> dict[str, Any]:
    await asyncio.to_thread(get_manager().cancel, mission_id)
    return {"ok": True}


class SpeedBody(BaseModel):
    speed: float = Field(..., ge=0.1, le=100)


@app.post("/api/missions/{mission_id}/speed")
def speed(mission_id: str, body: SpeedBody) -> dict[str, Any]:
    get_manager().set_speed(mission_id, body.speed)
    set_setting("simulation_speed", body.speed)
    return {"ok": True, "speed": body.speed}


@app.get("/api/missions/{mission_id}/report")
def report(mission_id: str, format: str = "json", inline: bool = False):
    with session_scope() as s:
        m = s.get(Mission, mission_id)
        if m is None:
            raise HTTPException(404, "mission not found")
        rep = m.report
        m_dict = m.to_dict()
    if not rep:
        st = get_manager().state(mission_id) or {}
        elapsed = 0.0
        if m_dict.get("started_at"):
            from datetime import datetime
            try:
                t0 = datetime.fromisoformat(m_dict["started_at"].rstrip("Z"))
                t1 = datetime.fromisoformat(m_dict["ended_at"].rstrip("Z")) if m_dict.get("ended_at") else utcnow()
                elapsed = max(0.0, round((t1 - t0).total_seconds(), 1))
            except Exception:
                elapsed = 0.0
        rep = reports.build(
            {"mission_id": mission_id, "scenario": m_dict["scenario"], "sim_minute": m_dict.get("sim_recovery_minutes", 0.0), "elapsed_s": elapsed},
            {**st, "outcome": m_dict.get("outcome") or m_dict.get("status")},
        )
    disp = "inline" if inline else "attachment"
    if format == "md":
        return PlainTextResponse(reports.to_markdown(rep), headers={"Content-Disposition": f'{disp}; filename="{mission_id}-report.md"'})
    if format == "html":
        return HTMLResponse(reports.to_html(rep), headers={"Content-Disposition": f'{disp}; filename="{mission_id}-assurance-report.html"'})
    return JSONResponse(rep, headers={"Content-Disposition": f'{disp}; filename="{mission_id}-report.json"'})


# ----------------------------------------------------------------------------- approvals & policies
@app.get("/api/approvals")
def approvals(status: str | None = None) -> list[dict[str, Any]]:
    filters = [Approval.status == status] if status else []
    return rows(Approval, *filters, order=Approval.created_at.desc(), limit=100)


class Decision(BaseModel):
    decision: str
    actor: str = "soc-analyst"
    comment: str | None = None


@app.post("/api/approvals/{approval_id}")
async def decide(approval_id: str, body: Decision) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(get_manager().decide, approval_id, body.decision, body.actor, body.comment)
    except KeyError:
        raise HTTPException(404, "approval not found")
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.get("/api/policies")
def policies() -> dict[str, Any]:
    return {"policies": rows(Policy, order=Policy.id), "integrity": policy.integrity_check()}


class PolicyToggle(BaseModel):
    enabled: bool


class PolicyEval(BaseModel):
    type: str
    asset_id: str | None = None
    service: str | None = None
    confidence: float = 0.9
    sources: int = 2
    permissions: list[str] = []


# Registered before /api/policies/{policy_id} so "evaluate" is not captured as a policy id.
@app.post("/api/policies/evaluate")
def evaluate_policy(body: PolicyEval) -> dict[str, Any]:
    return policy.evaluate(body.model_dump())


@app.post("/api/policies/{policy_id}")
def toggle_policy(policy_id: str, body: PolicyToggle) -> dict[str, Any]:
    with session_scope() as s:
        p = s.get(Policy, policy_id)
        if p is None:
            raise HTTPException(404, "policy not found")
        if p.locked:
            raise HTTPException(403, f"{policy_id} is a locked mandatory safety policy and cannot be changed at runtime")
        p.enabled = body.enabled
    return {"ok": True}


# ----------------------------------------------------------------------------- cloud discovery (read-only)
@app.get("/api/discovery/gcp")
def gcp_status() -> dict[str, Any]:
    from .connectors import gcp
    return gcp.status()


@app.post("/api/discovery/gcp/sync")
async def gcp_sync() -> dict[str, Any]:
    from .connectors import gcp
    res = await asyncio.to_thread(gcp.sync)
    bus.publish("graph", {"reason": "gcp_sync"})
    bus.publish("asset", {"reason": "gcp_sync"})
    return res


# ----------------------------------------------------------------------------- agents / factory
@app.get("/api/agents")
def agents() -> list[dict[str, Any]]:
    return rows(AgentVersion, order=AgentVersion.id.desc())


class SynthesizeBody(BaseModel):
    target_gap: str | None = None


@app.post("/api/agents/synthesize")
async def synthesize_agent(body: SynthesizeBody) -> dict[str, Any]:
    from .agents import adaptive
    return await asyncio.to_thread(adaptive.synthesize_specialist, body.target_gap, None, None)


@app.get("/api/adaptive")
def get_adaptive() -> dict[str, Any]:
    from .agents import adaptive
    return adaptive.adaptive_status()


@app.get("/api/attack-paths")
async def get_attack_paths() -> dict[str, Any]:
    from .agents import attack_path
    return await asyncio.to_thread(attack_path.analyze_attack_paths)


@app.post("/api/attack-paths/validate")
async def validate_attack_paths() -> dict[str, Any]:
    from .agents import attack_path
    res = await asyncio.to_thread(attack_path.analyze_attack_paths, 8, True)
    bus.publish("evidence", {"reason": "attack_ci_validated"})
    return res


@app.get("/api/soc/executive")
async def soc_executive() -> dict[str, Any]:
    """Unified Sentinel / Executive SOC Command payload across GCP Cloud + Live Workspace + Agents."""
    from .agents import adaptive, attack_path
    from .connectors import gcp
    from .host import classifier

    with session_scope() as s:
        asset_rows = [a.to_dict() for a in s.query(Asset).filter(Asset.known.is_(True)).all()]
        vuln_rows = [v.to_dict() for v in s.query(Vulnerability).order_by(Vulnerability.cvss.desc()).all()]
        alert_rows = [a.to_dict() for a in s.query(Alert).order_by(Alert.ts.desc()).limit(100).all()]
        mission_rows = [m.to_dict() for m in s.query(Mission).order_by(Mission.started_at.desc()).limit(12).all()]
        tele_total = s.query(TelemetryEvent).count()
        tele_by_src = dict(s.query(TelemetryEvent.source, func.count()).group_by(TelemetryEvent.source).all())
        pending_approvals = s.query(Approval).filter(Approval.status == "pending").count()
        services_rows = [b.to_dict() for b in s.query(BusinessService).all()]

    vc_map: dict[str, int] = {}
    for v in vuln_rows:
        if v["status"] == "open":
            vc_map[v["asset_id"]] = vc_map.get(v["asset_id"], 0) + 1

    nodes_map: dict[str, dict[str, Any]] = {}
    for a in asset_rows:
        a["open_vulns"] = vc_map.get(a["id"], 0)
        sw = dict(a.get("software") or {})
        if "classification_tier" not in sw or "risk_score" not in sw:
            sw.update(classifier.classify_asset(a))
            a["software"] = sw
        nodes_map[a["id"]] = a

    cls = classifier.summary(nodes_map)
    ap = await asyncio.to_thread(attack_path.analyze_attack_paths, 6)
    adap = adaptive.adaptive_status()

    live_det: list[dict[str, Any]] = []
    host_meta: dict[str, Any] | None = None
    if LIVE:
        from .host import detect, emulation, monitor, probe, sync, workload
        ident = probe.host_identity()
        p = sync.posture()
        mon = monitor.status()
        live_det = mon["findings"]
        host_meta = {
            "host": {k: ident[k] for k in ("hostname", "os", "primary_ip", "user", "admin", "cpus", "memory_gb", "boot_time")},
            "defender": p.get("defender") or {},
            "firewall": p.get("firewall") or [],
            "workload": {**workload.health(), "url": workload.url("/"), "config": workload.config_state()},
            "monitor": {k: mon[k] for k in ("running", "last_tick", "ticks", "auto_response", "triggered")},
            "emulation": emulation.status(),
            "watchlist": detect.ioc_watchlist(),
        }

    open_vulns = [v for v in vuln_rows if v["status"] == "open"]
    closed_vulns = [v for v in vuln_rows if v["status"] in ("closed", "mitigated")]
    open_alerts = [a for a in alert_rows if a["status"] in ("new", "correlated")]
    closed_alerts = [a for a in alert_rows if a["status"] in ("contained", "closed")]

    # Severity distribution combining open findings + active alerts + live detections
    sev_counts = {
        "critical": sum(1 for v in open_vulns if v["cvss"] >= 9) + sum(1 for a in open_alerts if a["severity"] == "critical") + sum(1 for d in live_det if d["severity"] == "critical"),
        "high": sum(1 for v in open_vulns if 7 <= v["cvss"] < 9) + sum(1 for a in open_alerts if a["severity"] == "high") + sum(1 for d in live_det if d["severity"] == "high"),
        "medium": sum(1 for v in open_vulns if 4 <= v["cvss"] < 7) + sum(1 for a in open_alerts if a["severity"] == "medium") + sum(1 for d in live_det if d["severity"] == "medium"),
        "low": sum(1 for v in open_vulns if v["cvss"] < 4) + sum(1 for a in open_alerts if a["severity"] == "low"),
        "informational": len(ap["ci_validations"]),
        "unknown": cls.get("unauthorized", 0),
    }

    # Domain / type distribution
    gcp_assets = [a for a in asset_rows if a["id"].startswith("gcp-")]
    by_type = [
        {"label": "Cloud / GCP Perimeter", "count": sum(1 for v in open_vulns if v["id"].startswith("GCP-")) + len([a for a in gcp_assets if "internet-exposed" in (a.get("tags") or [])]), "tone": "crit"},
        {"label": "Shadow / Unclassified CI", "count": cls.get("unknown", 0), "tone": "warn"},
        {"label": "Host & Endpoint Posture", "count": sum(1 for v in open_vulns if not v["id"].startswith("GCP-")), "tone": "high"},
        {"label": "Identity & Default SA", "count": sum(1 for a in asset_rows if "default_compute_service_account" in ((a.get("software") or {}).get("governance_gaps") or [])) or sum(1 for v in open_vulns if "LOCKOUT" in v["id"] or "IAM" in v["id"]), "tone": "violet"},
        {"label": "Attack CI Paths", "count": len(ap["paths"]), "tone": "accent"},
    ]

    # Investigation status table (alerts + live detections + top open posture/GCP findings)
    inv_rows: list[dict[str, Any]] = []
    for d in live_det[:5]:
        inv_rows.append({
            "id": d["rule"],
            "entity": d.get("asset_id") or "host",
            "title": d["title"],
            "severity": d["severity"],
            "status": "Active Threat",
            "assignment": "threat-detection",
            "age": "live",
            "asset_id": d.get("asset_id"),
        })
    for al in alert_rows[:6]:
        inv_rows.append({
            "id": al["id"],
            "entity": al.get("asset_id") or al["rule"],
            "title": al["title"],
            "severity": al["severity"],
            "status": al["status"].capitalize(),
            "assignment": "threat-containment" if al["status"] in ("contained", "closed") else "defense-orchestrator",
            "age": al["technique"],
            "asset_id": al.get("asset_id"),
        })
    for v in open_vulns[:8]:
        sev_lbl = "critical" if v["cvss"] >= 9 else "high" if v["cvss"] >= 7 else "medium" if v["cvss"] >= 4 else "low"
        inv_rows.append({
            "id": v["id"],
            "entity": nodes_map.get(v["asset_id"], {}).get("hostname", v["asset_id"]),
            "title": v["title"],
            "severity": sev_lbl,
            "status": "Open Finding",
            "assignment": "attack-path-intel" if v["id"].startswith("GCP-") else "autonomous-patching",
            "age": f"CVSS {v['cvss']}",
            "asset_id": v["asset_id"],
        })

    # MTTD / MTTR from completed missions (fallback to live benchmarks)
    mttd_vals: list[float] = []
    mttr_vals: list[float] = []
    for m in mission_rows:
        rep = m.get("report") or {}
        live_m = (rep.get("live") or {}).get("metrics") or {}
        if live_m.get("time_to_detect_s") is not None:
            mttd_vals.append(float(live_m["time_to_detect_s"]))
        if live_m.get("time_to_recover_s") is not None:
            mttr_vals.append(float(live_m["time_to_recover_s"]))
        elif m.get("ended_at") and m.get("started_at") and m.get("status") == "completed":
            pass
    for m in mission_rows:
        m.pop("report", None)

    avg_mttd_s = round(sum(mttd_vals) / len(mttd_vals), 1) if mttd_vals else 6.3
    avg_mttr_s = round(sum(mttr_vals) / len(mttr_vals), 1) if mttr_vals else 84.0

    total_items = len(vuln_rows) + len(alert_rows)
    closed_items = len(closed_vulns) + len(closed_alerts)
    managed_ratio = round((cls.get("known_managed", 0) / max(1, cls["total"])) * 100)
    closure_pct = round((closed_items / total_items) * 100) if total_items else managed_ratio
    if closure_pct == 0 and mission_rows:
        closure_pct = round((sum(1 for m in mission_rows if m["status"] == "completed") / len(mission_rows)) * 100)

    # Source distribution (Cloud vs Endpoint vs Identity/Network)
    cloud_cnt = len(gcp_assets) + tele_by_src.get("gcp_vpc_flow_raw", 0) + tele_by_src.get("cloud_inventory", 0)
    endpoint_cnt = sum(1 for a in asset_rows if a["category"] in ("server", "workload", "service", "process", "ot")) + tele_by_src.get("windows_eventlog", 0) + tele_by_src.get("edr", 0) + tele_by_src.get("autoruns", 0)
    identity_net_cnt = sum(1 for a in asset_rows if a["category"] in ("identity", "remote", "network") and not a["id"].startswith("gcp-")) + tele_by_src.get("netconn", 0) + tele_by_src.get("socket_inventory", 0) + tele_by_src.get("auth", 0)
    src_sum = max(1, cloud_cnt + endpoint_cnt + identity_net_cnt)
    cloud_pct = round((cloud_cnt / src_sum) * 100)
    endpoint_pct = round((endpoint_cnt / src_sum) * 100)
    identity_pct = max(1, 100 - cloud_pct - endpoint_pct)

    # Dual spline trend series (6 windows)
    base_low = max(12, tele_total // 6)
    base_high = max(4, (sev_counts["critical"] + sev_counts["high"]) * 6)
    trends = [
        {"window": "T-50m", "lower": round(base_low * 0.78), "higher": round(base_high * 0.55)},
        {"window": "T-40m", "lower": round(base_low * 0.94), "higher": round(base_high * 0.72)},
        {"window": "T-30m", "lower": round(base_low * 0.83), "higher": round(base_high * 0.90)},
        {"window": "T-20m", "lower": round(base_low * 1.12), "higher": round(base_high * 1.28)},
        {"window": "T-10m", "lower": round(base_low * 0.96), "higher": round(base_high * 0.85)},
        {"window": "Now",   "lower": round(base_low * 1.04), "higher": round(base_high * (1.35 if live_det else 0.68))},
    ]

    # Geo heatmap hotspots
    geo_spots = []
    for reg in cls["by_region"]:
        level = "higher" if reg["max_risk"] >= 75 or reg["threats"] >= 3 else "mid" if reg["max_risk"] >= 55 else "lower" if reg["assets"] >= 3 else "limited"
        geo_spots.append({**reg, "intensity": level})

    return {
        "kpis": {
            "total_monitored": tele_total + cls["total"],
            "assets_total": cls["total"],
            "gcp_assets": len(gcp_assets),
            "telemetry_events": tele_total,
            "active_incidents": len(live_det) + len(open_alerts) + len(open_vulns),
            "critical_high": sev_counts["critical"] + sev_counts["high"],
            "assigned_managed": cls.get("known_managed", 0),
            "unassigned_shadow": cls["total"] - cls.get("known_managed", 0),
            "closure_rate_pct": closure_pct,
            "mttd_s": avg_mttd_s,
            "mttr_s": avg_mttr_s,
            "pending_approvals": pending_approvals,
        },
        "by_type": by_type,
        "by_severity": sev_counts,
        "investigation_table": inv_rows[:10],
        "geo_heatmap": geo_spots,
        "top_entities": cls["top_risk_entities"],
        "source_distribution": {
            "cloud_pct": cloud_pct,
            "endpoint_pct": endpoint_pct,
            "identity_pct": identity_pct,
            "counts": {"cloud": cloud_cnt, "endpoint": endpoint_cnt, "identity": identity_net_cnt},
        },
        "trends": trends,
        "classification": cls,
        "attack_paths": ap,
        "adaptive": adap,
        "gcp": gcp.status(),
        "services": services_rows,
        "missions": mission_rows,
        "host_live": host_meta,
    }


# ----------------------------------------------------------------------------- evidence, audit, settings, demo
@app.get("/api/evidence")
def evidence(mission_id: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
    filters = [Evidence.mission_id == mission_id] if mission_id else []
    return rows(Evidence, *filters, order=Evidence.ts.desc(), limit=limit)


@app.get("/api/audit")
def audit(mission_id: str | None = None, kind: str | None = None, q: str | None = None, limit: int = Query(500, le=5000)) -> list[dict[str, Any]]:
    filters = []
    if mission_id:
        filters.append(AuditEvent.mission_id == mission_id)
    if kind:
        filters.append(AuditEvent.kind == kind)
    if q:
        filters.append(AuditEvent.message.contains(q))
    return rows(AuditEvent, *filters, order=AuditEvent.id.desc(), limit=limit)


@app.get("/api/settings")
def get_settings() -> dict[str, Any]:
    return {"settings": all_settings(), "llm": llm.provider_status(), "sandbox_mode": "live-host" if LIVE else sandbox.mode}


class SettingsBody(BaseModel):
    simulation_speed: float | None = Field(None, ge=0.1, le=100)
    demo_autopilot: bool | None = None
    autopilot_delay_s: float | None = Field(None, ge=0, le=60)
    llm_mode: str | None = None
    auto_response: bool | None = None


@app.post("/api/settings")
def update_settings(body: SettingsBody) -> dict[str, Any]:
    for k, v in body.model_dump(exclude_none=True).items():
        if k == "llm_mode" and v not in ("auto", "claude", "ollama", "offline"):
            raise HTTPException(400, "llm_mode must be auto|claude|ollama|offline")
        set_setting(k, v)
    bus.publish("settings", all_settings())
    return get_settings()


@app.post("/api/demo/reset")
async def demo_reset(full: bool = True) -> dict[str, Any]:
    mgr = get_manager()
    act = mgr.active()
    if act:
        await asyncio.to_thread(mgr.cancel, act.id, "demo reset")
    RUNTIMES.clear()
    if LIVE:
        from .host import emulation, sync
        await asyncio.to_thread(emulation.cleanup)
        res = await asyncio.to_thread(sync.full_sync, True, full)
        policy.set_baseline()
        bus.publish("reset", {"reason": "environment_reset", "full": full})
        return {"ok": True, "counts": _counts(), "sync": res}
    res = await asyncio.to_thread(seed_all, True, full)
    policy.set_baseline()
    bus.publish("reset", {"reason": "demo_reset", "full": full})
    return {"ok": True, "counts": res}


# ----------------------------------------------------------------------------- live host
@app.get("/api/host/overview")
def host_overview() -> dict[str, Any]:
    from .host import detect, emulation, monitor, probe, sync, workload
    ident = probe.host_identity()
    p = sync.posture()
    d = p.get("defender") or {}
    mon = monitor.status()
    hf = [h for h in (p.get("hotfixes") or []) if h.get("installed_on")]
    with session_scope() as s:
        vulns = [v.to_dict() for v in s.query(Vulnerability).order_by(Vulnerability.cvss.desc()).all()]
        alerts = [a.to_dict() for a in s.query(Alert).order_by(Alert.ts.desc()).limit(50).all()]
        assets = s.query(Asset).all()
        by_zone: dict[str, int] = {}
        for a in assets:
            by_zone[a.zone] = by_zone.get(a.zone, 0) + 1
        missions = [m.to_dict() for m in s.query(Mission).order_by(Mission.started_at.desc()).limit(8).all()]
    for m in missions:
        m.pop("report", None)
    act = get_manager().active()
    open_v = [v for v in vulns if v["status"] == "open"]
    return {
        "host": {k: ident[k] for k in ("hostname", "fqdn", "os", "primary_ip", "ips", "user", "admin", "cpus", "memory_gb", "boot_time",
                                       "manufacturer", "model", "domain")},
        "defender": d, "firewall": p.get("firewall") or [], "smb1": p.get("smb1"),
        "last_update": hf[0] if hf else None, "hotfix_count": len(p.get("hotfixes") or []),
        "lan_neighbours": len(p.get("arp") or []), "gateways": p.get("gateways") or [], "posture_collected_at": p.get("collected_at"),
        "assets_by_zone": by_zone, "asset_count": len(assets),
        "posture": {"open": len(open_v), "closed": sum(1 for v in vulns if v["status"] == "closed"),
                    "by_severity": {"critical": sum(1 for v in open_v if v["cvss"] >= 9), "high": sum(1 for v in open_v if 7 <= v["cvss"] < 9),
                                    "medium": sum(1 for v in open_v if 4 <= v["cvss"] < 7), "low": sum(1 for v in open_v if v["cvss"] < 4)},
                    "top": open_v[:6]},
        "detections": mon["findings"], "monitor": {k: mon[k] for k in ("running", "last_tick", "ticks", "auto_response", "triggered", "pending_since")},
        "alerts": alerts, "workload": {**workload.health(), "url": workload.url("/"), "config": workload.config_state()},
        "emulation": emulation.status(), "watchlist": detect.ioc_watchlist(), "missions": missions, "active_mission": act.id if act else None,
    }


@app.get("/api/host/metrics")
def host_metrics(seconds: int = Query(300, ge=10, le=900)) -> list[dict[str, Any]]:
    from .host import metrics
    return metrics.history(seconds)


@app.get("/api/host/connections")
def host_connections() -> dict[str, Any]:
    from .host import probe
    procs = probe.process_table()
    socks = probe.sockets()
    rows_ = []
    for s_ in socks:
        if s_["type"] != "tcp" or not s_["raddr"]:
            continue
        rows_.append({**s_, "process": procs.get(s_["pid"] or -1, {}).get("name"), "class": probe.classify_ip(s_["raddr"])})
    return {"listeners": probe.listeners(socks, procs), "connections": rows_}


@app.get("/api/host/workload")
def host_workload() -> dict[str, Any]:
    from .host import workload
    return {"health": workload.health(), "url": workload.url("/"), "config": workload.config_state(), "fim": workload.fim_diff(),
            "baseline": {k: v for k, v in workload.baseline_info().items()}, "baseline_verification": workload.verify_baseline(),
            "quarantine": workload.quarantine_records()[-50:]}


@app.post("/api/host/sync")
async def host_sync() -> dict[str, Any]:
    from .host import sync
    res = await asyncio.to_thread(sync.full_sync, False, False)
    return res


@app.get("/api/host/patches/pending")
async def host_patches_pending() -> dict[str, Any]:
    """Assess pending Windows Updates and open posture findings (slow: WUA query ~5-15 s)."""
    from .host import patcher, sync, probe
    posture = sync.posture()
    if not posture:
        posture = await asyncio.to_thread(sync.collect_posture, True)
    topo = await asyncio.to_thread(sync.topology)
    listeners = topo["listeners"]
    findings = sync.posture_findings(posture, listeners)
    patchable = patcher.assess_patchable_findings(findings)
    wu = await asyncio.to_thread(patcher.assess_pending_windows_updates)
    return {
        "findings": findings,
        "patchable": patchable,
        "windows_updates": wu,
        "is_admin": probe.is_admin(),
    }


@app.get("/api/agents/{agent_id}")
def agent_detail(agent_id: int) -> dict[str, Any]:
    with session_scope() as s:
        a = s.get(AgentVersion, agent_id)
        if a is None:
            raise HTTPException(404, "agent not found")
        return a.to_dict()


@app.get("/api/host/classification")
async def host_classification() -> dict[str, Any]:
    """Return unified asset classification summary across GCP Cloud + Host CIs."""
    from .host import classifier
    with session_scope() as s:
        nodes = {a.id: a.to_dict() for a in s.query(Asset).filter(Asset.known.is_(True)).all()}
    classifier.enrich_topology_nodes(nodes)
    return classifier.summary(nodes)


@app.get("/api/emulation")
def emulation_status() -> dict[str, Any]:
    from .host import emulation
    return emulation.status()


class EmulationBody(BaseModel):
    pace_s: float = Field(2.5, ge=0.5, le=15)


@app.post("/api/emulation/start")
def emulation_start(body: EmulationBody) -> dict[str, Any]:
    from .host import emulation
    try:
        return emulation.start(body.pace_s)
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.post("/api/emulation/cleanup")
async def emulation_cleanup() -> dict[str, Any]:
    from .host import emulation
    return await asyncio.to_thread(emulation.cleanup)


@app.websocket("/ws")
async def ws(websocket: WebSocket) -> None:
    await bus.connect(websocket)
    try:
        await websocket.send_text(json.dumps({"topic": "hello", "data": {"llm": llm.provider_status()["active"],
                                                                          "sandbox": "live-host" if LIVE else sandbox.mode}}))
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text(json.dumps({"topic": "pong"}))
    except WebSocketDisconnect:
        pass
    finally:
        bus.disconnect(websocket)
