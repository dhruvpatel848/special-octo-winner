"""FastAPI application: REST + WebSocket API for the command center."""
from __future__ import annotations

import asyncio
import json
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select

from . import llm, policy, reports
from . import mailer, inventory_feeds, connections
from .cloud_findings import CloudLink
from .feeds import feed_user, router as feed_router
from .access import access, audit as security_audit, authorize, router as access_router
from .llm_integrations import router as llm_router
from .agents.inventory import coverage_metrics
from .command import router as command_router
from .config import settings
from .db import (
    AgentVersion, Alert, Approval, Asset, AuditEvent, Backup, BusinessService, Dependency, Evidence, Mission, Patch, Policy,
    TelemetryEvent, Vulnerability, all_settings, init_db, session_scope, set_setting, utcnow,
)
from .defence.api import router as defence_router
from .events import bus
from . import read_snapshot, fix_reviews, workspace_users, identity, oidc, scim, resource_access
from . import updates, case_tickets, case_outcomes, gcp_accounts, enforcement, soc_workbench, gcp_archive
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from .graphsvc import graph_payload
from .runtime import RUNTIMES
from .sandbox import sandbox
from .workflow import get_manager

LIVE = settings.data_source == "live"


def _development_client(connection: Request | WebSocket) -> bool:
    if not connection.client:
        return False
    host = connection.client.host
    if host in ("testclient", "testserver", "localhost"):
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _allow_browser_origin(connection: Request | WebSocket) -> bool:
    origin = connection.headers.get("origin")
    if access.production:
        return origin is None or origin == access.origin
    if origin is None or origin in settings.cors_origins:
        return True
    scheme = "https" if connection.url.scheme in ("https", "wss") else "http"
    return origin == f"{scheme}://{connection.url.netloc}"


def _require_legacy_host_writes() -> None:
    if not LIVE or not settings.legacy_host_writes:
        raise HTTPException(403, "Legacy host writes are disabled")


def _counts() -> dict[str, int]:
    if LIVE:
        from .host import sync
        return sync.counts()
    from .seed import counts
    return counts()


def _scenarios() -> dict[str, Any]:
    if LIVE:
        from .host.live_workflow import SCENARIO
        return SCENARIO
    from .scenarios import SCENARIOS
    return SCENARIOS


@asynccontextmanager
async def lifespan(app: FastAPI):
    bus.bind_loop(asyncio.get_running_loop())
    init_db()
    identity.check_configuration()
    with session_scope() as s:
        if access.production and (s.get(Policy, "POL-001") or s.get(Asset, "srv-ad-01")):
            raise RuntimeError("Synthetic database detected. Provide a dedicated production volume.")
        for finding in s.query(Vulnerability).filter(Vulnerability.status == "mitigated"):
            if (finding.closed_evidence or {}).get("by") == "secops-operator":
                finding.status = "open"
                finding.closed_evidence = None
        for evidence in s.query(Evidence).filter(
            Evidence.stage == "patching", Evidence.result == "pass",
            Evidence.title.startswith("Compensating mitigation recorded"),
        ):
            if (evidence.data or {}).get("by") == "secops-operator":
                evidence.result = "info"
                evidence.title = evidence.title.replace("Compensating mitigation recorded", "Compensating control proposed", 1)
    if LIVE:
        from .host import metrics, monitor, sync
        if settings.legacy_host_writes:
            try:
                await asyncio.to_thread(sandbox._kill_stale)
            except Exception:
                pass
        with session_scope() as s:
            synthetic = s.query(Policy).filter(Policy.id == "POL-001").count() > 0 or s.query(Asset).filter(Asset.id == "srv-ad-01").count() > 0
            empty = s.query(Asset).count() == 0
        if access.production:
            # Never reset data tables or expire pending approvals based on inventory size.
            await asyncio.to_thread(sync.full_sync, False, False)
        else:
            await asyncio.to_thread(sync.full_sync, synthetic or empty, synthetic)
        policy.set_baseline()
        get_manager().recover_on_startup()
        metrics.start()
        monitor.start()
        async with connections.scheduler():
            workers = [asyncio.create_task(job()) for job in (fix_reviews.expiry_worker,oidc.monitor,gcp_archive.worker)] if access.production else []
            try:
                yield
            finally:
                await asyncio.to_thread(read_snapshot.assets.close)
                await asyncio.to_thread(read_snapshot.alerts.close)
                for worker in workers:
                    worker.cancel()
                await asyncio.gather(*workers, return_exceptions=True)
        return
    with session_scope() as s:
        empty = s.query(Asset).count() == 0
    if empty:
        from .seed import seed_all
        await asyncio.to_thread(seed_all, True, True)
    else:
        await asyncio.to_thread(sandbox.start_all)
    policy.set_baseline()
    get_manager().recover_on_startup()
    yield
    await asyncio.to_thread(sandbox.stop_all)


app = FastAPI(title="Emberwatch Cyber Defense", version="1.0.0", lifespan=lifespan)

@app.exception_handler(RequestValidationError)
async def redact_input(request: Request, error: RequestValidationError):
    if request.url.path.startswith(("/api/integrations/", "/api/enforcement")):
        return JSONResponse({"detail":"Check required fields and credential formats."}, status_code=422)
    return await request_validation_exception_handler(request, error)
app.add_middleware(CORSMiddleware, allow_origins=[access.origin] if access.production else settings.cors_origins, allow_methods=["*"], allow_headers=["*"])
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "backend", access.hostname] if access.production else ["127.0.0.1", "localhost", "backend", "testserver"])


@app.middleware("http")
async def protect_local_app(request: Request, call_next):
    if not _allow_browser_origin(request):
        return JSONResponse({"detail": "Origin not allowed"}, status_code=403)
    if not access.production and not _development_client(request):
        return JSONResponse({"detail": "Development mode requires loopback"}, status_code=403)
    if LIVE and settings.legacy_host_writes:
        try:
            local = request.client is not None and ip_address(request.client.host).is_loopback
        except ValueError:
            local = False
        if not local or request.url.hostname not in ("localhost", "127.0.0.1", "::1"):
            return JSONResponse({"detail": "Legacy live writes require a loopback connection"}, status_code=403)
    path = request.scope["path"]
    mutation = request.method not in ("GET", "HEAD", "OPTIONS")
    if path.startswith(scim.BASE+"/"):
        # Reject before reading the body, then recheck inside the transaction in case of rotation.
        if await asyncio.to_thread(scim.authenticate,request):
            response=await call_next(request)
        else:
            response=scim.respond(scim.Problem("SCIM credentials required.",401,None).body,
                                  401,{"WWW-Authenticate":"Bearer"})
        response.headers["Cache-Control"]="no-store"
        return response
    authenticated_area = access.production or path.startswith(("/api/session", "/api/integrations", "/api/users"))
    if not authenticated_area:
        return await call_next(request)
    if mutation and not request.headers.get("origin") and (
        access.cookie in request.cookies or path == "/api/session" or path.startswith("/api/auth/")
    ) and "authorization" not in request.headers:
        return JSONResponse({"detail": "Origin required for session requests"}, status_code=403)
    if path == "/api/ingest/assets" and request.method == "POST" and access.production:
        user = await asyncio.to_thread(inventory_feeds.inventory_user, request.headers.get("authorization", ""))
    elif path == "/api/ingest/alerts" and request.method == "POST" and access.production:
        user = await asyncio.to_thread(feed_user, request.headers.get("authorization", ""))
    else:
        user = await asyncio.to_thread(access.authenticate, request)
    request.state.user = user
    request.state.principal = user.principal if user else None
    request.state.role = user.role if user else None
    if access.production and user and path!="/api/session":
        scope=await asyncio.to_thread(resource_access.resolve,user)
        if scope is not None:
            response=await asyncio.to_thread(resource_access.limited_response,scope,path,request.method)
            if response is not None:
                if response.status_code==403:
                    await asyncio.to_thread(security_audit,user,request.method,"restricted","403",secrets.token_hex(16))
                return response
    denied = authorize(request.method, path, user)
    request_id = secrets.token_hex(16)
    if denied:
        if mutation or denied == 403:
            await asyncio.to_thread(security_audit, user, request.method, "restricted", str(denied), request_id)
        detail = "Authentication required" if denied == 401 else "Access denied"
        return JSONResponse({"detail": detail}, status_code=denied, headers={"Cache-Control": "no-store"})
    if mutation:
        # Persist intent before dispatch. No mutation proceeds if this commit fails.
        await asyncio.to_thread(security_audit, user, request.method, "request", "accepted", request_id)
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        if status == 422 and path.startswith("/api/integrations/oidc"):
            response = JSONResponse({"detail":"Check issuer, client credentials and group mappings."},status_code=422)
        if status == 422 and path.startswith("/api/integrations/connections"):
            response = JSONResponse({"detail":"Check connection fields and use a sync interval of 1 to 1440 minutes."},status_code=422)
        if status == 422 and path.startswith(("/api/auth/", "/api/integrations/smtp")):
            # Validation errors may contain the rejected input, including secrets.
            response = JSONResponse({"detail": "Check the SMTP host, port and sender." if path.endswith("/smtp") else "Check the email, password length and code format."}, status_code=422)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Request-ID"] = request_id
        if path.endswith("/report"):
            response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:"
        return response
    finally:
        if mutation:
            route = getattr(request.scope.get("route"), "path", "unknown")
            await asyncio.to_thread(security_audit, request.state.user, request.method, route, str(status), request_id)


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
        return {"mode": "live", "legacy_host_writes": settings.legacy_host_writes,
                "llm": llm.provider_status(), "sandbox": {"mode": "live-host", "host": ident["hostname"]},
                "host": {k: ident[k] for k in ("hostname", "os", "primary_ip", "user", "admin", "cpus", "memory_gb", "boot_time", "domain")},
                "policy_integrity": policy.integrity_check(), "settings": _effective_settings(), "scenarios": _scenarios(), "stages": STAGE_META,
                "counts": _counts()}
    return {"mode": "synthetic", "llm": llm.provider_status(), "sandbox": sandbox.status(), "policy_integrity": policy.integrity_check(),
            "settings": all_settings(), "scenarios": _scenarios(), "counts": _counts()}


@app.get("/api/overview")
def overview() -> dict[str, Any]:
    with session_scope() as s:
        known = s.query(Asset).filter(Asset.known.is_(True))
        status_counts = dict(known.with_entities(Asset.status, func.count()).group_by(Asset.status).all())
        by_env = dict(known.with_entities(Asset.environment, func.count()).group_by(Asset.environment).all())

        def count_if(condition):
            return func.count(case((condition, 1)))

        unmanaged, critical = known.with_entities(
            count_if(Asset.managed.is_(False)), count_if(Asset.criticality == "critical")).one()
        alert_counts = s.query(func.count(Alert.id), count_if(Alert.status == "correlated"),
                               count_if(Alert.status == "new"), *[
                                   count_if(Alert.severity == severity)
                                   for severity in ("critical", "high", "medium", "low")]).one()
        vuln_counts = s.query(
            func.count(Vulnerability.id), count_if(Vulnerability.status == "open"),
            count_if(Vulnerability.status == "closed"),
            count_if(Vulnerability.known_exploited.is_(True) & (Vulnerability.status == "open")),
            count_if(Vulnerability.status == "mitigated"), count_if(Vulnerability.cvss >= 9),
            count_if((Vulnerability.cvss >= 7) & (Vulnerability.cvss < 9)),
            count_if((Vulnerability.cvss >= 4) & (Vulnerability.cvss < 7)),
            count_if(Vulnerability.cvss < 4)).one()
        severity_keys = ("critical", "high", "medium", "low")
        services = [b.to_dict() for b in s.query(BusinessService).all()]
        missions = [m.to_dict() for m in s.query(Mission).order_by(Mission.started_at.desc()).limit(8).all()]
        counts = read_snapshot.telemetry_counts(s)
        pending = s.query(Approval).filter(Approval.status == "pending").count()
        agents_active = s.query(AgentVersion).filter(AgentVersion.status == "active").count()
        generated = s.query(AgentVersion).filter(AgentVersion.kind == "generated").count()
    for m in missions:
        m.pop("report", None)
    act = get_manager().active()
    return {
        "assets": {"known": sum(status_counts.values()), "by_status": status_counts, "by_environment": by_env,
                   "unmanaged": unmanaged, "critical": critical},
        "vulnerabilities": {**dict(zip(("total", "open", "closed", "kev_open", "mitigated"), vuln_counts)),
                            "by_severity": dict(zip(severity_keys, vuln_counts[5:]))},
        "alerts": {"total": alert_counts[0], "by_severity": dict(zip(severity_keys, alert_counts[3:])),
                   "correlated": alert_counts[1], "new": alert_counts[2]},
        "services": services, "missions": missions, "active_mission": act.id if act else None,
        "telemetry_by_source": read_snapshot.source_totals(counts), "pending_approvals": pending,
        "agents": {"active": agents_active, "generated": generated}, "coverage": coverage_metrics(counts),
    }


# ----------------------------------------------------------------------------- inventory & graph
@app.get("/api/assets")
def assets(include_unknown: bool = False):
    if access.production and not include_unknown:
        return read_snapshot.assets.response(lambda: _asset_list(False))
    return _asset_list(include_unknown)


def _asset_list(include_unknown: bool) -> list[dict[str, Any]]:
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
        linked = s.query(CloudLink.alert_id).filter_by(asset_id=asset_id)
        out["alerts"] = [x.to_dict() for x in s.query(Alert).filter(
            (Alert.asset_id == asset_id) | Alert.id.in_(linked)).order_by(Alert.ts.desc())]
        out["backups"] = [b.to_dict() for b in s.query(Backup).filter(Backup.asset_id == asset_id).all()]
        out["telemetry"] = [t.to_dict() for t in s.query(TelemetryEvent).filter(TelemetryEvent.asset_id == asset_id).order_by(TelemetryEvent.ts.desc()).limit(25).all()]
        out["evidence"] = [e.to_dict() for e in s.query(Evidence).filter(Evidence.asset_id == asset_id).order_by(Evidence.ts.desc()).limit(25).all()]
    return out


@app.get("/api/graph")
def graph() -> dict[str, Any]:
    return graph_payload()


@app.get("/api/cloud/access-observations")
def cloud_access_observations():
    """Read only the latest aggregate snapshots. Never infer access for a graph edge."""
    with session_scope() as db:
        return connections.access_observations.summary(db, connections.Source, utcnow())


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
        total = query.count() if q else sum(n for (src,ok),n in read_snapshot.telemetry_counts(s).items()
                                           if (not source or source==src) and (parsed is None or ok==parsed))
        items = [t.to_dict() for t in query.order_by(TelemetryEvent.ts.desc(), TelemetryEvent.id.desc())
                 .offset(offset).limit(limit).all()]
    return {"total": total, "items": items}


# ----------------------------------------------------------------------------- threats / vulns / patches / backups
@app.get("/api/alerts/{alert_id}/observations")
def observations(alert_id: str, before: int | None = None):
    revision = connections.ObservationRevision
    with session_scope() as db:
        if not db.get(Alert, alert_id):
            raise HTTPException(404, "Alert unavailable")
        query = db.query(revision).filter_by(alert=alert_id)
        if before is not None:
            query = query.filter(revision.revision < before)
        return [r.to_dict() for r in query.order_by(revision.revision.desc()).limit(20)]


@app.get("/api/alerts")
def alerts():
    if access.production:
        return read_snapshot.alerts.response(_alert_list)
    return _alert_list()


def _alert_list() -> list[dict[str, Any]]:
    with session_scope() as db:
        query = select(Alert.__table__, Asset.hostname.label("asset_name")).outerjoin(
            Asset, Asset.id == Alert.asset_id).order_by(Alert.ts.desc())
        links = {}
        for alert_id, aid, name in db.query(CloudLink.alert_id,CloudLink.asset_id,Asset.hostname).join(
                Asset,Asset.id==CloudLink.asset_id):
            links.setdefault(alert_id,[]).append({"id":aid,"name":name})
        result = []
        for row in db.execute(query).mappings():
            item = dict(row)
            item["ts"] = item["ts"].isoformat() + "Z"
            item["affected_assets"] = links.get(item["id"], [])
            result.append(item)
        return result


def _vuln_runbook(v: dict[str, Any], hostname: str) -> tuple[str, str, bool]:
    """Return (domain, cli_command, auto_fixable_now) for a vulnerability/posture finding."""
    vid = v["id"]
    is_adm = False
    if LIVE:
        from .host import probe
        is_adm = probe.is_admin()
    if vid.startswith("GCP-"):
        # Discovery has no authorized replacement source ranges, labels or identities.
        return "cloud", v.get("fixed_version") or "Review the effective ingress policy and approve a scoped replacement.", False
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
    with session_scope() as s:
        out = [{**v.to_dict(), "asset_hostname": hostname or v.asset_id}
               for v, hostname in s.query(Vulnerability, Asset.hostname).outerjoin(
                   Asset, Asset.id == Vulnerability.asset_id).order_by(Vulnerability.cvss.desc())]
    for v in out:
        hname = v["asset_hostname"]
        domain, cmd, auto_ok = _vuln_runbook(v, hname)
        v["domain"] = domain
        v["runbook_cmd"] = cmd
        v["auto_fixable"] = auto_ok and v["status"] == "open" and (not LIVE or settings.legacy_host_writes)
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
    _require_legacy_host_writes()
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
        _require_legacy_host_writes()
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
        if v is None or v.status != "open":
            raise HTTPException(409, "A control proposal requires an open finding")
        s.add(Evidence(
            id=f"EV-{uuid.uuid4().hex[:8]}",
            stage="patching",
            title=f"Compensating control proposed for {vuln_id} ({hname})",
            execution="system",
            result="info",
            asset_id=vdict["asset_id"],
            data=ev_payload,
            sha256=dig,
        ))
    bus.audit(f"Proposed control for finding {vuln_id} on {hname}", kind="decision", data=ev_payload)
    bus.publish("evidence", {"id": vuln_id, "status": "proposed"})
    return {"ok": True, "id": vuln_id, "status": "open", "control_status": "proposed", "evidence": ev_payload}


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
    if body.scenario.startswith("live"):
        _require_legacy_host_writes()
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
def approvals(request: Request, status: str | None = None) -> list[dict[str, Any]]:
    with session_scope() as s:
        user=getattr(request.state,"user",None)
        scope=resource_access.resolve(user,s)
        if scope is not None:
            return fix_reviews.visible_reviews(s,user,scope,"approvals",status=status)
        query = s.query(Approval).order_by(Approval.created_at.desc())
        if status:
            return [a.to_dict() for a in query.filter(Approval.status == status)]
        pending = query.filter(Approval.status == "pending").all()
        history = query.filter(Approval.status != "pending").limit(100).all()
        return [a.to_dict() for a in pending + history]


class Decision(BaseModel):
    decision: str
    actor: str = "soc-analyst"
    comment: str | None = None


@app.post("/api/approvals/{approval_id}")
async def decide(approval_id: str, body: Decision, request: Request) -> dict[str, Any]:
    try:
        if approval_id.startswith(fix_reviews.PREFIX):
            return await asyncio.to_thread(fix_reviews.decide, approval_id, body.decision, request, body.comment)
        if access.production and request.state.role != "admin":
            raise HTTPException(403,"Only assigned asset fix reviews are available.")
        actor = request.state.principal if access.production else ("legacy-local-operator" if LIVE else body.actor)
        return await asyncio.to_thread(get_manager().decide, approval_id, body.decision, actor, body.comment)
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
    if LIVE:
        raise HTTPException(403, "Direct specialist activation is restricted to synthetic mode")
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


def _source_percentages(*counts: int) -> list[int]:
    """Round shares by largest remainder without inventing a nonzero category."""
    total = sum(counts)
    if not total:
        return [0] * len(counts)
    shares = [100 * n // total for n in counts]
    order = sorted(range(len(counts)), key=lambda i: 100 * counts[i] % total, reverse=True)
    for index in order[:100 - sum(shares)]:
        shares[index] += 1
    return shares


@app.get("/api/soc/executive")
async def soc_executive() -> dict[str, Any]:
    """Unified Sentinel / Executive SOC Command payload across GCP Cloud + Live Workspace + Agents."""
    from .agents import adaptive, attack_path
    from .connectors import gcp
    from .host import classifier

    now = utcnow()
    trend_start = now - timedelta(hours=1)
    with session_scope() as s:
        asset_rows = [a.to_dict() for a in s.query(Asset).filter(Asset.known.is_(True)).all()]
        collections_health = connections.collection_summary(s,now)
        access_summary = connections.access_observations.summary(s,connections.Source,now)
        vuln_rows = [v.to_dict() for v in s.query(Vulnerability).order_by(Vulnerability.cvss.desc()).all()]
        recent_rows = [a.to_dict() for a in s.query(Alert).order_by(Alert.ts.desc()).limit(6)]
        alert_rows = [a.to_dict() for a in s.query(Alert).filter(
            Alert.status.in_(("new","triaged","correlated"))).order_by(
            case({"critical":0, "high":1, "medium":2, "low":3}, value=Alert.severity, else_=4),
            Alert.ts.desc()).limit(10)]
        active_by_severity = dict(s.query(Alert.severity, func.count()).filter(
            Alert.status.in_(("new", "triaged", "correlated"))).group_by(Alert.severity).all())
        alert_total = s.query(Alert).count()
        alert_closed = s.query(Alert).filter(Alert.status == "closed").count()
        recent_alerts = s.query(Alert.ts, Alert.severity).filter(Alert.ts > trend_start, Alert.ts <= now).all()
        mission_rows = [m.to_dict() for m in s.query(Mission).order_by(Mission.started_at.desc()).limit(12).all()]
        tele_by_src = read_snapshot.source_totals(read_snapshot.telemetry_counts(s))
        tele_total = sum(tele_by_src.values())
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

    host_meta: dict[str, Any] | None = None
    if LIVE:
        from .host import detect, emulation, monitor, probe, sync
        ident = probe.host_identity()
        p = sync.posture()
        mon = monitor.status()
        tick = mon["last_tick"]
        collections_health.insert(0, dict(name="Host monitor", count=mon["ticks"],
            state="Failed" if mon["collection_failed"] else "Pending" if not tick else
                  "Stale" if (now - datetime.fromtimestamp(tick, timezone.utc).replace(tzinfo=None)).total_seconds() > monitor.TICK_S * 10 else "Synced",
            observed=datetime.fromtimestamp(tick, timezone.utc).replace(tzinfo=None).isoformat()+"Z" if tick else None))
        host_meta = {
            "host": {k: ident[k] for k in ("hostname", "os", "primary_ip", "user", "admin", "cpus", "memory_gb", "boot_time")},
            "defender": p.get("defender") or {},
            "firewall": p.get("firewall") or [],
            "workload": _workload_observation(),
            "monitor": {k: mon[k] for k in ("running", "last_tick", "ticks", "auto_response", "legacy_host_writes", "triggered")},
            "emulation": emulation.status() if settings.legacy_host_writes else {"enabled": False, "running": False},
            "watchlist": detect.ioc_watchlist(),
        }

    open_vulns = [v for v in vuln_rows if v["status"] == "open"]
    # Full active population, independent of the investigation table page.
    sev_counts = dict.fromkeys(("critical", "high", "medium", "low", "informational", "unknown"), 0)
    def add_severity(level: str, count: int = 1) -> None:
        if level == "info":
            level = "informational"
        sev_counts[level if level in sev_counts else "unknown"] += count

    for severity, total in active_by_severity.items():
        add_severity(severity, total)
    # The monitor has already persisted its detections as alerts.
    for finding in open_vulns:
        score = finding.get("cvss")
        if score is None or finding["id"].startswith("GCP-EXP-") and score == 0:
            add_severity("unknown")
        else:
            add_severity("critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low")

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
    def alert_summary(al):
        return {
            "kind": "alert", "id": al["id"],
            "entity": nodes_map.get(al.get("asset_id"),{}).get("hostname") or al["rule"],
            "title": al["title"],
            "severity": al["severity"],
            "status": al["status"].capitalize(),
            "source": al["source"],
            "age": al["technique"],
            "asset_id": al.get("asset_id"),
        }
    inv_rows.extend(map(alert_summary,alert_rows))
    for v in open_vulns[:8]:
        sev_lbl = "unknown" if v["id"].startswith("GCP-EXP-") and not v["cvss"] else "critical" if v["cvss"] >= 9 else "high" if v["cvss"] >= 7 else "medium" if v["cvss"] >= 4 else "low"
        inv_rows.append({
            "id": v["id"],
            "entity": nodes_map.get(v["asset_id"], {}).get("hostname", v["asset_id"]),
            "title": v["title"],
            "severity": sev_lbl,
            "status": "Open Finding",
            "kind": "finding",
            "age": f"CVSS {v['cvss']}",
            "asset_id": v["asset_id"],
        })

    # MTTD / MTTR from recorded mission measurements only
    mttd_vals: list[float] = []
    mttr_vals: list[float] = []
    for m in mission_rows:
        rep = m.get("report") or {}
        live_m = (rep.get("live") or {}).get("metrics") or {}
        if live_m.get("time_to_detect_s") is not None:
            mttd_vals.append(float(live_m["time_to_detect_s"]))
        if live_m.get("time_to_recover_s") is not None:
            mttr_vals.append(float(live_m["time_to_recover_s"]))
    for m in mission_rows:
        m.pop("report", None)

    avg_mttd_s = round(sum(mttd_vals) / len(mttd_vals), 1) if mttd_vals else None
    avg_mttr_s = round(sum(mttr_vals) / len(mttr_vals), 1) if mttr_vals else None

    total_items = len(vuln_rows) + alert_total
    closed_items = sum(v["status"] == "closed" for v in vuln_rows) + alert_closed
    closure_pct = round(closed_items / total_items * 100) if total_items else None

    # Source distribution (Cloud vs Endpoint vs Identity/Network)
    cloud_cnt = len(gcp_assets) + tele_by_src.get("gcp_vpc_flow_raw", 0) + tele_by_src.get("cloud_inventory", 0)
    endpoint_cnt = sum(1 for a in asset_rows if a["category"] in ("server", "workload", "service", "process", "ot")) + tele_by_src.get("windows_eventlog", 0) + tele_by_src.get("edr", 0) + tele_by_src.get("autoruns", 0)
    identity_net_cnt = sum(1 for a in asset_rows if a["category"] in ("identity", "remote", "network") and not a["id"].startswith("gcp-")) + tele_by_src.get("netconn", 0) + tele_by_src.get("socket_inventory", 0) + tele_by_src.get("auth", 0)
    cloud_pct, endpoint_pct, identity_pct = _source_percentages(cloud_cnt, endpoint_cnt, identity_net_cnt)

    trends = [{"window": f"T-{minutes}m" if minutes else "Now", "lower": 0, "higher": 0}
              for minutes in range(50, -1, -10)] if recent_alerts else []
    for timestamp, severity in recent_alerts:
        index = min(5, int((timestamp - trend_start).total_seconds() // 600))
        band = "higher" if severity in ("high", "critical") else "lower"
        trends[index][band] += 1

    return {
        "kpis": {
            "total_monitored": tele_total + cls["total"],
            "assets_total": cls["total"],
            "gcp_assets": len(gcp_assets),
            "telemetry_events": tele_total,
            "active_incidents": sum(sev_counts.values()),
            "critical_high": sev_counts["critical"] + sev_counts["high"],
            "assigned_managed": cls.get("known_managed", 0),
            "unassigned_shadow": cls["total"] - cls.get("known_managed", 0),
            "closure_rate_pct": closure_pct,
            "closure_item_count": total_items,
            "mttd_s": avg_mttd_s,
            "mttd_sample_count": len(mttd_vals),
            "mttr_s": avg_mttr_s,
            "mttr_sample_count": len(mttr_vals),
            "pending_approvals": pending_approvals,
        },
        "collection_health": collections_health,
        "cloud_access": access_summary,
        "snapshot_at": now.isoformat()+"Z",
        "recent_investigations": list(map(alert_summary,recent_rows)),
        "by_type": by_type,
        "by_severity": sev_counts,
        "investigation_table": sorted(inv_rows, key=lambda row: (
            row["status"].lower() in ("closed", "contained", "false_positive"),
            {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(row["severity"], 4)
        ))[:10],
        "open_exposure_count": len(open_vulns),
        "priority_exposures": [
            {"id": v["id"], "title": v["title"], "asset_id": v["asset_id"],
             "hostname": nodes_map.get(v["asset_id"], {}).get("hostname", v["asset_id"]),
             "cvss": v["cvss"], "known_exploited": v["known_exploited"]}
            for v in sorted(open_vulns, key=lambda item: (not item["known_exploited"], -item["cvss"], item["id"]))[:4]
        ],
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
def evidence(mission_id: str | None = None, limit: int = 500,
             evidence_id: str | None = Query(None, max_length=100)) -> list[dict[str, Any]]:
    filters = [Evidence.mission_id == mission_id] if mission_id else []
    if evidence_id is not None:
        filters.append(Evidence.id == evidence_id)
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


def _effective_settings() -> dict[str, Any]:
    values = all_settings()
    if LIVE and not settings.legacy_host_writes:
        values["auto_response"] = False
    if access.production:
        for key in ("simulation_speed", "demo_autopilot", "autopilot_delay_s", "sandbox_mode"):
            values.pop(key, None)
    return values


@app.get("/api/settings")
def get_settings() -> dict[str, Any]:
    return {"settings": _effective_settings(), "legacy_host_writes": LIVE and settings.legacy_host_writes,
            "llm": llm.provider_status(), "sandbox_mode": "live-host" if LIVE else sandbox.mode}


class SettingsBody(BaseModel):
    simulation_speed: float | None = Field(None, ge=0.1, le=100)
    demo_autopilot: bool | None = None
    autopilot_delay_s: float | None = Field(None, ge=0, le=60)
    llm_mode: str | None = None
    auto_response: bool | None = None


@app.post("/api/settings")
def update_settings(body: SettingsBody) -> dict[str, Any]:
    if body.llm_mode is not None and llm.managed():
        raise HTTPException(409, "LLM mode is managed through Integrations")
    if access.production and (body.llm_mode not in (None, "offline") or body.auto_response
                              or body.demo_autopilot is not None or body.autopilot_delay_s is not None
                              or body.simulation_speed is not None):
        raise HTTPException(403, "This setting is unavailable in production")
    if LIVE and body.auto_response:
        _require_legacy_host_writes()
    for k, v in body.model_dump(exclude_none=True).items():
        if k == "llm_mode" and v not in ("auto", "claude", "ollama", "offline"):
            raise HTTPException(400, "llm_mode must be auto|claude|ollama|offline")
        set_setting(k, v)
    bus.publish("settings", _effective_settings())
    return get_settings()


@app.post("/api/demo/reset")
async def demo_reset(full: bool = True) -> dict[str, Any]:
    mgr = get_manager()
    act = mgr.active()
    if act:
        await asyncio.to_thread(mgr.cancel, act.id, "demo reset")
    RUNTIMES.clear()
    if LIVE:
        from .host import sync
        res = await asyncio.to_thread(sync.full_sync, True, full)
        policy.set_baseline()
        bus.publish("reset", {"reason": "environment_reset", "full": full})
        return {"ok": True, "counts": _counts(), "sync": res}
    from .seed import seed_all
    res = await asyncio.to_thread(seed_all, True, full)
    policy.set_baseline()
    bus.publish("reset", {"reason": "demo_reset", "full": full})
    return {"ok": True, "counts": res}


# ----------------------------------------------------------------------------- live host
@app.get("/api/host/overview")
def host_overview() -> dict[str, Any]:
    from .host import detect, emulation, monitor, probe, sync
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
        "detections": mon["findings"], "monitor": {k: mon[k] for k in ("running", "last_tick", "ticks", "auto_response", "legacy_host_writes", "triggered", "pending_since")},
        "alerts": alerts, "workload": _workload_observation(),
        "emulation": emulation.status() if settings.legacy_host_writes else {"enabled": False, "running": False}, "watchlist": detect.ioc_watchlist(), "missions": missions, "active_mission": act.id if act else None,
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


def _workload_observation() -> dict[str, Any]:
    if not LIVE or not settings.legacy_host_writes:
        return {"enabled": False}
    from .host import workload
    return {**workload.health(), "enabled": True, "url": workload.url("/"), "config": workload.config_state()}


@app.get("/api/host/workload")
def host_workload() -> dict[str, Any]:
    if not LIVE or not settings.legacy_host_writes:
        return {"enabled": False, "quarantine": []}
    from .host import workload
    if not (workload.BASE / "manifest.json").exists():
        return {"health": workload.health(), "url": workload.url("/"), "config": workload.config_state(),
                "fim": workload.fim_diff(), "baseline": {}, "baseline_verification": {"ok": False},
                "quarantine": []}
    return {"health": workload.health(), "url": workload.url("/"), "config": workload.config_state(), "fim": workload.fim_diff(),
            "baseline": {k: v for k, v in workload.baseline_info().items()}, "baseline_verification": workload.verify_baseline(),
            "quarantine": workload.quarantine_records()[-50:]}


@app.post("/api/host/sync")
async def host_sync() -> dict[str, Any]:
    if not LIVE:
        raise HTTPException(403, "Host sync requires live observation mode")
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
    if not LIVE or not settings.legacy_host_writes:
        return {"enabled": False, "running": False}
    from .host import emulation
    return emulation.status()


class EmulationBody(BaseModel):
    pace_s: float = Field(2.5, ge=0.5, le=15)


@app.post("/api/emulation/start")
def emulation_start(body: EmulationBody) -> dict[str, Any]:
    _require_legacy_host_writes()
    from .host import emulation
    try:
        return emulation.start(body.pace_s)
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.post("/api/emulation/cleanup")
async def emulation_cleanup() -> dict[str, Any]:
    _require_legacy_host_writes()
    from .host import emulation
    return await asyncio.to_thread(emulation.cleanup)


@app.websocket("/ws")
async def ws(websocket: WebSocket) -> None:
    if not _allow_browser_origin(websocket):
        await websocket.close(code=1008)
        return
    if not access.production and not _development_client(websocket):
        await websocket.close(code=1008)
        return
    user = await asyncio.to_thread(access.authenticate, websocket) if access.production else None
    if access.production and (not user or user.role in {"inventory", "ingest"} or (not websocket.headers.get("origin") and not websocket.headers.get("authorization"))):
        await websocket.close(code=1008)
        return
    if await asyncio.to_thread(resource_access.resolve,user) is not None:
        await websocket.close(code=1008)
        return
    await bus.connect(websocket, user)
    try:
        await websocket.send_text(json.dumps({"topic": "hello", "data": {"llm": llm.provider_status()["active"],
                                                                          "sandbox": "live-host" if LIVE else sandbox.mode}}))
        while True:
            try:
                msg = await asyncio.wait_for(websocket.receive_text(), timeout=15)
            except asyncio.TimeoutError:
                msg = ""
            if websocket not in bus.clients:
                break
            if access.production and (await asyncio.to_thread(access.authenticate, websocket) != user
                                      or await asyncio.to_thread(resource_access.resolve,user) is not None):
                await websocket.close(code=1008)
                break
            if msg == "ping":
                await websocket.send_text(json.dumps({"topic": "pong"}))
    except WebSocketDisconnect:
        pass
    finally:
        bus.disconnect(websocket)


app.include_router(access_router)
app.include_router(identity.router)
app.include_router(workspace_users.router)
app.include_router(feed_router)
app.include_router(mailer.router)
app.include_router(connections.router)
app.include_router(inventory_feeds.router)
app.include_router(oidc.router)
app.include_router(scim.router)
app.include_router(resource_access.router)
app.include_router(gcp_accounts.router)
app.include_router(enforcement.router)
app.include_router(case_tickets.router)
app.include_router(updates.router)
app.include_router(case_outcomes.router)
app.include_router(soc_workbench.router)
app.include_router(fix_reviews.router)
app.include_router(llm_router)
app.include_router(defence_router)
app.include_router(command_router)
