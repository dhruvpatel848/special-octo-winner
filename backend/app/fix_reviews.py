"""Review-only asset fixes. No mission binding or execution adapter."""
import asyncio
import logging
from datetime import timedelta
import hashlib
import json
import secrets
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from .access import access
from .agents.attack_path import analyze_attack_paths
from .db import Approval, Asset, AuditEvent, BusinessService, Dependency, Patch, Vulnerability, session_scope, utcnow
from .events import bus

router = APIRouter()
PREFIX = "FIX-"
REVIEW_WINDOW = timedelta(hours=24)
Source = Literal["finding", "path", "priority"]


class Submission(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    asset: str = Field(min_length=1, max_length=512)
    source: Source
    ref: str = Field(min_length=1, max_length=512)
    revision: str = Field(pattern=r"^[0-9a-f]{64}$")
    note: str = Field(default="", max_length=1000)


def require(user, roles):
    if not access.production or not user or user.role not in roles:
        raise HTTPException(403, "An authenticated workspace role is required.")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def snapshot(db, asset, source, ref):
    context = db.get(Asset, asset)
    if not context:
        raise HTTPException(409, "Asset no longer available. Refresh inventory.")
    target = context
    finding = None
    path = None
    if source == "finding":
        finding = db.get(Vulnerability, ref)
        if not finding or finding.asset_id != asset or finding.status != "open" or not finding.fixed_version:
            raise HTTPException(409, "This finding is no longer eligible. Refresh the asset.")
        fix = finding.fixed_version
    else:
        analysis = analyze_attack_paths(fresh=True)
        if source == "path":
            path = next((p for p in analysis["paths"] if p["id"] == ref and asset in p["nodes"]), None)
            if not path:
                raise HTTPException(409, "Path changed. Review the current paths.")
            target = db.get(Asset, path["fix_target"])
            if not target:
                raise HTTPException(409, "Path target is unavailable.")
            fix = path["recommended_break"]
        else:
            weak = next((w for w in analysis["weak_links"] if w["asset_id"] == asset == ref), None)
            if not weak:
                raise HTTPException(409, "Priority asset analysis changed.")
            fix = weak["remediation"]
    patch = db.get(Patch, finding.patch_id) if finding and finding.patch_id else None
    services = [{"name": s.name, "tier": s.tier, "owner": s.owner}
                for s in db.query(BusinessService).order_by(BusinessService.id) if target.id in s.assets]
    links = db.query(Dependency).filter((Dependency.source == target.id) | (Dependency.target == target.id))
    peers = {d.target if d.source == target.id else d.source for d in links}
    detail = {
        "asset": asset, "source": source, "ref": ref, "fix": fix.strip(),
        "target": target.id, "hostname": target.hostname, "ip": target.ip, "owner": target.owner,
        "criticality": target.criticality, "risk_score": (target.software or {}).get("risk_score"),
        "services": services, "review_only": True,
        "finding": {"title": finding.title, "code": finding.cve, "cvss": finding.cvss,
                    "software": finding.software, "installed": finding.installed_version} if finding else None,
        "patch": {"id": patch.id, "reboot": patch.requires_reboot, "window": patch.maintenance_window} if patch else None,
        "path": {"nodes": path["nodes"], "names": path["node_names"], "risk": path["risk_score"],
                 "services": path["impacted_services"]} if path else None,
    }
    # Transient socket counts are observations, not part of the authorized scope.
    detail["revision"] = digest(detail)
    detail["peer_count"] = len(peers)
    return detail


def record(db, row, actor, action):
    event = AuditEvent(kind="approval", agent=actor, message=f"{row.id} {action} for {row.asset_id} (review only)",
                       data={"approval_id": row.id, "asset_id": row.asset_id, "target": row.payload["target"],
                             "revision": row.payload["revision"], "status": row.status,
                             "fix": row.payload["fix"], "note": row.comment if row.decided_by else row.payload["note"]})
    event.data["expires_at"] = row.payload.get("expires_at")
    event.data["requested_by"] = row.payload["requested_by"]
    event.data["scope_digest"] = digest(row.payload)
    db.add(event)
    db.flush()
    return row.to_dict(), event.to_dict()


def notify(result):
    row, event = result
    bus.publish("approval", row)
    bus.publish("audit", event)
    return row


def expire_pending():
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        now = utcnow()
        due = db.query(Approval).filter(
            Approval.kind=="asset_fix", Approval.status=="pending",
            Approval.created_at <= now-REVIEW_WINDOW).all()
        results = []
        for row in due:
            row.status, row.decided_at = "expired", now
            results.append(record(db,row,"review-clock","expired"))
    for result in results:
        notify(result)


async def expiry_worker():
    while True:
        try:
            await asyncio.to_thread(expire_pending)
        except Exception:
            logging.getLogger(__name__).exception("Could not expire pending asset reviews")
        await asyncio.sleep(60)


@router.get("/api/fix-reviews/preview")
def preview(asset: str, source: Source, ref: str, request: Request):
    require(getattr(request.state, "user", None), {"operator", "admin", "viewer", "approver"})
    with session_scope() as db:
        return snapshot(db, asset, source, ref)


@router.get("/api/fix-reviews")
def history(asset: str, request: Request):
    require(getattr(request.state, "user", None), {"operator", "admin", "viewer", "approver"})
    with session_scope() as db:
        return [r.to_dict() for r in db.query(Approval).filter(
            Approval.kind == "asset_fix", (Approval.asset_id == asset) | (Approval.payload["target"].as_string() == asset)
        ).order_by(Approval.created_at.desc())]


@router.post("/api/fix-reviews")
def submit(body: Submission, request: Request):
    user = getattr(request.state, "user", None)
    require(user, {"admin", "operator"})
    expire_pending()
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        plan = snapshot(db, body.asset, body.source, body.ref)
        if body.revision != plan["revision"]:
            raise HTTPException(409, "The proposed change has changed. Refresh the review.")
        existing = db.query(Approval).filter(Approval.kind == "asset_fix",
                                            Approval.payload["revision"].as_string() == body.revision,
                                            Approval.status.in_(["pending", "approved"])).first()
        if existing:
            return existing.to_dict()
        now = utcnow()
        row = Approval(created_at=now, id=PREFIX + secrets.token_hex(10), kind="asset_fix", asset_id=body.asset,
                       title="Review fix for " + plan["hostname"], description=plan["fix"], risk=plan["criticality"],
                       status="pending", payload={**plan, "expires_at": (now+REVIEW_WINDOW).isoformat()+"Z", "requested_by": user.principal, "note": body.note})
        db.add(row)
        result = record(db, row, user.principal, "submitted")
    return notify(result)


def decide(approval_id, decision, user, comment):
    require(user, {"approver", "admin"})
    expire_pending()
    if decision not in ("approved", "rejected") or len(comment or "") > 1000:
        raise HTTPException(422, "Choose approve or reject and use at most 1000 characters.")
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        row = db.get(Approval, approval_id)
        if not row or row.kind != "asset_fix":
            raise HTTPException(404, "Review not found.")
        if row.status == "expired":
            raise HTTPException(409, "Review expired. Request a new review from the asset.")
        if row.status != "pending":
            raise HTTPException(409, "This review already has a decision.")
        plan = row.payload
        if plan["requested_by"] == user.principal:
            raise HTTPException(403, "Another approver must review your request.")
        if decision == "approved":
            latest = snapshot(db, row.asset_id, plan["source"], plan["ref"])
            if latest["revision"] != plan["revision"]:
                raise HTTPException(409, "The reviewed scope changed. Reject this request and review a fresh proposal.")
        decided = utcnow()
        if decided >= row.created_at + REVIEW_WINDOW:
            raise HTTPException(409, "Review expired. Request a new review from the asset.")
        row.status, row.decided_by, row.decided_at, row.comment = decision, user.principal, decided, comment
        result = record(db, row, user.principal, decision)
    return notify(result)
