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

from .access import BrowserSession, WorkspaceUser, access, digest as credential_digest
from . import resource_access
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


def action_scope(db, request, action):
    # Middleware authenticated the caller before body parsing. Confirm that a
    # revocation did not commit while this request waited for the write lock.
    user = request.state.user
    if "authorization" in request.headers:
        current = access.users.get(user.principal) or access.managed(db.get(WorkspaceUser, user.principal))
        valid = current == user
    else:
        session = db.get(BrowserSession, credential_digest(request.cookies.get(access.cookie, "")))
        valid = (session and session.expires > utcnow() and session.principal == user.principal
                 and session.fingerprint == user.fingerprint)
    if not valid:
        raise HTTPException(401, "Sign in again to continue.")
    return assigned(db, user, resource_access.resolve(user, db), action)


def assigned(db, user, scope, action):
    if scope is None and user.role == "admin":
        return None
    ids = scope[1][action] if scope else set()
    if not ids:
        raise HTTPException(403, "An asset assignment is required for this action.")
    return {key for key, in db.query(Asset.id).filter(Asset.known.is_(True), Asset.id.in_(ids))}


def covered(ids, asset, plan):
    if ids is None:
        return True
    if asset != plan.get("asset") or asset not in ids or plan.get("target") not in ids:
        return False
    if plan.get("source") == "path":
        nodes = (plan.get("path") or {}).get("nodes")
        return bool(nodes) and set(nodes) <= ids
    return plan.get("source") in ("finding", "priority") and asset == plan["target"]


def projected(plan):
    # No service inventory, peer counts, raw graph metadata or network addresses.
    out = {k: plan[k] for k in ("asset","source","ref","fix","target","hostname","criticality",
                               "revision","review_only","finding","requested_by","note","expires_at") if k in plan}
    if plan.get("patch"):
        out["reboot"] = plan["patch"]["reboot"]
    if plan.get("path"):
        out["nodes"] = plan["path"]["nodes"]
    return out


def present(row, ids):
    return row if ids is None else {**row, "payload": projected(row["payload"])}


def visible_reviews(db, user, scope, action, asset=None, status=None):
    ids = assigned(db, user, scope, action)
    query = db.query(Approval).filter(Approval.kind == "asset_fix", Approval.asset_id.in_(ids))
    if status:
        query = query.filter(Approval.status == status)
    return [present(r.to_dict(), ids) for r in query.order_by(Approval.created_at.desc())
            if covered(ids, r.asset_id, r.payload)
            and (not asset or asset in (r.asset_id, r.payload["target"]))
            and (action == "approvals" or r.payload["requested_by"] == user.principal)]


@router.get("/api/fix-reviews/workspace")
def workspace(request: Request, action: Literal["remediation","approvals"]):
    user = getattr(request.state, "user", None)
    require(user, {"operator", "approver", "admin"})
    with session_scope() as db:
        scope = resource_access.resolve(user, db)
        if scope is None:
            raise HTTPException(403, "Use the assigned workspace.")
        reviews = visible_reviews(db, user, scope, action)
        findings = []
        if action == "remediation":
            ids = assigned(db, user, scope, action)
            query = db.query(Vulnerability, Asset.hostname).join(Asset, Asset.id == Vulnerability.asset_id).filter(
                Vulnerability.asset_id.in_(ids), Vulnerability.status == "open", Vulnerability.fixed_version != "")
            findings = [dict(asset=v.asset_id, hostname=name, ref=v.id, title=v.title, cvss=v.cvss)
                        for v,name in query.order_by(Vulnerability.cvss.desc())]
        return dict(findings=findings, reviews=reviews)


@router.get("/api/fix-reviews/recommendations")
def recommendations(request: Request):
    user = getattr(request.state, "user", None)
    require(user, {"operator", "admin"})
    with session_scope() as db:
        scope = resource_access.resolve(user, db)
        if scope is None:
            raise HTTPException(403, "Use the assigned workspace.")
        ids = assigned(db, user, scope, "remediation")
        analysis = analyze_attack_paths(fresh=True)
        paths = [dict(asset=p["target_id"], hostname=p["target_name"], ref=p["id"],
                      source="path", title="Path to " + p["target_name"])
                 for p in analysis["paths"] if p["nodes"] and set(p["nodes"]) <= ids
                 and p["fix_target"] in ids and p["target_id"] in ids]
        priorities = [dict(asset=w["asset_id"], hostname=w["hostname"], ref=w["asset_id"],
                           source="priority", title="Priority asset")
                      for w in analysis["weak_links"] if w["asset_id"] in ids]
        return paths + priorities


def checked_plan(db, ids, asset, source, ref):
    if ids is not None and asset not in ids:
        raise HTTPException(403, "Outside your remediation assignments.")
    plan = snapshot(db, asset, source, ref)
    if not covered(ids, asset, plan):
        raise HTTPException(403, "The full proposal must be assigned to you.")
    return plan


@router.get("/api/fix-reviews/preview")
def preview(asset: str, source: Source, ref: str, request: Request):
    require(getattr(request.state, "user", None), {"operator", "admin", "viewer", "approver"})
    with session_scope() as db:
        scope = resource_access.resolve(request.state.user, db)
        if scope is None:
            return snapshot(db, asset, source, ref)
        ids = assigned(db, request.state.user, scope, "remediation")
        return projected(checked_plan(db, ids, asset, source, ref))


@router.get("/api/fix-reviews")
def history(asset: str, request: Request):
    require(getattr(request.state, "user", None), {"operator", "admin", "viewer", "approver"})
    with session_scope() as db:
        user = request.state.user
        scope = resource_access.resolve(user, db)
        if scope is not None:
            action = "approvals" if scope[1]["approvals"] else "remediation"
            if asset not in scope[1][action]:
                raise HTTPException(403, "Outside your assignments.")
            return visible_reviews(db, user, scope, action, asset=asset)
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
        ids = action_scope(db, request, "remediation")
        plan = checked_plan(db, ids, body.asset, body.source, body.ref)
        if body.revision != plan["revision"]:
            raise HTTPException(409, "The proposed change has changed. Refresh the review.")
        existing = db.query(Approval).filter(Approval.kind == "asset_fix",
                                            Approval.payload["revision"].as_string() == body.revision,
                                            Approval.status.in_(["pending", "approved"])).first()
        if existing:
            if ids is not None and (not covered(ids, existing.asset_id, existing.payload)
                                    or existing.payload["requested_by"] != user.principal):
                raise HTTPException(409, "This fix already has an active review.")
            return present(existing.to_dict(), ids)
        now = utcnow()
        row = Approval(created_at=now, id=PREFIX + secrets.token_hex(10), kind="asset_fix", asset_id=body.asset,
                       title="Review fix for " + plan["hostname"], description=plan["fix"], risk=plan["criticality"],
                       status="pending", payload={**plan, "expires_at": (now+REVIEW_WINDOW).isoformat()+"Z", "requested_by": user.principal, "note": body.note})
        db.add(row)
        result = record(db, row, user.principal, "submitted")
    return present(notify(result), ids)


def decide(approval_id, decision, request, comment):
    user = getattr(request.state, 'user', None)
    require(user, {"approver", "admin"})
    expire_pending()
    if decision not in ("approved", "rejected") or len(comment or "") > 1000:
        raise HTTPException(422, "Choose approve or reject and use at most 1000 characters.")
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        ids = action_scope(db, request, "approvals")
        row = db.get(Approval, approval_id)
        if not row or row.kind != "asset_fix" or not covered(ids, row.asset_id, row.payload):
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
    return present(notify(result), ids)
