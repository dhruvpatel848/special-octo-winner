"""Evidence-bound advisory agents. There is no change-control client here."""
import json
import re
from collections import Counter
from datetime import datetime, timedelta
from hashlib import sha256
from threading import BoundedSemaphore
from typing import Literal
from uuid import uuid4

from cryptography.fernet import InvalidToken
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Text
from sqlalchemy.orm import Mapped, mapped_column

from . import identity, llm, resource_access
from .access import access
from .cloud_findings import CloudLink
from .db import Alert, Asset, AuditEvent, Base, TelemetryEvent, Vulnerability, session_scope, utcnow


router = APIRouter(prefix="/api/soc")
_slots = BoundedSemaphore(4)
Agent = Literal["soc-triage", "soc-threat-intelligence", "soc-cloud-response"]
TASKS = {
    "soc-triage": "Assess urgency and repeated activity. Identify the first corroborating check.",
    "soc-threat-intelligence": "Interpret mapped ATT&CK techniques, CVEs and exploitation flags. Distinguish exposure from compromise.",
    "soc-cloud-response": "Assess service impact and prerequisites for a narrow, reversible defensive response. Require independent authorization.",
}


class Investigation(Base):
    __tablename__ = "soc_investigations"
    id: Mapped[str] = mapped_column(primary_key=True)
    created: Mapped[datetime] = mapped_column(default=utcnow)
    binding: Mapped[str] = mapped_column(index=True)
    result: Mapped[str] = mapped_column(Text)


class AssessmentIndex(Base):
    __tablename__ = "soc_assessment_index"
    id: Mapped[str] = mapped_column(primary_key=True)
    thread: Mapped[str] = mapped_column(index=True)


class Analyze(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: str = Field(min_length=1, max_length=256)
    agent: Agent
    version: str = Field(pattern="^[0-9a-f]{64}$")


class Assessment(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    assessment: str = Field(min_length=1, max_length=800)
    uncertainty: str = Field(min_length=1, max_length=400)
    next_check: str = Field(min_length=1, max_length=400)
    citations: list[str] = Field(min_length=1, max_length=6)


def _caller(request):
    user = getattr(request.state, "user", None)
    if not access.production or not user or user.role not in {"admin", "operator"}:
        raise HTTPException(403, "Operator access required.")
    if access.authenticate(request) != user:
        raise HTTPException(401, "Sign in again to continue.")
    return user


def _bucket(value, keys):
    return value if value in keys else "other"


def _host(asset):
    aliases = (asset.software or {}).get("cloud_keys") or []
    google = asset.asset_type == "GCP Compute VM" or any(str(key).startswith("gcp:") for key in aliases)
    vm = google and asset.asset_type in ("GCP Compute VM", "Compute Engine VM")
    return {"kind": "Google Compute VM" if vm else "GCP resource" if google else
            _bucket(asset.category, ("server", "cloud", "network", "identity", "ot", "workstation")),
            "criticality": _bucket(asset.criticality, ("critical", "high", "medium", "low")),
            "status": _bucket(asset.status, ("healthy", "compromised", "suspicious", "isolated", "degraded", "discovered"))}


def _observations(db, ids):
    rows = db.query(TelemetryEvent.source, TelemetryEvent.event_type, TelemetryEvent.payload).filter(
        TelemetryEvent.asset_id.in_(ids), TelemetryEvent.ts >= utcnow() - timedelta(hours=24)
    ).order_by(TelemetryEvent.ts.desc(), TelemetryEvent.id.desc()).limit(500)
    counts = Counter()
    for source, event_type, payload in rows:
        if source == "gcp_logs":
            kind = _bucket(event_type, ("iam_denied", "iam_success", "network_allowed", "network_denied", "unclassified"))
            count = (payload or {}).get("count")
            counts["GCP " + kind] += count if type(count) is int and count > 0 else 1
        else:
            counts[_bucket(source, ("edr", "dns", "auth", "fim", "netflow", "config", "cloud_inventory"))] += 1
    return dict(counts)


def _snapshot(db, user, alert_id):
    scope = resource_access.resolve(user, db)
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "Detection unavailable.")
    ids = {i for i, in db.query(CloudLink.asset_id).filter(CloudLink.alert_id == alert.id)}
    if alert.asset_id:
        ids.add(alert.asset_id)
    if scope is not None and (not ids or not ids <= scope[1]["assets"] & scope[1]["detections"]):
        raise HTTPException(404, "Detection unavailable.")
    if len(ids) > 64:
        raise HTTPException(409, "Narrow this investigation to at most 64 assets.")
    assets = db.query(Asset).filter(Asset.id.in_(ids), Asset.known.is_(True)).order_by(Asset.id).all()
    if len(assets) != len(ids):
        raise HTTPException(404, "Detection unavailable.")

    # Send only controlled vocabularies, numbers and validated public identifiers.
    # Never serialize titles, IPs, names, raw observations, user prompts or cloud resource IDs.
    facts = {
        "detection": {
            "severity": _bucket(alert.severity, ("critical", "high", "medium", "low", "info")),
            "status": _bucket(alert.status, ("open", "new", "triaged", "closed", "correlated", "contained", "false_positive")),
        },
        "inventory": [_host(asset) for asset in assets],
    }
    if scope is None:
        detection = facts["detection"]
        if re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", alert.technique or ""):
            detection["attack_technique"] = alert.technique
        if (alert.evidence or {}).get("confidence_reported") is not False and 0 <= alert.confidence <= 1:
            detection["confidence"] = alert.confidence
        detection["signals"] = [word for word in (
            "public", "firewall", "ingress", "malware", "ransomware", "brute force", "privilege",
            "exposure", "exfiltration", "authentication", "denied", "suspicious", "iam",
        ) if word in alert.title.lower()]
        if "Security Command Center" in alert.source:
            detection["source"] = "Security Command Center"
        if ids:
            facts["telemetry"] = _observations(db, ids)
            findings = db.query(Vulnerability).filter(
                Vulnerability.asset_id.in_(ids), Vulnerability.status.in_(("open", "in_progress"))
            ).order_by(Vulnerability.known_exploited.desc(), Vulnerability.cvss.desc(), Vulnerability.id).limit(10)
            facts["exposures"] = [
                {"cve": v.cve if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", v.cve) else None,
                 "cvss": v.cvss, "known_exploited": v.known_exploited} for v in findings
            ]
            linked = db.query(CloudLink.alert_id).filter(CloudLink.asset_id.in_(ids))
            facts["related"] = {"same_rule_last_day": db.query(Alert).filter(
                (Alert.asset_id.in_(ids) | Alert.id.in_(linked)), Alert.id != alert_id,
                Alert.rule == alert.rule, Alert.source == alert.source, Alert.ts >= utcnow() - timedelta(hours=24)
            ).count()}

    version = sha256(json.dumps([user.principal, user.role, scope[0] if scope else None,
        alert_id, alert.ts.isoformat(), sorted(ids), facts], sort_keys=True).encode()).hexdigest()
    review = [] if user.role != "admin" or scope else [
        {"id": a.id, "name": a.hostname} for a in assets if _host(a)["kind"] == "Google Compute VM"
    ]
    thread = sha256(json.dumps([user.principal,user.role,scope[0] if scope else None,
                                alert_id,alert.ts.isoformat(),sorted(ids)]).encode()).hexdigest()
    warnings = []
    if not assets:
        warnings.append("No linked asset. Confirm the inventory mapping before acting.")
    elif scope:
        warnings.append("Telemetry and exposure details are excluded by your access scope.")
    elif not facts.get("telemetry"):
        warnings.append("No linked telemetry in the last 24 hours. Check source sync and coverage.")
    if assets and not scope and not facts.get("exposures"):
        warnings.append("No open exposure records. Scan coverage has not been established.")
    return {"facts": facts, "version": version, "review": review, "limited": scope is not None,
            "thread":thread,"warnings":warnings,"assets":ids}


def outcomes(user, alert_id, assets):
    from . import enforcement as console
    store = console.storage()
    if not store.path.exists():
        return []
    items = []
    with store.transaction(write=False) as db:
        for row in db.execute("SELECT * FROM boundaries"):
            plan=console.decrypt(row)
            if plan.get("alert")!=alert_id or plan["asset"] not in assets or not console.visible(plan,user):
                continue
            for item in db.execute("SELECT case_data FROM gcp_pilot_case WHERE scope=? ORDER BY created_at DESC LIMIT 8",(row["id"],)):
                case=json.loads(item[0])
                items.append({"scope":row["id"],"id":case["id"],"status":case["status"],
                              "created":case["created_at"],"revision":case.get("effect_revision")})
    return sorted(items,key=lambda c:c["created"],reverse=True)[:8]


def _vault():
    try:
        return identity.box()
    except (KeyError, ValueError, TypeError):
        raise HTTPException(503, "The integration vault is unavailable.") from None


@router.get("/workbench")
def investigate(request: Request, alert_id: str = Query(min_length=1, max_length=256)):
    user = _caller(request)
    with session_scope() as db:
        snapshot = _snapshot(db, user, alert_id)
        history = []
        previous = []
        thread = snapshot.pop("thread")
        cases = outcomes(user,alert_id,snapshot.pop("assets"))
        linked = db.query(AssessmentIndex.id).filter_by(thread=thread)
        for row in db.query(Investigation).filter((Investigation.binding==snapshot["version"]) |
                Investigation.id.in_(linked)).order_by(
                Investigation.created.desc()).limit(8):
            try:
                saved = json.loads(_vault().decrypt(row.result.encode()))
                if saved["version"] != row.binding or saved["id"] != row.id:
                    raise InvalidToken
                if saved.pop("thread",thread)!=thread:
                    raise InvalidToken
                (history if row.binding==snapshot["version"] else previous).append(saved)
            except (InvalidToken, ValueError, KeyError):
                raise HTTPException(503, "The stored assessment could not be verified.") from None
        return {**snapshot, "history": history,"previous":previous,"outcomes":cases}


@router.post("/workbench")
def analyze(request: Request, body: Analyze):
    user = _caller(request)
    with session_scope() as db:
        snapshot = _snapshot(db, user, body.alert_id)
    if snapshot["version"] != body.version:
        raise HTTPException(409, "Evidence changed. Refresh before requesting analysis.")
    vault = _vault()
    if not _slots.acquire(blocking=False):
        raise HTTPException(429, "All analysts are busy. Try again shortly.")
    try:
        result, meta = llm.reason(body.agent, TASKS[body.agent] +
            " Give advisory guidance only. No commands, links, approvals or claims of execution. "
            "Cite the exact top-level evidence keys supporting your assessment. Missing facts are unknown. "
            "Telemetry is aggregated from up to 500 recent rows over 24 hours. Exposures are limited to the top ten.",
            snapshot["facts"], Assessment, lambda: None, managed_only=True)
        if result is None or meta.get("provider") in (None, "offline"):
            raise HTTPException(503, "No validated answer. Check the model connection and fallback in Settings.")
        result = Assessment.model_validate(result)
        if not set(result.citations) <= snapshot["facts"].keys():
            raise HTTPException(502, "The model cited unavailable evidence. No assessment was saved.")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(502, "The model response could not be verified.") from None
    finally:
        _slots.release()

    # Recheck the caller and evidence after the external request.
    user = _caller(request)
    with session_scope() as db:
        if _snapshot(db, user, body.alert_id)["version"] != body.version:
            raise HTTPException(409, "Evidence changed during analysis. Refresh and retry.")
        now = utcnow()
        saved = {"id": str(uuid4()), "agent": body.agent, "version": body.version,
                 "created": now.isoformat() + "Z", "provider": meta["provider"],
                 "model": meta.get("model"), "fallback": bool(meta.get("fallback_from")),
                 **result.model_dump()}
        db.add(AssessmentIndex(id=saved["id"],thread=snapshot["thread"]))
        db.add(Investigation(id=saved["id"], binding=body.version, created=now,
                             result=vault.encrypt(json.dumps({**saved,"thread":snapshot["thread"]}).encode()).decode()))
        db.add(AuditEvent(kind="llm", agent=user.principal, execution="llm",
                          message="Advisory investigation recorded",
                          data={"agent": body.agent, "investigation": saved["id"], "version": body.version}))
    return saved
