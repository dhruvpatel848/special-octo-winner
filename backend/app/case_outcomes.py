"""Read-only measurements from the workspace's signed GCP change journal."""
import json
from dataclasses import dataclass
from statistics import median

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from typing import Literal
from .db import Approval, AuditEvent, PilotBaseline, session_scope

from . import enforcement

router = APIRouter(prefix="/api/enforcement", dependencies=[Depends(enforcement.admin)])


@dataclass
class _Case:
    id: str
    scope: str
    opened_at: float
    actor: str
    status: str = "observing"
    handoffs: int = 0
    authorized_at: float | None = None
    failed_at: float | None = None
    recovered_at: float | None = None
    rejected: bool = False

    def consume(self, kind, actor, at, status):
        # Count actual changes of workspace principal, not verifier roles,
        # repeated polls or the 'intent' recorded before a denied transition.
        if actor != self.actor:
            self.handoffs += 1
            self.actor = actor
        self.status = status
        if kind == "approve" and status == "authorized" and self.authorized_at is None:
            # The pilot requires a fresh policy/health pair and every vote.
            self.authorized_at = at
        elif kind == "cancel":
            self.rejected = True
        elif kind == "health_read":
            if status == "rollback_available" and self.failed_at is None:
                self.failed_at = at
            elif status == "rolled_back":
                self.recovered_at = at

    def public(self):
        return {
            "id": self.id, "scope": self.scope, "opened_at": self.opened_at,
            "status": self.status, "handoffs": self.handoffs,
            "decision_seconds": _elapsed(self.opened_at, self.authorized_at),
            "recovery_seconds": _elapsed(self.failed_at, self.recovered_at),
        }


def _elapsed(start, end):
    # A backwards clock jump must not appear as instant success.
    return end - start if start is not None and end is not None and end >= start else None


def _report(db):
    enforcement.verify_chain(db)
    cases = {}
    conflict = HTTPException(409, "Case history and current state disagree. Review the change journal.")
    for row in db.execute("""
        SELECT scope, recorded, actor, event, data FROM journal
        WHERE event IN ('opened','approve','claim','cancel','cancelled','receipt',
                        'uncertain','policy_read','health_read')
        ORDER BY seq
    """):
        data = json.loads(row["data"])
        cid, kind = data["case"], row["event"]
        if kind == "opened":
            if cid in cases:
                raise conflict
            cases[cid] = _Case(cid, row["scope"], row["recorded"], row["actor"])
            continue
        if cid not in cases or cases[cid].scope != row["scope"]:
            raise conflict
        # A global stop records 'cancelled', distinct from an approver's 'cancel'.
        status = "cancelled" if kind == "cancelled" else data["status"]
        cases[cid].consume(kind, row["actor"], row["recorded"], status)

    count = 0
    for row in db.execute("SELECT id, scope, status FROM gcp_pilot_case"):
        case = cases.get(row["id"])
        if not case or case.scope != row["scope"] or case.status != row["status"]:
            raise conflict
        count += 1
    if count != len(cases):
        raise conflict
    rows = [case.public() for case in reversed(cases.values())]

    def typical(field):
        samples = [item[field] for item in rows if item[field] is not None]
        return median(samples) if samples else None

    return {
        "total": count,
        "decisions": sum(case.authorized_at is not None for case in cases.values()),
        "rejected": sum(case.rejected for case in cases.values()),
        **{key: sum(case.status == key for case in cases.values())
           for key in ("verified", "rolled_back", "held")},
        "median_decision_seconds": typical("decision_seconds"),
        "median_recovery_seconds": typical("recovery_seconds"),
        "median_handoffs": typical("handoffs"),
        "cases": rows[:50],
    }


@router.get("/outcomes")
def outcomes():
    with enforcement.storage().transaction(write=False) as db:
        return _report(db)


class Baseline(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    review_id: str = Field(pattern=r"^FIX-[0-9a-f]{20}$")
    seconds: int = Field(ge=1, le=2592000)
    source: Literal["existing", "falcon", "cortex", "manual"]
    complete_before: bool
    complete_after: bool


def _decisions(db):
    return db.query(Approval).filter(
        Approval.kind == "asset_fix", Approval.status.in_(["approved", "rejected"]),
        Approval.decided_at >= Approval.created_at)


@router.post("/pilot")
def compare(body: Baseline, request: Request):
    user = enforcement.admin(request)
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        if not _decisions(db).filter(Approval.id == body.review_id).first():
            raise HTTPException(404, "A completed asset review is required.")
        if db.get(PilotBaseline, body.review_id):
            raise HTTPException(409, "This decision already has a comparison.")
        db.add(PilotBaseline(**body.model_dump()))
        db.add(AuditEvent(kind="pilot", agent=user.principal, message="Recorded matched review",
                          data=body.model_dump()))
    return {"saved": True}


@router.get("/pilot")
def pilot():
    with session_scope() as db:
        q = _decisions(db).outerjoin(PilotBaseline, Approval.id == PilotBaseline.review_id)
        pending = q.filter(PilotBaseline.review_id.is_(None))
        choices = [dict(id=r.id, title=r.title, status=r.status, decided=r.decided_at.isoformat()+"Z")
                   for r in pending.order_by(Approval.decided_at.desc()).limit(100)]
        samples = {}
        for review, prior in q.add_entity(PilotBaseline).filter(PilotBaseline.review_id.isnot(None)):
            seconds = (review.decided_at - review.created_at).total_seconds()
            samples.setdefault(prior.source, []).append((prior.seconds, seconds,
                                                         prior.complete_before, prior.complete_after))
        groups = []
        for source, pairs in sorted(samples.items()):
            before, after, old, new = zip(*pairs)
            groups.append(dict(source=source, count=len(pairs), baseline=median(before),
                               measured=median(after), complete_before=sum(old), complete_after=sum(new),
                               change_pct=round((median(before)-median(after))*100/median(before),1)))
        return dict(choices=choices, unmatched=pending.count(), groups=groups)
