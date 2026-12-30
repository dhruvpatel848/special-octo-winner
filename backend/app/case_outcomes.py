"""Read-only measurements from the workspace's signed GCP change journal."""
import json
from dataclasses import dataclass
from statistics import median

from fastapi import APIRouter, Depends, HTTPException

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
