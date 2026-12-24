"""Durable sandbox workflow, with one serialized writer and separately read effects."""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

from .sandbox import SandboxProvider
from .storage import Storage

ACTIVE = ("awaiting_approval", "queued", "applying", "verifying")
ACTION_CLASSES = frozenset({"close_public_access", "recover_private_service"})
POLICY_VERSION = "sandbox-v1"
AUTHORIZATION_TTL = 300
VERIFICATION_INTERVAL = 1.0


class Conflict(ValueError):
    pass


def decide(resource: dict) -> str | None:
    if resource["public_access"] and resource["service_healthy"]:
        return "close_public_access"
    if not resource["public_access"] and not resource["private_route"] and resource["service_available"]:
        return "recover_private_service"
    return None


def observation(resource: dict) -> dict:
    return {"observed_at": time.time(), **{key: resource[key] for key in (
        "public_access", "private_route", "service_available", "service_healthy", "revision",
    )}}


def decode_action(row) -> dict:
    result = dict(row)
    for key in ("before_state", "verification"):
        if result[key] is not None:
            result[key] = json.loads(result[key])
    return result


class Ledger:
    def __init__(self, directory: Path, *, preauthorized_actions: frozenset[str] = frozenset(),
                 profile: str = "exposure", dsn: str | None = None):
        if not preauthorized_actions <= ACTION_CLASSES:
            raise ValueError("Unknown sandbox action class")
        directory.mkdir(parents=True, exist_ok=True)
        self.storage = Storage(directory / "actions.sqlite3", dsn)
        self.provider = SandboxProvider(directory / "sandbox.sqlite3", profile)
        self.preauthorized_actions = preauthorized_actions
        with self.storage.transaction(bootstrap=True) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS operating_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1), frozen INTEGER NOT NULL
                )
            """)
            db.execute("INSERT INTO operating_state VALUES (1, 0) ON CONFLICT DO NOTHING")
            db.execute("""
                CREATE TABLE IF NOT EXISTS scope_binding (
                    id INTEGER PRIMARY KEY CHECK (id = 1), provider TEXT NOT NULL
                )
            """)
            db.execute("INSERT INTO scope_binding VALUES (1, ?) ON CONFLICT DO NOTHING", (self.provider.identity,))
            if db.execute("SELECT provider FROM scope_binding WHERE id = 1").fetchone()["provider"] != self.provider.identity:
                raise RuntimeError("Action ledger belongs to a different sandbox provider")
            db.execute("""
                CREATE TABLE IF NOT EXISTS action (
                    id TEXT PRIMARY KEY, target_id TEXT NOT NULL, kind TEXT NOT NULL,
                    state TEXT NOT NULL, policy_version TEXT NOT NULL, before_revision INTEGER NOT NULL,
                    requested_by TEXT NOT NULL, approved_by TEXT, created_at DOUBLE PRECISION NOT NULL,
                    updated_at DOUBLE PRECISION NOT NULL, expires_at DOUBLE PRECISION NOT NULL, reason TEXT,
                    before_state TEXT NOT NULL, verification TEXT, verify_after DOUBLE PRECISION
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS action_queue ON action(state, created_at)")
            db.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS action_one_active
                ON action ((1)) WHERE state IN ('awaiting_approval', 'queued', 'applying', 'verifying')
            """)
            db.execute(f"""
                CREATE TABLE IF NOT EXISTS audit (
                    seq {self.storage.audit_key} PRIMARY KEY, action_id TEXT REFERENCES action(id), kind TEXT NOT NULL,
                    actor TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL, detail TEXT NOT NULL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS audit_action ON audit(action_id, seq)")

    def transaction(self, *, write: bool = True):
        return self.storage.transaction(write=write)

    @staticmethod
    def record(db, action_id: str | None, kind: str, actor: str, detail: str) -> None:
        db.execute(
            "INSERT INTO audit(action_id, kind, actor, created_at, detail) VALUES (?, ?, ?, ?, ?)",
            (action_id, kind, actor, time.time(), detail),
        )

    def action(self, db, action_id: str) -> dict:
        row = db.execute("SELECT * FROM action WHERE id = ?", (action_id,)).fetchone()
        if row is None:
            raise KeyError("Unknown action")
        return decode_action(row)

    @staticmethod
    def is_frozen(db) -> bool:
        return bool(db.execute("SELECT frozen FROM operating_state WHERE id = 1").fetchone()["frozen"])

    def snapshot(self) -> dict:
        with self.transaction(write=False) as db:
            return {
                "mode": "sandbox", "frozen": self.is_frozen(db), "auto": bool(self.preauthorized_actions),
                "preauthorized_actions": sorted(self.preauthorized_actions),
                "targets": [
                    {"id": resource["id"], "service": resource["service"],
                     "eligible_action": decide(resource), **observation(resource)}
                    for resource in self.provider.read()
                ],
                "actions": [
                    decode_action(row) for row in db.execute("SELECT * FROM action ORDER BY created_at DESC LIMIT 100")
                ],
                "audit": [dict(row) for row in db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 200")],
            }

    def audit_page(self, before: int | None, limit: int) -> dict:
        with self.transaction(write=False) as db:
            if before is None:
                rows = db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit + 1,)).fetchall()
            else:
                rows = db.execute("SELECT * FROM audit WHERE seq < ? ORDER BY seq DESC LIMIT ?",
                                  (before, limit + 1)).fetchall()
            return {
                "mode": "sandbox", "items": [dict(row) for row in rows[:limit]],
                "next": rows[limit - 1]["seq"] if len(rows) > limit else None,
            }

    def resource(self, target_id: str) -> dict:
        resources = self.provider.read(target_id)
        if not resources:
            raise KeyError("Target is outside the enrolled sandbox")
        return resources[0]

    def create(self, db, resource: dict, kind: str, actor: str, *, autonomous: bool) -> dict:
        action_id = uuid.uuid4().hex
        now = time.time()
        state = "queued" if autonomous else "awaiting_approval"
        before = observation(resource)
        db.execute("""
            INSERT INTO action(id, target_id, kind, state, policy_version, before_revision,
                               requested_by, approved_by, created_at, updated_at, expires_at, before_state)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            action_id, resource["id"], kind, state, POLICY_VERSION, resource["revision"], actor,
            "sandbox-policy" if autonomous else None, now, now, now + AUTHORIZATION_TTL, json.dumps(before),
        ))
        self.record(db, action_id, state, actor, f"{kind} on revision {resource['revision']} under {POLICY_VERSION}")
        return self.action(db, action_id)

    def request(self, target_id: str, actor: str) -> dict:
        with self.transaction() as db:
            if self.is_frozen(db):
                raise Conflict("Execution is suspended")
            resource = self.resource(target_id)
            kind = decide(resource)
            if kind is None:
                raise Conflict("No eligible action for the current effective state")
            active = db.execute("SELECT id, target_id FROM action WHERE state IN (?, ?, ?, ?)", ACTIVE).fetchone()
            if active:
                if active["target_id"] == target_id:
                    return self.action(db, active["id"])
                raise Conflict("Only one action may be in flight")
            return self.create(db, resource, kind, actor, autonomous=False)

    def transition(self, db, action: dict, state: str, actor: str, reason: str, *, verification=None) -> dict:
        db.execute("""
            UPDATE action SET state = ?, updated_at = ?, reason = ?, verification = COALESCE(?, verification)
            WHERE id = ?
        """, (state, time.time(), reason, json.dumps(verification) if verification is not None else None, action["id"]))
        self.record(db, action["id"], state, actor, reason)
        return self.action(db, action["id"])

    def authorize(self, action_id: str, actor: str, *, approve: bool) -> dict:
        with self.transaction() as db:
            action = self.action(db, action_id)
            if action["state"] != "awaiting_approval" or action["requested_by"] == actor:
                raise Conflict("Action is unavailable for this approval")
            if not approve:
                return self.transition(db, action, "rejected", actor, "Approver rejected the request")
            if self.is_frozen(db):
                raise Conflict("Execution is suspended")
            if action["expires_at"] < time.time() or action["policy_version"] != POLICY_VERSION:
                return self.transition(db, action, "cancelled", actor, "Request expired or policy changed")
            resource = self.resource(action["target_id"])
            if resource["revision"] != action["before_revision"] or decide(resource) != action["kind"]:
                return self.transition(db, action, "cancelled", actor, "Target evidence changed before approval")
            db.execute("UPDATE action SET approved_by = ? WHERE id = ?", (actor, action_id))
            return self.transition(db, action, "queued", actor, "Exact target revision approved")

    def suspend(self, actor: str, *, freeze: bool) -> dict:
        with self.transaction() as db:
            if not freeze and db.execute(
                "SELECT 1 FROM action WHERE state IN ('applying', 'verifying')"
            ).fetchone():
                raise Conflict("Wait for in-flight work to reconcile")
            if self.is_frozen(db) != freeze:
                db.execute("UPDATE operating_state SET frozen = ? WHERE id = 1", (freeze,))
                self.record(db, None, "stopped" if freeze else "resumed", actor, "Operator changed execution state")
            if freeze:
                for row in db.execute("SELECT id FROM action WHERE state IN ('awaiting_approval', 'queued')").fetchall():
                    self.transition(db, self.action(db, row["id"]), "cancelled", actor, "Emergency stop")
            return {"frozen": freeze}

    def step(self) -> None:
        with self.transaction() as db:
            row = db.execute("SELECT id FROM action WHERE state IN (?, ?, ?, ?)", ACTIVE).fetchone()
            if not row:
                resources = self.provider.read()
                if not resources:
                    raise RuntimeError("Enrolled sandbox scope is unavailable")
                if self.preauthorized_actions and not self.is_frozen(db):
                    self.discover(db, resources)
                return
            action = self.action(db, row["id"])
            state = action["state"]
            try:
                resource = self.resource(action["target_id"])
            except KeyError:
                self.escalate(db, action, {"observed_at": time.time(), "target_present": False},
                              actor="broker", reason="Enrolled target is absent")
                return
            if state == "verifying":
                self.verify(db, action, resource)
            elif state == "applying":
                self.apply(db, action, resource)
            elif action["expires_at"] < time.time():
                self.transition(db, action, "cancelled", "broker", "Authorization expired")
            elif state == "queued":
                self.transition(db, action, "applying", "broker", "Durable operation started")

    def discover(self, db, resources: list[dict]) -> None:
        for resource in resources:
            kind = decide(resource)
            if kind is None or kind not in self.preauthorized_actions:
                continue
            attempted = db.execute(
                "SELECT 1 FROM action WHERE target_id = ? AND before_revision = ?",
                (resource["id"], resource["revision"]),
            ).fetchone()
            if not attempted:
                self.create(db, resource, kind, "sandbox-policy", autonomous=True)
                return

    def apply(self, db, action: dict, resource: dict) -> None:
        action_id = action["id"]
        if resource["operation"] == action_id and resource["revision"] == action["before_revision"] + 1:
            # Reconcile an effect durably accepted before an interruption.
            applied = True
        elif self.is_frozen(db) or action["expires_at"] < time.time() or action["policy_version"] != POLICY_VERSION:
            self.transition(db, action, "cancelled", "broker", "Authorization is no longer valid")
            return
        elif (not action["approved_by"] or resource["revision"] != action["before_revision"]
              or decide(resource) != action["kind"]
              or (action["approved_by"] == "sandbox-policy" and action["kind"] not in self.preauthorized_actions)):
            self.escalate(db, action, observation(resource), actor="broker", reason="Execution preconditions no longer match")
            return
        else:
            applied = self.provider.compare_and_set(
                resource["id"], resource["revision"], action_id, public_access=False, private_route=True,
            )
        if not applied:
            self.escalate(db, action, observation(self.resource(resource["id"])), actor="broker", reason="Provider revision conflicted")
            return
        db.execute("UPDATE action SET verify_after = ? WHERE id = ?", (time.time() + VERIFICATION_INTERVAL, action_id))
        self.transition(db, action, "verifying", "broker", "Provider operation accepted; readback pending")

    def verify(self, db, action: dict, resource: dict) -> None:
        if action["verify_after"] > time.time():
            return
        evidence = observation(resource)
        owns_state = resource["operation"] == action["id"] and resource["revision"] == action["before_revision"] + 1
        compensation_id = f"rollback-{action['id']}"
        if (resource["operation"] == compensation_id and resource["revision"] == action["before_revision"] + 2
                and not resource["public_access"] and resource["private_route"] == action["before_state"]["private_route"]):
            self.compensated(db, action, evidence)
        elif owns_state and not resource["public_access"] and resource["service_healthy"]:
            self.transition(db, action, "verified", "verifier", "Public access closed and private service healthy", verification=evidence)
        elif (owns_state and not self.is_frozen(db) and not action["before_state"]["public_access"]
              and (action["approved_by"] != "sandbox-policy" or action["kind"] in self.preauthorized_actions)):
            prior_route = action["before_state"]["private_route"]
            if self.provider.compare_and_set(resource["id"], resource["revision"], compensation_id,
                                             public_access=False, private_route=prior_route):
                restored = self.resource(resource["id"])
                if restored["operation"] == compensation_id and not restored["public_access"] and restored["private_route"] == prior_route:
                    self.compensated(db, action, observation(restored))
                    return
            self.escalate(db, action, evidence)
        else:
            self.escalate(db, action, evidence)

    def escalate(self, db, action: dict, evidence: dict, *, actor="verifier", reason="Verification failed; scope suspended for review") -> None:
        self.transition(db, action, "escalated", actor, reason, verification=evidence)
        self.freeze_failed_change(db, action, actor)

    def compensated(self, db, action: dict, evidence: dict) -> None:
        self.transition(db, action, "compensated", "verifier", "Previous private route restored; service owner review required",
                        verification=evidence)
        self.freeze_failed_change(db, action, "verifier")

    def freeze_failed_change(self, db, action: dict, actor: str) -> None:
        db.execute("UPDATE operating_state SET frozen = 1 WHERE id = 1")
        self.record(db, action["id"], "stopped", actor, "Change requires operator review")
