"""Dedicated GCP change control. Live enrollment is separate and opt-in."""
from __future__ import annotations

import json
import math
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from google.auth import exceptions as auth_errors
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2 import id_token
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError, model_validator

from . import gcp_pilot_io as io
from .defence.storage import Storage

MODE = "rehearsal"
PROOF_MAX_AGE = 120
CLAIM_MAX_AGE = 900
STABILITY_INTERVAL = 30
clock = time.time
ROLES = {"requester", "security", "owner", "writer", "policy_verifier", "health_verifier", "operator"}
SERVICE_ROLES = {"writer", "policy_verifier", "health_verifier"}
TERMINAL = ("verified", "rolled_back", "cancelled")
bearer = HTTPBearer(auto_error=False)
Identifier = Annotated[str, StringConstraints(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:/=+-]+$")]
NumericID = Annotated[str, StringConstraints(pattern=r"^[0-9]{1,32}$")]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Scope(Model):
    id: Identifier
    project: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")]
    asset_id: NumericID
    rule_id: NumericID
    service: Identifier
    primary_route: Identifier
    fallback_route: Identifier
    writer_ref: Identifier
    policy_revision: Identifier
    authority_ref: Identifier
    principals: dict[str, NumericID]

    @model_validator(mode="after")
    def separate_roles(self):
        if self.principals.keys() != ROLES or len(set(self.principals.values())) != len(ROLES):
            raise ValueError("Every role needs a distinct Google subject")
        if self.primary_route == self.fallback_route:
            raise ValueError("The primary and fallback routes must be distinct")
        return self


class Evidence(Model):
    proof_id: UUID = Field(strict=False)
    challenge: UUID = Field(strict=False)
    project: str
    asset_id: NumericID
    rule_id: NumericID
    service: Identifier
    revision: Identifier
    observed_at: float
    operation: Identifier | None = None


class PolicyRead(Evidence):
    kind: Literal["policy_read"]
    public_admin: bool
    private_route: Identifier


class HealthRead(Evidence):
    kind: Literal["health_read"]
    private_healthy: bool
    fallback_route: Identifier
    fallback_ready: bool


class RevisionEvent(Model):
    kind: Literal["approve", "claim"]
    revision: Identifier
    confirm_project: Identifier | None = None


class Receipt(Model):
    kind: Literal["receipt", "uncertain"]
    grant_id: UUID = Field(strict=False)
    rule_id: NumericID
    previous_revision: Identifier
    revision: Identifier | None = None
    operation: Identifier | None = None


class Cancel(Model):
    kind: Literal["cancel"]
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=240)]


Event = Annotated[PolicyRead | HealthRead | RevisionEvent | Receipt | Cancel, Field(discriminator="kind")]


def deny(reason: str, status: int = 409):
    raise HTTPException(status, reason)


def verify_google(token: str, audience: str):
    transport = GoogleRequest()

    def bounded(url, method="GET", body=None, headers=None, **_):
        return transport(url, method=method, body=body, headers=headers, timeout=5)

    return id_token.verify_oauth2_token(token, bounded, audience=audience)


class Pilot:
    approval_roles = ("security", "owner")

    def __init__(self, storage: Storage, scopes: list[Scope], integrations=None):
        self.storage = storage
        self.integrations = integrations or {}
        with storage.transaction(bootstrap=True) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS gcp_pilot_scope (
                    id TEXT PRIMARY KEY, target TEXT NOT NULL UNIQUE,
                    binding TEXT NOT NULL, stopped INTEGER NOT NULL DEFAULT 0
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS gcp_pilot_case (
                    id TEXT PRIMARY KEY, scope TEXT NOT NULL REFERENCES gcp_pilot_scope(id),
                    status TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL, case_data TEXT NOT NULL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS gcp_pilot_scope_cases ON gcp_pilot_case(scope, status)")
            db.execute(f"""
                CREATE TABLE IF NOT EXISTS gcp_pilot_audit (
                    seq {storage.audit_key} PRIMARY KEY, scope TEXT NOT NULL REFERENCES gcp_pilot_scope(id),
                    case_id TEXT, kind TEXT NOT NULL, subject TEXT NOT NULL, at DOUBLE PRECISION NOT NULL,
                    detail TEXT NOT NULL, proof_id TEXT UNIQUE
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS gcp_pilot_case_audit ON gcp_pilot_audit(case_id, seq)")
            db.execute("CREATE INDEX IF NOT EXISTS gcp_pilot_scope_audit ON gcp_pilot_audit(scope, seq)")
            db.execute("""
                CREATE TABLE IF NOT EXISTS gcp_pilot_io_binding (
                    scope TEXT PRIMARY KEY REFERENCES gcp_pilot_scope(id), binding TEXT NOT NULL
                )
            """)
            for scope in scopes:
                binding = json.dumps(scope.model_dump(), sort_keys=True)
                db.execute("INSERT INTO gcp_pilot_scope(id, target, binding) VALUES (?, ?, ?) ON CONFLICT (id) DO NOTHING",
                           (scope.id, f"{scope.project}/{scope.rule_id}", binding))
                stored = db.execute("SELECT binding FROM gcp_pilot_scope WHERE id = ?", (scope.id,)).fetchone()
                if stored["binding"] != binding:
                    raise ValueError("Existing scope binding cannot be changed in place")
                self.bind_integrations(db, scope)

    def bind_integrations(self, db, scope):
        configured = self.integrations.get(scope.id)
        binding = None
        if configured:
            writer, policy, health = configured
            binding = json.dumps([*writer.identity(), policy.transport.origin, health.transport.origin], sort_keys=True)
        stored = db.execute("SELECT binding FROM gcp_pilot_io_binding WHERE scope = ?", (scope.id,)).fetchone()
        if stored:
            if stored["binding"] != binding:
                raise ValueError("The integrated writer and evidence sources cannot be removed or rebound")
        elif binding:
            if db.execute("SELECT id FROM gcp_pilot_case WHERE scope = ? LIMIT 1", (scope.id,)).fetchone():
                raise ValueError("Use fresh enrollment state when attaching pilot IO")
            db.execute("INSERT INTO gcp_pilot_io_binding VALUES (?, ?)", (scope.id, binding))

    @staticmethod
    def audit(db, scope, case_id, role, kind, detail, proof_id=None):
        db.execute("""
            INSERT INTO gcp_pilot_audit(scope, case_id, kind, subject, at, detail, proof_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (scope.id, case_id, kind, scope.principals[role], clock(), json.dumps(detail), proof_id))

    @staticmethod
    def case(db, scope, case_id):
        row = db.execute("SELECT case_data FROM gcp_pilot_case WHERE id = ? AND scope = ?", (case_id, scope.id)).fetchone()
        if row is None:
            deny("Unknown pilot case", 404)
        return json.loads(row["case_data"])

    @staticmethod
    def check_running(db, scope):
        if db.execute("SELECT stopped FROM gcp_pilot_scope WHERE id = ?", (scope.id,)).fetchone()["stopped"]:
            deny("Scope is stopped")

    def mode(self, scope):
        integration = self.integrations.get(scope.id)
        return getattr(integration[0], "mode", MODE) if integration else MODE

    def check_window(self, scope, now):
        if self.mode(scope) == "live":
            start, end = self.integrations[scope.id][0].transport.window
            if not start <= now < end:
                deny("Outside enrolled change window")

    def prepare_case(self, db, case):
        """Allow workspace adapters to pin review requirements in the opening transaction."""
        return case

    def start(self, scope):
        with self.storage.transaction() as db:
            self.check_running(db, scope)
            active = db.execute("SELECT id FROM gcp_pilot_case WHERE scope = ? AND status NOT IN (?, ?, ?)",
                                (scope.id, *TERMINAL)).fetchone()
            if active:
                deny("An existing case requires disposition")
            now = clock()
            self.check_window(scope, now)
            case = {
                "id": str(uuid4()), "mode": self.mode(scope), "status": "observing", "scope": scope.id,
                "project": scope.project, "rule_id": scope.rule_id, "asset_id": scope.asset_id, "service": scope.service,
                "writer_ref": scope.writer_ref, "policy_revision": scope.policy_revision, "authority_ref": scope.authority_ref,
                "desired": {"public_admin": False, "private_route": scope.primary_route},
                "rollback": {"public_admin": False, "private_route": scope.fallback_route},
                "created_at": now, "phase_at": now, "challenge": str(uuid4()), "proofs": {}, "approvals": {},
                "verification_source": "monitoring" if scope.id in self.integrations else "submitted_rehearsal",
            }
            if case["mode"] == "live":
                writer, policy, health = self.integrations[scope.id]
                case["review"] = {**writer.review(), "policy_reader": policy.transport.account,
                                  "health_reader": health.transport.account}
            case = self.prepare_case(db, case)
            db.execute("INSERT INTO gcp_pilot_case VALUES (?, ?, ?, ?, ?)",
                       (case["id"], scope.id, case["status"], now, json.dumps(case)))
            self.audit(db, scope, case["id"], "requester", "opened", case)
            return case

    def recent(self, scope):
        with self.storage.transaction(write=False) as db:
            rows = db.execute("""
                SELECT id, created_at, status FROM gcp_pilot_case WHERE scope = ?
                ORDER BY created_at DESC, id LIMIT 50
            """, (scope.id,)).fetchall()
            return {"mode": self.mode(scope), "cases": [dict(row) for row in rows]}

    def get(self, scope, case_id, before):
        with self.storage.transaction(write=False) as db:
            case = self.case(db, scope, case_id)
            stopped = db.execute("SELECT stopped FROM gcp_pilot_scope WHERE id = ?", (scope.id,)).fetchone()["stopped"]
            audit = db.execute("""
                SELECT seq, kind, subject, at, detail FROM gcp_pilot_audit
                WHERE scope = ? AND (case_id = ? OR case_id IS NULL) AND seq < ?
                ORDER BY seq DESC LIMIT 101
            """, (scope.id, case_id, before or (2**63 - 1))).fetchall()
            return {
                **case, "stopped": bool(stopped), "next_audit": audit[99]["seq"] if len(audit) > 100 else None,
                "audit": [{**dict(row), "detail": json.loads(row["detail"])} for row in audit[:100]],
            }

    def stop(self, scope):
        with self.storage.transaction() as db:
            db.execute("UPDATE gcp_pilot_scope SET stopped = 1 WHERE id = ?", (scope.id,))
            self.audit(db, scope, None, "operator", "stopped", {})
        if scope.id in self.integrations:
            try:
                generation = self.integrations[scope.id][0].fence(scope)
            except (io.Unavailable, io.Conflict):
                with self.storage.transaction() as db:
                    self.audit(db, scope, None, "operator", "fence_unconfirmed", {})
                deny("Local stop is recorded; writer fence has not been confirmed", 503)
            with self.storage.transaction() as db:
                self.audit(db, scope, None, "operator", "writer_fenced", {"generation": generation})
            return {"mode": self.mode(scope), "stopped": True, "writer_fenced": True}
        return {"mode": self.mode(scope), "stopped": True}

    def observe(self, scope, case_id, role):
        integration = self.integrations.get(scope.id)
        if integration is None:
            deny("Independent sources are not configured for this scope", 404)
        with self.storage.transaction(write=False) as db:
            case = self.case(db, scope, case_id)
        policy = role == "policy_verifier"
        adapter = integration[1] if policy else integration[2]
        model = PolicyRead if policy else HealthRead
        try:
            proof = model.model_validate(adapter.proof(case, clock()))
        except (io.Unavailable, io.Conflict, ValidationError):
            deny("Independent readback is missing, invalid or ambiguous", 503)
        return self.event(scope, case_id, role, proof)

    def dispatch_allowed(self, scope):
        return True

    def before_reservation(self, scope):
        pass

    def execute(self, scope, case_id, *, read_only=False):
        integration = self.integrations.get(scope.id)
        if integration is None:
            deny("Writer is not configured for this scope", 404)
        with self.storage.transaction(write=False) as db:
            pending = self.case(db, scope, case_id)
        if pending.get("grant") and pending.get("dispatch_grant") != pending["grant"]["id"]:
            self.before_reservation(scope)
        with self.storage.transaction() as db:
            case = self.case(db, scope, case_id)
            if case["status"] not in ("applying", "rolling_back"):
                deny("No claimed grant is awaiting dispatch")
            grant = case["grant"]
            reserved = case.get("dispatch_grant") != grant["id"]
            if reserved:
                if read_only:
                    deny("Readback cannot initiate a new dispatch")
                if pending != case:
                    deny("Claim changed during archival")
                self.check_running(db, scope)
                if clock() >= grant["expires_at"]:
                    deny("The claimed grant expired before dispatch")
                case.update(dispatch_grant=grant["id"], dispatch_at=clock())
                self.save(db, scope, case)
                self.audit(db, scope, case_id, "writer", "dispatch_reserved", grant)
            elif clock() - case["dispatch_at"] < 10:
                deny("The writer is still reconciling the reserved dispatch")

        binding = {"grant_id": grant["id"], "rule_id": grant["rule_id"],
                   "previous_revision": grant["expected_revision"]}

        def allowed_to_dispatch():
            with self.storage.transaction(write=False) as db:
                stopped = db.execute("SELECT stopped FROM gcp_pilot_scope WHERE id = ?", (scope.id,)).fetchone()["stopped"]
                return not stopped and self.dispatch_allowed(scope)

        try:
            revision = integration[0].execute(scope, grant, may_write=reserved, allow_dispatch=allowed_to_dispatch, now=clock)
        except io.Conflict:
            return self.event(scope, case_id, "writer", Receipt(kind="uncertain", **binding))
        except io.Unavailable:
            with self.storage.transaction() as db:
                self.audit(db, scope, case_id, "writer", "dispatch_unconfirmed", {"grant_id": grant["id"]})
            deny("Writer outcome unconfirmed; subsequent dispatch attempts can only read back", 503)
        return self.event(scope, case_id, "writer", Receipt(
            kind="receipt", revision=revision, operation=grant["id"], **binding,
        ))

    @staticmethod
    def pair(case, now):
        proofs = case["proofs"]
        policy, health = proofs.get("policy_read"), proofs.get("health_read")
        if not policy or not health or any(not 0 <= now - proof["observed_at"] <= PROOF_MAX_AGE for proof in (policy, health)):
            return None
        if policy["revision"] != health["revision"]:
            return None
        return policy, health

    def proof(self, case, event, now):
        phase = case["status"]
        if phase not in ("observing", "authorized", "verifying", "rollback_available", "rollback_verifying"):
            deny("Case does not accept evidence in this phase")
        after_effect = phase in ("verifying", "rollback_available", "rollback_verifying")
        stable_after = case["phase_at"] + (STABILITY_INTERVAL if after_effect else 0)
        if (str(event.challenge) != case["challenge"] or not math.isfinite(event.observed_at)
                or event.observed_at < stable_after or not 0 <= now - event.observed_at <= PROOF_MAX_AGE):
            deny("Evidence is stale, early or outside the current challenge")
        if any(getattr(event, key) != case[key] for key in ("project", "asset_id", "rule_id", "service")):
            deny("Evidence does not match the enrolled target")
        if event.operation != (case.get("effect_operation") if after_effect else None):
            deny("Evidence does not match the current provider operation")
        if isinstance(event, HealthRead) and event.fallback_route != case["rollback"]["private_route"]:
            deny("Health evidence does not match the enrolled fallback")
        prior = case["proofs"].get(event.kind)
        if prior and event.observed_at <= prior["observed_at"]:
            deny("Evidence must advance the observation time")
        case["proofs"][event.kind] = event.model_dump(mode="json")
        pair = self.pair(case, now)
        if not after_effect:
            # A revision change invalidates both authorizations, even if earlier evidence arrives again.
            if case["approvals"] and (pair is None or event.revision not in case["approvals"].values()
                    or not pair[0]["public_admin"] or not pair[1]["private_healthy"] or not pair[1]["fallback_ready"]):
                case["approvals"] = {}
                case["status"] = "observing"
            return
        if pair is None:
            if any(proof["revision"] != case["effect_revision"] for proof in case["proofs"].values()):
                case["status"] = "held"
                case["hold_reason"] = "Independent evidence observed a different revision"
            return
        policy, health = pair
        expected = case["rollback"] if phase == "rollback_verifying" else case["desired"]
        owned = policy["revision"] == case["effect_revision"] and all(policy[key] == value for key, value in expected.items())
        if not owned:
            case["status"] = "held"
            case["hold_reason"] = "Independent evidence did not confirm the owned revision and expected policy"
        elif health["private_healthy"]:
            case["status"] = "rolled_back" if phase == "rollback_verifying" else "verified"
        else:
            if phase != "rollback_verifying" and health["fallback_ready"]:
                case["status"] = "rollback_available"
            else:
                case["status"] = "held"
                case["hold_reason"] = "Private service is unhealthy and no verified compensation remains available"

    def authorize_or_claim(self, db, scope, case, role, event, now):
        self.check_running(db, scope)
        self.check_window(scope, now)
        if case["mode"] != self.mode(scope):
            deny("Change mode mismatch")
        if case["mode"] == "live" and event.confirm_project != scope.project:
            deny("Explicit live project confirmation required")
        if now - case["created_at"] > CLAIM_MAX_AGE:
            deny("Pilot authorization window expired")
        pair = self.pair(case, now)
        if not pair or pair[0]["revision"] != event.revision:
            deny("Fresh independent evidence for the exact revision is required")
        policy, health = pair
        phase = case["status"]
        rollback = phase == "rollback_available"
        if rollback:
            eligible = (event.revision == case["effect_revision"] and not policy["public_admin"]
                        and policy["private_route"] == scope.primary_route and not health["private_healthy"] and health["fallback_ready"])
        else:
            eligible = (policy["public_admin"] and policy["private_route"] == scope.primary_route
                        and health["private_healthy"] and health["fallback_ready"])
        if not eligible:
            deny("Observed control and service conditions do not permit this transition")
        required = {actor: event.revision for actor in self.approval_roles}
        if event.kind == "approve":
            if role not in required:
                deny("This role cannot approve", 403)
            if phase not in ("observing", "authorized"):
                deny("Approval is unavailable")
            case["approvals"][role] = event.revision
            if case["approvals"] == required:
                case["status"] = "authorized"
            return
        if phase not in ("authorized", "rollback_available"):
            deny("There is no authorized change to claim")
        if not rollback and case["approvals"] != required:
            deny("Every required approver must authorize the same revision")
        case["grant"] = {
            "id": str(uuid4()), "mode": self.mode(scope), "operation": "rollback" if rollback else "correct",
            "expected_revision": event.revision, "rule_id": scope.rule_id,
            "expires_at": min(now + PROOF_MAX_AGE, case["created_at"] + CLAIM_MAX_AGE),
            "result": case["rollback"] if rollback else case["desired"],
        }
        if case["mode"] == "live":
            window_end = self.integrations[scope.id][0].transport.window[1]
            case["grant"]["expires_at"] = min(window_end, case["grant"]["expires_at"],
                                               *(p["observed_at"] + PROOF_MAX_AGE for p in pair))
            case["grant"]["before_marker"] = "applied:" + case["effect_operation"] if rollback else "ready"
        case["status"] = "rolling_back" if rollback else "applying"

    @staticmethod
    def receipt(case, event, now):
        if case["status"] not in ("applying", "rolling_back"):
            deny("No operation is awaiting a receipt")
        grant = case["grant"]
        if (str(event.grant_id) != grant["id"] or event.rule_id != grant["rule_id"]
                or event.previous_revision != grant["expected_revision"]):
            deny("Receipt does not match the claimed operation")
        if event.kind == "uncertain":
            case["status"] = "held"
            case["hold_reason"] = "Writer reported an ambiguous outcome; further changes are blocked"
            return
        if not event.operation or not event.revision or event.revision == event.previous_revision:
            deny("Receipt requires an operation ID and a changed revision")
        case["status"] = "rollback_verifying" if case["status"] == "rolling_back" else "verifying"
        case["effect_revision"] = event.revision
        case["effect_operation"] = event.operation
        case["challenge"] = str(uuid4())
        case["phase_at"] = now
        case["proofs"] = {}

    def event(self, scope, case_id, role, event):
        with self.storage.transaction() as db:
            now = clock()
            case = self.case(db, scope, case_id)
            proof_id = str(event.proof_id) if isinstance(event, Evidence) else None
            if proof_id:
                if db.execute("SELECT seq FROM gcp_pilot_audit WHERE proof_id = ?", (proof_id,)).fetchone():
                    deny("Evidence ID has already been recorded")
                self.proof(case, event, now)
            elif isinstance(event, RevisionEvent):
                self.authorize_or_claim(db, scope, case, role, event, now)
            elif isinstance(event, Cancel):
                if case["status"] not in ("observing", "authorized") or "grant" in case:
                    deny("Only an unclaimed case can be cancelled")
                case["status"] = "cancelled"
            else:
                self.receipt(case, event, now)
            self.audit(db, scope, case_id, role, event.kind,
                       {"event": event.model_dump(mode="json"), "status": case["status"], "grant": case.get("grant")}, proof_id)
            self.save(db, scope, case)
            return case

    @staticmethod
    def save(db, scope, case):
        db.execute("UPDATE gcp_pilot_case SET status = ?, case_data = ? WHERE id = ? AND scope = ?",
                   (case["status"], json.dumps(case), case["id"], scope.id))


@asynccontextmanager
async def lifespan(app: FastAPI):
    config = os.getenv("GCP_PILOT_REHEARSAL_SCOPES")
    app.state.pilot = None
    live_file = os.getenv("GCP_PILOT_LIVE_FILE")
    project = os.getenv("GCP_PILOT_LIVE_PROJECT")
    if live_file or project:
        if os.getenv("EMBER_WORKSPACE_IMAGE") == "1":
            raise ValueError("Standalone live enrollment is disabled in the workspace image")
        if (not live_file or not project or config or os.getenv("GCP_PILOT_REHEARSAL_IO")
                or not (os.getenv("GCP_PILOT_DSN") or os.getenv("GCP_PILOT_STATE"))):
            raise ValueError("Live pilot requires separate enrollment, project confirmation and durable state")
        from .gcp_live import configure
        data = json.loads(Path(live_file).read_text(encoding="utf-8-sig"))
        scope = Scope.model_validate(data.pop("scope"))
        audience = os.environ["GCP_PILOT_AUDIENCE"]
        if not audience.startswith("https://") or audience != data.pop("audience"):
            raise ValueError("Dedicated live audience required")
        integration = configure(data, scope, project, clock, audience)
        path = Path(os.getenv("GCP_PILOT_STATE") or "data/gcp-live.sqlite3")
        path.parent.mkdir(parents=True, exist_ok=True)
        identities = {subject: (scope, role) for role, subject in scope.principals.items()}
        app.state.pilot = (Pilot(Storage(path, os.getenv("GCP_PILOT_DSN")), [scope],
                                 {scope.id: integration}), audience, identities)
    elif config:
        scopes = [Scope.model_validate(item) for item in json.loads(config)]
        audience = os.environ["GCP_PILOT_AUDIENCE"]
        if not audience.strip() or not scopes or len(scopes) != len({scope.id for scope in scopes}):
            raise ValueError("Pilot requires a dedicated audience and unique enrollment")
        identities = {subject: (scope, role) for scope in scopes for role, subject in scope.principals.items()}
        if len(identities) != len(scopes) * len(ROLES):
            raise ValueError("Pilot identities cannot be shared between scopes")
        if len(scopes) != len({(scope.project, scope.rule_id) for scope in scopes}):
            raise ValueError("A control must belong to exactly one pilot scope")
        path = Path(os.getenv("GCP_PILOT_STATE") or "data/gcp-pilot.sqlite3")
        path.parent.mkdir(parents=True, exist_ok=True)
        integrations = io.configure(json.loads(os.getenv("GCP_PILOT_REHEARSAL_IO", "{}")), {scope.id for scope in scopes})
        app.state.pilot = (Pilot(Storage(path, os.getenv("GCP_PILOT_DSN")), scopes, integrations), audience, identities)
    yield


app = FastAPI(title="GCP firewall pilot", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def no_cache(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


def principal(request: Request, auth: HTTPAuthorizationCredentials | None = Depends(bearer)):
    configured = request.app.state.pilot
    if configured is None:
        deny("GCP firewall pilot is disabled", 404)
    if auth is None or len(auth.credentials) > 4096 or not re.fullmatch(
        r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", auth.credentials,
    ):
        deny("Pilot identity required", 401)
    pilot, audience, identities = configured
    try:
        claim = verify_google(auth.credentials, audience)
    except auth_errors.TransportError:
        deny("Identity verification unavailable", 503)
    except (ValueError, auth_errors.GoogleAuthError):
        deny("Invalid pilot identity", 401)
    issued = claim.get("iat")
    if type(issued) is not int or not 0 <= clock() - issued <= 300:
        deny("Pilot credentials must have been issued recently", 401)
    subject = claim.get("sub")
    identity = identities.get(subject) if isinstance(subject, str) else None
    if identity is None:
        deny("Identity is not enrolled", 403)
    _, role = identity
    if role in SERVICE_ROLES and (claim.get("email_verified") is not True
            or not re.fullmatch(r"[a-z0-9-]{1,63}@[a-z0-9-]{1,30}\.iam\.gserviceaccount\.com", str(claim.get("email")))):
        deny("A verified Google service identity is required", 403)
    return pilot, *identity


@app.get("/v1/preflight")
def preflight(auth=Depends(principal)):
    pilot, scope, role = auth
    if pilot.mode(scope) != "live" or role not in ("operator", "writer"):
        deny("Live operator or writer required", 403)
    writer = pilot.integrations[scope.id][0]
    with pilot.storage.transaction(write=False) as db:
        pilot.check_running(db, scope)
    try:
        revision = writer.preflight(scope)
    except (io.Unavailable, io.Conflict):
        deny("Verify project label, IAM, target exclusivity and reviewed policy", 503)
    return {"mode": "live", "project": scope.project, "revision": revision,
            "scope": scope.id, "review": writer.review(), "window_open":
            writer.transport.window[0] <= clock() < writer.transport.window[1]}


@app.post("/v1/cases", status_code=201)
def start_case(auth=Depends(principal)):
    pilot, scope, role = auth
    if role != "requester":
        deny("Requester role required", 403)
    return pilot.start(scope)


@app.get("/v1/cases/{case_id}")
def read_case(case_id: UUID, before: int | None = Query(None, ge=1, le=2**63 - 1), auth=Depends(principal)):
    pilot, scope, _ = auth
    return pilot.get(scope, str(case_id), before)


@app.get("/v1/cases")
def recent_cases(auth=Depends(principal)):
    pilot, scope, _ = auth
    return pilot.recent(scope)


@app.post("/v1/cases/{case_id}/events")
def record_event(case_id: UUID, event: Event, auth=Depends(principal)):
    pilot, scope, role = auth
    allowed = {
        "policy_read": {"policy_verifier"}, "health_read": {"health_verifier"}, "approve": {"security", "owner"},
        "claim": {"writer"}, "receipt": {"writer"}, "uncertain": {"writer"}, "cancel": {"operator"},
    }
    if role not in allowed[event.kind]:
        deny("This identity cannot submit the event", 403)
    if scope.id in pilot.integrations and isinstance(event, (Evidence, Receipt)):
        deny("This scope takes proof and receipts from configured adapters")
    return pilot.event(scope, str(case_id), role, event)


@app.post("/v1/cases/{case_id}/execute")
def execute_case(case_id: UUID, auth=Depends(principal)):
    pilot, scope, role = auth
    if role != "writer":
        deny("Writer role required", 403)
    return pilot.execute(scope, str(case_id))


@app.post("/v1/cases/{case_id}/observe")
def observe_case(case_id: UUID, auth=Depends(principal)):
    pilot, scope, role = auth
    if role not in ("policy_verifier", "health_verifier"):
        deny("Verifier role required", 403)
    return pilot.observe(scope, str(case_id), role)


@app.post("/v1/stop")
def stop_scope(auth=Depends(principal)):
    pilot, scope, role = auth
    if role != "operator":
        deny("Operator role required", 403)
    return pilot.stop(scope)
