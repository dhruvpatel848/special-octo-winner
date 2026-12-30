"""Workspace adapter for the existing fenced GCP pilot. No agent or discovery writes."""
import hashlib
import uuid
import hmac
import json
import os
import time
from typing import Annotated

from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request
from google.oauth2.service_account import Credentials
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, ValidationError

from . import gcp_archive, gcp_live, gcp_pilot as pilot, identity, resource_access
from .access import BrowserSession, WorkspaceUser, access, digest
from .config import settings
from .db import Alert, Asset, session_scope
from .defence.storage import Storage
from .gcp_pilot_io import Unavailable, Conflict
from .llm_integrations import _box


def member(request: Request):
    user = getattr(request.state, "user", None)
    if (not access.production or not user or user.role not in ("admin", "operator", "approver")
            or (user.role=="admin" and user.principal.startswith("oidc:"))):
        raise HTTPException(403, "Use an operator, approver or local administrator.")
    return user


router = APIRouter(prefix="/api/enforcement", dependencies=[Depends(member)])


def admin(request: Request):
    user = member(request)
    if user.role != "admin" or resource_access.resolve(user) is not None:
        raise HTTPException(403, "An unrestricted local administrator is required.")
    return user


def storage():
    return Storage(settings.data_dir / "gcp-console.db", None)


def migrate():
    store = storage()
    pilot.Pilot(store, [])
    with store.transaction() as db:
        gcp_archive.migrate(db)
        db.execute("""CREATE TABLE IF NOT EXISTS lifecycle(
            id TEXT PRIMARY KEY, scope TEXT, requester TEXT, reviewer TEXT, version TEXT,
            reason TEXT, expires REAL, status TEXT)""")
        db.execute("CREATE TABLE IF NOT EXISTS retired(id TEXT PRIMARY KEY, decision TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS boundaries(id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        db.execute("DROP TRIGGER IF EXISTS prevent_boundaries_UPDATE")
        db.execute("""CREATE TRIGGER prevent_boundaries_UPDATE BEFORE UPDATE ON boundaries
            WHEN NEW.id != OLD.id OR NOT EXISTS(SELECT 1 FROM retired WHERE id=OLD.id)
            BEGIN SELECT RAISE(ABORT, 'Active boundary is immutable'); END""")
        db.execute("CREATE TABLE IF NOT EXISTS control(id INTEGER PRIMARY KEY, frozen INTEGER NOT NULL)")
        db.execute("INSERT OR IGNORE INTO control VALUES(1,0)")
        db.execute("""CREATE TABLE IF NOT EXISTS journal(
            seq INTEGER PRIMARY KEY, scope TEXT, recorded REAL, actor TEXT, event TEXT, data TEXT, signature TEXT)""")
        db.execute("CREATE INDEX IF NOT EXISTS review_policy_history ON journal(event,scope,seq)")
        db.execute("""CREATE TABLE IF NOT EXISTS review_templates(
            id TEXT PRIMARY KEY, name TEXT NOT NULL, steps TEXT NOT NULL)""")
        db.execute("CREATE TABLE IF NOT EXISTS review_retired(id TEXT PRIMARY KEY)")
        for table in ("journal", "boundaries", "retired", "gcp_pilot_audit", "review_templates", "review_retired"):
            for action in ("UPDATE", "DELETE"):
                db.execute(f"""CREATE TRIGGER IF NOT EXISTS prevent_{table}_{action} BEFORE {action}
                    ON {table} BEGIN SELECT RAISE(ABORT, 'Append-only record'); END""")


def signature(previous, fields):
    encoded = json.dumps([previous, *fields], separators=(",", ":")).encode()
    return hmac.new(os.environ["AEGIS_INTEGRATION_KEY"].encode(), encoded, hashlib.sha256).hexdigest()


def record(db, sid, actor, action, data):
    prev = db.execute("SELECT signature FROM journal ORDER BY seq DESC LIMIT 1").fetchone()
    fields = (sid, time.time(), actor, action, json.dumps(data, sort_keys=True))
    db.execute("INSERT INTO journal VALUES(NULL,?,?,?,?,?,?)",
               (*fields, signature(prev[0] if prev else "", fields)))


def verify_chain(db):
    prior = ""
    for row in db.execute("SELECT * FROM journal ORDER BY seq"):
        if not hmac.compare_digest(signature(prior, tuple(row)[1:-1]), row["signature"]):
            raise HTTPException(409, "Audit integrity failure. Suspend dispatch and investigate.")
        prior = row["signature"]
    return prior


def frozen(db):
    return bool(db.execute("SELECT frozen FROM control WHERE id=1").fetchone()[0])


def dispatch_enabled():
    return os.getenv("EMBER_GCP_DISPATCH") == "authorized-sandbox"


def active_user(db, name, fingerprint=None):
    if name.startswith("oidc:"):
        from . import oidc
        from .db import utcnow
        query = db.query(BrowserSession).filter(BrowserSession.principal==name,
                                                BrowserSession.expires>utcnow())
        if fingerprint:
            query = query.filter_by(fingerprint=fingerprint)
        row = query.order_by(BrowserSession.expires.desc()).first()
        return oidc.validate_session(row,force=True) if row else None
    if access.passwords:
        return identity.authenticated_user(db, name)
    return access.managed(db.get(WorkspaceUser, name))


def allowed(user, asset, view):
    grants = resource_access.resolve(user)
    return grants is None or (asset in grants[1][view] and asset in grants[1]["assets"])


def check_members(plan):
    with session_scope() as db:
        if not (asset := db.get(Asset, plan["asset"])) or not asset.known:
            raise HTTPException(409, "Sync this VM to inventory first.")
        if plan["alert"] and (not (a := db.get(Alert, plan["alert"])) or a.asset_id != asset.id):
            raise HTTPException(409, "Investigation no longer matches the VM.")
        for role, name in plan["members"].items():
            user = active_user(db, name, plan["versions"].get(name))
            view = "remediation" if role == "operator" else "approvals"
            if (not user or user.role != ("operator" if role == "operator" else "approver")
                    or not allowed(user, asset.id, view)
                    or (plan["alert"] and not allowed(user, asset.id, "detections"))
                    or plan["versions"].get(name, user.fingerprint) != user.fingerprint):
                raise HTTPException(409, "Check active accounts, roles and asset permissions. Linked alerts require detection access. Re-enroll changed identities.")
            plan["versions"][name] = user.fingerprint


class Boundary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    account: str = Field(min_length=1, max_length=128)
    revision: int = Field(ge=1)
    project: str = Field(min_length=6, max_length=30)
    instance: str = Field(pattern=r"^[0-9]{1,32}$")
    policy: str = Field(pattern=r"^[0-9]{1,32}$")
    nic: str = Field(max_length=64)
    priority: int
    primary: str = Field(max_length=32)
    fallback: str = Field(max_length=32)
    scope: pilot.Identifier
    ticket: pilot.Identifier
    start: int
    end: int
    operator: str = Field(max_length=100)
    approvers: list[str] = Field(min_length=1, max_length=2)
    accounts: dict[str, str]
    source: str = Field(max_length=254)
    key: SecretStr = Field(min_length=1, max_length=16384)
    alert: str = Field(default="", max_length=256)


class ConsoleScope(pilot.Scope):
    # Local sessions authenticate the named humans. The standalone API's
    # seven Google subject IDs do not apply to this separate ledger.
    principals: dict[str, str]

    def separate_roles(self):
        if set(self.principals) not in ({"operator","security"}, {"operator","security","owner"}):
            raise ValueError("Missing named roles")
        if len(set(self.principals.values())) != len(self.principals) or self.primary_route == self.fallback_route:
            raise ValueError("Separate actors and routes required")
        return self


def build(plan):
    scope = ConsoleScope.model_validate(plan["scope"])
    adapters = gcp_live.configure(plan["integration"], scope, scope.project, time.time, "workspace")
    if plan.get("monitoring"):
        for role, adapter in zip(("policy_project","health_project"), adapters[1:]):
            adapter.transport.monitor_project = plan["monitoring"][role]
    for adapter in adapters:
        adapter.transport.source = Credentials.from_service_account_info({
            "client_email": plan["source"], "private_key": plan["key"],
            "token_uri": "https://oauth2.googleapis.com/token",
        }, scopes=[gcp_live.CLOUD])
    return scope, adapters


def prepare(body):
    from . import gcp_accounts as cloud
    from .connection_http import ConnectionFailure
    try:
        email, key = cloud.parse_key(body.source, body.key.get_secret_value())
        reader = cloud.account_email(body.account, body.revision)
        data = cloud.discover(body.account, body.revision, body.project)
        vm, = [v for v in data["instances"] if v["id"] == body.instance]
        policy, = [p for p in data["policies"] if p["id"] == body.policy]
        nic, = [n for n in vm["interfaces"] if n["name"] == body.nic]
        account, = vm["service_accounts"]
        if (len({reader.lower(), email, account, *body.accounts.values()}) != 6
                or not vm["asset_id"] or policy["networks"] != [nic["network"]]):
            raise HTTPException(409, "Separate all identities, sync the VM and choose a policy specific to its network.")
        rule, = [r for r in policy["rules"] if r["priority"] == body.priority]
        port = int(rule["match"]["layer4Configs"][0]["ports"][0])
        members = {"operator": body.operator, "security": body.approvers[0]}
        if len(body.approvers) == 2:
            members["owner"] = body.approvers[1]
        if len(set(members.values())) != len(members) or body.end <= time.time():
            raise HTTPException(422, "Use distinct actors and a future deadline.")
        scope = dict(id=body.scope, project=body.project, rule_id=body.policy, asset_id=body.instance,
                     service=vm["name"], primary_route="primary", fallback_route="fallback",
                     writer_ref="workspace", policy_revision=policy["fingerprint"], authority_ref=body.ticket,
                     principals=members)
        firewall = dict(policy=policy["name"], network=nic["network"], instance=vm["name"], nic=body.nic,
                        zone=vm["zone"], priority=body.priority, port=port, target_service_account=account,
                        primary_cidr=body.primary, fallback_cidr=body.fallback, rules=policy["rules"])
        plan = dict(scope=scope, source=email, key=key, discovery=body.account, revision=body.revision,
                    asset=vm["asset_id"], members=members, versions={}, alert=body.alert,
                    integration=dict(firewall=firewall, accounts=body.accounts, window=[body.start, body.end],
                                     project_number=str(data["project_number"])))
        check_members(plan)
        with storage().transaction(write=False) as db:
            destination = gcp_archive.status(db)
        if not destination or destination["failed"]:
            raise HTTPException(409, "Configure and verify the locked archive and monitoring projects first.")
        if (destination["owner"] == str(data["project_number"])
                or body.project in (destination["policy_project"], destination["health_project"])):
            raise HTTPException(409, "Keep audit storage and monitoring outside the target project.")
        plan["monitoring"] = {k:destination[k] for k in ("policy_project","health_project")}
        plan["retention"] = {k:destination[k] for k in ("owner","bucket","days")}
        target, adapters = build(plan)
        if adapters[0].preflight(target) != policy["fingerprint"]:
            raise HTTPException(409, "Discovery and writer revisions disagree. Refresh resources.")
        return plan
    except (ConnectionFailure, ValidationError, TypeError, KeyError, ValueError, IndexError, Unavailable, Conflict):
        raise HTTPException(422, "Check service accounts, sandbox label, ready marker, single TCP rule, private ranges and window.") from None


def public(plan):
    return {k: v for k, v in plan.items() if k not in ("key", "versions")}


def decrypt(row):
    try:
        plan = json.loads(_box().decrypt(row["payload"].encode()))
        if plan["scope"]["id"] != row["id"]:
            raise InvalidToken
        return plan
    except InvalidToken:
        raise HTTPException(503, "Cannot decrypt boundary. Restore the original integration key.") from None


def visible(plan, user):
    if user.role == "admin":
        return resource_access.resolve(user) is None
    return (not plan.get("retired") and user.principal in plan["members"].values()
            and (not plan["alert"] or allowed(user, plan["asset"], "detections"))
            and plan["versions"].get(user.principal) == user.fingerprint
            and allowed(user, plan["asset"], "approvals" if user.role == "approver" else "remediation"))


ReviewItem = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]


class Checklist(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=64)
    steps: list[ReviewItem] = Field(min_length=1, max_length=12)


def current_templates(db):
    return [{"id":row["id"], "name":row["name"], "steps":json.loads(row["steps"])}
            for row in db.execute("""SELECT * FROM review_templates
                WHERE id NOT IN (SELECT id FROM review_retired) ORDER BY name COLLATE NOCASE""")]


def signed_template(db, template_id):
    template = next((t for t in current_templates(db) if t["id"] == template_id), None)
    if not template:
        raise HTTPException(409, "Checklist unavailable. Refresh and choose an active checklist.")
    entry = db.execute("""SELECT event, data FROM journal WHERE event IN ('template_created','template_retired')
                          AND json_extract(data, '$.id')=? ORDER BY seq DESC LIMIT 1""", (template_id,)).fetchone()
    if not entry or entry["event"] != "template_created" or json.loads(entry["data"]) != template:
        raise HTTPException(409, "Checklist differs from its signed record. Review the journal.")
    return template


class ReviewPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scope: pilot.Identifier
    version: int = Field(ge=0)
    template_id: str = Field(max_length=36)
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=8, max_length=240)]


def review_policy(db, scope):
    # The append-only journal is the single source of truth. A cleared requirement
    # still has a distinct revision so old clients cannot unknowingly submit.
    row = db.execute("""SELECT data FROM journal WHERE event='review_policy' AND scope=?
                        ORDER BY seq DESC LIMIT 1""", (scope,)).fetchone()
    if not row:
        return {"version": 0, "template_id": ""}
    data = json.loads(row[0])
    return {"version": data["version"], "template_id": data["template_id"]}


@router.post("/review-policy")
def set_review_policy(body: ReviewPolicy, request: Request):
    actor = admin(request)
    if not body.reason.isprintable():
        raise HTTPException(422, "Give a single-line reason for changing the requirement.")
    with storage().transaction() as db:
        verify_chain(db)
        row = db.execute("""SELECT b.*, s.stopped FROM boundaries b JOIN gcp_pilot_scope s ON s.id=b.id
                            WHERE b.id=?""", (body.scope,)).fetchone()
        if not row or frozen(db) or row["stopped"] or decrypt(row).get("retired"):
            raise HTTPException(409, "Choose an active registered boundary.")
        if db.execute("SELECT 1 FROM gcp_pilot_case WHERE scope=? AND status != 'cancelled'",
                      (body.scope,)).fetchone():
            raise HTTPException(409, "Review requirements are locked once a change is requested unless cancelled.")
        current = review_policy(db, body.scope)
        if current["version"] != body.version or current["template_id"] == body.template_id:
            raise HTTPException(409, "Refresh and review the current checklist policy before changing it.")
        if body.template_id:
            signed_template(db, body.template_id)
        updated = {"version": body.version + 1, "template_id": body.template_id}
        record(db, body.scope, actor.principal, "review_policy",
               {**updated, "previous": current["template_id"], "reason": body.reason})
        return updated


@router.post("/templates")
def create_template(body: Checklist, request: Request):
    actor = admin(request)
    if any(not value.isprintable() for value in [body.name, *body.steps]):
        raise HTTPException(422, "Use one line of visible text per step and name.")
    if len({item.casefold() for item in body.steps}) != len(body.steps):
        raise HTTPException(422, "Each step must be distinct.")
    template = {"id":str(uuid.uuid4()), **body.model_dump()}
    with storage().transaction() as db:
        verify_chain(db)
        current = current_templates(db)
        if len(current) >= 50 or any(t["name"].casefold() == body.name.casefold() for t in current):
            raise HTTPException(409, "Choose a unique name and keep at most 50 active checklists.")
        db.execute("INSERT INTO review_templates VALUES(?,?,?)",
                   (template["id"], body.name, json.dumps(body.steps)))
        record(db, "", actor.principal, "template_created", template)
    return template


@router.post("/templates/{template_id}/retire")
def retire_template(template_id: str, request: Request):
    actor = admin(request)
    with storage().transaction() as db:
        verify_chain(db)
        if not any(t["id"] == template_id for t in current_templates(db)):
            raise HTTPException(409, "Checklist unavailable. Refresh the template list.")
        for row in db.execute("SELECT id FROM boundaries WHERE id NOT IN (SELECT id FROM retired)"):
            if review_policy(db, row["id"])["template_id"] == template_id:
                raise HTTPException(409, "A boundary requires this checklist. Change its policy or retire that boundary first.")
        db.execute("INSERT INTO review_retired VALUES(?)", (template_id,))
        record(db, "", actor.principal, "template_retired", {"id":template_id})
    return {"retired":template_id}


class ReviewDecision(pilot.RevisionEvent):
    attested: list[ReviewItem] = Field(max_length=12)


class ConsolePilot(pilot.Pilot):
    def prepare_case(self, db, case):
        # Called after chain verification inside the transaction that opens
        # the case. Policy updates and retirements cannot race this check.
        policy = review_policy(db, self.scope.id)
        if self.policy_version != policy["version"] or (
                policy["template_id"] and self.template_id != policy["template_id"]):
            raise HTTPException(409, "Refresh and confirm this boundary's current checklist requirement.")
        case["review_policy"] = policy
        if self.template_id:
            case["checklist"] = signed_template(db, self.template_id)
        return case

    def save(self, db, scope, case):
        super().save(db, scope, case)
        if case["status"] in ("verifying", "rollback_verifying") and not case["proofs"]:
            record(db,scope.id,self.actor,"observation_required",case)

    def before_reservation(self, scope):
        if not dispatch_enabled():
            raise HTTPException(409,"Live dispatch disabled.")
        with self.storage.transaction(write=False) as db:
            dest = gcp_archive.status(db)
            if (not dest or not self.plan.get("retention") or not self.plan.get("monitoring")
                    or any(dest[k] != v for k,v in {**self.plan["monitoring"],**self.plan["retention"]}.items())):
                raise HTTPException(409, "Pinned evidence destination changed.")
        require_archive()

    def __init__(self, plan, request, template_id="", policy_version=0):
        self.template_id = template_id
        self.policy_version = policy_version
        self.plan = plan
        self.request = request
        self.actor = request.state.principal
        self.scope, adapters = build(plan)
        self.approval_roles = tuple(k for k in plan["members"] if k != "operator")
        super().__init__(storage(), [self.scope], {self.scope.id: adapters})

    def dispatch_allowed(self, scope):
        try:
            if not self.plan.get("monitoring"):
                return False
            user = access.authenticate(self.request)
            if (user is None or user != self.request.state.user or user.role != "operator"
                    or user.principal != self.plan["members"]["operator"]):
                return False
            check_members(self.plan)
            from .gcp_accounts import account_email
            account_email(self.plan["discovery"], self.plan["revision"])
            return True
        except HTTPException:
            return False

    def verify_pair(self, cid):
        with self.storage.transaction(write=False) as db:
            before = self.case(db, self.scope, cid)
        _, policy, health = self.integrations[self.scope.id]
        try:
            proofs = (pilot.PolicyRead.model_validate(policy.proof(before,pilot.clock())),
                      pilot.HealthRead.model_validate(health.proof(before,pilot.clock())))
        except (Unavailable,Conflict,ValidationError):
            raise HTTPException(503, "Check independent Monitoring samples and effective policy. Neither sample was saved.") from None
        with self.storage.transaction() as db:
            case = self.case(db,self.scope,cid)
            if case != before:
                raise HTTPException(409, "Case changed. Refresh and verify again.")
            if proofs[0].revision != proofs[1].revision:
                raise HTTPException(409, "The two sources report different revisions.")
            # Do not combine a new observation with one from a previous pair.
            old = case["proofs"]
            case["proofs"] = {}
            for event,role in zip(proofs, ("policy_verifier","health_verifier")):
                proof_id = str(event.proof_id)
                if (event.observed_at <= old.get(event.kind,{}).get("observed_at",0)
                        or db.execute("SELECT 1 FROM gcp_pilot_audit WHERE proof_id=?", (proof_id,)).fetchone()):
                    raise HTTPException(409,"Wait for newer samples from both sources.")
                self.proof(case,event,pilot.clock())
                self.audit(db,self.scope,cid,role,event.kind,
                           {"event":event.model_dump(mode="json"),"status":case["status"]}, proof_id)
            self.save(db,self.scope,case)
            return case

    def audit(self, db, scope, case_id, role, kind, detail, proof_id=None):
        db.execute("""INSERT INTO gcp_pilot_audit(scope,case_id,kind,subject,at,detail,proof_id)
                      VALUES(?,?,?,?,?,?,?)""", (scope.id,case_id,kind,self.actor,time.time(),json.dumps(detail),proof_id))
        record(db, scope.id, self.actor, kind, {"case":case_id, "role":role, **detail})

    def check_running(self, db, scope):
        super().check_running(db, scope)
        if frozen(db):
            raise HTTPException(409, "Emergency stop is active.")
        verify_chain(db)

    def proof(self, case, event, now):
        if case["status"] in ("observing", "authorized") and event.revision != self.scope.policy_revision:
            raise HTTPException(409, "The approved baseline has changed. Discard this request.")
        super().proof(case, event, now)

    def authorize_or_claim(self, db, scope, case, role, event, now):
        if not self.plan.get("monitoring"):
            raise HTTPException(409, "Legacy scope lacks independent monitoring.")
        opened = db.execute("""SELECT detail FROM gcp_pilot_audit
            WHERE scope=? AND case_id=? AND kind='opened'""", (scope.id, case["id"])).fetchone()
        original = json.loads(opened[0]) if opened else {}
        if (not opened or original.get("checklist") != case.get("checklist")
                or original.get("review_policy") != case.get("review_policy")):
            raise HTTPException(409, "Review requirements differ from the original request.")
        if event.kind == "approve" and getattr(event, "attested", []) != case.get("checklist", {}).get("steps", []):
            raise HTTPException(409, "Review and confirm every checklist step for this request.")
        check_members(self.plan)
        super().authorize_or_claim(db, scope, case, role, event, now)
        if event.kind == "claim":
            firewall = self.integrations[scope.id][0].firewall
            rollback = case["grant"]["operation"] == "rollback"
            self.audit(db, scope, case["id"], role, "snapshot", {
                "version": 2 if rollback else 1, "revision": event.revision,
                "before": firewall.expected(firewall.primary_cidr if rollback else "0.0.0.0/0"),
                "after": firewall.expected(firewall.fallback_cidr if rollback else firewall.primary_cidr),
                "recovery": firewall.expected(firewall.fallback_cidr)})


def require_archive():
    try:
        gcp_archive.flush(storage(), verify_chain, force=True)
    except Unavailable:
        raise HTTPException(503, "Check archive access, locked retention and journal continuity. Retry after reconciliation.") from None


@router.post("/archive")
def enroll_archive(body: gcp_archive.Destination, request: Request):
    user = admin(request)
    if body.policy_project == body.health_project:
        raise HTTPException(422, "Separate the two monitoring projects.")
    try:
        bucket = gcp_archive.Bucket(body)
        if bucket.read(1) is not None:
            raise Unavailable("Archive occupied")
    except Exception:
        raise HTTPException(409, "Use an empty private bucket with locked retention and verify workload identity access.") from None
    with storage().transaction() as db:
        if gcp_archive.status(db):
            raise HTTPException(409,"Destination already pinned.")
        db.execute("INSERT INTO archive(id,config,owner) VALUES(1,?,?)", (body.model_dump_json(),bucket.owner))
        record(db,"",user.principal,"archive_pinned",body.model_dump())
    require_archive()
    return {"verified":True}


@router.post("/archive/check")
def check_archive(request: Request):
    user = admin(request)
    with storage().transaction() as db:
        record(db,"",user.principal,"archive_check",{})
    require_archive()
    return {"verified":True}


@router.post("/preview")
def preview(body: Boundary, request: Request):
    actor = admin(request)
    plan = prepare(body)
    with storage().transaction() as db:
        record(db, "", actor.principal, "dry_run", public(plan))
    return {"review": public(plan), "digest": digest(json.dumps(plan, sort_keys=True))}


class Registration(BaseModel):
    boundary: Boundary
    digest: str = Field(min_length=64, max_length=64)


@router.post("/register")
def register(body: Registration, request: Request):
    actor = admin(request)
    plan = prepare(body.boundary)
    if not hmac.compare_digest(digest(json.dumps(plan, sort_keys=True)), body.digest):
        raise HTTPException(409, "Scope changed. Repeat the dry run.")
    sid = plan["scope"]["id"]
    with storage().transaction() as db:
        if frozen(db):
            raise HTTPException(409, "Emergency stop is active.")
        if db.execute("SELECT id FROM boundaries WHERE id=?", (sid,)).fetchone():
            raise HTTPException(409, "Scope already registered.")
        for row in db.execute("SELECT * FROM boundaries WHERE id NOT IN (SELECT id FROM retired)"):
            old = decrypt(row)
            if (old["scope"]["project"], old["scope"]["rule_id"]) == (plan["scope"]["project"], plan["scope"]["rule_id"]):
                raise HTTPException(409, "This policy already belongs to a registered scope.")
        db.execute("INSERT INTO boundaries VALUES(?,?)", (sid, _box().encrypt(json.dumps(plan).encode()).decode()))
        record(db, sid, actor.principal, "registered", public(plan))
        # Bind in the same commit so a concurrent global stop sees every policy.
        db.execute("INSERT INTO gcp_pilot_scope(id,target,binding) VALUES(?,?,?)",
                   (sid, plan["scope"]["project"] + "/" + plan["scope"]["rule_id"], json.dumps(plan["scope"],sort_keys=True)))
    return {"id":sid}


@router.get("")
def state(request: Request):
    actor = member(request)
    choices = []
    can_manage = actor.role == "admin" and resource_access.resolve(actor) is None
    if can_manage:
        with session_scope() as db:
            choices = [{"name": u.principal, "role": u.role} for u in db.query(WorkspaceUser)
                       if u.role in ("approver","operator") and active_user(db,u.principal)]
            from . import oidc
            from .db import utcnow
            choices.extend({"name":name,"role":role} for name,role in db.query(
                BrowserSession.principal,oidc.Grant.role).join(oidc.Grant,oidc.Grant.key==BrowserSession.digest)
                .filter(BrowserSession.expires>utcnow(),oidc.Grant.role.in_(("operator","approver"))).distinct())
    with storage().transaction(write=False) as db:
        scopes = []
        for row in db.execute("SELECT * FROM boundaries ORDER BY rowid DESC"):
            plan = decrypt(row)
            if not visible(plan, actor):
                continue
            item = db.execute("SELECT case_data FROM gcp_pilot_case WHERE scope=? ORDER BY rowid DESC LIMIT 1",
                              (row["id"],)).fetchone()
            stopped = db.execute("SELECT stopped FROM gcp_pilot_scope WHERE id=?", (row["id"],)).fetchone()[0]
            scopes.append({"review":public(plan), "case":json.loads(item[0]) if item else None,
                           "policy":review_policy(db, row["id"]), "stopped":bool(stopped)})
        pending = [dict(r) for r in db.execute("""SELECT id,scope,requester,reviewer,reason,expires
            FROM lifecycle WHERE status='pending' AND expires>? AND (requester=? OR reviewer=?)""",
            (time.time(),actor.principal,actor.principal))]
        if actor.role=="approver":
            pending=[item for item in pending if lifecycle_access(actor, decrypt(db.execute(
                "SELECT * FROM boundaries WHERE id=?",(item["scope"],)).fetchone()) if item["scope"] else None)]
        return {"frozen":frozen(db), "scopes":scopes, "choices":choices, "pending":pending,
                "templates":current_templates(db) if can_manage or (actor.role=="operator" and scopes) else [],
                "can_manage":can_manage,
                "live":dispatch_enabled(),
                "archive":gcp_archive.status(db) if can_manage else None}


@router.get("/audit")
def history(request: Request, scope: str = "", before: int = 2**63-1):
    actor = member(request)
    with storage().transaction(write=False) as db:
        if scope:
            row = db.execute("SELECT * FROM boundaries WHERE id=?", (scope,)).fetchone()
            if not row or not visible(decrypt(row), actor):
                raise HTTPException(403, "Scope unavailable.")
        else:
            admin(request)
        head = verify_chain(db)
        rows = db.execute("""SELECT * FROM journal WHERE (scope=? OR ?='') AND seq<?
                             ORDER BY seq DESC LIMIT 51""", (scope,scope,before)).fetchall()
        return {"head":head, "events":[{**dict(r),"data":json.loads(r["data"])} for r in rows[:50]],
                "before":rows[49]["seq"] if len(rows)>50 else None}


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scope: pilot.Identifier
    action: str = Field(pattern="^(request|approve|reject|verify|execute|recover|retry|reconcile|fence)$")
    case_id: str = Field(default="", max_length=36)
    revision: str = Field(default="", max_length=128)
    confirm: str = Field(default="", max_length=100)
    reason: str = Field(default="", max_length=240)
    template_id: str = Field(default="", max_length=36)
    policy_version: int = Field(default=0, ge=0)
    attested: list[ReviewItem] = Field(default_factory=list, max_length=12)


@router.post("/step")
def step(body: Step, request: Request):
    actor = member(request)
    sid = body.scope
    with storage().transaction(write=False) as db:
        row = db.execute("SELECT * FROM boundaries WHERE id=?", (sid,)).fetchone()
        if not row or not visible(plan := decrypt(row), actor):
            raise HTTPException(403, "No assigned enforcement boundary.")
    action = body.action
    if plan.get("retired") or (action in ("execute","recover","retry","fence") and not dispatch_enabled()):
        raise HTTPException(409,"Boundary retired or live dispatch disabled.")
    role = next((r for r,n in plan["members"].items() if n == actor.principal), None)
    if action == "fence":
        admin(request)
    elif action in ("approve","reject"):
        if role not in ("security","owner") or actor.role != "approver":
            raise HTTPException(403,"Named approver required.")
    elif role != "operator" or actor.role != "operator":
        raise HTTPException(403,"Named operator required.")
    if (body.template_id and action != "request") or (body.attested and action != "approve"):
        raise HTTPException(422, "Select a checklist on request and attest only when approving.")
    runner = ConsolePilot(plan, request, body.template_id, body.policy_version)
    scope = runner.scope
    cid = body.case_id
    with runner.storage.transaction() as db:
        record(db,sid,actor.principal,"intent",{"action":action,"case":cid})
        if action == "fence":
            if not frozen(db):
                raise HTTPException(409,"Stop all dispatch first.")
        elif action != "request":
            case = runner.case(db,scope,cid)
            if action not in ("reconcile","verify","reject"):
                runner.check_running(db, scope)
    if action == "fence":
        return runner.stop(scope)
    if action == "request":
        check_members(plan)
        return runner.start(scope)
    if action == "verify":
        return runner.verify_pair(cid)
    if action == "reject":
        if not body.reason.strip():
            raise HTTPException(422,"Enter the reason for rejection.")
        return runner.event(scope,cid,role,pilot.Cancel(kind="cancel",reason=body.reason))
    if action in ("retry","reconcile"):
        if not case.get("grant"):
            raise HTTPException(409,"No reserved dispatch to reconcile.")
        reserved = case.get("dispatch_grant") == case["grant"]["id"]
        if reserved != (action=="reconcile") or (not reserved and body.confirm != scope.project):
            raise HTTPException(409,"Refresh and confirm the current dispatch state.")
        return runner.execute(scope,cid,read_only=reserved)
    if body.confirm != scope.project:
        raise HTTPException(409,"Confirm the exact project ID.")
    try:
        if action == "approve":
            event = ReviewDecision(kind="approve", revision=body.revision, confirm_project=body.confirm,
                                   attested=body.attested)
        else:
            event = pilot.RevisionEvent(kind="claim", revision=body.revision, confirm_project=body.confirm)
    except ValidationError:
        raise HTTPException(422, "Provide the reviewed policy revision and project.") from None
    if action=="approve":
        return runner.event(scope,cid,role,event)
    if case["status"] != ("rollback_available" if action=="recover" else "authorized"):
        raise HTTPException(409,"Action does not match current phase.")
    require_archive()
    runner.event(scope,cid,"writer",event)
    return runner.execute(scope,cid)


class Control(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    confirm: str
    reason: str = Field(min_length=1,max_length=240)


@router.post("/stop")
def stop(body: Control, request: Request):
    actor = admin(request)
    if body.confirm != "STOP":
        raise HTTPException(409,"Type STOP to freeze enforcement.")
    pending = []
    with storage().transaction() as db:
        db.execute("UPDATE control SET frozen=1")
        db.execute("UPDATE lifecycle SET status='superseded' WHERE status='pending'")
        db.execute("UPDATE gcp_pilot_scope SET stopped=1")
        for row in db.execute("SELECT * FROM gcp_pilot_case").fetchall():
            case = json.loads(row["case_data"])
            if case["status"] in pilot.TERMINAL:
                continue
            if case.get("dispatch_grant"):
                pending.append(case["scope"])
                continue
            case.update(status="cancelled", reason="global stop")
            db.execute("UPDATE gcp_pilot_case SET status='cancelled',case_data=? WHERE id=?",
                       (json.dumps(case),case["id"]))
            record(db,case["scope"],actor.principal,"cancelled",{"case":case["id"]})
        record(db,"",actor.principal,"global_stop",{"reason":body.reason,"inspect":pending})
    failed = []
    for sid in set(pending):
        try:
            step(Step(scope=sid,action="fence"),request)
        except Exception:
            failed.append(sid)
    return {"stopped":True,"inspect":pending,"unconfirmed":failed}


class Retirement(BaseModel):
    model_config = ConfigDict(extra="forbid",str_strip_whitespace=True)
    scope: str = Field(max_length=128)
    reviewer: str = Field(min_length=1,max_length=100)
    reason: str = Field(min_length=8,max_length=240)


def lifecycle_target(db, sid):
    if not sid:
        if not frozen(db) or db.execute("SELECT 1 FROM boundaries WHERE id NOT IN (SELECT id FROM retired)").fetchone():
            raise HTTPException(409,"Freeze dispatch and retire all boundaries before recovery.")
        return None
    row = db.execute("SELECT * FROM boundaries WHERE id=? AND id NOT IN (SELECT id FROM retired)",(sid,)).fetchone()
    if not row:
        raise HTTPException(409,"No active boundary.")
    for item in db.execute("SELECT status FROM gcp_pilot_case WHERE scope=?",(sid,)):
        if item[0] not in pilot.TERMINAL:
            raise HTTPException(409,"Reject pending work or reconcile and verify outstanding changes first.")
    return decrypt(row)


def lifecycle_access(user, plan):
    if not user or user.role!="approver":
        return False
    if plan:
        return allowed(user,plan["asset"],"approvals")
    return resource_access.resolve(user) is None and not user.principal.startswith("oidc:")


@router.post("/lifecycle")
def propose(body: Retirement, request: Request):
    actor = admin(request)
    with session_scope() as session:
        reviewer = active_user(session,body.reviewer)
    key = str(uuid.uuid4())
    with storage().transaction() as db:
        plan = lifecycle_target(db,body.scope)
        if not lifecycle_access(reviewer,plan) or body.reviewer==actor.principal:
            raise HTTPException(409,"Use a distinct eligible approver. Stop recovery requires an unrestricted local approver.")
        db.execute("UPDATE lifecycle SET status='superseded' WHERE scope=? AND status='pending'",(body.scope,))
        db.execute("INSERT INTO lifecycle VALUES(?,?,?,?,?,?,?,'pending')",
                   (key,body.scope,actor.principal,body.reviewer,reviewer.fingerprint,body.reason,time.time()+900))
        record(db,body.scope,actor.principal,"lifecycle_requested",{"id":key,**body.model_dump()})
    return {"id":key}


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid",strict=True)
    id: str
    approve: bool
    confirm: str


@router.post("/lifecycle/decide")
def decide(body: Decision, request: Request):
    actor = member(request)
    if actor.role!="approver":
        raise HTTPException(403,"Independent approver required.")
    def check(db):
        row = db.execute("SELECT * FROM lifecycle WHERE id=? AND status='pending'",(body.id,)).fetchone()
        if (not row or row["reviewer"]!=actor.principal or row["version"]!=actor.fingerprint
                or row["requester"]==actor.principal or time.time()>=row["expires"]):
            raise HTTPException(403,"No current assignment.")
        sid = row["scope"]
        plan = lifecycle_target(db,sid)
        if not lifecycle_access(actor,plan) or body.confirm!=(sid or "REARM"):
            raise HTTPException(409,"Check the assignment and confirmation.")
        return sid,plan
    with storage().transaction() as db:
        sid,_ = check(db)
        record(db,sid,actor.principal,"lifecycle_review",body.model_dump())
        if not body.approve:
            db.execute("UPDATE lifecycle SET status='rejected' WHERE id=?",(body.id,))
            return {"status":"rejected"}
    require_archive()
    if access.authenticate(request)!=actor:
        raise HTTPException(403,"Session changed during review.")
    with storage().transaction() as db:
        sid,plan = check(db)
        if plan:
            db.execute("INSERT INTO retired VALUES(?,?)",(sid,body.id))
            db.execute("UPDATE gcp_pilot_scope SET stopped=1,target=? WHERE id=?",("retired:"+sid,sid))
            plan.pop("key",None)
            plan["retired"]=True
            db.execute("UPDATE boundaries SET payload=? WHERE id=?",(_box().encrypt(json.dumps(plan).encode()).decode(),sid))
            result="retired"
        else:
            db.execute("UPDATE control SET frozen=0")
            result="rearmed"
        db.execute("UPDATE lifecycle SET status=? WHERE id=?",(result,body.id))
        record(db,sid,actor.principal,result,{"id":body.id})
    return {"status":result}
