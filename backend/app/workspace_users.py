"""Manage named workspace identities without editing the bootstrap configuration."""
import secrets
from datetime import timedelta
from email_validator import validate_email, EmailNotValidError
from .mailer import send_account
from .identity import Identity, invalidate, utcnow
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from .access import BrowserSession, WorkspaceUser, access, digest
from .db import AuditEvent, session_scope
from .events import bus

router = APIRouter(prefix="/api/users")
Role = Literal["viewer", "operator", "approver"]


class Enrollment(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    principal: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.@+-]{0,99}$")
    role: Role


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    revision: int = Field(ge=1)
    action: Literal["role", "rotate", "disable", "enable"]
    role: Role | None = None


def admin(request):
    user = getattr(request.state, "user", None)
    if not access.production or not user or user.role != "admin":
        raise HTTPException(403, "Administrator access required.")
    return user.principal


def reserved(name):
    return name == access.admin_email or any(name == key.lower() for key in access.users)


def public(row):
    return {"principal": row.principal, "role": row.role, "enabled": bool(row.token_hash),
            "revision": row.revision, "configured": False}


@router.get("")
def directory(request: Request):
    admin(request)
    entries = [{"principal": u.principal, "role": u.role, "enabled": True, "configured": True}
               for u in access.users.values()]
    with session_scope() as db:
        users = [public(row) for row in db.query(WorkspaceUser).order_by(WorkspaceUser.principal)
                 if not reserved(row.principal)]
        if access.passwords:
            active = set(db.scalars(db.query(Identity.principal).filter(Identity.password.isnot(None)).statement))
            for item in users:
                item["enrolled"] = item["principal"] in active
            entries = [{"principal":access.admin_email,"role":"admin","enabled":True,"configured":True}]
        return entries + users


def log_change(db, actor, row, action, previous=None):
    event = AuditEvent(kind="access", agent=actor, message=f"Workspace user {row.principal} · {action}",
                       data={"principal": row.principal, "operation": action, "role": row.role,
                             "previous_role": previous, "revision": row.revision})
    db.add(event)
    db.flush()
    return event.to_dict()


@router.post("")
def create(body: Enrollment, request: Request):
    actor = admin(request)
    name = body.principal.lower()
    if access.passwords:
        try:
            name = validate_email(name, check_deliverability=False).normalized.lower()
        except EmailNotValidError:
            raise HTTPException(422, "Enter a valid workspace email address.")
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        if reserved(name) or db.get(WorkspaceUser, name):
            raise HTTPException(409, "That account name is already in use.")
        token = secrets.token_urlsafe(40)
        row = WorkspaceUser(principal=name, role=body.role, token_hash=digest(token), revision=1)
        db.add(row)
        if access.passwords:
            db.add(Identity(principal=name,email=name,version=secrets.token_hex(),backup=[],
                            invite_until=utcnow()+timedelta(hours=24)))
        event = log_change(db, actor, row, "created")
    bus.publish("audit", event)
    bus.publish("settings",{"reason":"accounts"})
    return invitation(row, token)


@router.post("/{name}")
def update(name: str, body: Change, request: Request):
    actor = admin(request)
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        if reserved(name.lower()):
            raise HTTPException(403, "Deployment accounts are managed outside the workspace.")
        row = db.get(WorkspaceUser, name)
        if not row:
            raise HTTPException(404, "Account not found.")
        if row.revision != body.revision:
            raise HTTPException(409, "This account changed. Refresh and try again.")
        action, previous, token = body.action, row.role, None
        if (action == "role") != (body.role is not None):
            raise HTTPException(422, "Supply a role only for role changes.")
        if (action == "enable") == bool(row.token_hash):
            raise HTTPException(409, "Action unavailable for this account state.")
        if action == "role":
            if body.role == previous:
                raise HTTPException(409, "Role is unchanged.")
            row.role = body.role
        identity = db.get(Identity,name) if access.passwords else None
        if action == "disable":
            row.token_hash = None
        elif not access.passwords or action != "role":
            token = secrets.token_urlsafe(40)
            row.token_hash = digest(token)
        if access.passwords:
            if not identity and token:
                try:
                    validate_email(name,check_deliverability=False)
                except EmailNotValidError:
                    raise HTTPException(422, "Create a new account with an email address instead.")
                identity=Identity(principal=name,email=name,backup=[],version=secrets.token_hex())
                db.add(identity)
            if identity:
                invalidate(db,identity)
                if token:
                    identity.password=identity.otp=None
                    identity.last_step=-1
                    identity.backup=[]
                    identity.invite_until=utcnow()+timedelta(hours=24)
        row.revision += 1
        db.query(BrowserSession).filter_by(principal=name).delete()
        event = log_change(db, actor, row, action, previous)
    bus.publish("audit", event)
    bus.publish("settings",{"reason":"accounts"})
    return invitation(row, token)


def invitation(row, token):
    result = {**public(row), "token": token}
    if access.passwords and token:
        result["delivery"] = send_account(row.principal, "account activation",
            f"Open {access.origin} and select Activate account. Use this code within 24 hours.\n\n{token}\n\n"
            "Set a password and pair your authenticator. Never share this code.")
        if result["delivery"] == "accepted":
            result["token"] = None
    return result
