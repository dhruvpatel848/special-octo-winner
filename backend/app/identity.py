"""Local password + authenticator sign-in. No runtime identity provider required."""
import base64
import io
import os
import secrets
from . import mailer
import threading
import time
from datetime import datetime, timedelta

import pyotp
import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography.fernet import Fernet
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from qrcode.image.svg import SvgPathImage
from sqlalchemy import JSON, text
from sqlalchemy.orm import Mapped, mapped_column

from .access import BrowserSession, WorkspaceUser, User, access, digest, issue_session
from .events import bus
from .db import AuditEvent, Base, session_scope, utcnow

router = APIRouter(prefix="/api/auth")
hasher = PasswordHasher()
dummy = hasher.hash(secrets.token_urlsafe())
capacity = threading.BoundedSemaphore(3)


class Identity(Base):
    __tablename__ = "email_identities"
    principal: Mapped[str] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(unique=True)
    password: Mapped[str | None]
    otp: Mapped[str | None]
    last_step: Mapped[int] = mapped_column(default=-1)
    backup: Mapped[list] = mapped_column(JSON)
    invite_until: Mapped[datetime | None]
    ticket: Mapped[str | None]
    deadline: Mapped[datetime | None]
    reset: Mapped[str | None]
    reset_until: Mapped[datetime | None]
    version: Mapped[str]


class Limit(Base):
    __tablename__ = "signin_limits"
    key: Mapped[str] = mapped_column(primary_key=True)
    count: Mapped[int]
    expires: Mapped[datetime]


def box():
    return Fernet(os.environ["AEGIS_INTEGRATION_KEY"])


def check_configuration():
    if not access.production:
        return
    with session_scope() as db:
        admin = db.get(Identity, "admin")
        if admin and admin.email != access.admin_email:
            raise RuntimeError("Restore the configured administrator email. Token fallback is disabled.")
        if access.passwords:
            box()
            if not admin:
                db.add(Identity(principal="admin", email=access.admin_email, backup=[], version=secrets.token_hex()))


def authenticated_user(db, name):
    identity = db.get(Identity, name)
    if not identity or not identity.password:
        return None
    if name == "admin" and identity.email == access.admin_email:
        return User(name, "admin", identity.version)
    member = access.managed(db.get(WorkspaceUser, name))
    return User(name, member.role, identity.version) if member else None


def invalidate(db, account):
    account.version = secrets.token_hex()
    account.reset = account.reset_until = account.ticket = account.deadline = None
    db.query(BrowserSession).filter_by(principal=account.principal).delete()


def limit(email, purpose):
    if not access.passwords:
        raise HTTPException(404)
    now = utcnow()
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        db.query(Limit).filter(Limit.expires <= now).delete()
        for name, maximum in (("global", 250), ("account:"+email, 4 if purpose=="mail" else 12)):
            key = digest(purpose + ":" + name)
            row = db.get(Limit, key)
            if not row:
                db.add(Limit(key=key,count=1,expires=now+timedelta(minutes=5)))
            elif row.count >= maximum:
                raise HTTPException(429, "Too many attempts. Try again in five minutes.")
            else:
                row.count += 1


class Address(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3,max_length=100)

    @property
    def address(self):
        return self.email.strip().lower()


class Credentials(Address):
    password: str = Field(min_length=1,max_length=256)
    code: str = Field(min_length=1,max_length=128)


class Reset(Credentials):
    recovery: str = Field(min_length=1,max_length=128)


class Confirm(Address):
    ticket: str = Field(max_length=128)
    code: str = Field(pattern=r"^[0-9]{6}$")


def password_hash(value):
    if len(value)<15 or not value.strip() or len(set(value))<5:
        raise HTTPException(400,"Use at least 15 characters and avoid repeated characters.")
    with capacity:
        return hasher.hash(value)


def account_for(db,email):
    return db.query(Identity).filter_by(email=email).one_or_none()


def denied():
    raise HTTPException(401,"Check your details and use a fresh authenticator code.")


def event(db, account, message):
    db.add(AuditEvent(kind="access",agent=account.principal,message=message))


def verify_otp(account, code):
    totp = pyotp.TOTP(box().decrypt(account.otp.encode()).decode())
    step = int(time.time()) // totp.interval
    for counter in (step,step-1,step+1):
        if counter>account.last_step and secrets.compare_digest(totp.at(counter*totp.interval).encode(),code.strip().encode()):
            account.last_step=counter
            return
    denied()


@router.post("/enroll")
def enroll(body: Credentials):
    limit(body.address,"enroll")
    with session_scope() as db:
        account=account_for(db,body.address)
        if not account or account.password:
            denied()
        if account.principal=="admin":
            expected=access.users["admin"].sha256
        else:
            member=db.get(WorkspaceUser,account.principal)
            if not member or not account.invite_until or account.invite_until<=utcnow():
                denied()
            expected=member.token_hash
        if not expected or not secrets.compare_digest(expected,digest(body.code.strip())):
            denied()
        version=account.version
    secret=pyotp.random_base32()
    ticket=secrets.token_urlsafe(32)
    encoded=password_hash(body.password)
    qr=qrcode.make(pyotp.TOTP(secret).provisioning_uri(body.address,issuer_name="Emberwatch"),image_factory=SvgPathImage)
    out=io.BytesIO()
    qr.save(out)
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        account=account_for(db,body.address)
        if not account or account.version!=version or account.password:
            denied()
        account.otp=box().encrypt(secret.encode()).decode()
        account.ticket=digest(ticket)+":"+encoded
        account.deadline=utcnow()+timedelta(minutes=10)
    return {"secret":secret,"ticket":ticket,"qr":"data:image/svg+xml;base64,"+base64.b64encode(out.getvalue()).decode()}


@router.post("/confirm")
def confirm(body: Confirm, request: Request):
    limit(body.address,"confirm")
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        account=account_for(db,body.address)
        if not account or not account.ticket or account.deadline<=utcnow() or account.password:
            denied()
        proof,hashed=account.ticket.split(":",1)
        if not secrets.compare_digest(proof,digest(body.ticket)):
            denied()
        verify_otp(account,body.code)
        account.password=hashed
        codes=[secrets.token_hex(10) for _ in range(8)]
        account.backup=[digest(c) for c in codes]
        invalidate(db,account)
        if account.principal!="admin":
            member=db.get(WorkspaceUser,account.principal)
            if not member or not member.token_hash:
                denied()
            member.token_hash=digest(secrets.token_urlsafe())
            member.revision+=1
        user=authenticated_user(db,account.principal)
        if not user:
            denied()
        event(db,account,"Password and authenticator enrolled")
    bus.publish("settings",{"reason":"enrollment"})
    return issue_session(request,user,{"codes":codes})


@router.post("/login")
def login(body: Credentials, request: Request):
    limit(body.address,"signin")
    with session_scope() as db:
        account=account_for(db,body.address)
        encoded=account.password if account and account.password else dummy
        version=account.version if account else None
    with capacity:
        try:
            hasher.verify(encoded,body.password)
        except VerificationError:
            denied()
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        account=account_for(db,body.address)
        if not account or account.version!=version:
            denied()
        user=authenticated_user(db,account.principal)
        if not user:
            denied()
        backup=digest(body.code.strip())
        if backup in account.backup:
            account.backup=[c for c in account.backup if c!=backup]
            event(db,account,"Backup code consumed")
        else:
            verify_otp(account,body.code)
        event(db,account,"Multi-factor sign-in")
    return issue_session(request,user)


def send_reset(email):
    if not mailer.current()[0]:
        return
    code=secrets.token_urlsafe(24)
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        account=account_for(db,email)
        if not account or not authenticated_user(db,account.principal):
            return
        account.reset=digest(code)
        account.reset_until=utcnow()+timedelta(minutes=15)
        event(db,account,"Password reset requested")
    mailer.send_account(email, "password recovery",
                        f"Enter this code in Emberwatch within 15 minutes.\n\n{code}\n\nIf you did not request a reset, ignore this message.")


@router.post("/forgot")
def forgot(body: Address, tasks: BackgroundTasks):
    limit(body.address,"mail")
    tasks.add_task(send_reset,body.address)
    return {"mail":bool(mailer.current()[0])}


@router.post("/reset")
def reset(body: Reset):
    limit(body.address,"reset")
    proof=digest(body.recovery.strip())
    encoded=password_hash(body.password)
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        account=account_for(db,body.address)
        if not account or not authenticated_user(db,account.principal):
            denied()
        if proof in account.backup:
            account.backup=[c for c in account.backup if c!=proof]
        elif not account.reset or account.reset_until<=utcnow() or not secrets.compare_digest(account.reset,proof):
            denied()
        verify_otp(account,body.code)
        account.password=encoded
        invalidate(db,account)
        event(db,account,"Password changed and sessions revoked")
    return {"ok":True}
