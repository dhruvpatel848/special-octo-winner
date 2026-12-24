"""Workspace SMTP. Only a successful delivery test may replace the active relay."""
import os
import smtplib
import ssl
from email.message import EmailMessage
from typing import Literal

from cryptography.fernet import Fernet
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr
from sqlalchemy import text
from sqlalchemy.orm import Mapped, mapped_column

from .access import access
from .db import AuditEvent, Base, session_scope, utcnow
from .events import bus

router = APIRouter(prefix="/api/integrations/smtp")


class Relay(Base):
    __tablename__ = "workspace_smtp"
    id: Mapped[int] = mapped_column(primary_key=True)
    revision: Mapped[int]
    config: Mapped[str | None]
    tested: Mapped[str | None]


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0)
    host: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
    port: int = Field(ge=1, le=65535)
    sender: EmailStr
    security: Literal["starttls", "tls"]
    username: str = Field(default="", max_length=256)
    password: SecretStr = SecretStr("")


def cipher():
    return Fernet(os.environ["AEGIS_INTEGRATION_KEY"])


def current():
    with session_scope() as db:
        row = db.get(Relay, 1)
        if row:
            return (Settings.model_validate_json(cipher().decrypt(row.config.encode())) if row.config else None,
                    row.revision, row.tested)
    if os.getenv("EMBER_SMTP_HOST"):
        return Settings(revision=0, host=os.environ["EMBER_SMTP_HOST"], port=int(os.getenv("EMBER_SMTP_PORT") or 587),
                        sender=os.environ["EMBER_SMTP_FROM"], security="starttls",
                        username=os.getenv("EMBER_SMTP_USER", ""), password=os.getenv("EMBER_SMTP_PASSWORD", "")), 0, None
    return None, 0, None


def deliver(config, recipient, subject, body):
    message = EmailMessage()
    message["From"] = str(config.sender)
    message["To"] = recipient
    message["Subject"] = "Emberwatch " + subject
    message.set_content(body)
    context = ssl.create_default_context()
    implicit = config.security == "tls"
    client = smtplib.SMTP_SSL if implicit else smtplib.SMTP
    with client(config.host, config.port, timeout=10, **({"context": context} if implicit else {})) as smtp:
        if not implicit:
            smtp.starttls(context=context)
        if config.username:
            smtp.login(config.username, config.password.get_secret_value())
        smtp.send_message(message)


def send_account(email, subject, body):
    try:
        config, _, _ = current()
        if not config:
            return "disabled"
        deliver(config, email, subject, body)
        result = "accepted"
    except (OSError, ValueError, KeyError, smtplib.SMTPException):
        result = "failed"
    with session_scope() as db:
        db.add(AuditEvent(kind="access", agent=email, message=f"{subject} email {result}"))
    return result


def admin(request):
    user = getattr(request.state, "user", None)
    if not access.passwords or not user or user.role != "admin":
        raise HTTPException(403, "Workspace administrator required.")


@router.get("")
def read(request: Request):
    admin(request)
    config, revision, tested = current()
    return {**(config.model_dump(exclude={"password"}) if config else {}),
            "revision": revision, "tested": tested, "enabled": bool(config), "recipient": access.admin_email}


def save(revision, config=None):
    with session_scope() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        row = db.get(Relay, 1)
        if revision != (row.revision if row else 0):
            raise HTTPException(409, "Mail settings changed. Refresh and try again.")
        if not row:
            row = Relay(id=1)
            db.add(row)
        row.revision = revision + 1
        row.config = None
        row.tested = None
        if config:
            import json
            payload = config.model_dump()
            payload["password"] = config.password.get_secret_value()
            row.config = cipher().encrypt(json.dumps(payload).encode()).decode()
            row.tested = utcnow().isoformat() + "Z"
        db.add(AuditEvent(kind="access", agent="admin", message="SMTP verified and saved" if config else "SMTP disabled"))
    bus.publish("settings", {"reason": "smtp"})
    return {"ok": True}


@router.put("")
def configure(body: Settings, request: Request):
    admin(request)
    previous, revision, _ = current()
    if revision != body.revision:
        raise HTTPException(409, "Mail settings changed. Refresh and try again.")
    if body.username and not body.password:
        if not previous or any(getattr(previous, k) != getattr(body, k) for k in ("host","port","username","security")):
            raise HTTPException(400, "Enter the password for this relay and username.")
        body.password = previous.password
    if body.password and not body.username:
        raise HTTPException(400, "Provide the SMTP username or clear the password.")
    try:
        deliver(body, access.admin_email, "email test", "Your SMTP relay accepted a test from Emberwatch.")
    except smtplib.SMTPAuthenticationError:
        raise HTTPException(400, "Authentication rejected. Check SMTP credentials and relay permissions.")
    except (OSError, ValueError, smtplib.SMTPException):
        raise HTTPException(400, "Test failed. Check the host, port, TLS certificate and sender permissions.")
    return save(revision, body)


@router.delete("")
def disable(revision: int, request: Request):
    admin(request)
    return save(revision)

