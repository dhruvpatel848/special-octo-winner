"""Application access boundary. Admin-issued high-entropy API keys, revocable browser sessions."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, WebSocket
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Mapped, mapped_column

from .config import settings
from .db import AuditEvent, Base, session_scope, utcnow

router = APIRouter()
TOKEN = re.compile(r"[a-zA-Z0-9_-]{32,256}")
TTL = 8 * 3600


class WorkspaceUser(Base):
    __tablename__ = "workspace_users"
    principal: Mapped[str] = mapped_column(primary_key=True)
    role: Mapped[str]
    token_hash: Mapped[str | None] = mapped_column(unique=True)
    revision: Mapped[int] = mapped_column(default=1)
    created: Mapped[datetime] = mapped_column(default=utcnow)


class BrowserSession(Base):
    __tablename__ = "browser_sessions"
    digest: Mapped[str] = mapped_column(primary_key=True)
    principal: Mapped[str]
    fingerprint: Mapped[str]
    expires: Mapped[datetime] = mapped_column(index=True)


@dataclass(frozen=True)
class User:
    principal: str
    role: str
    sha256: str
    groups: tuple[str, ...] = field(default=(), kw_only=True)
    directory_groups: tuple[str, ...] = field(default=(), kw_only=True)

    @property
    def fingerprint(self) -> str:
        return digest(f"{self.role}:{self.sha256}")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


class Access:
    def __init__(self):
        mode = os.getenv("AEGIS_ENV", "development")
        if mode not in ("production", "development"):
            raise RuntimeError("AEGIS_ENV must be production or development")
        self.production = mode == "production"
        self.admin_email = os.getenv("EMBER_ADMIN_EMAIL", "").strip().lower() if self.production else ""
        self.passwords = bool(self.admin_email)
        self.origin = os.getenv("AEGIS_ORIGIN", "").rstrip("/")
        parsed = urlsplit(self.origin)
        self.secure = parsed.scheme == "https"
        self.hostname = parsed.hostname
        self.cookie = "__Host-aegis" if self.secure else "aegis_session"
        if self.production:
            if (not self.hostname or parsed.username is not None or parsed.path or parsed.query or parsed.fragment
                    or "*" in self.origin or (not self.secure and not (
                        parsed.scheme == "http" and self.hostname in ("localhost", "127.0.0.1", "::1")))):
                raise RuntimeError("AEGIS_ORIGIN must be an exact HTTPS origin or loopback HTTP origin")
            if settings.data_source != "live" or settings.legacy_host_writes or os.getenv("DEFENCE_SANDBOX", "0") != "0":
                raise RuntimeError("Production requires live observation with sandbox and legacy writes disabled")
        self.users: dict[str, User] = {}
        try:
            raw = json.loads(os.getenv("AEGIS_USERS") or "{}", object_pairs_hook=unique_keys)
            if not isinstance(raw, dict):
                raise ValueError
            admin = os.getenv("AEGIS_ADMIN_TOKEN")
            if admin:
                if raw or not TOKEN.fullmatch(admin):
                    raise ValueError
                raw["admin"] = {"role": "admin", "sha256": digest(admin)}
            for name, entry in raw.items():
                if not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,100}", name):
                    raise ValueError
                user = User(name, **entry)
                if user.role not in {"admin", "viewer", "operator", "approver"} or not re.fullmatch("[a-f0-9]{64}", user.sha256):
                    raise ValueError
                if any(u.sha256 == user.sha256 for u in self.users.values()):
                    raise ValueError
                self.users[name] = user
        except (ValueError, TypeError):
            raise RuntimeError("Invalid AEGIS_USERS or AEGIS_ADMIN_TOKEN configuration") from None
        if self.passwords:
            from email_validator import validate_email
            validate_email(self.admin_email, check_deliverability=False)
            if "admin" not in self.users or self.users["admin"].role != "admin":
                raise RuntimeError("Email activation requires a bootstrap admin.")
        if self.production and not any(u.role == "admin" for u in self.users.values()):
            raise RuntimeError("Production requires a configured administrator")

    def token_user(self, token: str) -> User | None:
        if self.passwords or not TOKEN.fullmatch(token):
            return None
        hashed = digest(token)
        configured = next((user for user in self.users.values() if secrets.compare_digest(user.sha256, hashed)), None)
        if configured or not self.production:
            return configured
        with session_scope() as db:
            return self.managed(db.query(WorkspaceUser).filter_by(token_hash=hashed).one_or_none())

    def managed(self, row: WorkspaceUser | None) -> User | None:
        if (not self.production or not row or not row.token_hash or
                row.role not in {"viewer", "operator", "approver"} or
                any(name.lower() == row.principal for name in self.users)):
            return None
        return User(row.principal, row.role, row.token_hash)

    def authenticate(self, request: Request | WebSocket) -> User | None:
        if "authorization" in request.headers:
            scheme, _, token = request.headers["authorization"].partition(" ")
            return self.token_user(token) if scheme.lower() == "bearer" else None
        key = request.cookies.get(self.cookie, "")
        if not TOKEN.fullmatch(key):
            return None
        with session_scope() as db:
            row = db.get(BrowserSession, digest(key))
            if not row or row.expires <= utcnow():
                return None
            if row.principal.startswith("oidc:"):
                from .oidc import validate_session
                db.expunge(row)
                db.rollback()
                review_write = request.scope.get("method") == "POST" and (
                    request.url.path == "/api/fix-reviews" or request.url.path.startswith(("/api/approvals/", "/api/enforcement/"))
                )
                return validate_session(row, force=review_write)
            if self.passwords:
                from .identity import authenticated_user
                user = authenticated_user(db, row.principal)
            else:
                user = self.users.get(row.principal) or self.managed(db.get(WorkspaceUser, row.principal))
            return user if user and user.fingerprint == row.fingerprint else None


access = Access()


def authorize(method: str, path: str, user: User | None) -> int | None:
    if path in ("/api/auth/oidc/start", "/api/auth/oidc/callback") and method=="GET":
        return None
    if access.passwords and path in ("/api/auth/enroll", "/api/auth/confirm", "/api/auth/login", "/api/auth/forgot", "/api/auth/reset"):
        return None
    if path in ("/healthz", "/readyz") or path == "/api/session":
        return None
    if path == "/api/users" or path.startswith("/api/users/"):
        if not access.production:
            return 403
        if not user:
            return 401
        return None if user.role == "admin" else 403
    if not access.production and not path.startswith("/api/integrations"):
        return None
    if not user:
        return 401
    if user.role == "inventory":
        return None if method == "POST" and path == "/api/ingest/assets" else 403
    if user.role == "ingest":
        return None if method == "POST" and path == "/api/ingest/alerts" else 403
    if path == "/api/soc/workbench":
        return None if user.role in {"admin", "operator"} and method in {"GET", "POST"} else 403
    if path == "/api/enforcement" or path.startswith("/api/enforcement/"):
        return None if user.role in {"admin", "operator", "approver"} and method in {"GET", "POST"} else 403
    if path.startswith("/api/integrations"):
        return None if user.role == "admin" else 403
    if any(path == prefix or path.startswith(prefix + "/") for prefix in (
        "/api/demo", "/api/emulation", "/api/sandbox", "/api/defence",
    )):
        return 403
    if method in {"GET", "HEAD"}:
        return None
    if method == "POST":
        if path == "/api/fix-reviews" or path in {"/api/discovery/gcp/sync", "/api/host/sync", "/api/vulnerabilities/scan", "/api/policies/evaluate"}:
            return None if user.role in {"operator", "admin"} else 403
        if re.fullmatch("/api/approvals/[^/]+", path):
            return None if user.role in {"approver", "admin"} else 403
        if path == "/api/settings" or re.fullmatch("/api/policies/[^/]+", path):
            return None if user.role == "admin" else 403
    return 403


def audit(user: User | None, method: str, path: str, result: str, request_id: str) -> None:
    # No headers, request bodies, query strings or arbitrary unknown paths in security logs.
    actor = user.principal if user else "anonymous"
    with session_scope() as db:
        db.add(AuditEvent(kind="access", agent=actor, message=f"{method} {path} {result}",
                          data={"request_id": request_id, "role": user.role if user else None}))


def profile(user: User | None) -> dict:
    return {"production": access.production, "passwords":access.passwords, "authenticated": user is not None,
            "principal": user.principal if user else None, "role": user.role if user else None}


@router.get("/healthz")
def healthz():
    return {"status": "ok"}


@router.get("/readyz")
def readyz():
    from sqlalchemy import text
    try:
        with session_scope() as db:
            if db.scalar(text("PRAGMA user_version")) > 1:
                raise RuntimeError("Incompatible schema")
            for table in ("alerts", "audit_events", "direct_connections", "settings"):
                db.execute(text(f"SELECT * FROM {table} LIMIT 0"))
    except Exception:
        return JSONResponse({"status": "unavailable"}, status_code=503)
    return {"status": "ready"}


@router.get("/api/session")
def session(request: Request):
    from .oidc import enabled
    from .resource_access import describe, resolve
    return {**profile(request.state.user), "sso": enabled(), "scope":describe(resolve(request.state.user))}


@router.post("/api/session")
def login(request: Request, body: dict):
    value = body.get("token")
    user = access.token_user(value) if isinstance(value, str) else None
    if not user:
        return JSONResponse({"detail": "Invalid credentials"}, status_code=401)
    return issue_session(request, user)


def issue_session(request, user, extra=None):
    key = secrets.token_urlsafe(32)
    now = utcnow()
    with session_scope() as db:
        db.query(BrowserSession).filter(BrowserSession.expires <= now).delete()
        previous = request.cookies.get(access.cookie)
        if previous:
            db.query(BrowserSession).filter_by(digest=digest(previous)).delete()
        db.add(BrowserSession(digest=digest(key), principal=user.principal,
                              fingerprint=user.fingerprint, expires=now + timedelta(seconds=TTL)))
    request.state.user = user
    response = JSONResponse({**profile(user), **(extra or {})})
    response.set_cookie(access.cookie, key, max_age=TTL, secure=access.secure, httponly=True, samesite="strict")
    return response


@router.delete("/api/session")
def logout(request: Request):
    key = request.cookies.get(access.cookie)
    if key:
        with session_scope() as db:
            from .oidc import Grant
            db.query(Grant).filter_by(key=digest(key)).delete()
            db.query(BrowserSession).filter_by(digest=digest(key)).delete()
    response = JSONResponse(profile(None))
    response.delete_cookie(access.cookie, secure=access.secure, httponly=True, samesite="strict")
    return response
