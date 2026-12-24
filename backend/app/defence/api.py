"""Opt-in API for executing one bounded defence workflow in a synthetic sandbox."""
from __future__ import annotations

import asyncio
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .ledger import ACTION_CLASSES, Conflict, Ledger

ROLES = ("requester", "approver", "operator", "viewer")
logger = logging.getLogger(__name__)
bearer = HTTPBearer(auto_error=False)
WORKER_INTERVAL = 0.5
WORKER_STALE_AFTER = 10.0


class ActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: str = Field(min_length=1, max_length=70)


@dataclass(frozen=True)
class WorkerObservation:
    completed_clock: float = field(default_factory=time.monotonic)
    last_attempt_at: float | None = None
    last_success_at: float | None = None
    status: str = "starting"


class WorkerHealth:
    def __init__(self):
        self.observation = WorkerObservation()

    def view(self) -> dict:
        current = self.observation
        status = "stale" if time.monotonic() - current.completed_clock >= WORKER_STALE_AFTER else current.status
        return {
            "status": status, "last_attempt_at": current.last_attempt_at,
            "last_success_at": current.last_success_at, "observed_at": time.time(),
        }


def configured_preauthorizations(raw: str | None, *, legacy_auto: bool) -> frozenset[str]:
    if raw is None:
        return frozenset({"close_public_access"}) if legacy_auto else frozenset()
    actions = frozenset(item.strip() for item in raw.split(",")) if raw.strip() else frozenset()
    if not actions <= ACTION_CLASSES:
        raise RuntimeError("DEFENCE_PREAUTHORIZED_ACTIONS contains an unknown sandbox action class")
    return actions


async def run_worker(ledger: Ledger, stop: asyncio.Event, health: WorkerHealth) -> None:
    while not stop.is_set():
        health.observation = replace(health.observation, last_attempt_at=time.time())
        try:
            await asyncio.to_thread(ledger.step)
        except Exception:
            health.observation = replace(health.observation, status="degraded", completed_clock=time.monotonic())
            logger.exception("Sandbox defence worker will recheck durable state")
        else:
            health.observation = replace(health.observation, status="healthy", completed_clock=time.monotonic(),
                                         last_success_at=time.time())
        try:
            await asyncio.wait_for(stop.wait(), timeout=WORKER_INTERVAL)
        except asyncio.TimeoutError:
            continue


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.defence = None
    if os.getenv("DEFENCE_SANDBOX", "0") != "1":
        yield
        return
    tokens = {role: os.getenv(f"DEFENCE_{role.upper()}_TOKEN", "") for role in ROLES}
    tokens = {role: token for role, token in tokens.items() if token}
    if not {"requester", "approver", "operator"} <= tokens.keys() or len(set(tokens.values())) != len(tokens):
        raise RuntimeError("Configure distinct requester, approver and operator tokens")
    if any(len(token) < 32 or not token.isascii() or not token.isprintable() or any(c.isspace() for c in token)
           for token in tokens.values()):
        raise RuntimeError("Defence tokens require at least 32 printable ASCII characters without spaces")
    profile = os.getenv("DEFENCE_SANDBOX_PROFILE", "exposure")
    if profile not in {"exposure", "recovery"}:
        raise RuntimeError("Unknown defence sandbox profile")
    directory = Path(os.getenv("DEFENCE_DIR") or Path(__file__).resolve().parents[2] / "data" / "defence")
    preauthorized = configured_preauthorizations(os.getenv("DEFENCE_PREAUTHORIZED_ACTIONS"),
                                                legacy_auto=os.getenv("DEFENCE_AUTO_SANDBOX") == "1")
    ledger = await asyncio.to_thread(
        Ledger, directory, preauthorized_actions=preauthorized, profile=profile,
        dsn=os.getenv("DEFENCE_LEDGER_DSN") or None,
    )
    app.state.defence = (ledger, tokens)
    stop = asyncio.Event()
    health = app.state.defence_worker = WorkerHealth()
    worker = asyncio.create_task(run_worker(ledger, stop, health))
    try:
        yield
    finally:
        stop.set()
        await worker
        app.state.defence = None
        app.state.defence_worker = None


router = APIRouter(prefix="/api/defence", lifespan=lifespan)


def identity(request: Request, response: Response, auth: HTTPAuthorizationCredentials | None = Depends(bearer)):
    configured = getattr(request.app.state, "defence", None)
    if configured is None:
        raise HTTPException(404, "Defence sandbox is disabled")
    ledger, tokens = configured
    if auth and auth.credentials.isascii():
        matched = [role for role, token in tokens.items() if secrets.compare_digest(token, auth.credentials)]
        if matched:
            response.headers["Cache-Control"] = "no-store"
            return ledger, matched[0]
    raise HTTPException(401, "Valid defence credentials required", headers={"WWW-Authenticate": "Bearer"})


def require(role: str):
    def checked(auth=Depends(identity)) -> Ledger:
        ledger, current_role = auth
        if current_role != role:
            raise HTTPException(403, "This role cannot perform the requested action")
        return ledger
    return checked


def perform(operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(404, exc.args[0]) from exc


@router.get("")
def snapshot(request: Request, auth=Depends(identity)):
    ledger, role = auth
    return {**ledger.snapshot(), "worker": request.app.state.defence_worker.view(),
            "principal": {"id": role, "role": role}}


@router.get("/audit")
def audit_page(before: int | None = Query(None, ge=1), limit: int = Query(100, ge=1, le=200), auth=Depends(identity)):
    ledger, _ = auth
    return ledger.audit_page(before, limit)


@router.post("/actions", status_code=202)
def request_action(body: ActionRequest, ledger: Ledger = Depends(require("requester"))):
    return perform(ledger.request, body.target_id, "requester")


@router.post("/actions/{action_id}/approve")
def approve_action(action_id: str, ledger: Ledger = Depends(require("approver"))):
    return perform(ledger.authorize, action_id, "approver", approve=True)


@router.post("/actions/{action_id}/reject")
def reject_action(action_id: str, ledger: Ledger = Depends(require("approver"))):
    return perform(ledger.authorize, action_id, "approver", approve=False)


@router.post("/stop")
def stop_execution(ledger: Ledger = Depends(require("operator"))):
    return perform(ledger.suspend, "operator", freeze=True)


@router.post("/resume")
def resume_execution(ledger: Ledger = Depends(require("operator"))):
    return perform(ledger.suspend, "operator", freeze=False)


app = FastAPI(title="Emberwatch Defence Sandbox", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]", "testserver"])
app.include_router(router)
