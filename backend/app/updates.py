"""Local administrator bridge to the host's fixed-operation upgrade supervisor."""
import json
import os
import socket
import time
from typing import Annotated, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from . import enforcement

SOCKET_PATH = "/run/ember-updates/manager.sock"
MAX_FRAME = 65536
router = APIRouter(prefix="/api/integrations/updates")
Hour = Annotated[int, Field(ge=0, le=23)]
Minute = Annotated[int, Field(ge=0, le=59)]
Tag = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,100}$")]


class Command(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    revision: int = Field(ge=0, le=2**53 - 1)


class Check(Command):
    action: Literal["check"]
    preview: bool = False


class Schedule(Command):
    action: Literal["schedule"]
    enabled: bool
    hour: Hour
    minute: Minute
    preview: bool


class Change(Command):
    action: Literal["upgrade", "rollback"]
    target: Tag


class Event(BaseModel):
    action: str = Field(max_length=64)
    status: Literal["running", "failed", "succeeded"]
    message: str = Field(max_length=1024)
    at: float


class History(Event):
    actor: str = Field(max_length=320)


class Timer(BaseModel):
    enabled: bool
    hour: Hour
    minute: Minute
    preview: bool


class State(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    online: Literal[True]
    current: str | None
    available: Tag | None
    rollback: str | None
    checked: float | None
    checked_preview: bool = False
    schedule: Timer
    job: Event | None
    revision: int = Field(ge=0)
    history: list[History]


def _actor(request: Request):
    user = enforcement.admin(request)
    if enforcement.dispatch_enabled():
        raise HTTPException(409, "Disable live cloud dispatch before managing upgrades.")
    return user.principal


def _exchange(command):
    if os.environ.get("EMBER_INSTANCE"):
        raise OSError("Host updates unavailable in HA mode")
    if not hasattr(socket, "AF_UNIX"):
        raise OSError("Local control unavailable")
    deadline = time.monotonic() + 4
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(4)
        connection.connect(SOCKET_PATH)
        connection.sendall(json.dumps(command, allow_nan=False).encode() + b"\n")
        frame = bytearray()
        while len(frame) < MAX_FRAME:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            connection.settimeout(remaining)
            chunk = connection.recv(min(8192, MAX_FRAME - len(frame)))
            if not chunk:
                break
            frame.extend(chunk)
            if b"\n" in chunk:
                return json.loads(frame)
    raise ValueError("Invalid host frame")


def _send(command):
    try:
        reply = _exchange(command)
        if isinstance(reply, dict) and isinstance(reply.get("error"), str):
            raise HTTPException(409, reply["error"][:512])
        # Never forward unexpected fields, including any host-only configuration.
        return State.model_validate(reply, strict=True)
    except (OSError, ValueError, RecursionError):
        if command["action"] == "status":
            return {"online": False}
        raise HTTPException(503, "Could not confirm the host response. Refresh update status before retrying.") from None


@router.get("")
def status(actor=Depends(_actor)):
    return _send({"action": "status", "actor": actor})


@router.post("")
def submit(body: Annotated[Check | Schedule | Change, Body(discriminator="action")], actor=Depends(_actor)):
    return _send({**body.model_dump(), "actor": actor})
