"""Administrator-only provider enrollment. Secrets never enter general settings, logs or bus."""
from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from typing import Literal

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from sqlalchemy import Column, Integer, MetaData, Table, Text, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateTable

from . import db
from .config import settings
from .events import bus

ANTHROPIC = "https://api.anthropic.com"
# Independent metadata keeps provider state outside disposable scenario reset tables.
profiles = Table("llm_profile_v1", MetaData(), Column("id", Integer, primary_key=True),
                 Column("revision", Integer, nullable=False), Column("payload", Text, nullable=False))


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    revision: int = Field(ge=0)
    provider: Literal["claude", "ollama", "offline"]
    model: str = Field(default="", max_length=128)
    credential: SecretStr = Field(default=SecretStr(""), max_length=512)


def _admin(request: Request) -> None:
    if getattr(request.state, "role", None) != "admin":
        raise HTTPException(403, "Administrator access required.")


router = APIRouter(prefix="/api/integrations/llm", dependencies=[Depends(_admin)])


def _box() -> Fernet:
    try:
        return Fernet(os.environ.get("AEGIS_INTEGRATION_KEY", ""))
    except (ValueError, TypeError):
        raise HTTPException(503, "Configure AEGIS_INTEGRATION_KEY on the server.") from None


@lru_cache(maxsize=4)
def _ensure_table(engine) -> None:
    with engine.begin() as connection:
        connection.execute(CreateTable(profiles, if_not_exists=True))


def current() -> Profile | None:
    _ensure_table(db.engine)
    with db.session_scope() as s:
        row = s.execute(select(profiles).where(profiles.c.id == 1)).first()
    if not row:
        return None
    try:
        item = Profile.model_validate_json(_box().decrypt(row.payload.encode()))
        if item.revision != row.revision:
            raise InvalidToken
        return item
    except (InvalidToken, ValidationError):
        raise HTTPException(503, "Provider vault unreadable. Restore the original integration key and database.") from None


def _public(item: Profile | None) -> dict:
    return {"revision": item.revision if item else 0, "provider": item.provider if item else None,
            "model": item.model if item else "", "has_key": bool(item and item.credential.get_secret_value())}


@router.get("")
def read_profile() -> dict:
    _box()
    return _public(current())


async def _candidate(request: Request) -> Profile:
    # Do not use default validation errors: they include the invalid input.
    _box()
    if request.headers.get("content-type", "").split(";")[0] != "application/json":
        raise HTTPException(415, "Expected JSON.")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > 4096:
            raise HTTPException(413, "Configuration too large.")
        data.extend(chunk)
    try:
        item = Profile.model_validate_json(data)
    except ValidationError:
        raise HTTPException(422, "Check the provider, model and credential fields.") from None
    old = current()
    if item.revision != (old.revision if old else 0):
        raise HTTPException(409, "Configuration changed. Reload before updating.")
    if item.provider == "offline":
        return Profile(provider="offline", revision=item.revision)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}", item.model) or ".." in item.model:
        raise HTTPException(422, "Enter a valid model identifier.")
    if item.provider == "claude":
        if not re.fullmatch(r"claude-[A-Za-z0-9.-]+", item.model):
            raise HTTPException(422, "Use a Claude model identifier.")
        if not item.credential.get_secret_value() and old and old.provider == "claude":
            item.credential = old.credential
        if not re.fullmatch(r"[!-~]{16,512}", item.credential.get_secret_value()):
            raise HTTPException(422, "Enter a valid Anthropic API key.")
    elif item.credential.get_secret_value():
        raise HTTPException(422, "Ollama uses the deployment endpoint without a key.")
    return item


def probe(item: Profile) -> None:
    if item.provider == "offline":
        return
    try:
        with httpx.Client(timeout=5, trust_env=False, follow_redirects=False,
                          transport=httpx.HTTPTransport(retries=1, trust_env=False)) as client:
            if item.provider == "claude":
                r = client.get(f"{ANTHROPIC}/v1/models/{item.model}", headers={
                    "x-api-key": item.credential.get_secret_value(), "anthropic-version": "2023-06-01"})
                if r.status_code in (401, 403):
                    raise HTTPException(422, "Check the Anthropic key and model permissions.")
                if r.status_code == 404:
                    raise HTTPException(422, "Model unavailable for this account.")
                r.raise_for_status()
                if r.json().get("type") != "model" or not r.json().get("id"):
                    raise ValueError
            else:
                r = client.get(settings.ollama_url.rstrip("/") + "/api/tags")
                r.raise_for_status()
                models = {m.get("name") for m in r.json()["models"]}
                if not {item.model, item.model + ":latest"} & models:
                    raise HTTPException(422, "Install the selected model on the configured Ollama server.")
    except (httpx.HTTPError, TypeError, KeyError, ValueError, AttributeError):
        raise HTTPException(502, "Provider check failed. Check connectivity, TLS and rate limits.") from None


def _check(item: Profile, actor: str, action: str) -> None:
    try:
        probe(item)
    except HTTPException:
        bus.audit(f"LLM {action} failed", kind="llm", data={"actor": actor, "provider": item.provider})
        raise


@router.get("/health")
def health() -> dict:
    item = current()
    if item:
        probe(item)
    return {**_public(item), "checked_at": db.utcnow().isoformat() + "Z"}


@router.post("/test")
def test_connection(request: Request, item: Profile = Depends(_candidate)) -> dict:
    actor = request.state.principal
    _check(item, actor, "test")
    bus.audit("LLM connection checked", kind="llm", data={"actor": actor, "provider": item.provider})
    return {"verified": True}


@router.post("/activate")
def activate(request: Request, item: Profile = Depends(_candidate)) -> dict:
    actor = request.state.principal
    _check(item, actor, "activation")
    previous = item.revision
    item.revision += 1
    raw = item.model_dump(exclude={"credential"})
    raw["credential"] = item.credential.get_secret_value()
    payload = _box().encrypt(json.dumps(raw).encode()).decode()
    try:
        with db.session_scope() as s:
            if previous:
                change = profiles.update().where(profiles.c.id == 1, profiles.c.revision == previous)
                if s.execute(change.values(revision=item.revision, payload=payload)).rowcount != 1:
                    raise HTTPException(409, "Concurrent change. Reload before updating.")
            else:
                s.execute(profiles.insert().values(id=1, revision=item.revision, payload=payload))
            s.add(db.AuditEvent(kind="llm", message="LLM configuration activated",
                                data={"actor": actor, "provider": item.provider, "revision": item.revision}))
    except IntegrityError:
        raise HTTPException(409, "Concurrent change. Reload before updating.") from None
    bus.publish("settings", {"llm_mode": item.provider})
    return _public(item)
