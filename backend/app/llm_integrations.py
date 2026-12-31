"""Admin-only encrypted model routes and bounded, read-only advisory inference."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
from functools import lru_cache
from typing import Literal
from urllib.parse import quote

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from sqlalchemy import Column, Integer, MetaData, Table, Text, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateTable

from . import connection_http, db
from .config import settings
from .events import bus

ANTHROPIC = "https://api.anthropic.com"
# This table remains compatible with single-provider v1 envelopes. A missing
# endpoint or fallback list is upgraded on the next revision without a rekey.
profiles = Table("llm_profile_v1", MetaData(), Column("id", Integer, primary_key=True),
                 Column("revision", Integer, nullable=False), Column("payload", Text, nullable=False))


class DestinationApproval(BaseModel):
    """Administrator attestation for this destination and use, not provider telemetry."""
    model_config = ConfigDict(extra="forbid", strict=True)
    provider: str = Field(max_length=32)
    endpoint: str = Field(max_length=512)
    model: str = Field(max_length=128)
    use: Literal["primary", "fallback"]
    region: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9 .,_-]{1,63}$")
    retention_days: int = Field(ge=0, le=36500)


class Route(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    provider: Literal["claude", "ollama", "gemini", "openai", "azure", "bedrock", "compatible", "offline"]
    model: str = Field(default="", max_length=128)
    endpoint: str = Field(default="", max_length=512)
    credential: SecretStr = Field(default=SecretStr(""), max_length=4096)
    # Legacy encrypted profiles stay readable, but require review before any egress.
    approval: DestinationApproval | None = None

    def identity(self):
        return self.provider, self.endpoint, self.model

    def public(self):
        return {"provider": self.provider, "model": self.model, "endpoint": self.endpoint,
                "approval": self.approval.model_dump() if self.approval else None,
                "has_key": bool(self.credential.get_secret_value())}

    def approved(self, use: str) -> bool:
        a = self.approval
        if not a or a.use != use or self.identity() != (a.provider, a.endpoint, a.model):
            return False
        if self.provider == "bedrock" and a.region != self.endpoint.split(".")[1]:
            return False
        if self.provider == "ollama" and not self.endpoint:
            return settings.ollama_url.rstrip("/") == "http://127.0.0.1:11434"
        return True


class Profile(Route):
    revision: int = Field(ge=0)
    fallbacks: list[Route] = Field(default_factory=list, max_length=6)

    def routes(self):
        return [self, *self.fallbacks]

    def ready(self) -> bool:
        return self.provider == "offline" or all(
            route.approved("fallback" if i else "primary") for i, route in enumerate(self.routes()))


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
    if not item:
        return dict(revision=0, provider=None, model="", endpoint="", has_key=False, fallbacks=[])
    return {**item.public(), "revision": item.revision, "ready": item.ready(),
            "fallbacks": [r.public() for r in item.fallbacks]}


@router.get("")
def read_profile() -> dict:
    _box()
    return _public(current())


def _validate(route: Route, old: Profile | None):
    provider = route.provider
    route.endpoint = route.endpoint.rstrip("/")
    if provider == "offline" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}", route.model) or ".." in route.model:
        raise HTTPException(422, "Enter a valid model identifier for each route.")
    if provider == "claude" and not re.fullmatch(r"claude-[A-Za-z0-9.-]+", route.model):
        raise HTTPException(422, "Use a Claude model identifier.")
    if provider == "gemini" and not re.fullmatch(r"[A-Za-z0-9.-]+", route.model):
        raise HTTPException(422, "Use the Gemini model ID without the models/ prefix.")
    if provider == "bedrock":
        if not re.fullmatch(r"https://bedrock-runtime\.[a-z]{2}(?:-[a-z]+){1,3}-[0-9]\.amazonaws\.com", route.endpoint):
            raise HTTPException(422, "Use a regional AWS Bedrock runtime HTTPS endpoint.")
    elif provider == "azure":
        if not re.fullmatch(r"https://[a-z0-9-]+\.(?:openai|services\.ai)\.azure\.com/openai/v1", route.endpoint):
            raise HTTPException(422, "Use the HTTPS Azure resource URL ending in /openai/v1.")
    elif provider == "compatible" or (provider == "ollama" and route.endpoint):
        try:
            connection_http.validate_url(route.endpoint, provider)
        except connection_http.ConnectionFailure:
            raise HTTPException(422, "Enter the HTTPS base URL without credentials, queries or fragments.") from None
    elif route.endpoint:
        raise HTTPException(422, "This provider uses a fixed endpoint.")
    if not route.credential.get_secret_value() and old:
        for saved in old.routes():
            if route.identity() == saved.identity():
                route.credential = saved.credential
                break
    key = route.credential.get_secret_value()
    if not key and provider in ("ollama", "compatible"):
        return
    if not re.fullmatch(r"[!-~]{8,4096}", key):
        raise HTTPException(422, "Enter the API key for the selected provider and model.")
    if key in route.model or key in route.endpoint or (route.approval and key in route.approval.region):
        raise HTTPException(422, "Keep credentials out of endpoint and model fields.")
    if provider == "ollama" and not route.endpoint:
        raise HTTPException(422, "Select an explicit HTTPS Ollama server to send a credential.")


async def _candidate(request: Request) -> Profile:
    # FastAPI's default validation errors can include invalid request values.
    _box()
    if request.headers.get("content-type", "").split(";")[0] != "application/json":
        raise HTTPException(415, "Expected JSON.")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > 49152:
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
        if item.fallbacks:
            raise HTTPException(422, "Offline reasoning cannot have external fallbacks.")
        return Profile(provider="offline", revision=item.revision)
    for route in item.routes():
        _validate(route, old)
    if not item.ready():
        raise HTTPException(422, "Approve every destination for its current use. Match the Bedrock region "
                                 "to its URL and specify HTTPS for a non-default Ollama server.")
    if len({r.identity() for r in item.routes()}) != len(item.routes()):
        raise HTTPException(422, "Remove duplicate model routes.")
    return item


def _inference(route: Route, prompt: str, system: str, timeout: float, limit: int) -> str:
    provider = route.provider
    model = route.model
    key = route.credential.get_secret_value()
    headers = {"Content-Type": "application/json"}
    messages = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
    if provider == "claude":
        url = ANTHROPIC + "/v1/messages"
        headers.update({"x-api-key": key, "anthropic-version": "2023-06-01"})
        body = dict(model=model, messages=messages[1:], system=system, max_tokens=limit)
    elif provider == "gemini":
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        headers["x-goog-api-key"] = key
        body = {"systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"maxOutputTokens": limit}}
    elif provider == "bedrock":
        url = route.endpoint + "/model/" + quote(model, safe=":") + "/converse"
        headers["Authorization"] = "Bearer " + key
        body = {"system": [{"text": system}], "messages": [{"role": "user", "content": [{"text": prompt}]}],
                "inferenceConfig": {"maxTokens": limit}}
    elif provider == "ollama":
        url = (route.endpoint or settings.ollama_url.rstrip("/")) + "/api/chat"
        if key:
            headers["Authorization"] = "Bearer " + key
        body = dict(model=model, messages=messages, stream=False, options={"num_predict": limit})
    elif provider in ("openai", "azure", "compatible"):
        base = "https://api.openai.com/v1" if provider == "openai" else route.endpoint
        url = base + "/chat/completions"
        if provider == "azure":
            headers["api-key"] = key
        elif key:
            headers["Authorization"] = "Bearer " + key
        body = dict(model=model, messages=messages)
        body["max_tokens" if provider == "compatible" else "max_completion_tokens"] = limit
    else:
        raise ValueError("Unsupported model provider")

    if provider == "ollama" and not route.endpoint:
        # Only the deployment-owned default may use cleartext loopback.
        with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as client:
            response = client.post(url, headers=headers, json=body)
            response.raise_for_status()
            result = response.json()
    else:
        result = connection_http.exchange(url, "POST", headers, json.dumps(body).encode(), timeout)
    if provider == "claude":
        answer = "".join(b["text"] for b in result["content"] if b.get("type") == "text")
    elif provider == "gemini":
        answer = "".join(p.get("text", "") for p in result["candidates"][0]["content"]["parts"] if not p.get("thought"))
    elif provider == "bedrock":
        answer = "".join(p.get("text", "") for p in result["output"]["message"]["content"])
    elif provider == "ollama":
        answer = result["message"]["content"]
    else:
        answer = result["choices"][0]["message"]["content"]
    if not isinstance(answer, str) or not answer.strip() or len(answer) > 65536 or (key and key in answer):
        raise ValueError("Unusable model response")
    return answer.strip()


def complete(route: Route, prompt: str, system: str, timeout: float, limit: int = 2048) -> str:
    try:
        return _inference(route, prompt, system, timeout, limit)
    except connection_http.RateLimited:
        raise HTTPException(429, "Provider rate limit reached. Retry later or check the quota.") from None
    except connection_http.ConnectionFailure as exc:
        raise HTTPException(502, str(exc)) from None
    except (OSError, http.client.HTTPException, httpx.HTTPError, KeyError, TypeError, ValueError, IndexError, AttributeError):
        raise HTTPException(502, "No usable model response. Check connectivity, TLS, deployment and model access.") from None


def probe(item: Route) -> None:
    if item.provider == "offline":
        return
    if item.provider not in ("claude", "ollama") or item.endpoint:
        complete(item, "Reply with OK.", "Connection check.", 10, limit=512)
        return
    try:
        with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as client:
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
    if not item.ready():
        raise HTTPException(409, "Provider checks paused. Review destinations in Settings.")
    for i, route in enumerate(item.routes()):
        try:
            probe(route)
        except HTTPException as exc:
            bus.audit(f"LLM {action} failed", kind="llm", data={"actor": actor, "provider": route.provider})
            raise HTTPException(exc.status_code, f"Route {i + 1} ({route.provider}). {exc.detail}") from None


@router.get("/health")
def health() -> dict:
    item = current()
    if item:
        if not item.ready():
            raise HTTPException(409, "Provider checks paused. Review destinations in Settings.")
        for route in item.routes():
            probe(route)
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
    raw = item.model_dump()
    for dest, route in zip([raw, *raw["fallbacks"]], item.routes(), strict=True):
        dest["credential"] = route.credential.get_secret_value()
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
                                data={"actor": actor, "provider": item.provider, "revision": item.revision,
                                      "fallbacks": [f.provider for f in item.fallbacks],
                                      "approvals": [
                                          {"use": r.approval.use, "retention_days": r.approval.retention_days,
                                           "digest": hashlib.sha256(r.approval.model_dump_json().encode()).hexdigest()}
                                          for r in item.routes() if r.approval]}))
    except IntegrityError:
        raise HTTPException(409, "Concurrent change. Reload before updating.") from None
    bus.publish("settings", {"llm_mode": item.provider})
    return _public(item)
