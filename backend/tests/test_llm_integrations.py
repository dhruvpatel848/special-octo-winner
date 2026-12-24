from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app import db, llm, llm_integrations as integration


@pytest.fixture
def vault(tmp_path, monkeypatch):
    engine = create_engine("sqlite:///" + str(tmp_path / "vault.sqlite"), connect_args={"check_same_thread": False})
    monkeypatch.setattr(db, "engine", engine)
    monkeypatch.setattr(db, "SessionLocal", sessionmaker(bind=engine, expire_on_commit=False))
    monkeypatch.setenv("AEGIS_INTEGRATION_KEY", Fernet.generate_key().decode())
    db.init_db()
    local = FastAPI()
    local.include_router(integration.router)

    @local.middleware("http")
    async def identity(request, proceed):
        request.state.role = request.headers.get("role", "admin")
        request.state.principal = "test-operator"
        return await proceed(request)

    with TestClient(local) as client:
        yield client
    engine.dispose()


URL = "/api/integrations/llm"
SECRET = "test-provider-key-value"
BODY = {"provider": "claude", "model": "claude-test", "credential": SECRET, "revision": 0}


def test_vault_admin_and_validation(vault):
    assert vault.get(URL, headers={"role": "viewer"}).status_code == 403
    assert vault.post(URL + "/activate", headers={"role": "viewer"}, json=BODY).status_code == 403
    for changes in ({"url": "http://example.com"}, {"model": "../../other"}, {"provider": "other"}):
        response = vault.post(URL + "/test", json={**BODY, **changes})
        assert response.status_code == 422 and SECRET not in response.text


def test_provider_activation_and_rotation(vault, monkeypatch):
    calls = []

    def probe(self, url, **kwargs):
        calls.append(url)
        assert kwargs["headers"]["x-api-key"] == SECRET
        return SimpleNamespace(status_code=200, raise_for_status=lambda: None,
                               json=lambda: {"type": "model", "id": "claude-test"})

    monkeypatch.setattr(integration.httpx.Client, "get", probe)
    assert vault.post(URL + "/test", json=BODY).is_success
    assert not llm.managed()
    result = vault.post(URL + "/activate", json=BODY)
    assert result.is_success and SECRET not in result.text
    assert calls == ["https://api.anthropic.com/v1/models/claude-test"] * 2
    assert llm.resolve_mode() == "claude"
    assert SECRET not in str(llm.provider_status())
    with db.session_scope() as s:
        assert SECRET not in s.scalar(select(integration.profiles.c.payload))
        assert SECRET not in str([ev.to_dict() for ev in s.query(db.AuditEvent)])
    assert vault.post(URL + "/activate", json=BODY).status_code == 409
    monkeypatch.setenv("AEGIS_INTEGRATION_KEY", Fernet.generate_key().decode())
    assert llm.resolve_mode() == "offline"


def test_ollama_and_offline(vault, monkeypatch):
    def probe(self, url, **kwargs):
        assert url.endswith("/api/tags")
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"models": [{"name": "local:latest"}]})

    monkeypatch.setattr(integration.httpx.Client, "get", probe)
    body = {"provider": "ollama", "model": "local", "revision": 0}
    assert vault.post(URL + "/activate", json={**body, "model": "missing"}).status_code == 422
    assert not llm.managed()
    assert vault.post(URL + "/activate", json=body).is_success
    assert llm.resolve_mode() == "ollama"
    assert vault.post(URL + "/activate", json={"provider": "offline", "revision": 1}).is_success
    assert llm.resolve_mode() == "offline"


def test_integrated_access_revocation_and_health(vault, monkeypatch):
    import secrets
    from app.main import app
    from app.access import User, access, digest
    db.init_db()
    token = secrets.token_urlsafe(32)
    viewer = secrets.token_urlsafe(32)
    monkeypatch.setattr(access, "production", True)
    monkeypatch.setattr(access, "users", {
        "admin": User("admin", "admin", digest(token)),
        "viewer": User("viewer", "viewer", digest(viewer)),
    })
    auth = {"Authorization": f"Bearer {token}"}
    # Avoid global host startup, use the isolated vault fixture and real application middleware.
    client = TestClient(app)
    try:
        assert client.get(URL).status_code == 401
        assert client.get(URL, headers={"Authorization": f"Bearer {viewer}"}).status_code == 403
        assert client.get(URL, headers=auth).json()["revision"] == 0
        monkeypatch.setattr(integration, "probe", lambda item: None)
        result = client.post(URL + "/activate", json=BODY, headers=auth)
        assert result.status_code == 200 and SECRET not in result.text
        assert client.get(URL + "/health", headers=auth).json()["provider"] == "claude"
        assert SECRET not in client.get("/api/settings", headers=auth).text
        assert client.post("/api/settings", json={"llm_mode": "auto"}, headers=auth).status_code in (403, 409)
        assert client.post(URL + "/activate", json={"provider": "offline", "revision": 1}, headers=auth).is_success
        with db.session_scope() as s:
            assert SECRET not in str([ev.to_dict() for ev in s.query(db.AuditEvent)])
        monkeypatch.setattr(access, "users", {})
        assert client.get(URL, headers=auth).status_code == 401
    finally:
        client.close()
