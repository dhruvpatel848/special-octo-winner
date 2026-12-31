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
def reviewed(route, use="primary"):
    return {**route, "approval": dict(provider=route["provider"], model=route["model"],
                                      endpoint=route.get("endpoint", ""), use=use,
                                      region="us-west-2", retention_days=0)}


BODY = reviewed({"provider": "claude", "model": "claude-test", "credential": SECRET, "revision": 0})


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
    body = reviewed({"provider": "ollama", "model": "local", "revision": 0})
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


@pytest.mark.parametrize("provider,model,endpoint,suffix", [
    ("gemini", "gemini-2.5-flash", "", "/v1beta/models/gemini-2.5-flash:generateContent"),
    ("openai", "gpt-4.1", "", "/v1/chat/completions"),
    ("claude", "claude-test", "", "/v1/messages"),
    ("azure", "deployment-01", "https://company.openai.azure.com/openai/v1", "/chat/completions"),
    ("bedrock", "anthropic.claude-v2:1", "https://bedrock-runtime.us-west-2.amazonaws.com",
     "/model/anthropic.claude-v2:1/converse"),
    ("ollama", "local:latest", "https://ollama.example", "/api/chat"),
    ("compatible", "gpt-test", "https://models.example/custom/v1", "/chat/completions"),
])
def test_gateway_wires_seven_provider_formats(vault, monkeypatch, provider, model, endpoint, suffix):
    import json

    def exchange(url, method, headers, data, timeout):
        assert method == "POST" and timeout > 0 and url.endswith(suffix)
        assert url.startswith(endpoint or {"openai": "https://api.openai.com/",
            "claude": "https://api.anthropic.com/", "gemini": "https://generativelanguage.googleapis.com/"}[provider])
        assert SECRET not in url and SECRET.encode() not in data
        field = {"gemini": "x-goog-api-key", "azure": "api-key", "claude": "x-api-key"}.get(provider, "Authorization")
        assert headers[field] == ("Bearer " if field == "Authorization" else "") + SECRET
        payload = json.loads(data)
        if provider == "gemini":
            assert payload["contents"][0]["parts"][0]["text"]
            return {"candidates": [{"content": {"parts": [{"text": "answer"}]}}]}
        if provider == "bedrock":
            assert payload["messages"][0]["content"][0]["text"]
            return {"output": {"message": {"content": [{"text": "answer"}]}}}
        assert payload["messages"][-1]["content"] and payload["model"] == model
        if provider == "claude":
            return {"content": [{"type": "text", "text": "answer"}]}
        if provider == "ollama":
            assert not payload["stream"]
            return {"message": {"content": "answer"}}
        return {"choices": [{"message": {"content": "answer"}}]}

    monkeypatch.setattr(integration.connection_http, "exchange", exchange)
    monkeypatch.setattr(integration.httpx.Client, "get", lambda *_a, **_kw: SimpleNamespace(
        status_code=200, raise_for_status=lambda: None, json=lambda: {"type": "model", "id": model}))
    payload = reviewed({**BODY, "provider": provider, "model": model, "endpoint": endpoint})
    assert vault.post(URL + "/test", json=payload).is_success
    assert vault.post(URL + "/activate", json=payload).is_success
    value, metadata = llm.generate_text("Evidence", "Mission", managed_only=True)
    assert value == "answer" and metadata["provider"] == provider and metadata["model"] == model


def test_gateway_order_encryption_rotation_and_schema_fallback(vault, monkeypatch):
    from pydantic import BaseModel

    class Report(BaseModel):
        status: str

    primary = {**BODY, "provider": "openai", "model": "one"}
    secondary = dict(provider="compatible", model="two", endpoint="https://model.example/v1",
                     credential="second-fixture-key")
    tertiary = dict(provider="compatible", model="three", endpoint="https://backup.example/v1",
                    credential="third-fixture-key")
    monkeypatch.setattr(integration, "probe", lambda _: None)
    response = vault.post(URL + "/activate", json={**reviewed(primary), "fallbacks": [
        reviewed(secondary, "fallback"), reviewed(tertiary, "fallback")]})
    assert response.is_success and len(response.json()["fallbacks"]) == 2
    with db.session_scope() as s:
        data = response.text + s.scalar(select(integration.profiles.c.payload)) + str([e.to_dict() for e in s.query(db.AuditEvent)])
    assert all(r["credential"] not in data for r in (primary, secondary, tertiary))

    attempts = []
    def complete(route, prompt, system, budget):
        attempts.append(route.model)
        assert "schema" in system and "evidence" in prompt and budget > 0
        if route.model == "one":
            raise ValueError("Internal provider failure " + SECRET)
        if route.model == "two":
            return '{"invalid": "response"}'
        assert route.credential.get_secret_value() == tertiary["credential"]
        return '{"status": "reviewed"}'

    monkeypatch.setattr(integration, "complete", complete)
    report, meta = llm.reason("soc-triage", "assess", {}, Report, lambda: None, managed_only=True)
    assert report.status == "reviewed"
    assert meta["fallback_from"] == "openai" and meta["fallback_index"] == 2
    assert attempts == ["one", "two", "three"] and SECRET not in str(meta)
    changed = {**tertiary, "endpoint": "https://other.example/v1", "credential": ""}
    assert vault.post(URL + "/activate", json=reviewed({**changed, "revision": 1})).is_success
    assert not integration.current().credential.get_secret_value()
    assert vault.post(URL + "/activate", json={**primary, "revision": 1}).status_code == 409
    assert vault.post(URL + "/activate", json={"revision": 2, "provider": "offline"}).is_success
    assert llm.generate_text("x", "y", managed_only=True)[0] is None


def test_gateway_rejects_unsafe_destinations_and_ambient_fallback(vault, monkeypatch):
    monkeypatch.setattr(llm, "resolve_mode", lambda: pytest.fail("must not use environment providers"))
    assert llm.generate_text("x", "y", managed_only=True)[1]["fallback_reason"] == "no_active_provider"
    for provider, target in (
        ("compatible", "http://localhost:8000"),
        ("compatible", "https://server.example/v1?key=" + SECRET),
        ("azure", "https://company.openai.azure.com.other/openai/v1"),
        ("bedrock", "https://bedrock-runtime.us-west-2.amazonaws.com.example"),
        ("openai", "https://attacker.example"),
        ("ollama", "https://name:pass@ollama.example"),
    ):
        result = vault.post(URL + "/test", json={**BODY, "provider": provider, "endpoint": target})
        assert result.status_code == 422 and SECRET not in result.text
    result = vault.post(URL + "/test", json=reviewed({**BODY, "provider": "compatible", "endpoint": "https://169.254.169.254"}))
    assert result.status_code == 502 and SECRET not in result.text
    assert vault.get(URL).json()["revision"] == 0


def test_destination_consent_is_required_before_any_probe(vault, monkeypatch):
    monkeypatch.setattr(integration, "probe", lambda _: pytest.fail("No unapproved probe"))
    for change in ({"approval": None}, {"model": "claude-other"},
                   {"approval": {**BODY["approval"], "use": "fallback"}},
                   {"approval": {**BODY["approval"], "retention_days": -1}},
                   {"approval": {**BODY["approval"], "region": SECRET}},
                   {"fallbacks": [reviewed(dict(provider="openai", credential=SECRET, model="model"))]}):
        for path in ("/test", "/activate"):
            response = vault.post(URL + path, json={**BODY, **change})
            assert response.status_code == 422 and SECRET not in response.text


def test_old_envelope_stays_readable_but_never_sends(vault, monkeypatch):
    import json
    monkeypatch.setattr(integration, "probe", lambda _: pytest.fail("Unreviewed health check"))
    monkeypatch.setattr(integration, "complete", lambda *_: pytest.fail("Unreviewed model"))
    monkeypatch.setattr(llm.settings, "anthropic_api_key", SECRET)
    assert llm.resolve_mode() == "offline"
    assert llm.generate_text("sample", "system")[0] is None
    raw = json.dumps(dict(provider="claude", credential=SECRET, model="claude-test", revision=1))
    with db.session_scope() as session:
        session.execute(integration.profiles.insert().values(
            id=1, revision=1, payload=integration._box().encrypt(raw.encode()).decode()))
    info = vault.get(URL).json()
    assert info["has_key"] and not info["ready"] and SECRET not in str(info)
    assert vault.get(URL + "/health").status_code == 409
    assert llm.provider_status()["active"] == "offline"
    assert llm.generate_text("sample", "system")[0] is None
    monkeypatch.setattr(integration, "probe", lambda _: None)
    result = vault.post(URL + "/activate", json={**BODY, "credential": "", "revision": 1})
    assert result.json()["ready"] and result.json()["has_key"]
    assert llm.resolve_mode() == "claude"
