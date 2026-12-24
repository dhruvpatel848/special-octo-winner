"""Cloud Asset Inventory push fixtures. Google and Compute clients are replaced."""
import base64
import json
import sqlite3
import threading

import pytest
from fastapi.testclient import TestClient
from google.auth.exceptions import TransportError

from app import asset_push, gcp_fleet as fleet

PROJECT = "demo-project"
SUBJECT = "113774264463038321964"
AUDIENCE = "https://fleet.example/cloud-asset/push"
EMAIL = "asset-push@demo-project.iam.gserviceaccount.com"
SUBSCRIPTION = f"projects/{PROJECT}/subscriptions/fleet-push"
NUMBER = "1234567890"
CLAIMS = {"sub": SUBJECT, "email": EMAIL, "email_verified": True}
TOKEN = {"Authorization": "Bearer test.claim.signature"}


def config():
    return {
        "audience": AUDIENCE, "subject": SUBJECT, "email": EMAIL,
        "subscription": SUBSCRIPTION, "projects": {NUMBER: PROJECT},
    }


def envelope(message_id="1", **asset_overrides):
    asset = {
        "assetType": "compute.googleapis.com/Firewall",
        "name": f"//compute.googleapis.com/projects/{PROJECT}/global/firewalls/admin",
        "ancestors": [f"projects/{NUMBER}", "organizations/123"],
        **asset_overrides,
    }
    data = base64.b64encode(json.dumps({"asset": asset}).encode()).decode()
    return {"subscription": SUBSCRIPTION, "message": {"data": data, "messageId": message_id}}


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    monkeypatch.setattr(fleet, "DB", tmp_path / "fleet.db")
    monkeypatch.setattr(fleet.settings, "gcp_project_ids", PROJECT)
    monkeypatch.setattr(fleet.settings, "gcp_auth", "adc")
    monkeypatch.setenv("FLEET_TOKEN", "a" * 32)
    monkeypatch.delenv("FLEET_WORKSPACES", raising=False)
    monkeypatch.delenv("FLEET_ASSET_PUSH", raising=False)
    monkeypatch.setattr(fleet.gcp, "collect", lambda _: {"raw": {PROJECT: {k: [] for k in fleet.gcp.RESOURCES}}, "errors": []})


def test_disabled_by_default(sandbox):
    with TestClient(fleet.app) as client:
        assert client.post("/cloud-asset/push", json=envelope(), headers=TOKEN).status_code == 404


@pytest.mark.parametrize("claims", [
    {"sub": "wrong"}, {"email": "unknown@example.com"}, {"email_verified": False},
    {"email_verified": "true"},
])
def test_push_identity_is_pinned(sandbox, monkeypatch, claims):
    monkeypatch.setenv("FLEET_ASSET_PUSH", json.dumps(config()))

    def verify(_token, _request, *, audience):
        assert audience == AUDIENCE
        return {**CLAIMS, **claims}

    monkeypatch.setattr(asset_push.id_token, "verify_oauth2_token", verify)
    with TestClient(fleet.app) as client:
        assert client.post("/cloud-asset/push", json=envelope()).status_code == 401
        assert client.post("/cloud-asset/push", json=envelope(), headers=TOKEN).status_code == 403
        assert not fleet.app.state.recent_messages


def test_verify_dependency_failure_and_large_body(sandbox, monkeypatch):
    monkeypatch.setenv("FLEET_ASSET_PUSH", json.dumps(config()))

    def unavailable(*_args, **_kwargs):
        raise TransportError

    monkeypatch.setattr(asset_push.id_token, "verify_oauth2_token", unavailable)
    with TestClient(fleet.app) as client:
        assert client.post("/cloud-asset/push", json=envelope(), headers=TOKEN).status_code == 503
        assert client.post("/cloud-asset/push", content=b"x" * (asset_push.MAX_BODY_BYTES + 1),
                           headers=TOKEN).status_code == 413
        assert not fleet.app.state.recent_messages


def test_canonical_scope_and_verified_hint(monkeypatch, sandbox):
    monkeypatch.setenv("FLEET_ASSET_PUSH", json.dumps(config()))
    monkeypatch.setattr(asset_push.id_token, "verify_oauth2_token", lambda *_args, **_kwargs: CLAIMS)
    ready, refreshed = threading.Event(), threading.Event()
    attempts = []
    real_refresh = fleet.refresh

    def refresh(project):
        attempts.append(project)
        real_refresh(project)
        (ready if len(attempts) == 1 else refreshed).set()

    monkeypatch.setattr(fleet, "refresh", refresh)
    monkeypatch.setattr(fleet, "MIN_HINT_SCAN_INTERVAL", 0)
    with TestClient(fleet.app) as client:
        assert ready.wait(2)
        send = lambda json: client.post("/cloud-asset/push", json=json, headers=TOKEN)
        assert send(envelope(ancestors=["projects/999"])).status_code == 204
        assert send(envelope(name="//compute.googleapis.com/projects/other-project/global/firewalls/admin")).status_code == 204
        assert send({**envelope(), "subscription": "projects/other/subscriptions/fleet-push"}).status_code == 204
        assert attempts == [PROJECT]
        assert not fleet.app.state.recent_messages
        assert send(envelope()).status_code == 204
        assert refreshed.wait(2)
        assert send(envelope()).status_code == 204
        assert attempts == [PROJECT, PROJECT]
        assert list(fleet.app.state.recent_messages) == ["1"]


def test_hint_needs_mapping_to_an_enrolled_project():
    with pytest.raises(ValueError, match="Invalid FLEET_ASSET_PUSH"):
        asset_push.Settings.load(json.dumps(config()), {"unrelated-project"})


def test_worker_retries_after_storage_error(sandbox, monkeypatch):
    attempts = []
    recovered = threading.Event()
    real_refresh = fleet.refresh

    def refresh(project):
        attempts.append(project)
        if len(attempts) == 1:
            raise sqlite3.OperationalError("Synthetic database outage")
        real_refresh(project)
        recovered.set()

    monkeypatch.setattr(fleet, "refresh", refresh)
    monkeypatch.setattr(fleet, "FLEET_SCAN_INTERVAL", 0.05)
    with TestClient(fleet.app):
        assert recovered.wait(2)
        page = fleet.exposures(PROJECT, after="", limit=1, identity=("Default", {PROJECT}))
        assert page["snapshot"] is not None and not page["stale"]
