from __future__ import annotations

import asyncio
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app.defence import ledger as workflow
from app.defence import api
from app.defence.api import app


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(workflow, "VERIFICATION_INTERVAL", 0)
    return workflow.Ledger(tmp_path)


def request_and_approve(store):
    action = store.request("portal-admin", "requester")
    store.authorize(action["id"], "approver", approve=True)
    return action


def test_automatic_enforcement_and_verified_effect(store):
    store.preauthorized_actions = frozenset({"close_public_access"})
    for _ in range(4):
        store.step()
    snapshot = store.snapshot()
    assert snapshot["targets"][0]["public_access"] is False
    assert snapshot["targets"][0]["service_healthy"] is True
    action, = snapshot["actions"]
    assert action["state"] == "verified"
    assert action["approved_by"] == "sandbox-policy"
    assert action["before_state"]["public_access"] is True
    assert action["before_state"]["revision"] + 1 == action["verification"]["revision"]
    assert action["before_state"]["observed_at"] <= action["verification"]["observed_at"]
    assert [event["kind"] for event in reversed(snapshot["audit"])] == [
        "queued", "applying", "verifying", "verified",
    ]
    store.step()
    assert len(store.snapshot()["actions"]) == 1


def test_duplicate_requests_stop_and_resume(store):
    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(lambda _: store.request("portal-admin", "requester")["id"], range(4)))
    assert len(set(ids)) == 1
    with pytest.raises(workflow.Conflict):
        store.authorize(ids[0], "requester", approve=True)
    store.authorize(ids[0], "approver", approve=True)
    store.step()
    assert store.snapshot()["actions"][0]["state"] == "applying"
    store.suspend("operator", freeze=True)
    with pytest.raises(workflow.Conflict):
        store.suspend("operator", freeze=False)
    store.step()
    assert store.snapshot()["actions"][0]["state"] == "cancelled"
    assert store.snapshot()["targets"][0]["public_access"] is True
    store.suspend("operator", freeze=False)
    new_action = store.request("portal-admin", "requester")
    assert new_action["id"] != ids[0]


def test_reconcile_accepted_effect_after_restart_and_stop(store, tmp_path):
    action = request_and_approve(store)
    store.step()
    assert store.provider.compare_and_set("portal-admin", action["before_revision"], action["id"],
                                          public_access=False, private_route=True)
    restarted = workflow.Ledger(tmp_path)
    restarted.suspend("operator", freeze=True)
    restarted.step()
    restarted.step()
    snapshot = restarted.snapshot()
    assert snapshot["actions"][0]["state"] == "verified"
    assert snapshot["targets"][0]["revision"] == action["before_revision"] + 1
    assert snapshot["frozen"] is True


def test_rechecks_revision_before_writing(store):
    request_and_approve(store)
    assert store.provider.compare_and_set("portal-admin", 1, "external-change", public_access=True, private_route=True)
    store.step()
    store.step()
    assert store.snapshot()["actions"][0]["state"] == "escalated"
    assert store.snapshot()["targets"][0]["public_access"] is True


def test_revoked_automatic_authority_blocks_queued_action(store):
    store.preauthorized_actions = frozenset({"close_public_access"})
    store.step()
    store.preauthorized_actions = frozenset()
    store.step()
    store.step()
    assert store.snapshot()["actions"][0]["state"] == "escalated"
    assert store.snapshot()["targets"][0]["public_access"] is True


def test_class_revocation_survives_worker_restart(tmp_path):
    store = workflow.Ledger(tmp_path, profile="recovery",
                            preauthorized_actions=frozenset({"recover_private_service"}))
    store.step()
    restarted = workflow.Ledger(tmp_path, preauthorized_actions=frozenset({"close_public_access"}))
    restarted.step()
    restarted.step()
    current = restarted.snapshot()
    assert current["frozen"] is True
    assert current["actions"][0]["state"] == "escalated"
    assert current["targets"][0]["private_route"] is False


def test_revocation_reconciles_accepted_operation_without_new_write(tmp_path, monkeypatch):
    monkeypatch.setattr(workflow, "VERIFICATION_INTERVAL", 0)
    store = workflow.Ledger(tmp_path, profile="recovery",
                            preauthorized_actions=frozenset({"recover_private_service"}))
    for _ in range(3):
        store.step()
    with closing(sqlite3.connect(store.provider.path)) as conn, conn:
        conn.execute("UPDATE resource SET service_available = 0")
    restarted = workflow.Ledger(tmp_path)
    restarted.step()
    current = restarted.snapshot()
    assert current["frozen"] is True
    assert current["actions"][0]["state"] == "escalated"
    assert current["targets"][0]["revision"] == 2
    assert current["targets"][0]["public_access"] is False


def test_stop_cancels_preauthorized_recovery_without_side_effect(tmp_path):
    store = workflow.Ledger(tmp_path, profile="recovery",
                            preauthorized_actions=frozenset({"recover_private_service"}))
    store.step()
    store.suspend("operator", freeze=True)
    store.step()
    current = store.snapshot()
    assert current["actions"][0]["state"] == "cancelled"
    assert current["targets"][0]["private_route"] is False


def test_default_is_manual_and_legacy_flag_grants_only_exposure(tmp_path):
    assert not api.configured_preauthorizations(None, legacy_auto=False)
    legacy_policy = api.configured_preauthorizations(None, legacy_auto=True)
    assert legacy_policy == {"close_public_access"}
    assert not api.configured_preauthorizations("", legacy_auto=True)
    with pytest.raises(RuntimeError, match="unknown sandbox action class"):
        api.configured_preauthorizations("recover_private_service,unknown", legacy_auto=False)
    store = workflow.Ledger(tmp_path, profile="recovery", preauthorized_actions=legacy_policy)
    store.step()
    assert store.snapshot()["actions"] == []


def test_failed_verification_keeps_public_access_closed(store):
    request_and_approve(store)
    store.step()
    store.step()
    with closing(sqlite3.connect(store.provider.path)) as conn, conn:
        conn.execute("UPDATE resource SET service_available = 0")
    store.step()
    snapshot = store.snapshot()
    assert snapshot["actions"][0]["state"] == "escalated"
    assert snapshot["frozen"] is True
    assert snapshot["targets"][0]["public_access"] is False


def test_service_recovery_compensates_without_opening_public_access(tmp_path, monkeypatch):
    monkeypatch.setattr(workflow, "VERIFICATION_INTERVAL", 0)
    store = workflow.Ledger(tmp_path, profile="recovery")
    action = request_and_approve(store)
    assert action["kind"] == "recover_private_service"
    store.step()
    store.step()
    with closing(sqlite3.connect(store.provider.path)) as conn, conn:
        conn.execute("UPDATE resource SET service_available = 0")
    store.step()
    snapshot = store.snapshot()
    assert snapshot["actions"][0]["state"] == "compensated"
    assert snapshot["targets"][0]["public_access"] is False
    assert snapshot["targets"][0]["private_route"] is False
    assert snapshot["frozen"] is True


def test_recovery_verified(tmp_path, monkeypatch):
    monkeypatch.setattr(workflow, "VERIFICATION_INTERVAL", 0)
    store = workflow.Ledger(tmp_path, profile="recovery")
    request_and_approve(store)
    for _ in range(3):
        store.step()
    action = store.snapshot()["actions"][0]
    assert action["state"] == "verified"
    assert action["before_state"]["service_healthy"] is False
    assert action["verification"]["service_healthy"] is True


def test_missing_target_stops_and_preserves_audit(store):
    request_and_approve(store)
    with closing(sqlite3.connect(store.provider.path)) as conn, conn:
        conn.execute("DELETE FROM resource WHERE id = ?", ("portal-admin",))
    store.step()
    snapshot = store.snapshot()
    assert snapshot["actions"][0]["state"] == "escalated"
    assert snapshot["actions"][0]["verification"]["target_present"] is False
    assert snapshot["frozen"] is True
    first = store.audit_page(None, 2)
    second = store.audit_page(first["next"], 2)
    assert first["items"][-1]["seq"] > second["items"][0]["seq"]


def test_ledger_cannot_rebind_to_recreated_provider(store, tmp_path):
    store.provider.path.rename(tmp_path / "backup-sandbox.sqlite3")
    with pytest.raises(RuntimeError, match="different sandbox provider"):
        workflow.Ledger(tmp_path)


def test_provider_state_does_not_enroll_a_new_target(store):
    with closing(sqlite3.connect(store.provider.path)) as conn, conn:
        conn.execute("INSERT INTO resource VALUES (?, ?, 1, 1, 1, 1, NULL)", ("foreign", "Other service"))
    assert [target["id"] for target in store.snapshot()["targets"]] == ["portal-admin"]
    with pytest.raises(KeyError, match="outside the enrolled sandbox"):
        store.request("foreign", "requester")
    assert not store.provider.compare_and_set("foreign", 1, "out-of-scope", public_access=False, private_route=True)


def test_postgres_action_ledger(tmp_path, monkeypatch):
    dsn = os.getenv("DEFENCE_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("An empty, isolated PostgreSQL test database was not configured")
    monkeypatch.setattr(workflow, "VERIFICATION_INTERVAL", 0)
    store = workflow.Ledger(tmp_path, dsn=dsn)
    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(lambda _: store.request("portal-admin", "requester")["id"], range(4)))
    assert len(set(ids)) == 1
    store.authorize(ids[0], "approver", approve=True)
    store.step()
    store.step()
    restarted = workflow.Ledger(tmp_path, dsn=dsn)
    restarted.step()
    assert restarted.snapshot()["actions"][0]["state"] == "verified"
    assert restarted.audit_page(None, 1)["items"][0]["kind"] == "verified"


def test_api_requires_opt_in_and_separate_tokens(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFENCE_SANDBOX", "0")
    with TestClient(app) as client:
        assert client.get("/api/defence").status_code == 404

    monkeypatch.setenv("DEFENCE_SANDBOX", "1")
    monkeypatch.setenv("DEFENCE_AUTO_SANDBOX", "0")
    monkeypatch.delenv("DEFENCE_PREAUTHORIZED_ACTIONS", raising=False)
    monkeypatch.setenv("DEFENCE_SANDBOX_PROFILE", "exposure")
    monkeypatch.setenv("DEFENCE_DIR", str(tmp_path))
    monkeypatch.setattr(workflow, "VERIFICATION_INTERVAL", 0)
    headers = {}
    for role in ("requester", "approver", "operator", "viewer"):
        token = f"{role}-only-for-test".ljust(48, "-")
        headers[role] = {"Authorization": f"Bearer {token}"}
        monkeypatch.setenv(f"DEFENCE_{role.upper()}_TOKEN", token)

    with TestClient(app) as client:
        path = "/api/defence"
        assert client.get(path).status_code == 401
        assert client.get(path, headers=headers["viewer"]).headers["cache-control"] == "no-store"
        assert client.post(f"{path}/actions", headers=headers["viewer"], json={"target_id": "portal-admin"}).status_code == 403
        assert client.post(f"{path}/actions", headers=headers["requester"], json={"target_id": "outside-scope"}).status_code == 404
        response = client.post(f"{path}/actions", headers=headers["requester"], json={"target_id": "portal-admin"})
        assert response.status_code == 202
        approve = f"{path}/actions/{response.json()['id']}/approve"
        assert client.post(approve, headers=headers["requester"]).status_code == 403
        assert client.post(approve, headers=headers["approver"]).status_code == 200
        for _ in range(40):
            snapshot = client.get(path, headers=headers["viewer"]).json()
            if snapshot["actions"][0]["state"] == "verified":
                break
            time.sleep(0.1)
        assert snapshot["actions"][0]["state"] == "verified"
        assert client.post(f"{path}/stop", headers=headers["approver"]).status_code == 403
        assert client.post(f"{path}/stop", headers=headers["operator"]).json() == {"frozen": True}


@pytest.mark.parametrize(("profile", "action_class"), [
    ("exposure", "close_public_access"), ("recovery", "recover_private_service"),
])
def test_preauthorized_profiles_verify_without_post(tmp_path, monkeypatch, profile, action_class):
    monkeypatch.setenv("DEFENCE_SANDBOX", "1")
    monkeypatch.setenv("DEFENCE_SANDBOX_PROFILE", profile)
    monkeypatch.setenv("DEFENCE_DIR", str(tmp_path))
    monkeypatch.setenv("DEFENCE_PREAUTHORIZED_ACTIONS", action_class)
    monkeypatch.setattr(workflow, "VERIFICATION_INTERVAL", 0)
    monkeypatch.setattr(api, "WORKER_INTERVAL", 0.01)
    for role in api.ROLES:
        monkeypatch.setenv(f"DEFENCE_{role.upper()}_TOKEN", role.ljust(32, "_"))
    headers = {"Authorization": f"Bearer {'viewer'.ljust(32, '_')}"}
    with TestClient(app) as client:
        for _ in range(40):
            snapshot = client.get("/api/defence", headers=headers).json()
            if snapshot["actions"] and snapshot["actions"][0]["state"] == "verified":
                break
            time.sleep(0.01)
        assert snapshot["preauthorized_actions"] == [action_class]
        assert snapshot["actions"][0]["kind"] == action_class
        assert snapshot["actions"][0]["approved_by"] == "sandbox-policy"
        assert snapshot["targets"][0]["public_access"] is False
        assert snapshot["targets"][0]["service_healthy"] is True
        assert snapshot["worker"]["status"] == "healthy"
        assert snapshot["worker"]["last_success_at"] is not None


def test_worker_health_records_attempt_failure_and_staleness(monkeypatch):
    health = api.WorkerHealth()
    assert health.view()["status"] == "starting"
    monkeypatch.setattr(api, "WORKER_INTERVAL", 0.01)

    async def exercise():
        stop = asyncio.Event()

        class UnavailableLedger:
            def step(self):
                raise RuntimeError("Test provider unavailable")

        worker = asyncio.create_task(api.run_worker(UnavailableLedger(), stop, health))
        for _ in range(40):
            if health.view()["status"] == "degraded":
                break
            await asyncio.sleep(0.01)
        stop.set()
        await worker

    asyncio.run(exercise())
    assert health.view()["status"] == "degraded"
    assert health.view()["last_success_at"] is None
    assert health.view()["last_attempt_at"] is not None
    health.observation = replace(health.observation, completed_clock=time.monotonic() - api.WORKER_STALE_AFTER)
    assert health.view()["status"] == "stale"
