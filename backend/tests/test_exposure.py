"""GCP exposure evidence uses fixture inventory and never accesses a cloud account."""
from copy import deepcopy
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import exposure, gcp_fleet as fleet

PROJECT = "demo-project"
NETWORK = f"projects/{PROJECT}/global/networks/primary"
VM = {
    "name": "app-1", "id": "1", "zone": "zones/us-central1-a", "status": "RUNNING",
    "labels": {"owner": "accounts"}, "tags": {"items": ["app"]},
    "networkInterfaces": [{"network": NETWORK, "accessConfigs": [{"natIP": "34.1.2.3"}]}],
}
RULE = {
    "name": "admin-access", "id": "2", "direction": "INGRESS", "network": NETWORK,
    "sourceRanges": ["0.0.0.0/0"], "targetTags": ["app"],
    "allowed": [{"IPProtocol": "6", "ports": ["20-24", "3389"]}],
}


@pytest.fixture
def snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(fleet, "DB", tmp_path / "fleet.sqlite")
    fleet.initialize([PROJECT, "another-project"])
    raw = {"instances": [deepcopy(VM)], "firewalls": [deepcopy(RULE)], "networks": [], "subnetworks": []}
    result = {"raw": {PROJECT: raw}, "errors": []}
    monkeypatch.setattr(fleet.gcp, "collect", lambda _: result)
    return raw, result


def test_candidate_requires_public_interface_on_matching_network_and_tcp_port():
    raw = {"instances": [deepcopy(VM)], "firewalls": [deepcopy(RULE)]}
    record = next(iter(exposure.candidates(PROJECT, raw).values()))
    assert record["ports"] == [22, 3389]
    assert record["effective_access"] == "unknown"
    assert record["owner"] == "accounts"
    raw["instances"][0]["networkInterfaces"] = [
        {"network": NETWORK, "accessConfigs": []},
        {"network": f"projects/{PROJECT}/global/networks/secondary",
         "accessConfigs": [{"natIP": "34.1.2.3"}]},
    ]
    assert exposure.candidates(PROJECT, raw) == {}


@pytest.mark.parametrize("override", [
    {"disabled": True}, {"direction": "EGRESS"}, {"targetTags": ["other"]},
    {"targetTags": [], "targetServiceAccounts": ["other@example.com"]},
    {"allowed": [{"IPProtocol": "udp", "ports": ["22"]}]},
    {"allowed": [{"IPProtocol": "tcp", "ports": ["2200"]}]},
    {"sourceRanges": ["::/0"]},
    {"sourceRanges": [], "sourceTags": ["internal"]},
    {"destinationRanges": ["10.0.0.0/8"]},
])
def test_does_not_report_outside_cohort(override):
    raw = {"instances": [VM], "firewalls": [{**RULE, **override}]}
    assert exposure.candidates(PROJECT, raw) == {}


def test_reconciliation_reopens_candidate_and_keeps_coverage_failures_separate(snapshot):
    raw, result = snapshot
    identity = ("Default", {PROJECT})

    def current():
        return fleet.exposures(PROJECT, after="", limit=10, identity=identity)

    awaiting = current()
    assert awaiting["snapshot"] is None and awaiting["stale"] is True
    fleet.refresh(PROJECT)
    first = current()
    candidate = first["items"][0]
    assert first["counts"] == {"candidate": 1, "no_longer_observed": 0}

    raw["firewalls"].clear()
    result["errors"] = [{"resource": "firewalls", "status": 403}]
    fleet.refresh(PROJECT)
    assert current() == {**first, "stale": True}
    result["errors"].clear()
    raw.pop("firewalls")
    fleet.refresh(PROJECT)
    assert current() == {**first, "stale": True}

    raw["firewalls"] = []
    fleet.refresh(PROJECT)
    absent = current()
    assert absent["counts"] == {"candidate": 0, "no_longer_observed": 1}
    assert absent["items"][0]["last_seen"] == first["snapshot"]
    assert absent["items"][0]["effective_access"] == "unknown"

    raw["firewalls"] = [deepcopy(RULE)]
    fleet.refresh(PROJECT)
    final = current()
    assert final["items"][0]["id"] == candidate["id"]
    assert final["items"][0]["first_seen"] == candidate["first_seen"]
    assert final["items"][0]["reopened"] == 1
    with pytest.raises(HTTPException, match="Restart pagination") as exceeded:
        fleet.exposures(PROJECT, after="", limit=1, snapshot=absent["snapshot"], identity=identity)
    assert exceeded.value.status_code == 409
    history = fleet.exposure_history(PROJECT, candidate["id"], after=0, limit=2, identity=identity)
    assert [event["event"] for event in history["items"]] == ["observed", "no_longer_observed"]
    resumed = fleet.exposure_history(PROJECT, candidate["id"], after=history["next"], limit=2, identity=identity)
    assert [event["event"] for event in resumed["items"]] == ["reopened"]


def test_workspace_authorization_and_reassignment(snapshot):
    fleet.refresh(PROJECT)
    with pytest.raises(HTTPException) as denied:
        fleet.exposures(PROJECT, after="", limit=1, identity=("Another", {"another-project"}))
    assert denied.value.status_code == 404
    fleet.initialize([PROJECT], {PROJECT: "Another"})
    page = fleet.exposures(PROJECT, after="", limit=1, identity=("Another", {PROJECT}))
    assert page["snapshot"] is None and page["items"] == []
    assert fleet.coverage(("Another", {PROJECT}))[0]["success"] is None


def test_fleet_exposure_routes_enforce_bearer_scope_and_read_only(snapshot, monkeypatch):
    _, result = snapshot
    monkeypatch.setattr(fleet.settings, "gcp_project_ids", PROJECT)
    monkeypatch.setattr(fleet.settings, "gcp_auth", "adc")
    monkeypatch.setenv("FLEET_TOKEN", "a" * 32)
    monkeypatch.delenv("FLEET_WORKSPACES", raising=False)
    monkeypatch.setattr(fleet.gcp, "collect", lambda _: result)
    fleet.refresh(PROJECT)
    path = f"/projects/{PROJECT}/exposures"
    with TestClient(fleet.app) as client:
        assert client.get(path).status_code in (401, 403)
        client.headers["Authorization"] = "Bearer " + "a" * 32
        response = client.get(path)
        assert response.status_code == 200
        candidate = response.json()["items"][0]
        assert candidate["effective_access"] == "unknown"
        assert client.get(path + f"/{candidate['id']}/history").json()["items"][0]["event"] == "observed"
        assert client.get("/projects/another-project/exposures").status_code == 404
        assert client.post(path).status_code == 405
        findings = client.get(f"/projects/{PROJECT}/findings").json()["items"]
        record = next(item for item in findings if item["id"].startswith("GCP-EXP-"))
        assert record["effective_access"] == "unknown"
        assert not ({"known_exploited", "cvss", "exploitability", "cve"} & record.keys())


def test_slow_complete_inventory_does_not_make_old_evidence_fresh(snapshot, monkeypatch):
    _, result = snapshot
    clock = [10000.0]
    monkeypatch.setattr(fleet, "time", SimpleNamespace(time=lambda: clock[0]))

    def collect(_):
        clock[0] += fleet.STALE_AFTER_SECONDS + 10
        return result

    monkeypatch.setattr(fleet.gcp, "collect", collect)
    fleet.refresh(PROJECT)
    identity = ("Default", {PROJECT})
    page = fleet.exposures(PROJECT, after="", limit=1, identity=identity)
    assert page["snapshot"] == 10000.0 and page["stale"]
    assert fleet.coverage(identity)[0]["stale"]
    assert fleet.page(PROJECT, "assets", limit=1, identity=identity)["stale"]


def test_counts_cover_complete_observation_cohort_across_pages(snapshot):
    raw, _ = snapshot
    raw["firewalls"].append({**RULE, "id": "3", "name": "also-allows-admin"})
    fleet.refresh(PROJECT)
    identity = ("Default", {PROJECT})
    first = fleet.exposures(PROJECT, after="", limit=1, identity=identity)
    second = fleet.exposures(PROJECT, after=first["next"], limit=1, snapshot=first["snapshot"], identity=identity)
    assert first["counts"] == second["counts"] == {"candidate": 2, "no_longer_observed": 0}
    assert {row["asset"] for page in (first, second) for row in page["items"]} == {"app-1"}
    assert {row["effective_access"] for page in (first, second) for row in page["items"]} == {"unknown"}


def test_failed_snapshot_commit_keeps_inventory_and_history_consistent(snapshot, monkeypatch):
    raw, _ = snapshot
    fleet.refresh(PROJECT)
    identity = ("Default", {PROJECT})
    first = fleet.exposures(PROJECT, after="", limit=1, identity=identity)
    rid = first["items"][0]["id"]
    original = exposure.reconcile

    def fail_before_commit(*args):
        original(*args)
        raise RuntimeError("Synthetic save failure")

    monkeypatch.setattr(exposure, "reconcile", fail_before_commit)
    raw["firewalls"].clear()
    fleet.refresh(PROJECT)
    assert fleet.exposures(PROJECT, after="", limit=1, identity=identity) == {**first, "stale": True}
    history = fleet.exposure_history(PROJECT, rid, after=0, limit=2, identity=identity)
    assert [event["event"] for event in history["items"]] == ["observed"]
    assert fleet.page(PROJECT, "findings", limit=10, identity=identity)["stale"]
