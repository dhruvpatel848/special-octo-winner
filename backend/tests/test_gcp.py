"""GCP connector: normalisation of Compute API payloads and the read-only guard (no network)."""
import pytest

from app.connectors import gcp

P = "demo-proj"
BASE = f"https://www.googleapis.com/compute/v1/projects/{P}"
RAW = {P: {
    "networks": [{"name": "prod-vpc", "routingConfig": {"routingMode": "REGIONAL"}}],
    "subnetworks": [{"name": "app-sub", "region": f"{BASE}/regions/us-central1", "ipCidrRange": "10.10.0.0/24",
                     "network": f"{BASE}/global/networks/prod-vpc"}],
    "instances": [
        {"name": "web-1", "zone": f"{BASE}/zones/us-central1-a", "status": "RUNNING", "machineType": f"{BASE}/machineTypes/e2-medium",
         "labels": {"owner": "payments"}, "tags": {"items": ["web"]},
         "disks": [{"boot": True, "licenses": [f"{BASE}/global/licenses/debian-12-bookworm"]}],
         "networkInterfaces": [{"network": f"{BASE}/global/networks/prod-vpc", "subnetwork": f"{BASE}/regions/us-central1/subnetworks/app-sub",
                                "networkIP": "10.10.0.5", "accessConfigs": [{"natIP": "34.1.2.3"}]}]},
        {"name": "db-1", "zone": f"{BASE}/zones/us-central1-a", "status": "TERMINATED", "labels": {"criticality": "critical"},
         "tags": {"items": ["db"]},
         "networkInterfaces": [{"network": f"{BASE}/global/networks/prod-vpc", "subnetwork": f"{BASE}/regions/us-central1/subnetworks/app-sub",
                                "networkIP": "10.10.0.9"}]},
    ],
    "firewalls": [
        {"name": "allow-https", "network": f"{BASE}/global/networks/prod-vpc", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
         "targetTags": ["web"], "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]},
        {"name": "web-to-db", "network": f"{BASE}/global/networks/prod-vpc", "direction": "INGRESS", "sourceTags": ["web"],
         "targetTags": ["db"], "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}]},
        {"name": "disabled-open", "network": f"{BASE}/global/networks/prod-vpc", "disabled": True, "sourceRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "all"}]},
    ],
}}


def test_normalize_assets_and_edges():
    n = gcp.normalize(RAW)
    a = {x["id"]: x for x in n["assets"]}
    web, db = a[f"gcp-vm-{P}-web-1"], a[f"gcp-vm-{P}-db-1"]
    assert web["ip"] == "10.10.0.5" and web["os"] == "debian-12-bookworm" and web["model"] == "e2-medium"
    assert web["owner"] == "payments" and "internet-exposed" in web["tags"] and web["criticality"] == "high"
    assert db["criticality"] == "critical" and db["status"] == "degraded" and "internet-exposed" not in db["tags"]
    assert all(x["zone"] == "gcp" and x["discovery_sources"] == ["gcp_compute_api"] for x in n["assets"])
    e = {(x["source"], x["target"], x["relation"]) for x in n["edges"]}
    sub, net = f"gcp-sub-{P}-us-central1-app-sub", f"gcp-net-{P}-prod-vpc"
    assert (web["id"], sub, "routes_through") in e and (sub, net, "routes_through") in e
    assert ("gcp-internet", web["id"], "exposes") in e and ("gcp-internet", db["id"], "exposes") not in e
    assert (web["id"], db["id"], "can_reach") in e  # tag-based east-west rule
    assert [x["rule"] for x in n["exposures"]] == ["allow-https"]  # disabled rule ignored


def test_get_is_read_only_allow_listed():
    for url in ("https://cloudresourcemanager.googleapis.com/v1/projects", "https://evil.example/compute/v1/"):
        with pytest.raises(gcp.GcpError):
            gcp._get(url, "x")
    assert gcp.READ_ONLY_SCOPES == ["https://www.googleapis.com/auth/compute.readonly"]


def test_permission_hint():
    e = gcp.GcpError(403, "Required 'compute.instances.list' permission for 'projects/x'", "instances")
    assert "roles/compute.viewer" in gcp._hint(e)

def test_pages(monkeypatch):
    pages = iter([{"items": [i], "nextPageToken": str(i)} for i in range(60)] + [{"items": []}])
    monkeypatch.setattr(gcp, "_get", lambda *_: next(pages))
    assert len(gcp._paged("url", "instances")) == 60
    monkeypatch.setattr(gcp, "_get", lambda *_: {"nextPageToken": "same"})
    with pytest.raises(gcp.GcpError):
        gcp._paged("url", "instances")


def test_fleet_snapshot(tmp_path, monkeypatch):
    from app import gcp_fleet as fleet
    monkeypatch.setattr(fleet, "DB", tmp_path / "fleet.db")
    fleet.initialize([P])
    vm = RAW[P]["instances"][0]
    raw = {**RAW[P], "instances": [dict(vm, id=str(i), name=f"web-{i}") for i in range(10000)]}
    result = {"raw": {P: raw}, "errors": []}
    monkeypatch.setattr(gcp, "collect", lambda _: result)
    fleet.refresh(P)
    assert fleet.coverage(("test", {P}))[0]["assets"] == 10002
    first = fleet.page(P, "assets", identity=("test", {P}), limit=500)
    second = fleet.page(P, "assets", identity=("test", {P}), after=first["next"], limit=500)
    assert second["items"][0]["id"] > first["next"]
    assert fleet.coverage(("test", {P}))[0]["findings"] >= 10000
    result["errors"] = [{"resource": "instances", "status": 403}]
    fleet.refresh(P)
    assert fleet.coverage(("test", {P}))[0]["stale"]
    assert fleet.page(P, "assets", identity=("test", {P}), limit=500)["items"] == first["items"]
    result.update(raw={P: {**raw, "instances": raw["instances"][:2]}}, errors=[])
    fleet.refresh(P)
    assert fleet.coverage(("test", {P}))[0]["assets"] == 4
    assert not fleet.coverage(("test", {P}))[0]["stale"]

def test_gcp_only_api(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from app import gcp_fleet as fleet
    monkeypatch.setattr(fleet, "DB", tmp_path / "test.db")
    monkeypatch.setattr(gcp.settings, "gcp_project_ids", "my-project")
    monkeypatch.setattr(gcp.settings, "gcp_auth", "adc")
    monkeypatch.setenv("FLEET_TOKEN", "a" * 40)
    monkeypatch.setattr(gcp, "collect", lambda _: {"raw": {}, "errors": []})
    with TestClient(fleet.app) as client:
        assert client.get("/coverage").status_code in (401, 403)
        client.headers["Authorization"] = "Bearer " + "a" * 40
        assert client.get("/coverage").json()[0]["project"] == "my-project"
        assert client.get("/projects/my-project/assets?limit=501").status_code == 422
        assert client.get("/api/discovery/gcp").status_code == 404

def test_workspace_boundaries(monkeypatch, tmp_path):
    import json
    from fastapi.testclient import TestClient
    from app import gcp_fleet as fleet
    monkeypatch.setattr(fleet, "DB", tmp_path / "tenant.db")
    monkeypatch.setattr(gcp.settings, "gcp_auth", "adc")
    monkeypatch.setattr(gcp, "collect", lambda _: {"raw": {}, "errors": []})
    tenants = {n: {"projects": [n+"-project"], "tokens": [n*32]} for n in ("a","b")}
    monkeypatch.setenv("FLEET_WORKSPACES", json.dumps(tenants))
    with TestClient(fleet.app) as client:
        for name, other in (("a","b"),("b","a")):
            client.headers["Authorization"] = "Bearer " + name*32
            assert [row["project"] for row in client.get("/coverage").json()] == [name+"-project"]
            for kind in ("assets", "findings"):
                assert client.get(f"/projects/{other}-project/{kind}").status_code == 404
