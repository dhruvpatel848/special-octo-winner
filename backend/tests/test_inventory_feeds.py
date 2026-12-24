import secrets

import pytest
from app.access import User, access, digest
from app.db import Asset, AuditEvent, session_scope
from app.inventory_feeds import BASE, records

ENDPOINT = "/api/ingest/assets"


def auth(key):
    return {"Authorization": "Bearer " + key}


@pytest.mark.parametrize("kind,payload", [
    ("ServiceNow", {"result": [{"name": "node", "sys_id": "1", "owned_by": {"display_value": "ops"}}]}),
    ("NetBox", {"results": [{"name": "node", "id": 1, "primary_ip": {"address": "192.0.2.10/24"}}]}),
    ("Intune", {"value": [{"deviceName": "node", "id": "1"}]}),
    ("EC2", {"Reservations": [{"Instances": [{"InstanceId": "1", "Tags": [{"Key": "Name", "Value": "node"}]}]}]}),
    ("Generic", [{"external_id": "1", "hostname": "node"}]),
])
def test_formats(kind, payload):
    item = records(kind, payload)["1"]
    assert item["hostname"] == "node"
    if kind == "NetBox":
        assert item["ip"] == "192.0.2.10"
    if kind == "ServiceNow":
        assert item["owner"] == "ops"


def test_inventory_import(client, monkeypatch):
    tokens = {r: secrets.token_urlsafe(32) for r in ("admin", "operator")}
    monkeypatch.setattr(access, "users", {r: User(r, r, digest(t)) for r, t in tokens.items()})
    monkeypatch.setattr(access, "production", True)
    monkeypatch.setattr(access, "passwords", False)
    monkeypatch.setattr(access, "origin", "http://testserver")
    admin = auth(tokens["admin"])
    operator = auth(tokens["operator"])
    assert client.get(BASE, headers=operator).status_code == 403
    assert client.post(ENDPOINT, headers=admin, json={"ping": True}).status_code == 401

    def register():
        result = client.post(BASE, headers=admin, json={"kind":"Generic", "name":secrets.token_hex(16)})
        assert result.status_code == 200
        return result.json()["id"], auth(result.json()["token"])

    fid, sender = register()
    assert client.get(BASE, headers=sender).status_code == 401
    assert client.post("/api/ingest/alerts", headers=sender, json={"ping":True}).status_code == 401
    assert client.post(ENDPOINT, headers=sender, json={"ping":True}).json()["ok"]
    item = {"external_id":"host-A", "hostname":"First", "ip":"192.0.2.42"}
    def send(data):
        return client.post(ENDPOINT, headers=sender, json=data)
    assert send([item, item]).status_code == 422
    assert send([item, {**item, "external_id":"B", "managed":True}]).status_code == 422
    first = send(item).json()
    assert first["created"] == 1
    aid = first["ids"]["host-A"]
    with session_scope() as db:
        asset = db.get(Asset, aid)
        assert asset.hostname == "First" and not asset.managed and asset.status == "discovered"
        asset.status = "suspicious"
    assert send({**item, "hostname":"Second"}).json()["refreshed"] == 1
    upload = f"{BASE}/{fid}/import?revision=1"
    assert client.post(upload, headers=operator, json=item).status_code == 403
    assert client.post(upload, headers=admin, json=item).json()["refreshed"] == 1
    with session_scope() as db:
        asset = db.get(Asset, aid)
        assert asset.status == "suspicious" and asset.hostname == "First"
        assert db.query(AuditEvent).filter_by(agent="inventory:"+fid, message="Inventory imported").count() == 2
    _, second = register()
    assert client.post(ENDPOINT, headers=second, json=item).json()["ids"]["host-A"] != aid
    source = next(s for s in client.get(BASE, headers=admin).json() if s["id"] == fid)
    assert source["count"] == 1 and source["checked"] and "key_hash" not in source
    rotated = client.post(f"{BASE}/{fid}/rotate?revision=1", headers=admin)
    assert send(item).status_code == 401
    assert client.post(upload, headers=admin, json=item).status_code == 409
    sender = auth(rotated.json()["token"])
    assert send(item).status_code == 200
    assert client.post(f"{BASE}/{fid}/disable?revision=2", headers=admin).status_code == 200
    assert send(item).status_code == 401


