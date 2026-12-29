"""A generated service-account key signs actual JWT assertions. All Google HTTP calls are intercepted."""
import json
import secrets
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import connections, connection_http, gcp_accounts as gcp
from app.access import access, User, digest
from app.db import Alert, Asset, AuditEvent, TelemetryEvent, session_scope

BASE = "/api/integrations/gcp"
PROJECT = "sample-project"
EMAIL = "inventory@sample-project.iam.gserviceaccount.com"


def google_transport(public_key):
    state = {"grants":set().union(*gcp.REQUIRED.values()), "calls":[]}
    project = {"projectId":PROJECT,"name":"projects/5123","state":"ACTIVE"}
    vm = {"name":"canary","id":"321","machineType":"a/machine","networkInterfaces":[
        {"name":"nic0","network":"global/networks/net","networkIP":"10.0.0.2"}],
        "serviceAccounts":[{"email":"target@sample-project.iam.gserviceaccount.com"}]}
    def exchange(url, method, headers, data, timeout):
        u = urlsplit(url)
        state["calls"].append(u.path)
        if u.hostname == "oauth2.googleapis.com":
            assertion = parse_qs(data)[b"assertion"][0]
            claim = jwt.decode(assertion, public_key, algorithms=["RS256"], audience=url)
            assert claim["iss"] == EMAIL
            return {"access_token":"test-token","expires_in":3600,"token_type":"Bearer"}
        assert headers["Authorization"] == "Bearer test-token"
        if u.path == "/v3/projects:search":
            return {"projects":[project]} if "pageToken=abc" in u.query else {"nextPageToken":"abc"}
        if u.path == "/v3/projects/"+PROJECT:
            return project
        if u.path.endswith(":testIamPermissions"):
            assert "compute.firewallPolicies.update" in json.loads(data)["permissions"]
            return {"permissions":sorted(state["grants"])}
        if u.path.endswith("/aggregated/instances"):
            return {"items":{"zones/us-central1-a":{"instances":[vm]}}}
        if u.path.endswith("/global/networks"):
            return {"items":[{"id":"213","name":"net"}]}
        if u.path.endswith("/global/firewallPolicies"):
            return {"items":[{"id":"302","name":"pilot","fingerprint":"sample",
                              "associations":[{"attachmentTarget":"global/networks/net"}],"rules":[]}]}
        if u.path.endswith(":searchAllResources") or u.path.endswith(":searchAllIamPolicies"):
            return {"results":[]}
        if u.path.endswith("/findings"):
            return {"listFindingsResults":[{"finding":{"name":"projects/5123/findings/42",
                "category":"test-rule","severity":"HIGH","eventTime":"2026-11-14T02:12:30Z",
                "resourceName":"//compute.googleapis.com/projects/sample-project/zones/us-central1-a/instances/321"}}]}
        if u.path.endswith("/entries:list"):
            return {"entries":[{"resource":{"labels":{"project_id":PROJECT, "instance_id":"321","zone":"us-central1-a"}},
                                "logName":"projects/sample-project/logs/compute.googleapis.com%2Ffirewall",
                                "jsonPayload":{"disposition":"DENIED", "secret":"do-not-store"}}]}
        raise AssertionError(url)

    return exchange, state


@pytest.fixture
def google(client, monkeypatch):
    admin, viewer = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    monkeypatch.setattr(access, "users", {"admin":User("admin","admin",digest(admin)),
                                         "viewer":User("viewer","viewer",digest(viewer))})
    monkeypatch.setenv("AEGIS_INTEGRATION_KEY", Fernet.generate_key().decode())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    creds = dict(email=EMAIL, private_key=pem)
    exchange, state = google_transport(key.public_key())
    monkeypatch.setattr(connection_http, "exchange", exchange)
    headers = {"Authorization":"Bearer "+admin}
    yield headers, {"Authorization":"Bearer "+viewer}, creds, state
    with session_scope() as db:
        db.query(TelemetryEvent).filter_by(source="gcp_logs").delete()
        for source in db.query(connections.Source).filter(connections.Source.credential.like("gcp-account:%")).all():
            db.query(connections.CollectionState).filter_by(source=source.id).delete()
            db.query(connections.access_observations.Snapshot).filter_by(source=source.id).delete()
            db.delete(source)
        db.query(gcp.GoogleAccount).delete()
        db.query(gcp.connections.cloud_findings.CloudLink).filter(
            gcp.connections.cloud_findings.CloudLink.alert_id.in_(db.query(Alert.id).filter(Alert.rule=="test-rule"))
        ).delete(synchronize_session=False)
        db.query(Alert).filter(Alert.rule=="test-rule").delete()
        db.query(Asset).filter(Asset.hostname=="canary",Asset.id.like("inv-%")).delete()


def test_resource_auth_and_secrets(google,client):
    headers, viewer, creds, state = google
    assert client.get(BASE, headers=viewer).status_code==403
    assert client.post(BASE+"/save",headers=viewer,json=creds).status_code==403
    invalid = client.post(BASE+"/test", headers=headers, json={**creds, "unexpected":creds["private_key"]})
    assert invalid.status_code==422 and "PRIVATE KEY" not in invalid.text
    assert client.post(BASE+"/test",headers=headers,json=creds).json()["projects"][0]["number"]=="5123"
    assert client.get(BASE,headers=headers).json()["accounts"]==[]
    result = client.post(BASE+"/save",headers=headers,json=creds)
    assert result.status_code==200 and "PRIVATE KEY" not in result.text
    account=result.json()["account"]
    account_id=account["id"]
    with session_scope() as db:
        row=db.get(gcp.GoogleAccount, account_id)
        assert "PRIVATE KEY" not in row.credential and gcp.unseal(row)==creds["private_key"]
        assert "PRIVATE KEY" not in str([a.data for a in db.query(AuditEvent)])
    assert "credential" not in client.get(BASE,headers=headers).text
    assert client.post(BASE+"/save",headers=headers,json={**creds,"id":account_id,"revision":1}).status_code==200
    assert client.post(BASE+"/"+account_id+"/projects?revision=1",headers=headers).status_code==409
    assert client.post(BASE+"/"+account_id+"/projects?revision=2",headers=headers).status_code==200
    assert client.post(BASE+"/"+account_id+"/delete?revision=2",headers=headers).status_code==200


def test_scoped_discovery_and_scheduled_ingestion(google,client):
    headers, _, creds, state = google
    account=client.post(BASE+"/save",headers=headers,json=creds).json()["account"]
    def post(verb, body=None):
        return client.post(f"{BASE}/{account['id']}/{verb}?revision=1&project={PROJECT}",headers=headers,json=body)
    state["grants"].add("compute.firewallPolicies.update")
    assert post("resources").status_code==400
    state["grants"].remove("compute.firewallPolicies.update")
    state["grants"].remove("compute.instances.list")
    assert post("permissions").json()["missing"]["gcp"]==["compute.instances.list"]
    schedule={"interval":15,"services":["gcp","gcp_assets","scc","gcp_logs"]}
    assert post("schedule",schedule).status_code==400
    state["grants"].add("compute.instances.list")
    assert post("resources").json()["instances"][0]["asset_id"] is None
    response=post("schedule",schedule)
    assert response.status_code==200, response.text
    with session_scope() as db:
        rows=db.query(connections.Source).filter_by(credential=gcp.REF+account["id"]).all()
        assert len(rows)==4
        assert all(r.enabled and r.next_run and "PRIVATE KEY" not in r.credential for r in rows)
    for row in sorted(rows,key=lambda s:s.provider):
        connections.sync(row.id,row.revision,"scheduler",automatic=True)
    data=post("resources").json()
    assert data["networks"][0]["name"]==data["policies"][0]["networks"][0]=="net"
    asset=data["instances"][0]["asset_id"]
    assert asset
    with session_scope() as db:
        assert db.query(Alert).filter_by(rule="test-rule").one().asset_id==asset
        event=db.query(TelemetryEvent).filter_by(asset_id=asset,source="gcp_logs").one()
        assert event.event_type=="network_denied" and "do-not-store" not in str(event.payload)
    assert post("delete").status_code==409
    state["grants"].add("compute.firewallPolicies.update")
    with pytest.raises(gcp.HTTPException) as exc:
        connections.sync(rows[0].id,rows[0].revision,"admin")
    assert exc.value.status_code==502
