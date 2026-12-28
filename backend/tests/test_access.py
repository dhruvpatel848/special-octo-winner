"""Exercise the production authorization boundary without starting any host workflows."""
import json
import secrets
from datetime import timedelta

import pytest
from starlette.websockets import WebSocketDisconnect

from app.access import Access, BrowserSession, User, access, authorize, digest
from app.config import settings
from app.db import AuditEvent, session_scope, utcnow

ORIGIN = "http://testserver"
BROWSER = {"Origin": ORIGIN}


@pytest.fixture
def secure(client, monkeypatch):
    tokens = {role: secrets.token_urlsafe(32) for role in ["admin", "operator", "approver", "viewer"]}
    users = {role: User(role, role, digest(token)) for role, token in tokens.items()}
    monkeypatch.setattr(access, "users", users)
    monkeypatch.setattr(access, "production", True)
    monkeypatch.setattr(access, "origin", ORIGIN)
    client.cookies.clear()
    yield tokens
    client.cookies.clear()


def test_bootstrap_fails_closed(monkeypatch):
    monkeypatch.setenv("AEGIS_ENV", "production")
    monkeypatch.setenv("AEGIS_ORIGIN", "https://soc.example")
    monkeypatch.delenv("AEGIS_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("AEGIS_USERS", raising=False)
    monkeypatch.setenv("DEFENCE_SANDBOX", "0")
    with pytest.raises(RuntimeError, match="live observation"):
        Access()
    monkeypatch.setattr(settings, "data_source", "live")
    with pytest.raises(RuntimeError, match="administrator"):
        Access()
    monkeypatch.setenv("AEGIS_ADMIN_TOKEN", "short")
    with pytest.raises(RuntimeError, match="Invalid"):
        Access()
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv("AEGIS_ADMIN_TOKEN", token)
    assert Access().token_user(token).role == "admin"
    monkeypatch.delenv("AEGIS_ADMIN_TOKEN")
    entry = {"role": "admin", "sha256": digest(token)}
    monkeypatch.setenv("AEGIS_USERS", json.dumps({"alice": entry, "bob": entry}))
    with pytest.raises(RuntimeError):
        Access()
    monkeypatch.setenv("AEGIS_USERS", json.dumps({"alice": entry}))
    assert Access().token_user(token).principal == "alice"
    monkeypatch.setenv("AEGIS_ORIGIN", "http://soc.example")
    with pytest.raises(RuntimeError, match="HTTPS"):
        Access()


def test_sessions_and_ws(client, secure):
    assert client.get("/healthz").json() == {"status": "ok"}
    for endpoint in ["/api/health", "/api/system", "/api/assets", "/api/command", "/api/audit", "/docs",
                     "/api/fix-reviews/workspace?action=approvals", "/api/fix-reviews/recommendations",
                     "/api/approvals", "/api/integrations/resource-access"]:
        assert client.get(endpoint).status_code == 401
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers=BROWSER):
            pytest.fail()
    assert client.post("/api/session", headers=BROWSER, json={"token": "no"}).status_code == 401
    response = client.post("/api/session", headers=BROWSER, json={"token": secure["viewer"]})
    assert response.json()["role"] == "viewer"
    assert "HttpOnly" in response.headers["set-cookie"] and "SameSite=strict" in response.headers["set-cookie"]
    assert client.get("/api/session").json()["authenticated"]
    assert client.get("/api/assets").status_code == 200
    assert client.post("/api/settings", json={}, headers=BROWSER).status_code == 403
    assert client.get("/api/integrations/llm").status_code == 403
    assert client.get("/api/session", headers={"Origin": "https://wrong.example"}).status_code == 403
    cookie = client.cookies.get(access.cookie)
    with client.websocket_connect("/ws", headers=BROWSER) as ws:
        assert ws.receive_json()["topic"] == "hello"
        assert client.delete("/api/session").status_code == 403
        assert client.delete("/api/session", headers=BROWSER).status_code == 200
        ws.send_text("ping")
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
    assert client.get("/api/assets", headers={"Cookie": f"{access.cookie}={cookie}"}).status_code == 401


def test_auth_expiry_rotation_and_audit(client, secure):
    client.post("/api/session", headers=BROWSER, json={"token": secure["admin"]})
    key = client.cookies.get(access.cookie)
    with session_scope() as db:
        db.get(BrowserSession, digest(key)).expires = utcnow() - timedelta(seconds=1)
    assert client.get("/api/assets").status_code == 401
    client.post("/api/session", headers=BROWSER, json={"token": secure["admin"]})
    access.users["admin"] = User("admin", "admin", digest(secrets.token_urlsafe(32)))
    assert client.get("/api/assets").status_code == 401
    with session_scope() as db:
        rows = db.query(AuditEvent).filter_by(kind="access", agent="admin").all()
        assert any(row.message == "POST /api/session 200" for row in rows)
        assert all(secure["admin"] not in str(row.to_dict()) and key not in str(row.to_dict()) for row in rows)


def test_roles_and_denied_writes(client, secure):
    for role, token in secure.items():
        headers = {"Authorization": "Bearer " + token}
        assert client.get("/api/assets", headers=headers).status_code == 200
        for path in ("/api/demo/reset", "/api/emulation/start", "/api/defence", "/api/missions",
                     "/api/vulnerabilities/remediate-auto", "/api/agents/synthesize", "/api/unclassified"):
            assert client.post(path, headers=headers).status_code == 403
        assert client.post("/api/settings", headers=headers, json={"demo_autopilot": True}).status_code == 403
        assert client.post("/api/settings", headers=headers, json={}).status_code == (200 if role == "admin" else 403)
        user = access.users[role]
        assert (authorize("POST", "/api/approvals/id", user) is None) == (role in {"admin", "approver"})
        assert (authorize("POST", "/api/host/sync", user) is None) == (role in {"admin", "operator"})


def test_no_fabricated_shares_or_workload_probes(client, monkeypatch):
    from app import main
    from app.host import workload

    assert main._source_percentages(0, 0, 0) == [0, 0, 0]
    assert main._source_percentages(1, 1, 0) == [50, 50, 0]
    assert sum(main._source_percentages(1, 1, 1)) == 100
    monkeypatch.setattr(main, "LIVE", True)
    monkeypatch.setattr(settings, "legacy_host_writes", False)
    monkeypatch.setattr(workload, "health", lambda: pytest.fail("Unexpected workload probe"))
    monkeypatch.setattr(workload, "config_state", lambda: pytest.fail("Unexpected configuration read"))
    assert main._workload_observation() == {"enabled": False}
    assert client.get("/api/host/workload").json()["enabled"] is False
    assert client.get("/api/settings").json()["settings"]["auto_response"] is False


def test_executive_counts_independent_of_investigation_page(client):
    from app.db import Alert

    before = client.get("/api/soc/executive").json()
    batch = secrets.token_hex(8)
    try:
        with session_scope() as db:
            for i in range(105):
                db.add(Alert(id=f"{batch}-{i}", ts=utcnow(), rule="test", title="Event", severity="high",
                             confidence=.9, tactic="configuration", technique="test", status="new", source=batch))
        after = client.get("/api/soc/executive").json()
        assert after["by_severity"]["high"] == before["by_severity"]["high"] + 105
        assert after["kpis"]["active_incidents"] == before["kpis"]["active_incidents"] + 105
        assert sum(after["by_severity"].values()) == after["kpis"]["active_incidents"]
    finally:
        with session_scope() as db:
            db.query(Alert).filter_by(source=batch).delete()

def test_feed_boundary_and_delivery(client, secure):
    from app.host.monitor import _sync_alerts
    from app.db import Alert

    base = "/api/integrations/feeds"
    endpoint = "/api/ingest/alerts"
    admin = {"Authorization": "Bearer " + secure["admin"]}
    viewer = {"Authorization": "Bearer " + secure["viewer"]}
    assert client.get(base, headers=viewer).status_code == 403
    source = {"name": "Test " + secrets.token_hex(5), "kind": "SIEM"}
    response = client.post(base, headers=admin, json=source)
    assert response.status_code == 200, response.text
    row = response.json()
    key = {"Authorization": "Bearer " + row["token"]}
    assert client.get("/api/system", headers=key).status_code == 401
    assert client.post(endpoint, headers=admin, json={}).status_code == 401
    assert client.post(endpoint, headers=key, json={"ping": True}).json() == {"ok": True}
    event = {"event_id": "a", "title": "Isolated test", "severity": "high", "rule": "test", "confidence": 0.92}
    assert client.post(endpoint, headers=key, json={**event, "confidence": 2}).status_code == 422
    result = client.post(endpoint, headers=key, json=event).json()
    assert result["duplicate"] is False
    assert client.post(endpoint, headers=key, json=event).json()["duplicate"]
    assert client.post(endpoint, headers=key, json={**event, "title": "Other"}).status_code == 409
    _sync_alerts([], False)
    with session_scope() as db:
        alert = db.get(Alert, result["id"])
        assert alert.status == "new"
        db.delete(alert)
    sources = client.get(base, headers=admin)
    assert row["token"] not in sources.text
    assert next(x for x in sources.json() if x["id"] == row["id"])["count"] == 1
    url = base + "/" + row["id"]
    rotated = client.post(url + "/rotate?revision=1", headers=admin).json()
    assert client.post(url + "/disable?revision=1", headers=admin).status_code == 409
    assert client.post(endpoint, headers=key, json=event).status_code == 401
    assert client.post(url + "/disable?revision=2", headers=admin).status_code == 200
    assert client.post(endpoint, headers={"Authorization":"Bearer "+rotated["token"]}, json=event).status_code == 401


@pytest.fixture
def assign_reviews():
    from app.resource_access import Policy
    def assign(ids):
        with session_scope() as db:
            db.merge(Policy(id=1,revision=1,rules={"user:operator":{"remediation":ids},
                                                 "user:approver":{"approvals":ids}}))
    yield assign
    with session_scope() as db:
        db.query(Policy).delete()


def test_asset_fix_review(client, secure, assign_reviews):
    from app.db import Vulnerability
    from concurrent.futures import ThreadPoolExecutor

    headers = {k: {"Authorization": "Bearer " + token} for k, token in secure.items()}
    admin, operator, approver = (headers[k] for k in ("admin", "operator", "approver"))
    url = "/api/fix-reviews"
    with session_scope() as db:
        v = db.query(Vulnerability).filter(Vulnerability.status == "open", Vulnerability.fixed_version != None).first()
        source = {"asset": v.asset_id, "source": "finding", "ref": v.id}
        before = v.to_dict()
    preview = client.get(url + "/preview", params=source, headers=operator).json()
    assert preview["review_only"] and preview["fix"] == v.fixed_version
    body = {**source, "revision": preview["revision"], "note": "Check maintenance window"}
    for role in ("viewer", "approver"):
        assert client.post(url, json=body, headers=headers[role]).status_code == 403
    assert client.post(url, json={**body, "fix": "override"}, headers=admin).status_code == 422
    assert client.post(url, json={**body, "revision": "0"*64}, headers=admin).status_code == 409
    with ThreadPoolExecutor(2) as pool:
        rows = list(pool.map(lambda _: client.post(url, json=body, headers=admin).json(), range(2)))
    assert rows[0]["id"] == rows[1]["id"]
    row = rows[0]
    assert row["status"] == "pending" and row["mission_id"] is None
    from app.db import Approval
    assert row["payload"]["expires_at"]
    with session_scope() as db:
        db.get(Approval,row["id"]).created_at = utcnow()-timedelta(hours=25)
    assign_reviews([v.asset_id])
    expired = client.post("/api/approvals/"+row["id"],json={"decision":"approved"},headers=approver)
    assert expired.status_code==409 and "expired" in expired.text
    with session_scope() as db:
        assert db.get(Approval,row["id"]).status=="expired"
        assert db.query(AuditEvent).filter_by(agent="review-clock").filter(AuditEvent.message.contains(row["id"])).count()==1
    fresh=client.post(url,json=body,headers=admin).json()
    assert fresh["id"]!=row["id"]
    row=fresh
    endpoint = "/api/approvals/" + row["id"]
    decision = {"decision": "approved", "actor": "spoof", "comment": "Reviewed"}
    assert client.post(endpoint, json=decision, headers=admin).status_code == 403
    assert client.post(endpoint, json=decision, headers=operator).status_code == 403
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: client.post(endpoint, json=decision, headers=approver), range(2)))
    assert sorted(r.status_code for r in results) == [200,409]
    audit = client.get("/api/audit", params={"kind":"approval","q":row["id"]}, headers=admin).json()
    assert [x["agent"] for x in audit] == ["approver","admin"]
    assert client.get(url, params={"asset":v.asset_id}, headers=operator).json() == []
    history = client.get(url, params={"asset":v.asset_id}, headers=approver).json()
    assert history[0]["status"] == "approved" and history[0]["decided_by"] == "approver"
    with session_scope() as db:
        assert db.get(Vulnerability,v.id).to_dict() == before


@pytest.fixture
def review_path(client):
    from app.db import Asset
    from app.agents.attack_path import analyze_attack_paths
    with session_scope() as db:
        asset = db.get(Asset, "srv-app-01")
        zone = asset.zone
        asset.zone = "exposed"
    try:
        yield analyze_attack_paths(fresh=True)["paths"][0]
    finally:
        with session_scope() as db:
            db.get(Asset, "srv-app-01").zone = zone
        analyze_attack_paths(fresh=True)


def test_path_review_drift(client, secure, review_path, assign_reviews):
    from app.db import Asset
    operator = {"Authorization":"Bearer "+secure["operator"]}
    approver = {"Authorization":"Bearer "+secure["approver"]}
    path = review_path
    source = {"source":"path","ref":path["id"],"asset":path["target_id"]}
    url = "/api/fix-reviews"
    plan = client.get(url+"/preview",params=source,headers=operator).json()
    assert plan["target"] == path["fix_target"]
    assign_reviews([source["asset"]])
    if len(set(path["nodes"])) > 1:
        assert client.post(url,json={**source,"revision":plan["revision"]},headers=operator).status_code == 403
        assert not any(r["ref"]==path["id"] for r in client.get(url+"/recommendations",headers=operator).json())
    assign_reviews(path["nodes"])
    assert any(r["ref"]==path["id"] for r in client.get(url+"/recommendations",headers=operator).json())
    row = client.post(url,json={**source,"revision":plan["revision"]},headers=operator).json()
    decision = "/api/approvals/"+row["id"]
    with session_scope() as db:
        target = db.get(Asset,plan["target"])
        owner = target.owner
        target.owner = "changed"
    try:
        assert client.post(decision,json={"decision":"approved"},headers=approver).status_code == 409
        assert client.post(decision,json={"decision":"rejected"},headers=approver).status_code == 200
    finally:
        with session_scope() as db:
            db.get(Asset,plan["target"]).owner = owner


def test_workspace_user_lifecycle(client, secure):
    from app.db import session_scope
    from app.access import WorkspaceUser
    url = "/api/users"
    headers = {k: {"Authorization": "Bearer " + v} for k, v in secure.items()}
    admin = headers["admin"]
    name = "case-" + secrets.token_hex(6)
    data = {"principal": name, "role": "operator"}
    for role in ("viewer", "approver", "operator"):
        assert client.get(url, headers=headers[role]).status_code == 403
        assert client.post(url, headers=headers[role], json=data).status_code == 403
    assert client.post(url, headers=admin, json={**data, "role":"admin"}).status_code == 422
    assert client.post(url, headers=admin, json={**data, "principal":"ADMIN"}).status_code == 409
    assert client.post(url+"/admin", headers=admin, json={"action":"disable","revision":1}).status_code == 403
    response = client.post(url, headers=admin, json=data)
    assert response.headers["cache-control"] == "no-store"
    token = response.json()["token"]
    assert client.post(url, headers=admin, json={**data, "principal":name.upper()}).status_code == 409
    assert client.post("/api/session", headers=BROWSER, json={"token":token}).json()["role"] == "operator"
    assert client.get("/api/session").json()["principal"] == name
    def edit(action, revision, **extra):
        return client.post(url+"/"+name,headers=admin,json={"action":action,"revision":revision,**extra})
    new = edit("role",1,role="approver").json()["token"]
    assert edit("disable",1).status_code == 409
    assert not client.get("/api/session").json()["authenticated"]
    assert access.token_user(token) is None
    assert access.token_user(new).role == "approver"
    rotated = edit("rotate",2).json()["token"]
    assert access.token_user(new) is None
    assert edit("disable",3).status_code == 200
    assert access.token_user(rotated) is None
    assert edit("rotate",4).status_code == 409
    enabled = edit("enable",4).json()["token"]
    assert access.token_user(enabled).principal == name
    directory = client.get(url,headers=admin).text
    with session_scope() as db:
        row = db.get(WorkspaceUser,name)
        assert row.token_hash == digest(enabled)
        events = db.query(AuditEvent).filter(AuditEvent.message.contains(name)).all()
        assert len(events)==5 and all(e.agent=="admin" for e in events)
        for secret in (token,new,rotated,enabled):
            assert secret not in directory and digest(secret) not in directory
            assert all(secret not in str(e.to_dict()) for e in events)
        db.delete(row)



@pytest.mark.parametrize("role",["inventory","ingest"])
def test_ingest_only_accounts_cannot_subscribe(client,secure,role):
    token=secrets.token_urlsafe(32)
    access.users[role]=User(role,role,digest(token))
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws",headers={"Authorization":"Bearer "+token}):
            pytest.fail("Service account subscribed to workspace")


def test_revoked_session_gets_no_push_before_next_ping(client, secure):
    from app.events import bus
    client.post("/api/session", headers=BROWSER, json={"token":secure["viewer"]})
    with client.websocket_connect("/ws", headers=BROWSER) as ws:
        assert ws.receive_json()["topic"]=="hello"
        assert client.delete("/api/session",headers=BROWSER).status_code==200
        bus.publish("alert", {"id":"restricted"})
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
