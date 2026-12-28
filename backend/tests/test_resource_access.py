import secrets

import pytest
from starlette.websockets import WebSocketDisconnect

from app import resource_access as permissions
from app.access import User, access, digest
from app.cloud_findings import CloudLink
from app.db import Approval, Vulnerability, Alert, Asset, AuditEvent, Dependency, session_scope, utcnow
from test_oidc import provider
from test_scim import directory


@pytest.fixture
def resources(provider,client):
    state,signin,admin,cfg=provider
    key=secrets.token_urlsafe(32)
    access.users["analyst"]=User("analyst","operator",digest(key))
    with session_scope() as db:
        for name in ("scope-a","scope-b","scope-hidden"):
            db.add(Asset(id=name,hostname=name,category="server",asset_type="device",environment="it",
                         software={"secret":"scope-hidden"}))
        db.flush()
        for name in ("scope-b","scope-hidden"):
            db.add(Dependency(source="scope-a",target=name,relation="depends_on",meta={"secret":"scope-hidden"}))
        for name,asset in (("one","scope-a"),("two","scope-b"),("mixed","scope-a"),("hidden","scope-hidden"),("none",None)):
            db.add(Alert(id="scope-"+name,title=name,asset_id=asset,ts=utcnow(),source="test",rule="rule",
                         severity="medium",confidence=.7,tactic="",technique="",evidence={"secret":"scope-hidden"}))
        db.add(CloudLink(alert_id="scope-mixed",asset_id="scope-hidden"))
    analyst={"Authorization":"Bearer "+key}
    def save(target="user:analyst",revision=0,**views):
        return client.post(permissions.ADMIN,headers=admin,json=dict(revision=revision,target=target,
            views={v:views.get(v,[]) for v in permissions.VIEWS}))
    yield save,analyst,key
    client.cookies.clear()
    with session_scope() as db:
        db.query(permissions.Policy).delete()
        db.query(CloudLink).filter_by(alert_id="scope-mixed").delete()
        db.query(Alert).filter(Alert.id.like("scope-%")).delete()
        db.query(Dependency).filter_by(source="scope-a").delete()
        db.query(Approval).filter(Approval.asset_id.like("scope-%")).delete()
        db.query(Vulnerability).filter(Vulnerability.asset_id.like("scope-%")).delete()
        db.query(Asset).filter(Asset.id.like("scope-%")).delete()


def test_inventory_reads_follow_commits_and_current_scope(client,resources,provider):
    save,analyst,_ = resources
    admin = provider[2]
    def read(headers, route):
        result = client.get("/api/" + route, headers=headers)
        assert result.status_code == 200
        return result.json()

    for route in ("assets", "alerts"):
        assert read(admin, route) == read(admin, route)
    with session_scope() as db:
        db.get(Asset, "scope-a").hostname = "renamed-for-check"
        db.get(Alert, "scope-mixed").title = "changed-after-read"
    assert any(a["hostname"] == "renamed-for-check" for a in read(admin, "assets"))
    assert any(a["title"] == "changed-after-read" for a in read(admin, "alerts"))
    assert save(assets=["scope-a"], detections=["scope-a"]).status_code == 200
    read(admin, "assets")
    read(admin, "alerts")
    assert [row["id"] for row in read(analyst, "assets")] == ["scope-a"]
    assert all(row["id"] != "scope-mixed" for row in read(analyst, "alerts"))
    overview = read(admin, "overview")
    assert overview["alerts"]["total"] == len(read(admin, "alerts"))
    assert overview["assets"]["known"] == len(read(admin, "assets"))


def test_independent_views_and_no_alternate_routes(client,resources,provider):
    save,analyst,_=resources
    admin=provider[2]
    assert client.get(permissions.ADMIN,headers=analyst).status_code==403
    assert save(assets=["missing"]).status_code==422
    assert save(assets=["scope-a"],detections=["scope-a"],reports=["scope-b"],
                graph=["scope-a","scope-b"]).status_code==200
    assert save().status_code==409
    def get(path):
        return client.get("/api/"+path,headers=analyst)
    assert [a["id"] for a in get("assets?include_unknown=true").json()]==["scope-a"]
    assert "scope-hidden" not in get("assets/scope-a").text
    assert get("assets/scope-b").status_code==404
    assert get("assets/scope-hidden").status_code==404
    assert [a["id"] for a in get("alerts").json()]==["scope-one"]
    assert [a["id"] for a in get("reports/incidents").json()]==["scope-two"]
    graph=get("graph")
    assert "scope-hidden" not in graph.text
    assert len(graph.json()["nodes"])==2 and len(graph.json()["edges"])==1
    for path in ("alerts/scope-one/observations","missions","missions/current","missions/x/report?format=html",
                 "audit","command","soc/executive","attack-paths","evidence","telemetry","services","graph/",
                 "approvals","vulnerabilities","fix-reviews?asset=scope-a","overview","host/overview","integrations/oidc"):
        assert get(path).status_code==403,path
    assert client.post("/api/fix-reviews",headers=analyst,json={}).status_code==403
    assert client.get("/api/assets/scope-hidden",headers=admin).status_code==200
    assert save(revision=1).status_code==200
    assert get("assets").status_code==403
    assert get("session").json()["scope"]["views"]==[]
    with session_scope() as db:
        assert db.query(AuditEvent).filter_by(message="Resource permissions changed").count()>=2


def test_live_connection_is_cut_off(client,resources):
    save,analyst,_=resources
    with client.websocket_connect("/ws",headers=analyst) as ws:
        assert ws.receive_json()["topic"]=="hello"
        assert save(assets=["scope-a"]).status_code==200
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws",headers=analyst):
            pytest.fail("Restricted account accepted")


def test_group_default_deny_and_individual_cap(client,resources,provider):
    save,_,_=resources
    state,signin,admin,cfg=provider
    catalog=client.get(permissions.ADMIN,headers=admin).json()
    blue=next(k for k in catalog["targets"] if k.endswith(":Blue"))
    assert save(blue,assets=["scope-a","scope-b"]).status_code==200
    signin()
    session=client.get("/api/session").json()
    assert session["scope"]["views"]==["assets"]
    assert len(client.get("/api/assets").json())==2
    assert save("user:"+session["principal"],revision=1,assets=["scope-a","scope-hidden"],reports=["scope-a"]).status_code==200
    assert [a["id"] for a in client.get("/api/assets").json()]==["scope-a"]
    assert client.get("/api/reports/incidents").status_code==403
    state["groups"]=["Audit"]
    signin()
    assert client.get("/api/session").json()["scope"]["views"]==[]
    assert client.get("/api/assets").status_code==403


def test_scim_team_is_independent_of_role_and_stable_on_rename(client,resources,provider,directory):
    send,_,_=directory
    save,_,_=resources
    state,signin,admin,cfg=provider
    uid=send("POST","Users",{"userName":"team-member","externalId":"admin"}).json()["id"]
    for name in ("Blue","West"):
        group=send("POST","Groups",{"displayName":name,"members":[{"value":uid}]}).json()
    key="group:directory:"+group["id"]
    assert save(key,graph=["scope-b"]).status_code==200
    signin()
    assert client.get("/api/session").json()["scope"]["views"]==["graph"]
    assert send("PATCH","Groups/"+group["id"],{"Operations":[{"op":"replace","path":"displayName","value":"East"}]}).status_code==200
    assert client.get("/api/graph").status_code==401
    signin()
    assert client.get("/api/graph").status_code==200
    assert send("DELETE","Groups/"+group["id"]).status_code==204
    send("POST","Groups",{"displayName":"West","members":[{"value":uid}]})
    signin()
    assert client.get("/api/graph").status_code==403

def test_assigned_fix_lifecycle(client,resources,provider,monkeypatch):
    save,operator,_=resources
    admin=provider[2]
    token=secrets.token_urlsafe(32)
    access.users["reviewer"]=User("reviewer","approver",digest(token))
    reviewer={"Authorization":"Bearer "+token}
    with session_scope() as db:
        for asset in ("scope-a","scope-b"):
            db.add(Vulnerability(id=asset+"-fix",asset_id=asset,title=asset,cve="example",
                software="service",installed_version="1",fixed_version="2",cvss=6,exploitability=.5))
    base="/api/fix-reviews"
    def proposal(asset):
        params=dict(asset=asset,source="finding",ref=asset+"-fix")
        plan=client.get(base+"/preview",headers=admin,params=params).json()
        return dict(**params,revision=plan["revision"])
    a,b=proposal("scope-a"),proposal("scope-b")
    def submit(body):
        return client.post(base,headers=operator,json=body)
    assert submit(a).status_code==403
    assert save(remediation=["scope-a"],approvals=["scope-a"]).status_code==200
    assert client.get("/api/session",headers=operator).json()["scope"]["views"]==["remediation"]
    assert client.get(base+"/preview",params=b,headers=operator).status_code==403
    assert submit(b).status_code==403
    assert submit({**a,"ref":b["ref"]}).status_code==409
    assert save(revision=1,remediation=["scope-b"]).status_code==200
    assert submit(a).status_code==403
    assert save(revision=2,remediation=["scope-a"]).status_code==200
    from app import fix_reviews
    with monkeypatch.context() as patch:
        # Revoke after authorization and before the handler takes its write lock.
        users=dict(access.users)
        patch.setattr(access,"users",users)
        patch.setattr(fix_reviews,"expire_pending",lambda: users.pop("analyst"))
        assert submit(a).status_code==401
    row=submit(a).json()
    assert row["status"]=="pending" and "services" not in row["payload"]
    assert submit(a).json()["id"]==row["id"]
    endpoint="/api/approvals/"+row["id"]
    def decide(value="approved"):
        return client.post(endpoint,headers=reviewer,json={"decision":value})
    assert decide().status_code==403
    assert save("user:reviewer",3,approvals=["scope-a"],remediation=["scope-b"]).status_code==200
    assert client.post(base,headers=reviewer,json=b).status_code==403
    assert client.post(endpoint,headers=operator,json={"decision":"approved"}).status_code==403
    assert client.post("/api/approvals/legacy",headers=reviewer,json={"decision":"approved"}).status_code==403
    assert client.get("/api/approvals",headers=reviewer).json()==[row]
    assert save("user:reviewer",4,approvals=["scope-b"]).status_code==200
    assert client.get("/api/approvals",headers=reviewer).json()==[]
    assert decide().status_code==decide("rejected").status_code==404
    assert save("user:reviewer",5,approvals=["scope-a"]).status_code==200
    assert decide("rejected").json()["status"]=="rejected"
    assert decide().status_code==409
    with session_scope() as db:
        assert db.get(Vulnerability,a["ref"]).status=="open"
        assert db.get(Approval,row["id"]).mission_id is None
        events=db.query(AuditEvent).filter_by(kind="approval").filter(AuditEvent.message.contains(row["id"])).order_by(AuditEvent.id)
        assert [r.agent for r in events]==["analyst","reviewer"]


def test_group_assignments_and_role_change_cannot_self_approve(client,resources,provider):
    save,_,_=resources
    state,signin,admin,_=provider
    catalog=client.get(permissions.ADMIN,headers=admin).json()
    blue,audit=[next(k for k in catalog["targets"] if k.endswith(":"+g)) for g in ("Blue","Audit")]
    assert save(blue,remediation=["scope-a"],approvals=["scope-a"]).status_code==200
    assert save(audit,1,approvals=["scope-a"]).status_code==200
    with session_scope() as db:
        db.add(Vulnerability(id="scope-group",asset_id="scope-a",title="update",cve="example",
            software="service",installed_version="1",fixed_version="2",cvss=6,exploitability=.5))
    signin()
    source=dict(asset="scope-a",source="finding",ref="scope-group")
    base="/api/fix-reviews"
    plan=client.get(base+"/preview",params=source).json()
    assert client.get("/api/session").json()["scope"]["views"]==["remediation"]
    headers={"Origin":"http://testserver"}
    row=client.post(base,headers=headers,json={**source,"revision":plan["revision"]}).json()
    state["groups"]=["Audit"]
    assert client.post(base,headers=headers,json={**source,"revision":plan["revision"]}).status_code==401
    signin()
    assert client.get("/api/approvals").json()==[row]
    decision=client.post("/api/approvals/"+row["id"],headers=headers,json={"decision":"approved"})
    assert decision.status_code==403 and "Another approver" in decision.text
