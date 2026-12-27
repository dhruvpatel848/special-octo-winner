"""End-to-end identity lifecycle over the production API with an isolated issuer."""
import pytest

from app import scim
from app.db import session_scope, AuditEvent
from test_oidc import provider


@pytest.fixture
def directory(client, provider):
    state,signin,admin,cfg=provider
    def manage(action,revision):
        return client.post(f"{scim.ADMIN}/{action}?revision={revision}",headers=admin)
    result=manage("enable",0)
    assert result.status_code==200
    key=result.json()["token"]
    def send(method,path,body=None,token=key,extra=None):
        headers={"authorization":"Bearer "+token,"Content-Type":scim.MEDIA, **(extra or {})}
        return client.request(method,scim.BASE+"/"+path,json=body,headers=headers)
    yield send,manage,key
    with session_scope() as db:
        db.query(scim.Member).delete()
        db.query(scim.Resource).delete()
        db.query(scim.Directory).delete()


def test_scim_access_boundaries(client,directory,provider):
    send,manage,key=directory
    state,signin,admin,cfg=provider
    assert client.get(scim.BASE+"/Users",headers=admin).status_code==401
    assert send("GET","Users",token="bad").status_code==401
    assert client.get("/api/assets",headers={"Authorization":"Bearer "+key}).status_code==401
    assert send("GET","ServiceProviderConfig").json()["patch"]["supported"]
    for endpoint in ("Schemas","ResourceTypes"):
        records=send("GET",endpoint).json()["Resources"]
        assert len(records)==2
        assert send("GET",endpoint+"/"+records[0]["id"]).json()==records[0]
    assert manage("rotate",0).status_code==409
    new=manage("rotate",1).json()["token"]
    assert new!=key and send("GET","Users").status_code==401
    assert send("GET","Users",token=new).status_code==200
    assert manage("disconnect",2).status_code==409
    assert manage("pause",2).status_code==200
    assert send("POST","Users",{},token=new).status_code==401
    assert manage("resume",3).status_code==200
    assert client.post(scim.oidc.ADMIN+"/save",headers=admin,json={**cfg,"client_id":"other","revision":1}).status_code==409
    with session_scope() as db:
        assert db.get(scim.Directory,1).token_hash not in (new,key)
        assert all(key not in str(row.to_dict()) for row in db.query(AuditEvent).filter_by(kind="access"))
    assert client.delete(scim.oidc.ADMIN+"?revision=1",headers=admin).status_code==200
    assert manage("disconnect",4).status_code==200


def test_users_groups_and_version_checks(client,directory,provider):
    send,manage,key=directory
    state,signin,admin,cfg=provider
    assert send("POST","Users",{"userName":"user"}).status_code==400
    user={"externalId":"admin","userName":"user@example.org","active":True}
    assert send("POST","Users",dict(user,password="secret")).status_code==400
    created=send("POST","Users",user)
    assert created.status_code==201 and created.headers["content-type"].startswith(scim.MEDIA)
    uid=created.json()["id"]
    path="Users/"+uid
    assert send("POST","Users",user).status_code==409
    assert send("POST","Users",dict(user,externalId="new",userName="USER@example.org")).status_code==409
    for field,value in (("externalId","admin"),("userName","USER@example.org"),("id",uid)):
        assert send("GET",f'Users?filter={field} eq "{value}"').json()["Resources"][0]["id"]==uid
    assert send("GET","Users?count=0").json()["totalResults"]==1
    assert send("GET","Users?startIndex=2").json()["Resources"]==[]
    assert send("GET","Users?filter=bad").status_code==400
    assert send("PUT",path,dict(user,externalId="other")).status_code==400
    renamed=send("PUT",path,dict(user,userName="updated"),extra={"If-Match":created.headers["etag"]})
    assert renamed.status_code==200
    assert send("DELETE",path,extra={"If-Match":created.headers["etag"]}).status_code==412
    group=send("POST","Groups",{"displayName":"Blue","members":[{"value":uid}]})
    gid=group.json()["id"]
    assert send("GET",path).json()["groups"][0]["value"]==gid
    assert send("PATCH","Groups/"+gid,{"Operations":[{"op":"remove","path":"members"},
        {"op":"add","path":"members","value":[{"value":"missing"}]}]}).status_code==400
    assert send("GET","Groups/"+gid).json()["members"]==[{"value":uid}]
    status=client.get(scim.ADMIN,headers=admin)
    assert key not in status.text and status.json()["rows"][0]["role"]=="operator"
    assert send("DELETE",path).status_code==204
    assert send("GET",path).status_code==404
    assert send("GET","Groups/"+gid).json()["members"]==[]


@pytest.mark.parametrize("action",["remove","deactivate","delete_user","delete_group","pause","conflict","rename"])
def test_deprovisioning(client,directory,provider,action):
    send,manage,key=directory
    state,signin,admin,cfg=provider
    assert "denied" in signin().headers["location"]
    user=send("POST","Users",{"userName":"admin","externalId":"admin"}).json()
    uid=user["id"]
    assert "denied" in signin().headers["location"]
    group=send("POST","Groups",{"displayName":"Blue","members":[{"value":uid}]}).json()
    gid=group["id"]
    assert "diagnostics" in signin().headers["location"]
    assert client.get("/api/session").json()["role"]=="operator"
    assert client.get(scim.ADMIN).status_code==403
    assert send("PATCH","Groups/"+gid,{"Operations":[{"op":"add","path":"members","value":[{"value":uid}]}]}).status_code==200
    assert client.get("/api/assets").status_code==200
    if action=="deactivate":
        result=send("PATCH","Users/"+uid,{"Operations":[{"op":"Replace","value":{"active":"False"}}]})
    if action=="remove":
        result=send("PATCH","Groups/"+gid,{"Operations":[{"op":"remove","path":f'members[value eq "{uid}"]'}]})
    if action=="delete_user":
        result=send("DELETE","Users/"+uid)
    if action=="delete_group":
        result=send("DELETE","Groups/"+gid)
    if action=="rename":
        result=send("PATCH","Groups/"+gid,{"Operations":[{"op":"replace","path":"displayName","value":"Audit"}]})
    if action=="pause":
        result=manage("pause",1)
    if action=="conflict":
        result=send("POST","Groups",{"displayName":"Audit","members":[{"value":uid}]})
    assert result.status_code<300
    assert client.get("/api/assets").status_code==401
    assert "denied" in signin().headers["location"]
    assert client.get("/api/assets",headers=admin).status_code==200


def test_revocation_disconnects_socket(client,directory,provider):
    from starlette.websockets import WebSocketDisconnect
    send,_,_=directory
    _,signin,_,_=provider
    uid=send("POST","Users",{"userName":"principal","externalId":"admin"}).json()["id"]
    group=send("POST","Groups",{"displayName":"Blue","members":[{"value":uid}]}).json()
    signin()
    with client.websocket_connect("/ws",headers={"Origin":"http://testserver"}) as ws:
        assert ws.receive_json()["topic"]=="hello"
        assert send("DELETE","Groups/"+group["id"]).status_code==204
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()


def test_group_changes_only_revoke_affected_users(client,directory,provider):
    send,_,_=directory
    _,signin,_,_=provider
    users=[send("POST","Users",{"userName":name,"externalId":name}).json()["id"] for name in ("admin","other")]
    group=send("POST","Groups",{"displayName":"Blue","members":[{"value":users[0]}]}).json()
    signin()
    assert send("PATCH","Groups/"+group["id"],{"Operations":[
        {"op":"add","path":"members","value":[{"value":users[1]}]}]}).status_code==200
    assert client.get("/api/session").json()["role"]=="operator"
    assert send("PUT","Groups/"+group["id"],{"displayName":"Blue","members":[]}).status_code==200
    assert client.get("/api/assets").status_code==401
