import json
import pytest
from types import SimpleNamespace
from test_direct_connections import api
from app import connections as c, discovery as d, connection_http as http
from app.db import session_scope, Asset, Dependency
from app.connection_http import ConnectionFailure

def test_marketplace(api,monkeypatch):
    cfg=dict(name="Inventory one",provider="mapped_inventory",auth="Bearer",url="https://inventory.example.org/list",
             secret="inventory-secret",interval=2,enabled=True,
             mapping=dict(rows="data.assets",external_id="uuid",hostname="node.name",kind="kind",
                          namespace="shared-test",depends_on="deps"))
    items=[dict(uuid="db",node=dict(name="database"),kind="database",deps=[]),
           dict(uuid="app",node=dict(name="consumer"),kind="server",deps=["db"])]
    def exchange(url,method,headers,data,timeout):
        assert method=="GET" and url==cfg["url"]
        return {"data":{"assets":items}}
    monkeypatch.setattr(http,"exchange",exchange)
    first=api("/save",cfg).json()["id"]
    assert api("/save",{**cfg,"name":"Inventory two"},"operator").status_code==403
    assert c.sync(first,1,"scheduler",True)["count"]==2
    second=api("/save",{**cfg,"name":"Inventory two"}).json()["id"]
    assert c.sync(second,1,"scheduler",True)["count"]==2
    assert "inventory-secret" not in api().text
    def edges(db):
        return db.query(Dependency).filter(Dependency.meta["inventory_source"].as_string().in_([first,second]))
    with session_scope() as db:
        ids=[m.asset for m in db.query(d.Membership).filter_by(source=first)]
        assert len(ids)==2 and len(db.get(Asset,ids[0]).discovery_sources)==2
        assert edges(db).count()==2
    items[1]["deps"]=["missing"]
    with pytest.raises(c.HTTPException):
        c.sync(first,1,"admin")
    with session_scope() as db:
        assert edges(db).count()==2
    items.clear()
    c.sync(first,1,"admin")
    c.sync(second,1,"admin")
    with session_scope() as db:
        assert not edges(db).count()
        for aid in ids:
            assert db.get(Asset,aid).status=="stale"
            db.delete(db.get(Asset,aid))
        db.query(d.Spec).filter(d.Spec.source.in_([first,second])).delete()

def test_aws_service_contracts():
    assert len(d.AWS)==139
    total=0
    for provider,service in d.AWS.items():
        config=SimpleNamespace(provider=provider,auth="AWS Signature V4",username="AKIA"+"A"*16,
            url="https://config.us-east-1.amazonaws.com",name="Account",id=None,mapping=None,
            secret=c.SecretStr("secret"))
        assert c.prepare(config)=="secret"
        kinds=["AWS::"+service+"::"+v for v in d.SERVICES[service]]
        def request(method,path,params):
            assert method=="POST" and path=="/"
            return {"Results":[json.dumps(dict(accountId="123456789012",awsRegion="us-east-1",
                    resourceId="resource",resourceType=k)) for k in kinds if repr(k) in params["Expression"]]}
        records=d.collect(config,request,False)
        assert len(records)==len(kinds)
        total+=len(records)
        config.url="https://elsewhere.example.org"
        with pytest.raises(ConnectionFailure):
            c.prepare(config)
    assert total==472

@pytest.mark.parametrize("provider",["endpoint_inventory","passive_inventory","scim_users","scim_groups"])
def test_profiles(provider):
    def read(method,path,params):
        assert method=="GET"
        if path=="/api/v1/query":
            return dict(status="success",data=dict(resultType="vector",result=[
                dict(metric=dict(nodename="machine",node="machine",instance="agent",sysname="Linux"))]))
        assert path in ("/Users","/Groups")
        i=params["startIndex"]
        return dict(startIndex=i,totalResults=2,Resources=[dict(id=str(i),userName="person",displayName="team")])
    result=d.collect(SimpleNamespace(provider=provider),read,False)
    assert len(result)==(2 if provider.startswith("scim") else 1)
